package reconnect

// BUG-1 回归测试：确定性错误（认证失败 / 权限不足 / 平台不支持）必须短路返回，
// 不被退避重连循环重试。
//
// 背景：用户明确裁决 Q2「认证失败不重试，防账号锁定」（README.md:595 已承诺）。
// 修复前 runLoop 把认证失败当异常掉线继续退避，MaxAttempts=5 时 Connect 发生 6 次，
// 且耗尽后被包装成 ExhaustedError → 退出码由 4(ExitAuth) 错变为 5(ExitNetwork)。
//
// 本文件为完全自包含的测试（自带 fake SessionLike 与依赖注入），不复用 reconnect_test.go
// 中的任何 helper，避免辅助函数命名冲突。测试全部零网络、零真实信号、零真实退避等待。

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/auth"
	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/state"
)

// detErrSession 是可注入的 fake SessionLike：只记录 Connect 次数与返回注入的错误。
type detErrSession struct {
	connectErr error
	connectN   *int
}

func (s *detErrSession) Connect(context.Context) error {
	*s.connectN = *s.connectN + 1
	return s.connectErr
}
func (s *detErrSession) Close() error                { return nil }
func (s *detErrSession) Snapshot() model.WebStatus   { return model.WebStatus{} }
func (s *detErrSession) Policy() model.PolicyViewDTO { return model.PolicyViewDTO{} }
func (s *detErrSession) UserInitiated() bool         { return false }

var _ SessionLike = (*detErrSession)(nil)

// detErrDeps 保存被替换的包级注入点，供清理时精确还原。
type detErrDeps struct {
	newSession       func(*config.Config, bool) SessionLike
	signalNotify     func(chan<- os.Signal, ...os.Signal)
	serveDisconnect  func(int, func(string)) (func(), error)
	afterFn          func(time.Duration) <-chan time.Time
	nowFn            func() time.Time
	saveState        func(*state.ConnState) error
	loadState        func() (*state.ConnState, error)
	clearState       func() error
	removePID        func() error
	newStatusProvide func(*config.Config) *StatusProvider
}

// injectDetErrDeps 替换全部注入点：信号/IPC 为 no-op、退避为立即触发且假时钟快进、
// 状态读写走真实文件（由 GOVPN_STATE_PATH 指向临时目录）、PID 清理用计数 fake。
// 返回 connect 次数与 PID 清理次数的指针，供断言。
func injectDetErrDeps(t *testing.T, connectErr error) (connectN, pidCleanups, backoffN *int) {
	t.Helper()

	d := &detErrDeps{
		newSession:       newSessionFn,
		signalNotify:     signalNotify,
		serveDisconnect:  serveDisconnect,
		afterFn:          afterFn,
		nowFn:            nowFn,
		saveState:        saveStateFn,
		loadState:        loadStateFn,
		clearState:       clearStateFn,
		removePID:        removePIDFn,
		newStatusProvide: newStatusProviderFn,
	}
	t.Cleanup(func() {
		newSessionFn = d.newSession
		signalNotify = d.signalNotify
		serveDisconnect = d.serveDisconnect
		afterFn = d.afterFn
		nowFn = d.nowFn
		saveStateFn = d.saveState
		loadStateFn = d.loadState
		clearStateFn = d.clearState
		removePIDFn = d.removePID
		newStatusProviderFn = d.newStatusProvide
	})

	cn, pc, bn := 0, 0, 0
	newSessionFn = func(*config.Config, bool) SessionLike {
		return &detErrSession{connectErr: connectErr, connectN: &cn}
	}
	// 进程级信号/IPC 监听 no-op：不触碰真实信号或命名管道。
	signalNotify = func(chan<- os.Signal, ...os.Signal) {}
	serveDisconnect = func(int, func(string)) (func(), error) { return func() {}, nil }

	// 退避立即触发 + 假时钟快进：即使 Bug 复现（错误地进入退避）也不会真实等待。
	afterFn = func(time.Duration) <-chan time.Time {
		bn++
		ch := make(chan time.Time, 1)
		ch <- time.Now()
		return ch
	}
	fakeNow := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	nowFn = func() time.Time {
		cur := fakeNow
		fakeNow = fakeNow.Add(2 * time.Second)
		return cur
	}

	// 状态读写走真实文件，便于断言 clearStateOnExit 确实清掉了 state。
	saveStateFn = state.Save
	loadStateFn = state.Load
	clearStateFn = state.Clear
	removePIDFn = func() error { pc++; return nil }
	newStatusProviderFn = func(cfg *config.Config) *StatusProvider { return NewStatusProvider(cfg) }

	return &cn, &pc, &bn
}

// seedDetErrState 在临时目录预置一个 state 文件（模拟上一轮连接残留），
// 使"短路退出后 state 被清理"的断言非空转。
func seedDetErrState(t *testing.T) {
	t.Helper()
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(t.TempDir(), "state.json"))
	st := &state.ConnState{PID: os.Getpid(), Server: "vpn.example.com:443", Tunnel: "cstp", MTU: 1406}
	if err := state.Save(st); err != nil {
		t.Fatalf("预置 state 失败: %v", err)
	}
	if !state.Exists() {
		t.Fatal("预置 state 后 Exists() 应为 true")
	}
}

// TestDeterministicErrorsShortCircuit 表驱动覆盖全部确定性错误：
// 断言 Connect 只发生 1 次（不重试）、原始错误链保留（errors.Is 命中）、
// 不被包装成 ErrReconnectExhausted、未进入退避、且 state/PID 被统一清理。
func TestDeterministicErrorsShortCircuit(t *testing.T) {
	tests := []struct {
		name    string
		wrapped error
		want    error
	}{
		{
			name:    "认证失败-ErrAuthFailed",
			wrapped: fmt.Errorf("session: userpass 认证失败: %w", auth.ErrAuthFailed),
			want:    auth.ErrAuthFailed,
		},
		{
			name:    "MFA不支持-ErrMFAUnsupported",
			wrapped: fmt.Errorf("session: challenge 认证失败: %w", auth.ErrMFAUnsupported),
			want:    auth.ErrMFAUnsupported,
		},
		{
			name:    "权限不足-ErrNoPrivilege",
			wrapped: fmt.Errorf("session: 权限不足: %w", platform.ErrNoPrivilege),
			want:    platform.ErrNoPrivilege,
		},
		{
			name:    "平台不支持-ErrUnsupportedPlatform",
			wrapped: fmt.Errorf("session: 平台不支持: %w", platform.ErrUnsupportedPlatform),
			want:    platform.ErrUnsupportedPlatform,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			connectN, pidCleanups, backoffN := injectDetErrDeps(t, tt.wrapped)
			seedDetErrState(t)

			cfg := config.Default()
			cfg.Reconnect.MaxAttempts = 5
			cfg.Reconnect.InitialBackoff = 1
			cfg.Reconnect.MaxBackoff = 30

			err := Run(context.Background(), cfg)

			// 1) 不重试：只 Connect 一次。
			t.Logf("BUG-1 证明: Connect 次数 = %d（期望 1），退避触发 = %d（期望 0）", *connectN, *backoffN)
			if *connectN != 1 {
				t.Fatalf("Connect 次数 = %d, 期望 1（确定性错误不重试）", *connectN)
			}
			// 2) 原始错误链保留。
			if !errors.Is(err, tt.want) {
				t.Errorf("errors.Is(err, %v) = false, 期望 true; err=%v", tt.want, err)
			}
			// 3) 未被包装成耗尽错误。
			if errors.Is(err, ErrReconnectExhausted) {
				t.Errorf("确定性错误不应被包装为 ErrReconnectExhausted; err=%v", err)
			}
			// 4) 未进入退避。
			if *backoffN != 0 {
				t.Errorf("退避被触发 %d 次, 期望 0", *backoffN)
			}
			// 5) 统一终态治理执行：state 被清理、PID 清理被调用。
			if state.Exists() {
				t.Error("确定性失败退出后 state 应被清理（否则 status 谎报连接中）")
			}
			if *pidCleanups != 1 {
				t.Errorf("PID 清理调用 = %d, 期望 1", *pidCleanups)
			}
		})
	}
}

// TestNetworkErrorStillRetries 反向守护：网络类错误仍照常重连（用户报告的"自己断开"
// 典型原因），确保短路逻辑只针对确定性错误，不误伤可恢复错误。
// 用假时钟 + 立即触发的 afterFn 让 6 轮重连瞬时完成。
func TestNetworkErrorStillRetries(t *testing.T) {
	netErr := fmt.Errorf("session: 网络中断: %w", errors.New("connection reset by peer"))
	connectN, pidCleanups, _ := injectDetErrDeps(t, netErr)
	seedDetErrState(t)

	cfg := config.Default()
	cfg.Reconnect.MaxAttempts = 5
	cfg.Reconnect.InitialBackoff = 1
	cfg.Reconnect.MaxBackoff = 30

	err := Run(context.Background(), cfg)

	// maxAttempts=5 → 5 次重连 + 首轮 = 6 次 Connect。
	t.Logf("反向守护: 网络错误 Connect 次数 = %d（期望 6：首轮 + 5 次重连）", *connectN)
	if *connectN != 6 {
		t.Fatalf("网络错误 Connect 次数 = %d, 期望 6（首轮 + 5 次重连）", *connectN)
	}
	if !errors.Is(err, ErrReconnectExhausted) {
		t.Errorf("网络错误耗尽应 errors.Is ErrReconnectExhausted; err=%v", err)
	}
	if *pidCleanups != 1 {
		t.Errorf("耗尽退出也应统一清理 PID, 调用 = %d", *pidCleanups)
	}
	if state.Exists() {
		t.Error("耗尽退出后 state 应被清理")
	}
}
