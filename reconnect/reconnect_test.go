package reconnect

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/policy"
	"github.com/govpn/ocserv-go-client/state"
	"github.com/govpn/ocserv-go-client/web"
)

// ---- fakes：零网络、零真实信号 ----

// fakeSession 实现 SessionLike 与 web.Controller，脚本化每次 Connect 的返回值。
type fakeSession struct {
	connectFn  func(context.Context) error
	snap       model.WebStatus
	policyView model.PolicyViewDTO
	user       bool
	closeCalls int
	applyCalls int
	routeCalls int
}

func (f *fakeSession) Connect(ctx context.Context) error {
	if f.connectFn != nil {
		return f.connectFn(ctx)
	}
	return nil
}
func (f *fakeSession) Close() error { f.closeCalls++; return nil }
func (f *fakeSession) Snapshot() model.WebStatus {
	return f.snap
}
func (f *fakeSession) Policy() model.PolicyViewDTO {
	return f.policyView
}
func (f *fakeSession) UserInitiated() bool { return f.user }
func (f *fakeSession) ApplyPolicy(context.Context, string, bool) model.ApplyResultDTO {
	f.applyCalls++
	return model.ApplyResultDTO{Status: string(policy.StatusApplied), Message: "ok"}
}
func (f *fakeSession) AddRoute(context.Context, string) model.ApplyResultDTO {
	f.routeCalls++
	return model.ApplyResultDTO{Status: string(policy.StatusApplied), Message: "ok"}
}
func (f *fakeSession) DelRoute(context.Context, string) model.ApplyResultDTO {
	f.routeCalls++
	return model.ApplyResultDTO{Status: string(policy.StatusApplied), Message: "ok"}
}
func (f *fakeSession) AddLANExclude(context.Context, string) model.ApplyResultDTO {
	f.routeCalls++
	return model.ApplyResultDTO{Status: string(policy.StatusApplied), Message: "ok"}
}
func (f *fakeSession) DelLANExclude(context.Context, string) model.ApplyResultDTO {
	f.routeCalls++
	return model.ApplyResultDTO{Status: string(policy.StatusApplied), Message: "ok"}
}
func (f *fakeSession) SetDNS(context.Context, []string) model.DNSApplyResultDTO {
	return model.DNSApplyResultDTO{Status: "ok", Message: "ok"}
}
func (f *fakeSession) ResetDNS(context.Context) model.DNSApplyResultDTO {
	return model.DNSApplyResultDTO{Status: "ok", Message: "ok"}
}

var (
	_ SessionLike    = (*fakeSession)(nil)
	_ web.Controller = (*fakeSession)(nil)
)

// fakeStateStore 是内存 state/PID 存储，记录写入与清理次数。
type fakeStateStore struct {
	mu            sync.Mutex
	st            *state.ConnState
	onLoad        func(int) (*state.ConnState, error)
	loads         int
	saves         int
	clears        int
	removes       int
	savedAttempts []int
	savedDelays   []time.Duration
}

func (s *fakeStateStore) load() (*state.ConnState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loads++
	if s.onLoad != nil {
		return s.onLoad(s.loads)
	}
	if s.st == nil {
		return nil, state.ErrNotFound
	}
	cp := *s.st
	return &cp, nil
}
func (s *fakeStateStore) save(st *state.ConnState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saves++
	cp := *st
	s.st = &cp
	// 只记录 Runner 写入的 reconnecting 快照：UpdatedAt->NextRetryAt 即本次退避时长。
	if st.LinkStatus == state.LinkReconnecting {
		s.savedAttempts = append(s.savedAttempts, st.ReconnectAttempt)
		updated, uerr := time.Parse(time.RFC3339, st.UpdatedAt)
		next, nerr := time.Parse(time.RFC3339, st.NextRetryAt)
		if uerr == nil && nerr == nil {
			s.savedDelays = append(s.savedDelays, next.Sub(updated))
		}
	}
	return nil
}
func (s *fakeStateStore) clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clears++
	s.st = nil
	return nil
}
func (s *fakeStateStore) removePID() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removes++
	return nil
}
func (s *fakeStateStore) snapshot() (st *state.ConnState, saves, clears, removes int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st != nil {
		cp := *s.st
		st = &cp
	}
	return st, s.saves, s.clears, s.removes
}
func (s *fakeStateStore) recorded() (attempts []int, delays []time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int(nil), s.savedAttempts...), append([]time.Duration(nil), s.savedDelays...)
}

// fakeClock 让退避等待在单测中瞬间完成。
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	c.mu.Unlock()
	ch := make(chan time.Time, 1)
	ch <- now
	return ch
}

// installFakes 安装所有注入点并自动恢复，测试之间不共享全局状态。
func installFakes(t *testing.T, store *fakeStateStore, factory func(*config.Config, bool) SessionLike, after func(time.Duration) <-chan time.Time, now func() time.Time) {
	t.Helper()
	oldNew, oldSignal, oldIPC, oldAfter, oldNow := newSessionFn, signalNotify, serveDisconnect, afterFn, nowFn
	oldSave, oldLoad, oldClear, oldRemove := saveStateFn, loadStateFn, clearStateFn, removePIDFn
	oldProvider := newStatusProviderFn
	t.Cleanup(func() {
		newSessionFn, signalNotify, serveDisconnect, afterFn, nowFn = oldNew, oldSignal, oldIPC, oldAfter, oldNow
		saveStateFn, loadStateFn, clearStateFn, removePIDFn = oldSave, oldLoad, oldClear, oldRemove
		newStatusProviderFn = oldProvider
	})
	newStatusProviderFn = func(c *config.Config) *StatusProvider { return NewStatusProvider(c) }
	newSessionFn = factory
	signalNotify = func(ch chan<- os.Signal, sig ...os.Signal) {}
	serveDisconnect = func(pid int, cb func(string)) (func(), error) { return func() {}, nil }
	afterFn = after
	nowFn = now
	saveStateFn = store.save
	loadStateFn = store.load
	clearStateFn = store.clear
	removePIDFn = store.removePID
}

func testConfig(attempts int) *config.Config {
	cfg := config.Default()
	cfg.Server = "vpn.example.com"
	cfg.Auth = "userpass"
	cfg.Username = "tester"
	cfg.Web = false
	cfg.Reconnect = config.ReconnectConfig{
		Enabled: true, InitialBackoff: 1, MaxBackoff: 30, MaxAttempts: attempts,
	}
	return cfg
}

// ---- 纯函数表驱动测试 ----

func TestBackoffDurationTableDriven(t *testing.T) {
	def := config.Default().Reconnect
	tests := []struct {
		name    string
		attempt int
		cfg     config.ReconnectConfig
		want    time.Duration
	}{
		{name: "第1次", attempt: 1, cfg: def, want: 1 * time.Second},
		{name: "第2次", attempt: 2, cfg: def, want: 2 * time.Second},
		{name: "第3次", attempt: 3, cfg: def, want: 4 * time.Second},
		{name: "第4次", attempt: 4, cfg: def, want: 8 * time.Second},
		{name: "第5次", attempt: 5, cfg: def, want: 16 * time.Second},
		{name: "第6次饱和", attempt: 6, cfg: def, want: 30 * time.Second},
		{name: "attempt为零回退到1", attempt: 0, cfg: def, want: 1 * time.Second},
		{name: "attempt为负回退到1", attempt: -3, cfg: def, want: 1 * time.Second},
		{name: "初值零回退默认", attempt: 2, cfg: config.ReconnectConfig{MaxBackoff: 30}, want: 2 * time.Second},
		{name: "封顶零回退默认", attempt: 6, cfg: config.ReconnectConfig{InitialBackoff: 1}, want: 30 * time.Second},
		{name: "封顶小于初值取初值", attempt: 4, cfg: config.ReconnectConfig{InitialBackoff: 5, MaxBackoff: 3}, want: 5 * time.Second},
		{name: "自定义起步", attempt: 1, cfg: config.ReconnectConfig{InitialBackoff: 3, MaxBackoff: 10}, want: 3 * time.Second},
		{name: "自定义翻倍", attempt: 2, cfg: config.ReconnectConfig{InitialBackoff: 3, MaxBackoff: 10}, want: 6 * time.Second},
		{name: "自定义封顶", attempt: 3, cfg: config.ReconnectConfig{InitialBackoff: 3, MaxBackoff: 10}, want: 10 * time.Second},
		{name: "极大attempt不溢出", attempt: math.MaxInt, cfg: def, want: 30 * time.Second},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := BackoffDuration(tc.attempt, tc.cfg); got != tc.want {
				t.Fatalf("BackoffDuration(%d, %+v) = %s, 期望 %s", tc.attempt, tc.cfg, got, tc.want)
			}
		})
	}
}

func TestClassifyReasonTableDriven(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "nil错误", err: nil, want: ""},
		{name: "异常断线", err: ErrAbnormalDisconnect, want: "异常断线"},
		{name: "用户主动", err: ErrUserDisconnect, want: "用户主动断开"},
		{name: "外部干预", err: ErrExternalIntervention, want: "连接状态被外部清除"},
		{name: "耗尽", err: ErrReconnectExhausted, want: "自动重连次数耗尽"},
		{name: "context取消", err: context.Canceled, want: "连接被取消"},
		{name: "context超时", err: context.DeadlineExceeded, want: "网络连接超时"},
		{name: "包装超时", err: fmt.Errorf("read: %w", context.DeadlineExceeded), want: "网络连接超时"},
		{name: "文本超时", err: errors.New("dial tcp: i/o timeout"), want: "网络连接超时"},
		{name: "普通错误", err: errors.New("对端关闭连接"), want: "对端关闭连接"},
		{name: "敏感值脱敏", err: errors.New("认证失败 password=super-secret-value"), want: "认证失败 password=***"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyReason(tc.err); got != tc.want {
				t.Fatalf("ClassifyReason(%v) = %q, 期望 %q", tc.err, got, tc.want)
			}
		})
	}
}

func TestSanitizeReasonTableDriven(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "空串", input: "  ", want: ""},
		{name: "普通文案", input: "  连接被对端关闭  ", want: "连接被对端关闭"},
		{name: "password等号", input: "login failed password=hunter2", want: "login failed password=***"},
		{name: "token冒号", input: "auth token: abc123def", want: "auth token: ***"},
		{name: "cookie头", input: "bad cookie: webvpn=abcdef; path=/", want: "bad cookie: ***; path=/"},
		{name: "JSON形态", input: `bad login {"password": "secret1", "token":"secret2"}`, want: `bad login {"password": "***", "token": "***"}`},
		{name: "Authorization Bearer", input: "Authorization: Bearer abc.def.ghi", want: "Authorization: Bearer ***"},
		{name: "无分隔符的token一词", input: "token 计数已达上限", want: "token 计数已达上限"},
		{name: "大小写不敏感", input: "PASSWORD=S3cr3t", want: "PASSWORD=***"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := SanitizeReason(tc.input); got != tc.want {
				t.Fatalf("SanitizeReason(%q) = %q, 期望 %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestSanitizeReasonTruncatesTo200Runes(t *testing.T) {
	long := strings.Repeat("汉字", 300)
	got := SanitizeReason(long)
	runes := []rune(got)
	if len(runes) != maxLastErrorRunes {
		t.Fatalf("截断后长度 = %d，期望 %d", len(runes), maxLastErrorRunes)
	}
	if !strings.HasSuffix(got, "...") {
		t.Fatal("截断文案应以 ... 结尾")
	}
}

func TestRemainingSecondsTableDriven(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name        string
		nextRetryAt string
		want        int
	}{
		{name: "空串", nextRetryAt: "", want: 0},
		{name: "非法格式", nextRetryAt: "not-a-time", want: 0},
		{name: "恰好5秒", nextRetryAt: "2026-12-10T12:00:05Z", want: 5},
		{name: "4.2秒向上取整", nextRetryAt: "2026-12-10T12:00:04.200Z", want: 5},
		{name: "已过期", nextRetryAt: "2026-12-10T11:59:59Z", want: 0},
		{name: "极大时刻", nextRetryAt: "9999-12-31T23:59:59Z", want: math.MaxInt32},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := RemainingSeconds(tc.nextRetryAt, now); got != tc.want {
				t.Fatalf("RemainingSeconds(%q) = %d, 期望 %d", tc.nextRetryAt, got, tc.want)
			}
		})
	}
}

func TestExhaustedErrorContract(t *testing.T) {
	cause := errors.New("链路读写失败")
	err := &ExhaustedError{Attempts: 5, Cause: cause, Elapsed: 15 * time.Second}
	if !errors.Is(err, ErrReconnectExhausted) {
		t.Fatal("errors.Is 应判定为 ErrReconnectExhausted")
	}
	if !errors.Is(err, cause) {
		t.Fatal("errors.Is 应能穿透到原始 cause")
	}
	if errors.Unwrap(err) != cause {
		t.Fatal("Unwrap 应返回原错误")
	}
	if !strings.Contains(err.Error(), "5 次") || !strings.Contains(err.Error(), "链路读写失败") {
		t.Fatalf("Error() 文案不完整: %q", err.Error())
	}
}

// ---- Runner 流程测试 ----

func TestRunExhaustedWithStateTransitions(t *testing.T) {
	store := &fakeStateStore{st: &state.ConnState{
		PID: os.Getpid(), Server: "vpn.example.com:443", LinkStatus: state.LinkConnected,
	}}
	// maxAttempts=3 表示 3 次重连：首轮 + 3 次重连 = 4 次 Connect，退避 1/2/4 秒。
	cfg := testConfig(3)
	var sessions []*fakeSession
	clock := &fakeClock{now: time.Now()}
	installFakes(t, store,
		func(c *config.Config, managed bool) SessionLike {
			if !managed {
				t.Error("Runner 必须以托管模式创建 Session")
			}
			s := &fakeSession{connectFn: func(context.Context) error {
				return fmt.Errorf("链路读写失败: %w", ErrAbnormalDisconnect)
			}}
			sessions = append(sessions, s)
			return s
		}, clock.After, clock.Now)

	err := Run(context.Background(), cfg)
	if !errors.Is(err, ErrReconnectExhausted) {
		t.Fatalf("期望耗尽错误，实际 %v", err)
	}
	var exhausted *ExhaustedError
	if !errors.As(err, &exhausted) || exhausted.Attempts != 3 {
		t.Fatalf("ExhaustedError.Attempts 期望 3 次重连，实际 %+v", exhausted)
	}
	if !errors.Is(exhausted.Cause, ErrAbnormalDisconnect) {
		t.Fatalf("根因应归类为异常断线，实际 %v", exhausted.Cause)
	}
	if len(sessions) != 4 {
		t.Fatalf("3 次重连应共新建 4 个 Session（首轮 + 3），实际 %d", len(sessions))
	}
	attempts, delays := store.recorded()
	if !reflect.DeepEqual(attempts, []int{1, 2, 3}) {
		t.Fatalf("state 中的重连序号应为 1/2/3，实际 %v", attempts)
	}
	if !reflect.DeepEqual(delays, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}) {
		t.Fatalf("退避序列应为 1s/2s/4s，实际 %v", delays)
	}
	_, _, clears, removes := store.snapshot()
	if clears == 0 || removes == 0 {
		t.Fatal("耗尽退出必须清理 state 与 daemon PID")
	}
}

// TestRunReconnectSemanticsTableDriven 固化用户裁决的次数语义：
// maxAttempts=N 表示 N 次重连（不含首轮），退避序列为 1,2,4,...,2^(N-1)，
// 总 Connect 次数为 N+1；state/WebStatus 展示的重连序号必须是 1..N。
func TestRunReconnectSemanticsTableDriven(t *testing.T) {
	tests := []struct {
		name          string
		maxAttempts   int
		wantAttempts  []int
		wantDelays    []time.Duration
		wantConnects  int
		wantExhausted int
	}{
		{
			name: "5次重连累计31秒", maxAttempts: 5,
			wantAttempts: []int{1, 2, 3, 4, 5},
			wantDelays: []time.Duration{
				time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second,
			},
			wantConnects: 6, wantExhausted: 5,
		},
		{
			name: "1次重连退避1秒", maxAttempts: 1,
			wantAttempts: []int{1}, wantDelays: []time.Duration{time.Second},
			wantConnects: 2, wantExhausted: 1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeStateStore{}
			cfg := testConfig(tc.maxAttempts)
			clock := &fakeClock{now: time.Now()}
			var connects int
			var markAttempts []int
			var markMax []int
			var markDelays []int
			installFakes(t, store,
				func(c *config.Config, managed bool) SessionLike {
					connects++
					return &fakeSession{connectFn: func(context.Context) error {
						return fmt.Errorf("链路异常: %w", ErrAbnormalDisconnect)
					}}
				}, clock.After, clock.Now)
			newStatusProviderFn = func(c *config.Config) *StatusProvider {
				p := NewStatusProvider(c)
				p.onMarkReconnecting = func(attempt, max int, reason string, delaySec int) {
					markAttempts = append(markAttempts, attempt)
					markMax = append(markMax, max)
					markDelays = append(markDelays, delaySec)
				}
				return p
			}

			err := Run(context.Background(), cfg)
			if !errors.Is(err, ErrReconnectExhausted) {
				t.Fatalf("应耗尽，实际 %v", err)
			}
			var exhausted *ExhaustedError
			if !errors.As(err, &exhausted) || exhausted.Attempts != tc.wantExhausted {
				t.Fatalf("ExhaustedError.Attempts 期望 %d，实际 %+v", tc.wantExhausted, exhausted)
			}
			if connects != tc.wantConnects {
				t.Fatalf("Connect 次数期望 %d，实际 %d", tc.wantConnects, connects)
			}
			attempts, delays := store.recorded()
			if !reflect.DeepEqual(attempts, tc.wantAttempts) {
				t.Fatalf("state 重连序号期望 %v，实际 %v", tc.wantAttempts, attempts)
			}
			if !reflect.DeepEqual(delays, tc.wantDelays) {
				t.Fatalf("退避序列期望 %v，实际 %v", tc.wantDelays, delays)
			}
			if !reflect.DeepEqual(markAttempts, tc.wantAttempts) {
				t.Fatalf("MarkReconnecting 序号期望 %v，实际 %v", tc.wantAttempts, markAttempts)
			}
			for _, max := range markMax {
				if max != tc.maxAttempts {
					t.Fatalf("MarkReconnecting max 期望 %d，实际 %d", tc.maxAttempts, max)
				}
			}
			wantDelaySec := make([]int, 0, len(tc.wantDelays))
			for _, d := range tc.wantDelays {
				wantDelaySec = append(wantDelaySec, int(d/time.Second))
			}
			if !reflect.DeepEqual(markDelays, wantDelaySec) {
				t.Fatalf("MarkReconnecting 延迟秒数期望 %v，实际 %v", wantDelaySec, markDelays)
			}
		})
	}
}

func TestRunSignalDuringBackoffTerminatesWholeLoop(t *testing.T) {
	store := &fakeStateStore{st: &state.ConnState{PID: os.Getpid(), Server: "vpn.example.com:443"}}
	cfg := testConfig(100)
	clock := &fakeClock{now: time.Now()}
	blocked := make(chan time.Time)
	var signalSender chan<- os.Signal
	var sessions int

	installFakes(t, store,
		func(c *config.Config, managed bool) SessionLike {
			sessions++
			return &fakeSession{connectFn: func(context.Context) error { return ErrAbnormalDisconnect }}
		},
		func(time.Duration) <-chan time.Time { return blocked }, clock.Now)
	signalNotify = func(ch chan<- os.Signal, sig ...os.Signal) { signalSender = ch }

	result := make(chan error, 1)
	go func() { result <- Run(context.Background(), cfg) }()

	deadline := time.Now().Add(2 * time.Second)
	for store.saves == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if store.saves == 0 {
		t.Fatal("未观察到 reconnecting state 写入")
	}
	signalSender <- os.Interrupt

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("用户信号应正常退出（nil），实际 %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("用户信号未能终止整轮循环（退避间隙卡死）")
	}
	if sessions > 2 {
		t.Fatalf("信号后不应继续大量重连，实际 Session 数 %d", sessions)
	}
	_, _, clears, removes := store.snapshot()
	if clears == 0 || removes == 0 {
		t.Fatal("用户中断退出必须清理 state/PID")
	}
}

func TestRunIPCCallbackDuringBackoffTerminatesWholeLoop(t *testing.T) {
	store := &fakeStateStore{st: &state.ConnState{PID: os.Getpid(), Server: "vpn.example.com:443"}}
	cfg := testConfig(100)
	clock := &fakeClock{now: time.Now()}
	blocked := make(chan time.Time)
	var ipcCallback func(string)

	installFakes(t, store,
		func(c *config.Config, managed bool) SessionLike {
			return &fakeSession{connectFn: func(context.Context) error { return ErrAbnormalDisconnect }}
		},
		func(time.Duration) <-chan time.Time { return blocked }, clock.Now)
	serveDisconnect = func(pid int, cb func(string)) (func(), error) {
		ipcCallback = cb
		return func() {}, nil
	}

	result := make(chan error, 1)
	go func() { result <- Run(context.Background(), cfg) }()
	deadline := time.Now().Add(2 * time.Second)
	for ipcCallback == nil && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if ipcCallback == nil {
		t.Fatal("IPC 监听器未被注册")
	}
	ipcCallback("named-pipe")
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("IPC 断开应正常退出（nil），实际 %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("IPC 回调未能终止整轮循环")
	}
}

func TestRunExternalInterventionStopsImmediately(t *testing.T) {
	store := &fakeStateStore{st: &state.ConnState{PID: os.Getpid(), Server: "vpn.example.com:443"}}
	store.onLoad = func(n int) (*state.ConnState, error) {
		// 第3次 load 是 rescue/手工清 state 之后新一轮开端的自洽校验。
		if n >= 3 {
			return nil, state.ErrNotFound
		}
		cp := *store.st
		return &cp, nil
	}
	cfg := testConfig(5)
	clock := &fakeClock{now: time.Now()}
	var created int
	installFakes(t, store,
		func(c *config.Config, managed bool) SessionLike {
			created++
			return &fakeSession{connectFn: func(context.Context) error { return ErrAbnormalDisconnect }}
		}, clock.After, clock.Now)

	err := Run(context.Background(), cfg)
	if !errors.Is(err, ErrExternalIntervention) {
		t.Fatalf("state 被外部清除应返回 ErrExternalIntervention，实际 %v", err)
	}
	if created != 1 {
		t.Fatalf("外部干预后不得再新建 Session，实际 %d", created)
	}
}

func TestRunUserInitiatedSessionSkipsBackoff(t *testing.T) {
	store := &fakeStateStore{st: &state.ConnState{PID: os.Getpid()}}
	cfg := testConfig(5)
	clock := &fakeClock{now: time.Now()}
	afterCalls := 0
	installFakes(t, store,
		func(c *config.Config, managed bool) SessionLike {
			return &fakeSession{
				user:      true,
				connectFn: func(context.Context) error { return nil },
			}
		},
		func(d time.Duration) <-chan time.Time { afterCalls++; return clock.After(d) }, clock.Now)

	err := Run(context.Background(), cfg)
	if !errors.Is(err, ErrUserDisconnect) {
		t.Fatalf("UserInitiated() 应返回 ErrUserDisconnect，实际 %v", err)
	}
	if afterCalls != 0 {
		t.Fatalf("用户主动断开不应进入退避，实际调用 %d 次", afterCalls)
	}
}

func TestRunFirstRoundFailureWithoutStateStillRetries(t *testing.T) {
	// 认证/TLS 失败发生在 Session.Connect 写 state 之前：首轮没有 state 可校验，
	// 不能误判为外部干预；Runner 应创建 reconnecting state 并继续下一轮。
	store := &fakeStateStore{}
	cfg := testConfig(2)
	clock := &fakeClock{now: time.Now()}
	var created int
	installFakes(t, store,
		func(c *config.Config, managed bool) SessionLike {
			created++
			return &fakeSession{connectFn: func(context.Context) error {
				return fmt.Errorf("TLS 握手失败: %w", ErrAbnormalDisconnect)
			}}
		}, clock.After, clock.Now)

	err := Run(context.Background(), cfg)
	if !errors.Is(err, ErrReconnectExhausted) {
		t.Fatalf("首轮无 state 应正常重连直到耗尽，实际 %v", err)
	}
	if created != 3 {
		t.Fatalf("maxAttempts=2 表示 2 次重连，应共完成 3 次 Connect，实际 %d", created)
	}
	if store.saves == 0 {
		t.Fatal("Runner 应补写 reconnecting state")
	}
}

func TestVerifyStateSelfConsistency(t *testing.T) {
	store := &fakeStateStore{st: &state.ConnState{PID: os.Getpid()}}
	old := loadStateFn
	defer func() { loadStateFn = old }()
	loadStateFn = store.load
	r := &Runner{cfg: testConfig(3)}
	if !r.verifyStateSelfConsistency() {
		t.Fatal("PID 匹配应通过自洽校验")
	}
	store.st.PID = os.Getpid() + 1
	if r.verifyStateSelfConsistency() {
		t.Fatal("PID 不匹配应判定为外部干预")
	}
	store.st = nil
	if r.verifyStateSelfConsistency() {
		t.Fatal("state 消失应判定为外部干预")
	}
}
