package cmd

// T04：connect 子命令自动重连接线契约测试。
// 覆盖：4 个 flag 注册与默认值、flag→cfg 绑定、两个 Connect 调用点的分流接线、
// 退出码映射，以及 resolvePassword/resolveToken 与重连配置共存的零回归。

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/auth"
	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/reconnect"
)

// injectConnectRunners 替换分流执行点，断言 connectWithReconnect 走了哪条路径。
// 包级变量不可并行修改，测试不调用 t.Parallel。
func injectConnectRunners(t *testing.T, rec, sess func(context.Context, *config.Config) error) {
	t.Helper()
	oldRec, oldSess := reconnectRun, sessionConnect
	reconnectRun, sessionConnect = rec, sess
	t.Cleanup(func() { reconnectRun, sessionConnect = oldRec, oldSess })
}

// TestReconnectFlagsRegistered 锁定 4 个新 flag 的注册、默认值与中文说明。
func TestReconnectFlagsRegistered(t *testing.T) {
	want := []struct {
		name     string
		defValue string
		isBool   bool
	}{
		{name: "no-auto-reconnect", defValue: "false", isBool: true},
		{name: "reconnect-initial-backoff", defValue: strconv.Itoa(config.DefaultReconnectInitialBackoff)},
		{name: "reconnect-max-backoff", defValue: strconv.Itoa(config.DefaultReconnectMaxBackoff)},
		{name: "reconnect-max-attempts", defValue: strconv.Itoa(config.DefaultReconnectMaxAttempts)},
	}
	for _, w := range want {
		f := connectCmd.Flags().Lookup(w.name)
		if f == nil {
			t.Errorf("--%s 未注册", w.name)
			continue
		}
		if f.DefValue != w.defValue {
			t.Errorf("--%s 默认值 = %q, 期望 %q", w.name, f.DefValue, w.defValue)
		}
		if w.isBool && f.Value.Type() != "bool" {
			t.Errorf("--%s 应为 bool 旗标, 实际类型 %q", w.name, f.Value.Type())
		}
		if !w.isBool && f.Value.Type() != "int" {
			t.Errorf("--%s 应为 int 旗标, 实际类型 %q", w.name, f.Value.Type())
		}
		if strings.TrimSpace(f.Usage) == "" {
			t.Errorf("--%s 缺少说明文案", w.name)
		}
	}
	// Q1：默认开启语义由 --no-auto-reconnect（关闭旗标）表达，不能出现反向的正向开关名。
	if connectCmd.Flags().Lookup("auto-reconnect") != nil {
		t.Error("不应注册正向 --auto-reconnect，默认开启由 --no-auto-reconnect 关闭")
	}
}

// TestApplyReconnectFlags 表驱动覆盖 flag→cfg 绑定：默认开启、显式关闭、自定义退避参数。
func TestApplyReconnectFlags(t *testing.T) {
	tests := []struct {
		name         string
		noAuto       bool
		initial      int
		maxBackoff   int
		attempts     int
		wantEnabled  bool
		wantInitial  int
		wantMax      int
		wantAttempts int
	}{
		{
			name: "默认开启", noAuto: false,
			initial: config.DefaultReconnectInitialBackoff, maxBackoff: config.DefaultReconnectMaxBackoff,
			attempts:    config.DefaultReconnectMaxAttempts,
			wantEnabled: true, wantInitial: 1, wantMax: 30, wantAttempts: 5,
		},
		{
			name: "显式关闭", noAuto: true,
			initial: 1, maxBackoff: 30, attempts: 5,
			wantEnabled: false, wantInitial: 1, wantMax: 30, wantAttempts: 5,
		},
		{
			name: "自定义参数", noAuto: false,
			initial: 2, maxBackoff: 60, attempts: 10,
			wantEnabled: true, wantInitial: 2, wantMax: 60, wantAttempts: 10,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.Default()
			applyReconnectFlags(cfg, tt.noAuto, tt.initial, tt.maxBackoff, tt.attempts)
			rc := cfg.Reconnect
			if rc.Enabled != tt.wantEnabled {
				t.Errorf("Enabled = %t, 期望 %t", rc.Enabled, tt.wantEnabled)
			}
			if rc.InitialBackoff != tt.wantInitial {
				t.Errorf("InitialBackoff = %d, 期望 %d", rc.InitialBackoff, tt.wantInitial)
			}
			if rc.MaxBackoff != tt.wantMax {
				t.Errorf("MaxBackoff = %d, 期望 %d", rc.MaxBackoff, tt.wantMax)
			}
			if rc.MaxAttempts != tt.wantAttempts {
				t.Errorf("MaxAttempts = %d, 期望 %d", rc.MaxAttempts, tt.wantAttempts)
			}
		})
	}

	// nil 安全：applyReconnectFlags 对 nil cfg 不应 panic。
	applyReconnectFlags(nil, false, 1, 30, 5)
}

// TestConnectWithReconnectRouting 断言按 Enabled 分流：ON 走 reconnect.Run，OFF 走原 session 路径。
func TestConnectWithReconnectRouting(t *testing.T) {
	tests := []struct {
		name        string
		cfg         *config.Config
		wantReconn  bool
		wantSession bool
	}{
		{name: "默认开启走重连", cfg: &config.Config{Reconnect: config.ReconnectConfig{Enabled: true}}, wantReconn: true},
		{name: "关闭走原路径", cfg: &config.Config{Reconnect: config.ReconnectConfig{Enabled: false}}, wantSession: true},
		{name: "零值配置回退原路径", cfg: &config.Config{}, wantSession: true},
		{name: "nil 配置安全回退原路径", cfg: nil, wantSession: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recCalled, sessCalled := false, false
			injectConnectRunners(t,
				func(context.Context, *config.Config) error { recCalled = true; return nil },
				func(context.Context, *config.Config) error { sessCalled = true; return nil })

			if err := connectWithReconnect(context.Background(), tt.cfg); err != nil {
				t.Fatalf("connectWithReconnect 不应报错: %v", err)
			}
			if recCalled != tt.wantReconn {
				t.Errorf("reconnectRun 调用 = %t, 期望 %t", recCalled, tt.wantReconn)
			}
			if sessCalled != tt.wantSession {
				t.Errorf("sessionConnect 调用 = %t, 期望 %t", sessCalled, tt.wantSession)
			}
		})
	}
}

// TestConnectWithReconnectPropagatesError 断言两条路径的错误原样上抛（退出码映射依赖错误链）。
func TestConnectWithReconnectPropagatesError(t *testing.T) {
	sentinel := errors.New("connect failed")
	injectConnectRunners(t,
		func(context.Context, *config.Config) error { return sentinel },
		func(context.Context, *config.Config) error { return nil })

	cfg := &config.Config{Reconnect: config.ReconnectConfig{Enabled: true}}
	if err := connectWithReconnect(context.Background(), cfg); !errors.Is(err, sentinel) {
		t.Fatalf("重连路径错误应原样上抛, 实际 %v", err)
	}
}

// TestConnectCallPointsWiredToReconnect 源码级接线断言：前台与 daemon 子进程两个
// Connect 调用点都必须改为 connectWithReconnect，且不得残留直连 session.New(cfg).Connect(cmd.Context())。
func TestConnectCallPointsWiredToReconnect(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("connect.go"))
	if err != nil {
		t.Fatalf("读取 connect.go 失败: %v", err)
	}
	body := string(src)
	n := strings.Count(body, "connectWithReconnect(cmd.Context(), cfg)")
	if n != 2 {
		t.Errorf("connectWithReconnect 调用点数量 = %d, 期望 2（前台 + daemon 子进程）", n)
	}
	if strings.Contains(body, "session.New(cfg).Connect(cmd.Context())") {
		t.Error("仍残留直接 session.New(cfg).Connect(cmd.Context()) 调用，未接入分流")
	}
	if !strings.Contains(body, "session.New(cfg).Connect(ctx)") {
		t.Error("关闭路径未逐字保留 session.New(cfg).Connect(ctx) 原调用")
	}
}

// TestReconnectExhaustedExitCode 断言重连耗尽（含包装、含 ExhaustedError）映射 ExitNetwork=5，
// 且即使底层 Cause 是 tunnel 类错误也由耗尽语义优先命中（不误映射 ExitTunnel）。
func TestReconnectExhaustedExitCode(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{name: "哨兵", err: reconnect.ErrReconnectExhausted},
		{name: "耗尽错误", err: &reconnect.ExhaustedError{Attempts: 5, Cause: errors.New("异常断线")}},
		{name: "多层包装", err: errors.Join(errors.New("ctx"), &reconnect.ExhaustedError{Attempts: 5, Cause: errors.New("x")})},
		{name: "耗尽优先于底层 tunnel 错误", err: &reconnect.ExhaustedError{Attempts: 5, Cause: errors.New("tunnel: cstp")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := exitCode(tt.err); got != ExitNetwork {
				t.Errorf("exitCode(%v) = %d, 期望 ExitNetwork(%d)", tt.err, got, ExitNetwork)
			}
		})
	}
}

// TestDeterministicFailureExitCodes 固化 BUG-1 的退出码语义：确定性错误即使被 Session
// 用 %w 包装（session: ... 认证失败: %w），也必须由 exitCode 映射到专用退出码，
// 且绝不被 ErrReconnectExhausted→ExitNetwork 抢先命中。
func TestDeterministicFailureExitCodes(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{
			name: "认证失败 keep ExitAuth",
			err:  fmt.Errorf("session: userpass 认证失败: %w", auth.ErrAuthFailed),
			want: ExitAuth,
		},
		{
			name: "MFA不支持 keep ExitAuth",
			err:  fmt.Errorf("session: challenge 认证失败: %w", auth.ErrMFAUnsupported),
			want: ExitAuth,
		},
		{
			name: "权限不足 keep ExitPrivilege",
			err:  fmt.Errorf("session: 权限不足: %w", platform.ErrNoPrivilege),
			want: ExitPrivilege,
		},
		{
			name: "平台不支持 keep ExitUnsupported",
			err:  fmt.Errorf("session: 平台不支持: %w", platform.ErrUnsupportedPlatform),
			want: ExitUnsupported,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := exitCode(tt.err)
			if got != tt.want {
				t.Errorf("exitCode(%v) = %d, 期望 %d", tt.err, got, tt.want)
			}
			if got == ExitNetwork {
				t.Errorf("确定性失败不应映射 ExitNetwork(5)（被 ErrReconnectExhausted 抢先命中）")
			}
		})
	}
}

// TestCredentialResolutionStillWorksWithReconnectFlags 断言 resolvePassword / resolveToken
// 与重连 flag 绑定共存时凭据仍正确注入、且凭据不进入 cfg.Redacted()（零回归）。
func TestCredentialResolutionStillWorksWithReconnectFlags(t *testing.T) {
	const pwd, tok = "S3CRET-PWD-778", "T0KEN-998"
	cfg := config.Default()
	applyReconnectFlags(cfg, false, 1, 30, 5)

	if err := resolveToken(cfg, tok, "", func(string) string { return "" }); err != nil {
		t.Fatalf("resolveToken 不应报错: %v", err)
	}
	if err := resolvePassword(cfg, pwd, false,
		func(io.Reader) (string, error) { return "", errors.New("不应读取 stdin") },
		strings.NewReader("")); err != nil {
		t.Fatalf("resolvePassword 不应报错: %v", err)
	}
	if cfg.Password != pwd || cfg.Token != tok {
		t.Errorf("凭据注入失败: password=%q token=%q", cfg.Password, cfg.Token)
	}
	if !cfg.Reconnect.Enabled {
		t.Error("重连配置应仍为开启")
	}
	red := cfg.Redacted()
	if strings.Contains(red, pwd) || strings.Contains(red, tok) {
		t.Errorf("Redacted() 泄漏凭据: %s", red)
	}
}
