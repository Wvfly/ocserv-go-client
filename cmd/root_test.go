package cmd

import (
	"errors"
	"fmt"
	"testing"

	"github.com/govpn/ocserv-go-client/auth"
	"github.com/govpn/ocserv-go-client/cstp"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/reconnect"
	"github.com/govpn/ocserv-go-client/tlsutil"
)

func TestExitCode(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{name: "nil means success", err: nil, want: ExitOK},
		{name: "unknown error", err: errors.New("boom"), want: ExitGeneral},
		{name: "usage error", err: usageError(errors.New("bad flag")), want: ExitUsage},
		{name: "wrapped usage sentinel", err: fmt.Errorf("外层: %w", errUsage), want: ExitUsage},
		{name: "no privilege", err: fmt.Errorf("check: %w", platform.ErrNoPrivilege), want: ExitPrivilege},
		{name: "unsupported platform", err: platform.ErrUnsupportedPlatform, want: ExitUnsupported},
		{name: "auth failed", err: fmt.Errorf("阶段: %w", auth.ErrAuthFailed), want: ExitAuth},
		{name: "mfa unsupported", err: auth.ErrMFAUnsupported, want: ExitAuth},
		{name: "network error", err: fmt.Errorf("dial: %w", tlsutil.ErrNetwork), want: ExitNetwork},
		{name: "tunnel setup", err: platform.ErrTunnelSetup, want: ExitTunnel},
		{name: "cstp tunnel error", err: fmt.Errorf("cstp: %w", cstp.ErrTunnel), want: ExitTunnel},
		{name: "reconnect exhausted", err: reconnect.ErrReconnectExhausted, want: ExitNetwork},
		{name: "reconnect exhausted wrapped", err: fmt.Errorf("run: %w", &reconnect.ExhaustedError{Attempts: 5, Cause: errors.New("x")}), want: ExitNetwork},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := exitCode(tt.err); got != tt.want {
				t.Errorf("exitCode(%v) = %d, 期望 %d", tt.err, got, tt.want)
			}
		})
	}
}

func TestExitCodeWithDeeplyWrappedError(t *testing.T) {
	err := fmt.Errorf("l1: %w", fmt.Errorf("l2: %w", fmt.Errorf("l3: %w", auth.ErrAuthFailed)))
	if got := exitCode(err); got != ExitAuth {
		t.Errorf("多层包装后 exitCode = %d, 期望 %d", got, ExitAuth)
	}
}

func TestUsageErrorWrapsSentinel(t *testing.T) {
	err := usageError(errors.New("--server 不能为空"))
	if !errors.Is(err, errUsage) {
		t.Fatalf("usageError() 结果应 errors.Is(errUsage), 实际 err=%v", err)
	}
	if err.Error() == "" {
		t.Error("usageError() 错误信息不应为空")
	}
}

func TestExitCodeConstantsMatchArchitecture(t *testing.T) {
	// 架构文档 8.2 节约定的退出码，防止常量被误改。
	want := []struct {
		got  int
		code int
		name string
	}{
		{ExitOK, 0, "ExitOK"},
		{ExitGeneral, 1, "ExitGeneral"},
		{ExitUsage, 2, "ExitUsage"},
		{ExitPrivilege, 3, "ExitPrivilege"},
		{ExitAuth, 4, "ExitAuth"},
		{ExitNetwork, 5, "ExitNetwork"},
		{ExitTunnel, 6, "ExitTunnel"},
		{ExitUnsupported, 7, "ExitUnsupported"},
	}
	for _, tt := range want {
		if tt.got != tt.code {
			t.Errorf("%s = %d, 期望 %d", tt.name, tt.got, tt.code)
		}
	}
}
