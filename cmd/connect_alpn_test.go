package cmd

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
)

// TestALPNFlagRegisteredAndDefaults 验证 --alpn 已注册、默认值 browser 且帮助文本说明两种模式。
func TestALPNFlagRegisteredAndDefaults(t *testing.T) {
	f := connectCmd.Flags().Lookup("alpn")
	if f == nil {
		t.Fatal("connect 子命令缺少 --alpn flag")
	}
	if f.DefValue != config.DefaultALPNMode {
		t.Errorf("--alpn 默认值 = %q, 期望 config.DefaultALPNMode=%q", f.DefValue, config.DefaultALPNMode)
	}
	if f.DefValue != "browser" {
		t.Errorf("--alpn 默认值 = %q, 期望字面量 browser", f.DefValue)
	}
	for _, want := range []string{"browser", "http1", "CDN"} {
		if !strings.Contains(f.Usage, want) {
			t.Errorf("--alpn 帮助文本缺少 %q: %s", want, f.Usage)
		}
	}
}

// TestALPNFlagBoundToConfig 验证 --alpn 解析后绑定到 cfg.ALPNMode 并通过 Validate。
func TestALPNFlagBoundToConfig(t *testing.T) {
	orig := flagALPN
	defer func() { flagALPN = orig }()

	for _, mode := range []string{config.ALPNModeBrowser, config.ALPNModeHTTP1} {
		if err := connectCmd.Flags().Set("alpn", mode); err != nil {
			t.Fatalf("Set --alpn %q 失败: %v", mode, err)
		}
		cfg := config.Default()
		cfg.Server = "vpn.example.com"
		cfg.Auth = "userpass"
		cfg.Username = "alice"
		cfg.ALPNMode = flagALPN
		if cfg.ALPNMode != mode {
			t.Errorf("绑定 cfg.ALPNMode = %q, 期望 %q", cfg.ALPNMode, mode)
		}
		if err := cfg.Validate(); err != nil {
			t.Errorf("ALPNMode=%q 应通过 Validate: %v", mode, err)
		}
	}
	_ = connectCmd.Flags().Set("alpn", config.DefaultALPNMode)
}

// TestALPNFlagRunConnectWiring 通过真实 runConnect 驱动断言 --alpn 绑定到会话配置，
// 而非仅断言包级变量；守护 cmd/connect.go 的 cfg.ALPNMode = flagALPN 接线不被误删。
func TestALPNFlagRunConnectWiring(t *testing.T) {
	origServer, origUser, origPwd, origStdin, origNoReconnect, origALPN :=
		flagServer, flagUsername, flagPassword, flagPasswordStdin, flagNoAutoReconnect, flagALPN
	t.Cleanup(func() {
		flagServer, flagUsername, flagPassword, flagPasswordStdin, flagNoAutoReconnect, flagALPN =
			origServer, origUser, origPwd, origStdin, origNoReconnect, origALPN
		_ = connectCmd.Flags().Set("alpn", config.DefaultALPNMode)
	})
	t.Setenv("GOVPN_DNS_LEDGER_PATH", filepath.Join(t.TempDir(), "dns_ledger.json"))
	// 关闭自动重连，使 runConnect 走可注入的 sessionConnect（与 cmd/dns_test.go 同范式）。
	flagServer, flagUsername, flagPassword, flagPasswordStdin, flagNoAutoReconnect =
		"vpn.example.com:443", "alice", "secret", false, true

	for _, mode := range []string{config.ALPNModeBrowser, config.ALPNModeHTTP1} {
		t.Run("mode="+mode, func(t *testing.T) {
			flagALPN = mode
			var got *config.Config
			injectConnectRunners(t,
				func(_ context.Context, cfg *config.Config) error { t.Fatal("不应走重连路径"); return nil },
				func(_ context.Context, cfg *config.Config) error { got = cfg; return nil })
			if err := runConnect(newDisconnectTestCmd(context.Background()), nil); err != nil {
				t.Fatalf("runConnect 失败: %v", err)
			}
			if got == nil {
				t.Fatal("sessionConnect 未被调用")
			}
			if got.ALPNMode != mode {
				t.Errorf("runConnect 会话 cfg.ALPNMode = %q, 期望 %q", got.ALPNMode, mode)
			}
		})
	}

	t.Run("invalid", func(t *testing.T) {
		flagALPN = "xxx"
		injectConnectRunners(t,
			func(_ context.Context, _ *config.Config) error { t.Fatal("不应走重连路径"); return nil },
			func(_ context.Context, _ *config.Config) error { t.Fatal("校验失败不应创建会话"); return nil })
		err := runConnect(newDisconnectTestCmd(context.Background()), nil)
		if err == nil || !strings.Contains(err.Error(), "不支持的 --alpn") {
			t.Errorf("runConnect 应拒绝非法 --alpn, 实际: %v", err)
		}
	})
}
