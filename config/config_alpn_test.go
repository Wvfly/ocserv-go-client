package config

import (
	"strings"
	"testing"
)

// TestALPNModeDefaults 验证默认 browser 原版指纹，保证零回归。
func TestALPNModeDefaults(t *testing.T) {
	if DefaultALPNMode != ALPNModeBrowser {
		t.Errorf("DefaultALPNMode = %q, 期望 ALPNModeBrowser", DefaultALPNMode)
	}
	if DefaultALPNMode != "browser" {
		t.Errorf("DefaultALPNMode = %q, 期望字面量 browser", DefaultALPNMode)
	}
	if ALPNModeHTTP1 != "http1" {
		t.Errorf("ALPNModeHTTP1 = %q, 期望 http1", ALPNModeHTTP1)
	}
	cfg := Default()
	if cfg.ALPNMode != DefaultALPNMode {
		t.Errorf("Default().ALPNMode = %q, 期望 %q", cfg.ALPNMode, DefaultALPNMode)
	}
	// 零值 Config{} 的 ALPNMode 为空串，Validate 视为默认 browser。
	zero := validWSBase()
	zero.ALPNMode = ""
	if err := zero.Validate(); err != nil {
		t.Errorf("空 ALPNMode（零值兼容）应合法: %v", err)
	}
}

// TestALPNModeValidate 验证合法值与非法值（严格小写，与 tlsutil 判定一致）。
func TestALPNModeValidate(t *testing.T) {
	for _, valid := range []string{"", ALPNModeBrowser, ALPNModeHTTP1} {
		cfg := validWSBase()
		cfg.ALPNMode = valid
		if err := cfg.Validate(); err != nil {
			t.Errorf("ALPNMode=%q 应合法: %v", valid, err)
		}
	}
	for _, invalid := range []string{"HTTP1", "Browser", "h2", "http/1.1", "browser ", " h1", "bogus"} {
		cfg := validWSBase()
		cfg.ALPNMode = invalid
		err := cfg.Validate()
		if err == nil {
			t.Errorf("ALPNMode=%q 应被拒绝", invalid)
			continue
		}
		if !strings.Contains(err.Error(), "--alpn") {
			t.Errorf("ALPNMode=%q 的错误应包含 --alpn，实际: %v", invalid, err)
		}
	}
}

// TestALPNModeRedacted 验证脱敏摘要包含 alpn_mode，且不泄露密码/token。
func TestALPNModeRedacted(t *testing.T) {
	for _, mode := range []string{DefaultALPNMode, ALPNModeHTTP1, ""} {
		cfg := validWSBase()
		cfg.ALPNMode = mode
		cfg.Password = "SECRET_PASSWORD"
		cfg.Token = "SECRET_TOKEN"
		redacted := cfg.Redacted()
		want := "alpn_mode=" + mode
		if !strings.Contains(redacted, want) {
			t.Errorf("Redacted() 缺少 %q: %s", want, redacted)
		}
		for _, secret := range []string{"SECRET_PASSWORD", "SECRET_TOKEN"} {
			if strings.Contains(redacted, secret) {
				t.Errorf("Redacted() 泄露 %q: %s", secret, redacted)
			}
		}
	}
}
