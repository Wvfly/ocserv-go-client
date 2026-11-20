// T01 底座扩展单测：Web 字段默认值、Validate 新增校验、RedactedClone 脱敏。
// 不修改任何历史测试文件；零值/旧调用方行为保持不变。
package config

import (
	"strings"
	"testing"
)

func webTestConfig() *Config {
	c := Default()
	c.Server = "vpn.example.com"
	c.Username = "alice"
	return c
}

// TestWebFieldDefaultsAndBackwardCompat 锁定新增字段默认值与零值回退。
func TestWebFieldDefaultsAndBackwardCompat(t *testing.T) {
	c := Default()
	if c.Listen != DefaultWebListen {
		t.Errorf("Default().Listen = %q, 期望 %q", c.Listen, DefaultWebListen)
	}
	if c.Port != DefaultWebPort {
		t.Errorf("Default().Port = %d, 期望 %d", c.Port, DefaultWebPort)
	}
	if c.RouteMode != RouteModeTunnelOnly {
		t.Errorf("Default().RouteMode = %q, 期望 %q", c.RouteMode, RouteModeTunnelOnly)
	}
	if c.Daemon || c.Web || c.Token != "" || c.TokenFile != "" || c.LogFile != "" {
		t.Errorf("新增开关/凭据字段默认应为零值, 实际 %+v", c)
	}

	// 零值 Config（历史调用方常见写法）经 WebCfg 回退后仍得到安全默认值。
	zero := (&Config{}).WebCfg()
	if zero.Listen != DefaultWebListen || zero.Port != DefaultWebPort || zero.RouteMode != RouteModeTunnelOnly {
		t.Errorf("零值 WebCfg() = %+v, 期望默认回退", zero)
	}
	if (nilConfigWebCfg()).RouteMode != RouteModeTunnelOnly {
		t.Error("nil 接收者的 WebCfg() 应返回默认策略")
	}
}

func nilConfigWebCfg() WebConfig {
	var c *Config
	return c.WebCfg()
}

// TestValidateWebFields 覆盖架构 §12.1：端口越界、listen 非法、token 双来源、route-mode 非法。
func TestValidateWebFields(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{name: "web enabled defaults", mutate: func(c *Config) { c.Web = true }},
		{name: "web disabled zero port stays valid", mutate: func(c *Config) { c.Web = false; c.Port = 0 }},
		{name: "port lower bound", mutate: func(c *Config) { c.Web = true; c.Port = 1 }},
		{name: "port upper bound", mutate: func(c *Config) { c.Web = true; c.Port = 65535 }},
		{name: "port zero falls back to default", mutate: func(c *Config) { c.Web = true; c.Port = 0 }},
		{name: "port negative", mutate: func(c *Config) { c.Web = true; c.Port = -1 }, wantErr: "--port"},
		{name: "port too large", mutate: func(c *Config) { c.Web = true; c.Port = 65536 }, wantErr: "--port"},
		{name: "listen ipv6 literal", mutate: func(c *Config) { c.Web = true; c.Listen = "::1" }},
		{name: "listen hostname", mutate: func(c *Config) { c.Web = true; c.Listen = "localhost" }},
		{name: "listen with space", mutate: func(c *Config) { c.Web = true; c.Listen = "bad addr" }, wantErr: "--listen"},
		{name: "listen with embedded port", mutate: func(c *Config) { c.Web = true; c.Listen = "127.0.0.1:8300" }, wantErr: "--listen"},
		{name: "token and token-file conflict", mutate: func(c *Config) { c.Token = "a"; c.TokenFile = "/etc/token" }, wantErr: "--token"},
		{name: "token only ok", mutate: func(c *Config) { c.Token = "a" }},
		{name: "token-file only ok", mutate: func(c *Config) { c.TokenFile = "/etc/token" }},
		{name: "route mode global", mutate: func(c *Config) { c.RouteMode = "GLOBAL" }},
		{name: "route mode fixed LAN exclude", mutate: func(c *Config) { c.RouteMode = RouteModeGlobalExcludeLAN }},
		{name: "route mode custom LAN exclude", mutate: func(c *Config) { c.RouteMode = RouteModeGlobalExcludeCustom }},
		{name: "route mode custom", mutate: func(c *Config) { c.RouteMode = RouteModeCustom }},
		{name: "route mode invalid", mutate: func(c *Config) { c.RouteMode = "magic" }, wantErr: "--route-mode"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := webTestConfig()
			tt.mutate(c)
			err := c.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() 非预期错误: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Validate() = %v, 期望包含 %q", err, tt.wantErr)
			}
		})
	}
}

// TestRedactedCloneNeverLeaksSecrets 验证 daemon 子进程配置传递用的副本不含明文。
func TestRedactedCloneNeverLeaksSecrets(t *testing.T) {
	c := webTestConfig()
	c.Password = "super-secret-pwd"
	c.Token = "super-secret-token"
	c.TokenFile = "/etc/govpn/token"
	c.Daemon = true
	c.Web = true

	clone := c.RedactedClone()
	if clone.Password != "" || clone.Token != "" {
		t.Errorf("RedactedClone 未脱敏: password=%q token=%q", clone.Password, clone.Token)
	}
	if clone.TokenFile != c.TokenFile || clone.RouteMode != c.RouteMode || !clone.Daemon || !clone.Web {
		t.Errorf("RedactedClone 应保留非敏感字段, 实际 %+v", clone)
	}
	if c.Password != "super-secret-pwd" || c.Token != "super-secret-token" {
		t.Error("RedactedClone 不应修改原配置")
	}

	logged := c.Redacted()
	for _, secret := range []string{"super-secret-pwd", "super-secret-token"} {
		if strings.Contains(logged, secret) {
			t.Errorf("Redacted() 泄漏明文 %q: %s", secret, logged)
		}
	}
	if !strings.Contains(logged, "token=***") || !strings.Contains(logged, "password=***") {
		t.Errorf("Redacted() 缺少脱敏占位符: %s", logged)
	}
	if strings.Count(logged, "***") != 2 {
		t.Errorf("Redacted() 占位符数量异常: %s", logged)
	}
}
