package config

import (
	"strings"
	"testing"
)

func validUserpassConfig() *Config {
	c := Default()
	c.Server = "vpn.example.com"
	c.Username = "alice"
	c.Password = "s3cr3t-pass"
	return c
}

func TestDefault(t *testing.T) {
	c := Default()
	if c == nil {
		t.Fatal("Default() 返回 nil")
	}
	if c.Auth != "userpass" {
		t.Errorf("Auth = %q, 期望 userpass", c.Auth)
	}
	if c.Fingerprint != "chrome" {
		t.Errorf("Fingerprint = %q, 期望 chrome", c.Fingerprint)
	}
	if c.MTU != DefaultMTU {
		t.Errorf("MTU = %d, 期望 %d", c.MTU, DefaultMTU)
	}
	if c.UserAgent != DefaultUserAgent {
		t.Errorf("UserAgent = %q, 期望 %q", c.UserAgent, DefaultUserAgent)
	}
	if c.DTLS || c.Insecure || c.Debug {
		t.Error("默认布尔字段应全为 false")
	}
}

// TestEffectiveUserAgent 验证所有 UA 注入点共用的 fallback 逻辑：
// 零值/nil/纯空白配置回退默认值，显式设置的值原样保留。
func TestEffectiveUserAgent(t *testing.T) {
	tests := []struct {
		name string
		cfg  *Config
		want string
	}{
		{name: "default config", cfg: Default(), want: DefaultUserAgent},
		{name: "zero value config falls back", cfg: &Config{}, want: DefaultUserAgent},
		{name: "nil config falls back", cfg: nil, want: DefaultUserAgent},
		{name: "whitespace only falls back", cfg: &Config{UserAgent: "   "}, want: DefaultUserAgent},
		{name: "explicit value preserved", cfg: &Config{UserAgent: "MyAgent/1.0"}, want: "MyAgent/1.0"},
		{name: "explicit value with spaces preserved verbatim", cfg: &Config{UserAgent: " CustomAgent/2.0 "}, want: " CustomAgent/2.0 "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.EffectiveUserAgent(); got != tt.want {
				t.Errorf("EffectiveUserAgent() = %q, 期望 %q", got, tt.want)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string // 子串；为空表示期望成功
	}{
		{name: "valid userpass", mutate: func(c *Config) {}},
		{name: "empty server", mutate: func(c *Config) { c.Server = "  " }, wantErr: "--server"},
		{name: "userpass without username", mutate: func(c *Config) { c.Username = "" }, wantErr: "--username"},
		{
			name: "valid cert",
			mutate: func(c *Config) {
				c.Auth = "cert"
				c.CertFile = "/etc/certs/client.pem"
				c.KeyFile = "/etc/certs/client.key"
			},
		},
		{name: "cert without cert file", mutate: func(c *Config) { c.Auth = "cert"; c.KeyFile = "k.pem" }, wantErr: "--cert"},
		{name: "cert without key file", mutate: func(c *Config) { c.Auth = "cert"; c.CertFile = "c.pem" }, wantErr: "--key"},
		{name: "unsupported auth", mutate: func(c *Config) { c.Auth = "oauth" }, wantErr: "认证方式"},
		{name: "unsupported fingerprint", mutate: func(c *Config) { c.Fingerprint = "safari" }, wantErr: "指纹"},
		{name: "firefox fingerprint ok", mutate: func(c *Config) { c.Fingerprint = "firefox" }},
		{name: "mtu zero", mutate: func(c *Config) { c.MTU = 0 }, wantErr: "--mtu"},
		{name: "mtu negative", mutate: func(c *Config) { c.MTU = -1 }, wantErr: "--mtu"},
		{name: "mtu too large", mutate: func(c *Config) { c.MTU = 65536 }, wantErr: "--mtu"},
		{name: "mtu lower bound", mutate: func(c *Config) { c.MTU = 1 }},
		{name: "mtu upper bound", mutate: func(c *Config) { c.MTU = 65535 }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := validUserpassConfig()
			tt.mutate(c)
			err := c.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() 非预期错误: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Validate() 期望包含 %q 的错误，实际 nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Validate() = %q, 期望包含 %q", err.Error(), tt.wantErr)
			}
		})
	}
}

func TestServerAddr(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"vpn.example.com", "vpn.example.com:443"},
		{"  vpn.example.com  ", "vpn.example.com:443"},
		{"vpn.example.com:8443", "vpn.example.com:8443"},
		{"10.0.0.1", "10.0.0.1:443"},
		{"10.0.0.1:1194", "10.0.0.1:1194"},
		{"2001:db8::1", "[2001:db8::1]:443"},
		{"[2001:db8::1]:4433", "[2001:db8::1]:4433"},
	}
	for _, tt := range tests {
		c := &Config{Server: tt.in}
		if got := c.ServerAddr(); got != tt.want {
			t.Errorf("ServerAddr(%q) = %q, 期望 %q", tt.in, got, tt.want)
		}
	}
}

func TestServerName(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"vpn.example.com:8443", "vpn.example.com"},
		{"vpn.example.com", "vpn.example.com"},
		{"10.0.0.1", "10.0.0.1"},
		{"[2001:db8::1]:443", "2001:db8::1"},
		{"2001:db8::1", "2001:db8::1"},
	}
	for _, tt := range tests {
		c := &Config{Server: tt.in}
		if got := c.ServerName(); got != tt.want {
			t.Errorf("ServerName(%q) = %q, 期望 %q", tt.in, got, tt.want)
		}
	}
}

func TestRedactedNeverLeaksPassword(t *testing.T) {
	const secret = "s3cr3t-pass"
	c := validUserpassConfig()
	c.Password = secret

	got := c.Redacted()
	if strings.Contains(got, secret) {
		t.Fatalf("Redacted() 泄漏了明文密码: %q", got)
	}
	if !strings.Contains(got, "password=***") {
		t.Errorf("Redacted() 应使用 *** 占位, 实际: %q", got)
	}
	for _, want := range []string{"vpn.example.com:443", "userpass", "alice", "chrome", DefaultUserAgent} {
		if !strings.Contains(got, want) {
			t.Errorf("Redacted() 缺少 %q: %q", want, got)
		}
	}
}

func TestRedactedEmptyPassword(t *testing.T) {
	c := validUserpassConfig()
	c.Password = ""
	got := c.Redacted()
	if strings.Contains(got, "***") {
		t.Errorf("空密码不应出现占位符: %q", got)
	}
	if !strings.Contains(got, "password=") {
		t.Errorf("Redacted() 应包含 password 字段: %q", got)
	}
}

func TestRedactedIncludesCertPaths(t *testing.T) {
	c := validUserpassConfig()
	c.Auth = "cert"
	c.CertFile = "/secret/client.crt"
	c.KeyFile = "/secret/client.key"
	c.Password = "dont-log-me"
	got := c.Redacted()
	if strings.Contains(got, "dont-log-me") {
		t.Fatalf("Redacted() 泄漏了明文密码: %q", got)
	}
	for _, want := range []string{"/secret/client.crt", "/secret/client.key"} {
		if !strings.Contains(got, want) {
			t.Errorf("Redacted() 缺少证书路径 %q: %q", want, got)
		}
	}
}
