package config

import (
	"strings"
	"testing"
)

// validWSBase 返回一个可通过 Validate 的基础配置，避免 WS 之外的字段干扰断言。
func validWSBase() *Config {
	cfg := Default()
	cfg.Server = "vpn.example.com"
	cfg.Username = "tester"
	return cfg
}

// TestWSConfigDefaults 验证 WebSocket 默认关闭且其余字段采用契约默认值。
func TestWSConfigDefaults(t *testing.T) {
	cfg := Default()
	if cfg.WebSocket {
		t.Error("WebSocket 默认应为 false（零回归）")
	}
	if cfg.WSPath != "/socket.io/" {
		t.Errorf("WSPath = %q, 期望 /socket.io/", cfg.WSPath)
	}
	if cfg.WSQuery != "EIO=4&transport=websocket" {
		t.Errorf("WSQuery = %q, 期望 EIO=4&transport=websocket", cfg.WSQuery)
	}
	if cfg.WSSubprotocol != "chat.v1" {
		t.Errorf("WSSubprotocol = %q, 期望 chat.v1", cfg.WSSubprotocol)
	}
	if cfg.WSPingInterval != 25 {
		t.Errorf("WSPingInterval = %d, 期望 25", cfg.WSPingInterval)
	}
	if !cfg.WSFallback {
		t.Error("WSFallback 默认应为 true")
	}
}

// TestWSConfigFallbackFalseRespected 验证 WebSocket=true 时显式 WSFallback=false
// 不会被 WSEffective() 的默认 true 覆盖（GUI 的「禁用降级」必须能生效）。
func TestWSConfigFallbackFalseRespected(t *testing.T) {
	cfg := validWSBase()
	cfg.WebSocket = true
	cfg.WSFallback = false
	if err := cfg.Validate(); err != nil {
		t.Fatalf("WSFallback=false 应合法: %v", err)
	}
	if got := cfg.WSEffective().Fallback; got {
		t.Error("WSEffective().Fallback 应尊重显式 false，实际为 true")
	}
	cfg.WSFallback = true
	if got := cfg.WSEffective().Fallback; !got {
		t.Error("WSEffective().Fallback 应尊重显式 true，实际为 false")
	}
}

// TestWSConfigValidateDisabledNoRegression 验证 WebSocket=false 时非法 WS 字段完全不校验。
func TestWSConfigValidateDisabledNoRegression(t *testing.T) {
	cfg := validWSBase()
	cfg.WebSocket = false
	cfg.WSPath = "not-a-path with space"
	cfg.WSSubprotocol = ""
	cfg.WSPingInterval = -999
	if err := cfg.Validate(); err != nil {
		t.Fatalf("WebSocket=false 时 WS 非法字段不应影响校验: %v", err)
	}
}

// TestWSConfigValidateEnabled 验证开启 WS 后 path/子协议/ping 的非法值明确报错。
func TestWSConfigValidateEnabled(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{name: "path-no-slash", mutate: func(c *Config) { c.WSPath = "socket.io/" }, want: "ws-path"},
		{name: "path-whitespace", mutate: func(c *Config) { c.WSPath = "/socket io/" }, want: "ws-path"},
		{name: "empty-subprotocol", mutate: func(c *Config) { c.WSSubprotocol = "  " }, want: "ws-subprotocol"},
		{name: "ping-negative", mutate: func(c *Config) { c.WSPingInterval = -1 }, want: "ws-ping-interval"},
		{name: "ping-too-large", mutate: func(c *Config) { c.WSPingInterval = 301 }, want: "ws-ping-interval"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validWSBase()
			cfg.WebSocket = true
			tc.mutate(cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatal("非法 WS 配置应报错")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("错误应包含 %q, 实际: %v", tc.want, err)
			}
		})
	}
	// ping=0 表示禁用，合法。
	cfg := validWSBase()
	cfg.WebSocket = true
	cfg.WSPingInterval = 0
	if err := cfg.Validate(); err != nil {
		t.Errorf("ws-ping-interval=0 应合法: %v", err)
	}
}

// TestWSConfigZeroValueCompat 直接构造 Config{} 时 WSEffective 回退默认值。
func TestWSConfigZeroValueCompat(t *testing.T) {
	cfg := Config{}
	if cfg.WebSocket {
		t.Error("零值 Config 的 WebSocket 应为 false")
	}
	we := cfg.WSEffective()
	if we.Path != "/socket.io/" || we.Query != "EIO=4&transport=websocket" ||
		we.Subprotocol != "chat.v1" || we.PingInterval != 25 || !we.Fallback {
		t.Errorf("零值 WSEffective = %+v, 期望全默认值", we)
	}
	var nilCfg *Config
	if got := nilCfg.WSEffective(); got.Subprotocol != "chat.v1" {
		t.Errorf("nil 接收者 WSEffective = %+v", got)
	}
}

// TestWSConfigRedacted 脱敏摘要纳入 WS 字段，且密码/token/cookie 永不出现。
func TestWSConfigRedacted(t *testing.T) {
	cfg := validWSBase()
	cfg.WebSocket = true
	cfg.WSPath = "/chat/"
	cfg.WSSubprotocol = "chat.v1"
	cfg.Password = "SECRET_PASSWORD"
	cfg.Token = "SECRET_TOKEN"
	cfg.WSQuery = "EIO=4&transport=websocket"
	redacted := cfg.Redacted()
	for _, want := range []string{
		"websocket=true", "ws_path=/chat/", "ws_query=EIO=4&transport=websocket",
		"ws_subprotocol=chat.v1", "ws_ping_interval=25", "ws_fallback=true",
	} {
		if !strings.Contains(redacted, want) {
			t.Errorf("脱敏摘要缺少 %q: %s", want, redacted)
		}
	}
	for _, secret := range []string{"SECRET_PASSWORD", "SECRET_TOKEN", "webvpn="} {
		if strings.Contains(redacted, secret) {
			t.Errorf("脱敏摘要泄露 %q: %s", secret, redacted)
		}
	}
}
