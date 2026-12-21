package cmd

import (
	"testing"

	"github.com/govpn/ocserv-go-client/config"
)

// TestWSFlagsBoundToConfig 验证 6 个 WS flag 正确写入 Config（含 chat.v1/chat.v2 对照）。
func TestWSFlagsBoundToConfig(t *testing.T) {
	cfg := config.Default()
	cfg.Server = "vpn.example.com"
	cfg.Username = "tester"
	applyWSFlags(cfg, true, "/x", "EIO=4&transport=polling", "chat.v2", 0, false)
	if !cfg.WebSocket {
		t.Error("--websocket 未写入")
	}
	if cfg.WSPath != "/x" {
		t.Errorf("--ws-path = %q, 期望 /x", cfg.WSPath)
	}
	if cfg.WSQuery != "EIO=4&transport=polling" {
		t.Errorf("--ws-query = %q", cfg.WSQuery)
	}
	if cfg.WSSubprotocol != "chat.v2" {
		t.Errorf("--ws-subprotocol = %q, 期望 chat.v2", cfg.WSSubprotocol)
	}
	if cfg.WSPingInterval != 0 {
		t.Errorf("--ws-ping-interval = %d, 期望 0", cfg.WSPingInterval)
	}
	if cfg.WSFallback {
		t.Error("--ws-fallback=false 未写入")
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("chat.v2 是合法的非空子协议，校验不应失败: %v", err)
	}

	cfg.WSSubprotocol = "chat.v1"
	if err := cfg.Validate(); err != nil {
		t.Errorf("chat.v1 校验失败: %v", err)
	}
}

// TestWSFlagsZeroValueNoRegression 不传任何 WS flag 时 Config 与默认值逐字段一致。
func TestWSFlagsZeroValueNoRegression(t *testing.T) {
	baseline := config.Default()
	cfg := config.Default()
	f := connectCmd.Flags()
	applyWSFlags(cfg,
		f.Lookup("websocket").DefValue == "true",
		f.Lookup("ws-path").DefValue,
		f.Lookup("ws-query").DefValue,
		f.Lookup("ws-subprotocol").DefValue,
		25,
		f.Lookup("ws-fallback").DefValue == "true",
	)
	if cfg.WebSocket != baseline.WebSocket || cfg.WSPath != baseline.WSPath ||
		cfg.WSQuery != baseline.WSQuery || cfg.WSSubprotocol != baseline.WSSubprotocol ||
		cfg.WSPingInterval != baseline.WSPingInterval || cfg.WSFallback != baseline.WSFallback {
		t.Errorf("flag 默认值与 config.Default() 不一致: cfg=%+v baseline=%+v", cfg, baseline)
	}
	for _, name := range []string{
		"websocket", "ws-path", "ws-query", "ws-subprotocol", "ws-ping-interval", "ws-fallback",
	} {
		if f.Lookup(name) == nil {
			t.Errorf("缺少 flag --%s", name)
		}
	}
}

// TestWSFlagsValidationWithDefaults 默认 WS 子协议 chat.v1 在开启 WS 后能通过校验。
func TestWSFlagsValidationWithDefaults(t *testing.T) {
	cfg := config.Default()
	cfg.Server = "vpn.example.com"
	cfg.Username = "tester"
	cfg.WebSocket = true
	if cfg.WSSubprotocol != "chat.v1" {
		t.Fatalf("默认子协议 = %q, 期望 chat.v1", cfg.WSSubprotocol)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("默认 WS 配置校验失败: %v", err)
	}
}
