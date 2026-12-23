package ui

import (
	"context"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
)

// ptrOf 返回任意值的指针，方便单测构造三态指针 DTO。
func ptrOf[T any](v T) *T { return &v }

// TestManagerConnectAdvancedParams 验证登录页高级参数覆盖 daemon 基础配置，
// 且 password 仍只来自内存凭据 IPC（请求体字段里根本没有密码）。
func TestManagerConnectAdvancedParams(t *testing.T) {
	m, f := newTestManager(t)
	block := make(chan struct{})
	f.block = block
	defer func() {
		select {
		case <-block:
		default:
			close(block)
		}
	}()
	got := m.Connect(context.Background(), model.ConnectRequestDTO{
		CertFile:                ptrOf("/tmp/client.pem"),
		KeyFile:                 ptrOf("/tmp/client.key"),
		UserAgent:               ptrOf("GuiAgent/1.0"),
		CAFile:                  ptrOf("/tmp/ca.pem"),
		Insecure:                ptrOf(true),
		MTU:                     ptrOf(1300),
		DNS:                     ptrOf([]string{"1.1.1.1", "8.8.8.8"}),
		NoAutoReconnect:         ptrOf(true),
		ReconnectInitialBackoff: ptrOf(2),
		ReconnectMaxBackoff:     ptrOf(45),
		ReconnectMaxAttempts:    ptrOf(3),
		DTLS:                    ptrOf(true),
		WebSocket:               ptrOf(true),
		WSPath:                  ptrOf("/chat/"),
		WSQuery:                 ptrOf("q=1"),
		WSSubprotocol:           ptrOf("chat.v2"),
		WSPingInterval:          ptrOf(12),
		WSFallback:              ptrOf(false),
	})
	if got.Status != "accepted" {
		t.Fatalf("连接结果 = %+v", got)
	}
	waitPhase(t, m, PhaseConnected, time.Second)

	cfg := f.lastConfig()
	if cfg.CertFile != "/tmp/client.pem" || cfg.KeyFile != "/tmp/client.key" ||
		cfg.UserAgent != "GuiAgent/1.0" || cfg.CAFile != "/tmp/ca.pem" ||
		!cfg.Insecure || cfg.MTU != 1300 {
		t.Errorf("证书/TLS/MTU 参数未覆盖: %+v", cfg)
	}
	if len(cfg.DNS) != 2 || cfg.DNS[0] != "1.1.1.1" || cfg.DNS[1] != "8.8.8.8" {
		t.Errorf("DNS 未覆盖: %+v", cfg.DNS)
	}
	if cfg.Reconnect.Enabled {
		t.Error("NoAutoReconnect 应关闭自动重连")
	}
	if cfg.Reconnect.InitialBackoff != 2 || cfg.Reconnect.MaxBackoff != 45 ||
		cfg.Reconnect.MaxAttempts != 3 {
		t.Errorf("重连数值应在关闭时照样写入: %+v", cfg.Reconnect)
	}
	if !cfg.WebSocket || cfg.WSPath != "/chat/" || cfg.WSQuery != "q=1" ||
		cfg.WSSubprotocol != "chat.v2" || cfg.WSPingInterval != 12 || cfg.WSFallback {
		t.Errorf("WS 高级参数未覆盖: %+v", cfg)
	}
	if cfg.Password != "pw-1" {
		t.Errorf("密码应仍来自 IPC 内存凭据: %q", cfg.Password)
	}
}

// TestManagerConnectAdvancedEmptyValuesDoNotOverride 验证空值沿用 daemon 基础配置，
// 避免桌面壳只填服务器地址时把高级参数清成零值。
func TestManagerConnectAdvancedEmptyValuesDoNotOverride(t *testing.T) {
	m, f := newTestManager(t)
	block := make(chan struct{})
	f.block = block
	defer func() {
		select {
		case <-block:
		default:
			close(block)
		}
	}()
	got := m.Connect(context.Background(), model.ConnectRequestDTO{})
	if got.Status != "accepted" {
		t.Fatalf("连接结果 = %+v", got)
	}
	waitPhase(t, m, PhaseConnected, time.Second)

	cfg := f.lastConfig()
	if cfg.MTU != config.DefaultMTU || cfg.UserAgent != config.DefaultUserAgent ||
		cfg.CertFile != "" || cfg.KeyFile != "" || cfg.CAFile != "" ||
		cfg.Insecure || len(cfg.DNS) != 0 {
		t.Errorf("空高级参数不应覆盖基础配置: %+v", cfg)
	}
	if !cfg.Reconnect.Enabled || cfg.Reconnect.MaxAttempts != 5 {
		t.Errorf("空重连参数不应改变基础配置: %+v", cfg.Reconnect)
	}
	if cfg.WebSocket || cfg.WSPath != config.DefaultWSPath ||
		cfg.WSQuery != config.DefaultWSQuery || cfg.WSSubprotocol != config.DefaultWSSubprotocol ||
		cfg.WSPingInterval != config.DefaultWSPingInterval || !cfg.WSFallback {
		t.Errorf("空 WS 参数不应改变基础配置: %+v", cfg)
	}
}
