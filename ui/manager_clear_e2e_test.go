package ui

// 端到端回归守护（后端层）：复刻 desktop/credential/dialog_e2e_clear_test.go 产出的
// 精确 JSON 线格式 → ConnectRequestDTO → Manager.Connect → m.cfg。
// 同时守护 Web 页面直连缺省键时全部三态指针为 nil、基础配置零回归。

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
)

// 与 desktop/credential/dialog_e2e_clear_test.go 的同名常量逐字对应。
const (
	wireClearAdvancedFields = `{"server":"vpn.example.com","username":"alice","cert_file":"","key_file":"","user_agent":"","ca_file":"","insecure":false,"mtu":0,"dtls":false,"dns":[],"no_auto_reconnect":false,"reconnect_initial_backoff":0,"reconnect_max_backoff":0,"reconnect_max_attempts":0,"websocket":false,"alpn_mode":""}`
	wireFillAdvancedFields  = `{"server":"vpn.example.com","username":"alice","cert_file":"","key_file":"","user_agent":"","ca_file":"","insecure":true,"mtu":0,"dtls":false,"dns":["1.1.1.1"],"no_auto_reconnect":false,"reconnect_initial_backoff":0,"reconnect_max_backoff":0,"reconnect_max_attempts":0,"websocket":false,"alpn_mode":""}`
)

// stickyManager 构造上一轮连过 WS 且带一整套自定义值的常驻后端，用于证明清空不是「沿用」。
func stickyManager(t *testing.T) (*Manager, *fakeSession) {
	t.Helper()
	m, f := newTestManager(t)
	m.mu.Lock()
	m.cfg.DNS = []string{"8.8.8.8"}
	m.cfg.Insecure = true
	m.cfg.DTLS = true
	m.cfg.Reconnect.Enabled = false
	m.cfg.UserAgent = "ua"
	m.cfg.CertFile = "/old/client.pem"
	m.cfg.KeyFile = "/old/client.key"
	m.cfg.CAFile = "/old/ca.pem"
	m.cfg.MTU = 1300
	m.cfg.WebSocket = true
	m.cfg.WSPath = "/saved/"
	m.cfg.WSSubprotocol = "saved.v1"
	m.cfg.WSFallback = false
	m.cfg.ALPNMode = config.ALPNModeHTTP1
	m.mu.Unlock()
	return m, f
}

func connectBlocking(t *testing.T, m *Manager, f *fakeSession, req model.ConnectRequestDTO) config.Config {
	t.Helper()
	block := make(chan struct{})
	f.block = block
	defer func() {
		select {
		case <-block:
		default:
			close(block)
		}
	}()
	got := m.Connect(context.Background(), req)
	if got.Status != "accepted" {
		t.Fatalf("Connect 结果 = %+v", got)
	}
	waitPhase(t, m, PhaseConnected, time.Second)
	return f.lastConfig()
}

func snapshotManagerConfig(m *Manager) config.Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg
}

// TestManagerClearAdvancedFieldsE2E 证明桌面壳显式清空值能穿透到 m.cfg，
// 不残留上一轮 DNS/Insecure/DTLS/NoAutoReconnect/UserAgent/证书路径/MTU/WS。
func TestManagerClearAdvancedFieldsE2E(t *testing.T) {
	var req model.ConnectRequestDTO
	if err := json.Unmarshal([]byte(wireClearAdvancedFields), &req); err != nil {
		t.Fatalf("解码 DTO 失败: %v", err)
	}
	if req.DNS == nil || len(*req.DNS) != 0 ||
		req.Insecure == nil || *req.Insecure ||
		req.DTLS == nil || *req.DTLS ||
		req.NoAutoReconnect == nil || *req.NoAutoReconnect ||
		req.UserAgent == nil || *req.UserAgent != "" ||
		req.MTU == nil || *req.MTU != 0 ||
		req.WebSocket == nil || *req.WebSocket ||
		req.ALPNMode == nil || *req.ALPNMode != "" {
		t.Fatalf("清空 wire JSON 未正确解码为显式指针: %+v", req)
	}

	m, f := stickyManager(t)
	sessCfg := connectBlocking(t, m, f, req)
	cfg := snapshotManagerConfig(m)

	for name, got := range map[string]config.Config{"session": sessCfg, "manager": cfg} {
		if len(got.DNS) != 0 {
			t.Errorf("%s.DNS = %v, 期望显式清空", name, got.DNS)
		}
		if got.Insecure || got.DTLS {
			t.Errorf("%s 的 Insecure/DTLS 未清空: insecure=%v dtls=%v", name, got.Insecure, got.DTLS)
		}
		if !got.Reconnect.Enabled {
			t.Errorf("%s.Reconnect.Enabled 应为 true（NoAutoReconnect=false）", name)
		}
		if got.UserAgent != "" {
			t.Errorf("%s.UserAgent = %q, 期望空串", name, got.UserAgent)
		}
		if got.CertFile != "" || got.KeyFile != "" || got.CAFile != "" {
			t.Errorf("%s 证书路径未清空: %+v", name, got)
		}
		// cfg.Validate 要求 MTU>=1；表单留空(&0) 回到 DefaultMTU，而非粘住上一轮 1300。
		if got.MTU != config.DefaultMTU {
			t.Errorf("%s.MTU = %d, 期望回到默认 %d（而非粘住的 1300）", name, got.MTU, config.DefaultMTU)
		}
		if got.WebSocket {
			t.Errorf("%s.WebSocket 应为 false（WS 关闭时 session.go 不走 WS 承载）", name)
		}
		if got.ALPNMode != config.ALPNModeBrowser && got.ALPNMode != "" {
			t.Errorf("%s.ALPNMode = %q, 期望显式空串（视为默认 browser）", name, got.ALPNMode)
		}
	}
}

// TestManagerFillAdvancedFieldsE2E 反向守护：新填入 DNS 与勾选 Insecure 端到端生效。
func TestManagerFillAdvancedFieldsE2E(t *testing.T) {
	var req model.ConnectRequestDTO
	if err := json.Unmarshal([]byte(wireFillAdvancedFields), &req); err != nil {
		t.Fatalf("解码 DTO 失败: %v", err)
	}
	m, f := newTestManager(t)
	sessCfg := connectBlocking(t, m, f, req)
	cfg := snapshotManagerConfig(m)
	for name, got := range map[string]config.Config{"session": sessCfg, "manager": cfg} {
		if !reflect.DeepEqual(got.DNS, []string{"1.1.1.1"}) {
			t.Errorf("%s.DNS = %v, 期望 [1.1.1.1]", name, got.DNS)
		}
		if !got.Insecure {
			t.Errorf("%s.Insecure 应为 true", name)
		}
	}
}

// TestManagerWebDirectDefaultsZeroRegression 守护 Web 页面直连只发 {"route_mode":"global"} 时，
// 所有高级参数指针为 nil，Manager 不改动基础配置（含上一轮自定义值）。
func TestManagerWebDirectDefaultsZeroRegression(t *testing.T) {
	var req model.ConnectRequestDTO
	if err := json.Unmarshal([]byte(`{"route_mode":"global"}`), &req); err != nil {
		t.Fatalf("解码 DTO 失败: %v", err)
	}
	if req.DTLS != nil || req.CertFile != nil || req.KeyFile != nil || req.UserAgent != nil ||
		req.CAFile != nil || req.Insecure != nil || req.MTU != nil || req.NoAutoReconnect != nil ||
		req.ReconnectInitialBackoff != nil || req.ReconnectMaxBackoff != nil ||
		req.ReconnectMaxAttempts != nil || req.DNS != nil || req.WebSocket != nil ||
		req.WSPath != nil || req.WSQuery != nil || req.WSSubprotocol != nil ||
		req.WSPingInterval != nil || req.WSFallback != nil || req.ALPNMode != nil {
		t.Fatalf("Web 直连缺省键时所有高级参数指针应为 nil: %+v", req)
	}

	m, f := stickyManager(t)
	before := snapshotManagerConfig(m)
	sessCfg := connectBlocking(t, m, f, req)
	after := snapshotManagerConfig(m)
	// RouteMode 是 Web 直连唯一显式覆盖的字段，归一化后其余配置必须逐字不变。
	before.RouteMode = "global"
	if !reflect.DeepEqual(after, before) {
		t.Errorf("Web 直连缺省键不得改动基础配置:\n before=%+v\n after=%+v", before, after)
	}
	if sessCfg.RouteMode != "global" {
		t.Errorf("RouteMode = %q, 期望 global", sessCfg.RouteMode)
	}
	if sessCfg.MTU != before.MTU || sessCfg.UserAgent != before.UserAgent ||
		!reflect.DeepEqual(sessCfg.DNS, before.DNS) || sessCfg.Insecure != before.Insecure ||
		sessCfg.WebSocket != before.WebSocket {
		t.Errorf("会话配置未沿用基础配置: %+v", sessCfg)
	}
}
