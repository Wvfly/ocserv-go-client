package ui

// QA 独立验证（严过关）：验证 body JSON → ConnectRequestDTO → Manager.cfg 全链路，
// 尤其是 ws_fallback=&false / ws_ping_interval=&0 指针显式值逐层穿透。
// 本文件只新增测试，不改动任何源码。

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
)

// qaConnectBody 复刻 desktop/credential/connectBody 的 WS 字段与 json tag，
// 用来独立证明"壳侧 body 序列化结果"能被 REST 层无损解码为 DTO。
// （desktop 是独立 module，主 module 测试不能反向 import 它，故在此复刻 tag。）
type qaConnectBody struct {
	Server         string  `json:"server,omitempty"`
	WebSocket      *bool   `json:"websocket,omitempty"`
	WSPath         *string `json:"ws_path,omitempty"`
	WSQuery        *string `json:"ws_query,omitempty"`
	WSSubprotocol  *string `json:"ws_subprotocol,omitempty"`
	WSPingInterval *int    `json:"ws_ping_interval,omitempty"`
	WSFallback     *bool   `json:"ws_fallback,omitempty"`
}

// TestQAExplicitFalseZeroPenetrateBodyDTOConfig 端到端守护指针动机：
// body 里 &false / &0 经 JSON 序列化后仍出现 → DTO 解码为指针 → Manager 覆盖 cfg
// → WSEffective 尊重显式值。任一环节把指针当成"未指定"都会失败。
func TestQAExplicitFalseZeroPenetrateBodyDTOConfig(t *testing.T) {
	ping, fallback := 0, false
	body := qaConnectBody{
		Server:         "vpn.example.com",
		WebSocket:      ptrOf(true),
		WSPath:         ptrOf("/socket.io/"),
		WSQuery:        ptrOf("EIO=4&transport=websocket"),
		WSSubprotocol:  ptrOf("chat.v1"),
		WSPingInterval: &ping,
		WSFallback:     &fallback,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("序列化 body 失败: %v", err)
	}
	// 第 1 层：body JSON 必带 true / false / 0（omitempty 对指针判 nil，不省略）。
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatalf("解析 body JSON 失败: %v", err)
	}
	if got := string(wire["websocket"]); got != "true" {
		t.Errorf("body JSON websocket = %s, 期望 true", got)
	}
	if got := string(wire["ws_fallback"]); got != "false" {
		t.Errorf("body JSON ws_fallback = %s, 期望 false", got)
	}
	if got := string(wire["ws_ping_interval"]); got != "0" {
		t.Errorf("body JSON ws_ping_interval = %s, 期望 0", got)
	}
	// 第 2 层：decodeJSON 容忍未知字段，解码到 DTO 后指针非空。
	var req model.ConnectRequestDTO
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatalf("解码 DTO 失败: %v", err)
	}
	if req.WSFallback == nil || *req.WSFallback {
		t.Errorf("DTO.WSFallback 应为 &false, 实际 %v", req.WSFallback)
	}
	if req.WSPingInterval == nil || *req.WSPingInterval != 0 {
		t.Errorf("DTO.WSPingInterval 应为 &0, 实际 %v", req.WSPingInterval)
	}
	// 第 3 层：Manager 覆盖 cfg，WSEffective 尊重显式值。
	cfg := connectWithWSRequest(t, req)
	if !cfg.WebSocket {
		t.Error("cfg.WebSocket 应为 true")
	}
	if cfg.WSFallback {
		t.Error("cfg.WSFallback 应被显式 &false 关闭")
	}
	if cfg.WSPingInterval != 0 {
		t.Errorf("cfg.WSPingInterval 应被显式 &0 置零, 实际 %d", cfg.WSPingInterval)
	}
	we := cfg.WSEffective()
	if we.Fallback {
		t.Error("WSEffective.Fallback 应为 false")
	}
	if we.PingInterval != 0 {
		t.Errorf("WSEffective.PingInterval 应为 0（显式禁用心跳）, 实际 %d", we.PingInterval)
	}
	// 第 4 层：字符串默认值来自 body，未被 DTO/manager 丢失。
	if cfg.WSPath != "/socket.io/" || cfg.WSSubprotocol != "chat.v1" {
		t.Errorf("WS 字符串参数在链路中丢失: path=%q sub=%q", cfg.WSPath, cfg.WSSubprotocol)
	}
}

// TestQAZeroRegressionBodyWithoutWSKeysToConfig 零回归：body 没有任何 ws_* 键时，
// DTO 六个 WS 字段全零值/nil，Manager 不覆盖任何 WS 字段，cfg 与 config.Default() 逐字一致。
func TestQAZeroRegressionBodyWithoutWSKeysToConfig(t *testing.T) {
	// fresh 用户：body 里只有 server/username，连线开关都没出现。
	raw := []byte(`{"server":"vpn.example.com","username":"alice"}`)
	var req model.ConnectRequestDTO
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatalf("解码 DTO 失败: %v", err)
	}
	if req.WebSocket != nil || req.WSPingInterval != nil || req.WSFallback != nil {
		t.Fatalf("零回归 DTO 的 WS 字段应为零值/nil: %+v", req)
	}
	cfg := connectWithWSRequest(t, req)
	base := config.Default()
	if cfg.WebSocket != base.WebSocket ||
		cfg.WSPath != base.WSPath ||
		cfg.WSQuery != base.WSQuery ||
		cfg.WSSubprotocol != base.WSSubprotocol ||
		cfg.WSPingInterval != base.WSPingInterval ||
		cfg.WSFallback != base.WSFallback {
		t.Errorf("WS 关闭时 cfg 应逐字等于 config.Default(): got=%+v base=%+v", cfg, base)
	}
	// WSEffective 也应回落到契约默认值。
	we := cfg.WSEffective()
	if we.PingInterval != config.DefaultWSPingInterval || !we.Fallback ||
		we.Path != config.DefaultWSPath || we.Subprotocol != config.DefaultWSSubprotocol {
		t.Errorf("WS 关闭时 WSEffective 应回落默认值: %+v", we)
	}
}

// TestQADTOBodyNoCredentialLeak 安全铁律：把 body 里的敏感键名做全文扫描，
// 确认 DTO 结构与 REST 解码结果都不含 password/token/secret/cookie。
func TestQADTOBodyNoCredentialLeak(t *testing.T) {
	raw := []byte(`{"websocket":true,"ws_fallback":false,"ws_ping_interval":0,"password":"p","token":"t"}`)
	var req model.ConnectRequestDTO
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatalf("解码 DTO 失败: %v", err)
	}
	// 未知字段 password/token 被容忍但绝不进入 DTO 结构。
	back, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("重新序列化 DTO 失败: %v", err)
	}
	lower := strings.ToLower(string(back))
	for _, forbidden := range []string{"password", "token", "secret", "cookie"} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("DTO 序列化结果泄漏敏感字段 %q: %s", forbidden, back)
		}
	}
	// 本次需求关心的 WS 值仍在。
	if req.WSFallback == nil || *req.WSFallback || req.WSPingInterval == nil || *req.WSPingInterval != 0 {
		t.Errorf("未知字段容忍不应影响 WS 显式值: %+v", req)
	}
}

// TestQAUncheckedWebsocketKeyPenetratesStickyConfig 独立回归守护完整链路：
// 桌面壳取消勾选 → body 带 websocket:false → DTO 解码为 &false → Manager
// 覆盖上一轮粘住的 WS=true → 会话配置切回非 WS。
// 任一环节把 false 当「未指定」都会让本测试失败。
func TestQAUncheckedWebsocketKeyPenetratesStickyConfig(t *testing.T) {
	off := false
	body := qaConnectBody{Server: "vpn.example.com", WebSocket: &off}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("序列化 body 失败: %v", err)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatalf("解析 body JSON 失败: %v", err)
	}
	if got := string(wire["websocket"]); got != "false" {
		t.Fatalf("body JSON websocket = %s, 期望 false: %s", got, raw)
	}
	for key := range wire {
		if strings.HasPrefix(key, "ws_") {
			t.Errorf("取消勾选后不应出现详细键 %q: %s", key, raw)
		}
	}
	var req model.ConnectRequestDTO
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatalf("解码 DTO 失败: %v", err)
	}
	if req.WebSocket == nil || *req.WebSocket {
		t.Fatalf("DTO.WebSocket 应为 &false, 实际 %v", req.WebSocket)
	}

	// 模拟常驻后端上一轮用 WS 连过：m.cfg.WebSocket 已经粘在 true。
	m, f := newTestManager(t)
	m.mu.Lock()
	m.cfg.WebSocket = true
	m.mu.Unlock()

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
		t.Fatalf("连接结果 = %+v", got)
	}
	waitPhase(t, m, PhaseConnected, time.Second)
	if cfg := f.lastConfig(); cfg.WebSocket {
		t.Error("显式 &false 必须覆盖粘住的 WS=true")
	}
	m.mu.Lock()
	sticky := m.cfg.WebSocket
	m.mu.Unlock()
	if sticky {
		t.Error("m.cfg.WebSocket 应被显式 &false 重置")
	}
}
