package credential

// 端到端回归守护：桌面壳表单 → fillFromPrefs → connectBody JSON → ConnectRequestDTO
// → PersistRemembered → RenderLoginHTML。
// JSON 线格式与 ui/manager_clear_e2e_test.go 中的常量逐字对应，形成跨 module 的完整链路验证。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/model"
)

// wireClearAdvancedFields 是「用户清空 DNS/UserAgent、取消所有勾选、MTU 留空」时
// buildConnectBody 的精确 JSON 序列化结果（ui/manager_clear_e2e_test.go 逐字复用）。
const wireClearAdvancedFields = `{"server":"vpn.example.com","username":"alice","cert_file":"","key_file":"","user_agent":"","ca_file":"","insecure":false,"mtu":0,"dtls":false,"dns":[],"no_auto_reconnect":false,"reconnect_initial_backoff":0,"reconnect_max_backoff":0,"reconnect_max_attempts":0,"websocket":false,"alpn_mode":""}`

// wireFillAdvancedFields 是「用户新填入 DNS 并勾选 Insecure」时的精确 JSON 序列化结果。
const wireFillAdvancedFields = `{"server":"vpn.example.com","username":"alice","cert_file":"","key_file":"","user_agent":"","ca_file":"","insecure":true,"mtu":0,"dtls":false,"dns":["1.1.1.1"],"no_auto_reconnect":false,"reconnect_initial_backoff":0,"reconnect_max_backoff":0,"reconnect_max_attempts":0,"websocket":false,"alpn_mode":""}`

func tempPrefsForE2E(t *testing.T) {
	t.Helper()
	oldPathFn := prefsPathFn
	dir := t.TempDir()
	prefsPathFn = func() string { return filepath.Join(dir, "prefs.json") }
	t.Cleanup(func() { prefsPathFn = oldPathFn })
}

// TestE2EClearAdvancedFieldsDesktopToDTO 复刻用户报告：上次记住了 DNS=["8.8.8.8"]、
// Insecure=true、DTLS=true、NoAutoReconnect=true、UserAgent="ua"、MTU=1400、WSPath="/saved/"；
// 本次清空 DNS 与 UserAgent、取消所有勾选、MTU 留空。
// 必须显式下发空值/假值，且持久化与登录页渲染都不得复活旧偏好。
func TestE2EClearAdvancedFieldsDesktopToDTO(t *testing.T) {
	tempPrefsForE2E(t)

	// 先记住上一轮的全部自定义值。
	old := Credentials{
		Password: "pw-1", Server: "vpn.example.com", Username: "alice",
		DNS: []string{"8.8.8.8"}, Insecure: true, DTLS: true, NoAutoReconnect: true,
		UserAgent: "ua", MTU: 1400, WSPath: "/saved/", WSNoFallback: true,
		WebSocket: true, Remember: true,
	}
	if err := PersistRemembered(old, true); err != nil {
		t.Fatalf("记住上一轮偏好失败: %v", err)
	}
	prefs := loadPrefs()
	if len(prefs.DNS) != 1 || prefs.DNS[0] != "8.8.8.8" || !prefs.Insecure || prefs.MTU != 1400 {
		t.Fatalf("前置条件：prefs 应保留上轮自定义值: %+v", prefs)
	}

	// 本次表单：登录页已按 prefs 渲染初值，用户清空 DNS/UserAgent、取消勾选与 MTU。
	form := Credentials{
		Password: "pw-2", Server: "vpn.example.com", Username: "alice", Remember: true,
	}
	fillFromPrefs(&form, prefs)
	body := buildConnectBody(form, prefs)
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("序列化 body 失败: %v", err)
	}
	if string(raw) != wireClearAdvancedFields {
		t.Fatalf("清空表单的 wire JSON 漂移:\n got=%s\nwant=%s", raw, wireClearAdvancedFields)
	}

	var req model.ConnectRequestDTO
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatalf("解码 ConnectRequestDTO 失败: %v", err)
	}
	if req.DNS == nil || len(*req.DNS) != 0 {
		t.Errorf("DTO.DNS 应为显式空列表 &[]string{}, 实际 %v", req.DNS)
	}
	if req.Insecure == nil || *req.Insecure || req.DTLS == nil || *req.DTLS ||
		req.NoAutoReconnect == nil || *req.NoAutoReconnect {
		t.Errorf("DTO 三个 checkbox 应为显式 &false: %+v", req)
	}
	empty := ""
	if req.UserAgent == nil || *req.UserAgent != empty ||
		req.CertFile == nil || *req.CertFile != empty ||
		req.KeyFile == nil || *req.KeyFile != empty ||
		req.CAFile == nil || *req.CAFile != empty {
		t.Errorf("DTO 字符串字段应为显式空串: %+v", req)
	}
	if req.MTU == nil || *req.MTU != 0 {
		t.Errorf("DTO.MTU 应为显式 &0, 实际 %v", req.MTU)
	}
	if req.WebSocket == nil || *req.WebSocket {
		t.Errorf("DTO.WebSocket 应为显式 &false, 实际 %v", req.WebSocket)
	}
	if req.ALPNMode == nil || *req.ALPNMode != "" {
		t.Errorf("DTO.ALPNMode 应为显式空串（视为默认 browser）, 实际 %v", req.ALPNMode)
	}
	if req.WSPath != nil || req.WSQuery != nil || req.WSSubprotocol != nil ||
		req.WSPingInterval != nil || req.WSFallback != nil {
		t.Errorf("WS 关闭时 body 不应含 ws_* 详细键: %+v", req)
	}

	if err := PersistRemembered(form, true); err != nil {
		t.Fatalf("持久化本次表单失败: %v", err)
	}
	data, err := os.ReadFile(prefsPathFn())
	if err != nil {
		t.Fatalf("读取 prefs.json 失败: %v", err)
	}
	var stored map[string]json.RawMessage
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatalf("解析 prefs.json 失败: %v", err)
	}
	for _, key := range []string{
		"dns", "insecure", "dtls", "no_auto_reconnect",
		"user_agent", "mtu", "websocket", "ws_path", "ws_no_fallback",
	} {
		if _, ok := stored[key]; ok {
			t.Errorf("清空后 prefs.json 不应残留 %q: %s", key, data)
		}
	}
	after := loadPrefs()
	if len(after.DNS) != 0 || after.Insecure || after.DTLS || after.NoAutoReconnect ||
		after.UserAgent != "" || after.MTU != 0 || after.WSPath != "" {
		t.Errorf("loadPrefs() 不应复活旧值: %+v", after)
	}
	html := RenderLoginHTML()
	if attrs := parseInputAttrs(findInputTagByID(t, html, "dns")); attrs["value"] != "" {
		t.Errorf("RenderLoginHTML 的 id=\"dns\" value 应为空: %q", attrs["value"])
	}
	for _, id := range []string{"insecure", "dtls", "noAutoReconnect", "webSocket", "wsNoFallback"} {
		if strings.Contains(findInputTagByID(t, html, id), " checked") {
			t.Errorf("RenderLoginHTML 的 input#%s 不应带 checked", id)
		}
	}
}

// TestE2EFillAdvancedFieldsDesktopToDTO 反向守护：用户新填入 DNS 并勾选 Insecure，
// 端到端必须真实生效并写入偏好、渲染回登录页。
func TestE2EFillAdvancedFieldsDesktopToDTO(t *testing.T) {
	tempPrefsForE2E(t)

	form := Credentials{
		Password: "pw", Server: "vpn.example.com", Username: "alice",
		DNS: []string{"1.1.1.1"}, Insecure: true, Remember: true,
	}
	fillFromPrefs(&form, localPrefs{})
	body := buildConnectBody(form, localPrefs{})
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("序列化 body 失败: %v", err)
	}
	if string(raw) != wireFillAdvancedFields {
		t.Fatalf("新填表单的 wire JSON 漂移:\n got=%s\nwant=%s", raw, wireFillAdvancedFields)
	}

	var req model.ConnectRequestDTO
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatalf("解码 ConnectRequestDTO 失败: %v", err)
	}
	if req.DNS == nil || len(*req.DNS) != 1 || (*req.DNS)[0] != "1.1.1.1" {
		t.Errorf("DTO.DNS 应为 &[\"1.1.1.1\"], 实际 %v", req.DNS)
	}
	if req.Insecure == nil || !*req.Insecure {
		t.Errorf("DTO.Insecure 应为 &true, 实际 %v", req.Insecure)
	}
	if err := PersistRemembered(form, true); err != nil {
		t.Fatalf("持久化失败: %v", err)
	}
	data, err := os.ReadFile(prefsPathFn())
	if err != nil {
		t.Fatalf("读取 prefs.json 失败: %v", err)
	}
	var stored map[string]json.RawMessage
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatalf("解析 prefs.json 失败: %v", err)
	}
	var storedDNS []string
	if err := json.Unmarshal(stored["dns"], &storedDNS); err != nil ||
		len(storedDNS) != 1 || storedDNS[0] != "1.1.1.1" {
		t.Errorf("prefs.json dns = %s, 期望 [\"1.1.1.1\"]", stored["dns"])
	}
	if got := string(stored["insecure"]); got != "true" {
		t.Errorf("prefs.json insecure = %s, 期望 true", got)
	}
	html := RenderLoginHTML()
	if attrs := parseInputAttrs(findInputTagByID(t, html, "dns")); attrs["value"] != "1.1.1.1" {
		t.Errorf("RenderLoginHTML id=\"dns\" value = %q, 期望 1.1.1.1", attrs["value"])
	}
	if !strings.Contains(findInputTagByID(t, html, "insecure"), " checked") {
		t.Error("RenderLoginHTML input#insecure 应带 checked")
	}
}
