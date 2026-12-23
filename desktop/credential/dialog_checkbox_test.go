package credential

// 回归守护：所有 checkbox 提交的是明确 true/false，不能被「记住凭据」偏好 OR 回 true。
// 用户报告的具体症状为「跳过证书验证的勾选，去掉了勾选，下次连接还是会勾上」，
// 根因与 WebSocket 开关同构：bool 的 false 被当成「未指定」。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// checkboxPrefsAllTrue 返回四个勾选全为 true 的偏好，并附带字符串/数字/WS 详细参数，
// 用于证明「取消勾选不被复活」与「非勾选字段继续回填」两件事互不干扰。
func checkboxPrefsAllTrue() localPrefs {
	return localPrefs{
		Server:                  "saved.example.com",
		Username:                "saved-user",
		RouteMode:               "global",
		Auth:                    "userpass",
		Fingerprint:             "chrome",
		UserAgent:               "saved-agent",
		CertFile:                "/saved/client.pem",
		KeyFile:                 "/saved/client.key",
		CAFile:                  "/saved/ca.pem",
		MTU:                     1400,
		DNS:                     []string{"10.0.0.1"},
		ReconnectInitialBackoff: 2,
		ReconnectMaxBackoff:     16,
		ReconnectMaxAttempts:    4,
		Theme:                   "sage",
		DTLS:                    true,
		Insecure:                true,
		NoAutoReconnect:         true,
		WebSocket:               true,
		WSPath:                  "/saved/",
		WSQuery:                 "saved=1",
		WSSubprotocol:           "saved.v1",
		WSPingInterval:          30,
		WSNoFallback:            true,
	}
}

// TestCheckboxesUncheckedNotResurrectedByPrefs 证明四个勾选在「prefs 全 true、表单全 false」
// 时，经 fillFromPrefs 与 buildConnectBody 全程保持 false，不被记住偏好复活。
func TestCheckboxesUncheckedNotResurrectedByPrefs(t *testing.T) {
	prefs := checkboxPrefsAllTrue()
	form := Credentials{Password: "pw", Server: "vpn.example.com", WebSocket: true}

	fillFromPrefs(&form, prefs)
	if form.DTLS || form.Insecure || form.NoAutoReconnect || form.WSNoFallback {
		t.Fatalf("取消勾选的四个 bool 字段被 fillFromPrefs 复活: %+v", form)
	}
	if !form.WebSocket {
		t.Error("WebSocket 开关同样不得被复活（应维持表单值）")
	}

	body := buildConnectBody(form, prefs)
	if body.Insecure == nil || *body.Insecure ||
		body.DTLS == nil || *body.DTLS ||
		body.NoAutoReconnect == nil || *body.NoAutoReconnect {
		t.Errorf("REST body 应显式携带 &false 的已取消勾选 bool 字段: %+v", body)
	}
	if body.WSFallback == nil || !*body.WSFallback {
		t.Errorf("WSNoFallback=false 时 WSFallback 应为 &true，实际 %v", body.WSFallback)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("序列化 body 失败: %v", err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("解析 body 失败: %v", err)
	}
	for _, key := range []string{"insecure", "dtls", "no_auto_reconnect"} {
		if got := string(decoded[key]); got != "false" {
			t.Errorf("取消勾选后 body[%q] = %s, 期望 false: %s", key, got, raw)
		}
	}
	if got := string(decoded["ws_fallback"]); got != "true" {
		t.Errorf("body.ws_fallback = %s, 期望 true（WSNoFallback 未勾选）: %s", got, raw)
	}
}

// TestCheckboxesCheckedSurviveEmptyPrefs 反向守护：表单新勾上四个选项时，
// prefs 全 false 不得把它们清掉，新勾选必须生效。
func TestCheckboxesCheckedSurviveEmptyPrefs(t *testing.T) {
	prefs := localPrefs{}
	form := Credentials{
		Password: "pw", WebSocket: true,
		DTLS: true, Insecure: true, NoAutoReconnect: true, WSNoFallback: true,
	}

	fillFromPrefs(&form, prefs)
	if !form.DTLS || !form.Insecure || !form.NoAutoReconnect || !form.WSNoFallback {
		t.Fatalf("表单新勾选的四个 bool 字段丢失: %+v", form)
	}

	body := buildConnectBody(form, prefs)
	if body.Insecure == nil || !*body.Insecure ||
		body.DTLS == nil || !*body.DTLS ||
		body.NoAutoReconnect == nil || !*body.NoAutoReconnect {
		t.Errorf("REST body 应携带新勾选的 &true bool 字段: %+v", body)
	}
	if body.WSFallback == nil || *body.WSFallback {
		t.Errorf("WSNoFallback=true 时 WSFallback 应为 &false，实际 %v", body.WSFallback)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("序列化 body 失败: %v", err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("解析 body 失败: %v", err)
	}
	for _, key := range []string{"insecure", "dtls", "no_auto_reconnect"} {
		if string(decoded[key]) != "true" {
			t.Errorf("body[%q] = %s, 期望 true: %s", key, decoded[key], raw)
		}
	}
	if got := string(decoded["ws_fallback"]); got != "false" {
		t.Errorf("body.ws_fallback = %s, 期望 false: %s", got, raw)
	}
}

// TestUncheckedInsecurePersistAndRender 端到端复刻用户报告路径：
// 上次记住了 Insecure=true → 本次取消勾选 → submitLoginDirectly/Prompt 链路的
// fillFromPrefs → PersistRemembered → loadPrefs → RenderLoginHTML。
// 修复后 prefs.json 中 insecure 键被删除，登录页 id="insecure" 不再带 checked。
func TestUncheckedInsecurePersistAndRender(t *testing.T) {
	oldPathFn := prefsPathFn
	dir := t.TempDir()
	prefsPathFn = func() string { return filepath.Join(dir, "prefs.json") }
	defer func() { prefsPathFn = oldPathFn }()

	// 上一次连接记住了全部四个勾选为 true。
	remembered := Credentials{
		Password:        "pw-1",
		Server:          "vpn.example.com",
		Username:        "alice",
		DTLS:            true,
		Insecure:        true,
		NoAutoReconnect: true,
		WSNoFallback:    true,
		Remember:        true,
	}
	if err := PersistRemembered(remembered, true); err != nil {
		t.Fatalf("首次持久化偏好失败: %v", err)
	}
	if !loadPrefs().Insecure {
		t.Fatal("前置条件：prefs.Insecure 应为 true")
	}
	firstHTML := RenderLoginHTML()
	if !strings.Contains(findInputTagByID(t, firstHTML, "insecure"), " checked") {
		t.Fatal("前置条件：上次记住后登录页应勾选 insecure")
	}

	// 本次取消勾选（含「跳过证书验证」），按真实提交链路走 fillFromPrefs + PersistRemembered。
	form := Credentials{
		Password: "pw-2", Server: "vpn.example.com", Username: "alice",
		DTLS: false, Insecure: false, NoAutoReconnect: false, WSNoFallback: false,
		Remember: true,
	}
	fillFromPrefs(&form, loadPrefs())
	if form.Insecure {
		t.Fatal("取消勾选后 fillFromPrefs 不应把 Insecure 改回 true")
	}
	if err := PersistRemembered(form, true); err != nil {
		t.Fatalf("重写偏好失败: %v", err)
	}

	data, err := os.ReadFile(prefsPathFn())
	if err != nil {
		t.Fatalf("读取 prefs.json 失败: %v", err)
	}
	var stored map[string]json.RawMessage
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatalf("解析 prefs.json 失败: %v", err)
	}
	for _, key := range []string{"insecure", "dtls", "no_auto_reconnect", "ws_no_fallback"} {
		if _, ok := stored[key]; ok {
			t.Errorf("取消勾选后 prefs.json 不应残留 %q: %s", key, data)
		}
	}
	prefs := loadPrefs()
	if prefs.Insecure || prefs.DTLS || prefs.NoAutoReconnect || prefs.WSNoFallback {
		t.Errorf("loadPrefs() 的四个勾选应为 false: %+v", prefs)
	}
	html := RenderLoginHTML()
	for _, id := range []string{"insecure", "dtls", "noAutoReconnect", "wsNoFallback"} {
		tag := findInputTagByID(t, html, id)
		if strings.Contains(tag, " checked") {
			t.Errorf("取消勾选后登录页 input#%s 不应带 checked: %s", id, tag)
		}
	}
	// 非勾选字段（地址、用户名、主题）仍应正常记住。
	if prefs.Server != "vpn.example.com" || prefs.Username != "alice" {
		t.Errorf("非勾选字段被意外清除: %+v", prefs)
	}
}

// TestNonCheckboxFieldsNoBackfillAndNormalized 守护所有非勾选字段同样不再被偏好回填，
// 仅做 trim / 主题归一化，且密码不被 fillFromPrefs 触碰。
func TestNonCheckboxFieldsNoBackfillAndNormalized(t *testing.T) {
	prefs := checkboxPrefsAllTrue()
	form := Credentials{Password: "form-pw", Theme: " SAGE "}
	fillFromPrefs(&form, prefs)

	if form.Server != "" || form.Username != "" || form.UserAgent != "" ||
		form.RouteMode != "" || form.Auth != "" || form.Fingerprint != "" ||
		form.CertFile != "" || form.KeyFile != "" || form.CAFile != "" {
		t.Errorf("空字符串字段不应被偏好回填: %+v", form)
	}
	if form.MTU != 0 || form.ReconnectInitialBackoff != 0 ||
		form.ReconnectMaxBackoff != 0 || form.ReconnectMaxAttempts != 0 {
		t.Errorf("数字字段不应被偏好回填: %+v", form)
	}
	if len(form.DNS) != 0 {
		t.Errorf("DNS 不应被偏好回填: %v", form.DNS)
	}
	if form.WSPath != "" || form.WSQuery != "" ||
		form.WSSubprotocol != "" || form.WSPingInterval != 0 {
		t.Errorf("WS 详细参数不应被偏好回填: %+v", form)
	}
	if form.DTLS || form.Insecure || form.NoAutoReconnect || form.WebSocket || form.WSNoFallback {
		t.Errorf("所有 checkbox 必须保持表单的 false: %+v", form)
	}
	if form.Theme != "sage" {
		t.Errorf("主题应归一化: %q", form.Theme)
	}
	if form.Password != "form-pw" {
		t.Errorf("fillFromPrefs 不应改动密码: %q", form.Password)
	}

	// 有值的字段照常 trim，DNS 每项 trim。
	filled := Credentials{
		Server: "  vpn.example.com  ", UserAgent: "  ua  ",
		WSPath: "  /ws/  ", DNS: []string{" 8.8.8.8 ", " 1.1.1.1 "},
	}
	fillFromPrefs(&filled, prefs)
	if filled.Server != "vpn.example.com" || filled.UserAgent != "ua" || filled.WSPath != "/ws/" ||
		!reflect.DeepEqual(filled.DNS, []string{"8.8.8.8", "1.1.1.1"}) {
		t.Errorf("表单字段规范化失败: %+v", filled)
	}
}
