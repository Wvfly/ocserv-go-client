package credential

import (
	"bytes"
	"encoding/json"
	htmlpkg "html"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersistRememberedWritesPrefsAndSecret(t *testing.T) {
	dir := tempSecretDir(t)
	path := filepath.Join(dir, "prefs.json")

	// 预置主模块私有字段与主题，验证 raw map 合并不会覆盖它们。
	initial := []byte(`{"listen":"127.0.0.1","port":8300,"token":"private-token","theme":"sage"}`)
	if err := os.WriteFile(path, initial, 0o600); err != nil {
		t.Fatal(err)
	}

	const password = "PlainTextMustNeverAppear123!"
	cred := Credentials{
		Password: password, Server: "vpn.example.com", Username: "alice",
		Auth: "userpass", Fingerprint: "chrome", RouteMode: "global",
		UserAgent: "govpn/2.0", MTU: 1400, DTLS: true, DNS: []string{"10.0.0.1"},
		Remember: true,
	}
	if err := PersistRemembered(cred, true); err != nil {
		t.Fatalf("PersistRemembered(true): %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(password)) {
		t.Error("prefs.json 出现明文密码")
	}
	var stored map[string]json.RawMessage
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	if got := string(stored["remember"]); got != "true" {
		t.Errorf("remember = %s，期望 true", got)
	}
	if got := string(stored["server"]); got != `"vpn.example.com"` {
		t.Errorf("server = %s", got)
	}
	if got := string(stored["username"]); got != `"alice"` {
		t.Errorf("username = %s", got)
	}
	if got := string(stored["mtu"]); got != "1400" {
		t.Errorf("mtu = %s", got)
	}
	if _, ok := stored["password"]; ok {
		t.Error("prefs.json 不应含 password 字段")
	}
	// 主模块私有字段与主题必须保留。
	if got := string(stored["port"]); got != "8300" {
		t.Errorf("port 被覆盖: %s", got)
	}
	if got := string(stored["listen"]); got != `"127.0.0.1"` {
		t.Errorf("listen 被覆盖: %s", got)
	}
	if got := string(stored["token"]); got != `"private-token"` {
		t.Errorf("token 被覆盖: %s", got)
	}
	if got := string(stored["theme"]); got != `"sage"` {
		t.Errorf("theme 被覆盖: %s", got)
	}

	// 密码应已加密保存到独立文件。
	loaded, err := LoadSecret()
	if err != nil {
		t.Fatalf("LoadSecret: %v", err)
	}
	if loaded != password {
		t.Errorf("解密密码 = %q，期望 %q", loaded, password)
	}
}

func TestPersistRememberedFalseClears(t *testing.T) {
	dir := tempSecretDir(t)
	path := filepath.Join(dir, "prefs.json")

	// 先写入一个含主模块私有字段的偏好文件，确保它们不被 remembering 流程触碰。
	initial := []byte(`{"theme":"sage","listen":"127.0.0.1","port":8300,"token":"private-token"}`)
	if err := os.WriteFile(path, initial, 0o600); err != nil {
		t.Fatal(err)
	}

	// 勾选时写入字段齐全的凭据，覆盖 str/int/bool/dns 各类。
	cred := Credentials{
		Password: "pw", Server: "vpn.example.com", Username: "alice",
		RouteMode: "global", Auth: "userpass", Fingerprint: "chrome",
		UserAgent: "govpn/1.9", CertFile: "/tmp/c.crt", KeyFile: "/tmp/c.key", CAFile: "/tmp/ca.crt",
		MTU: 1400, DNS: []string{"10.0.0.1"}, Insecure: true, DTLS: true, NoAutoReconnect: true,
		ReconnectInitialBackoff: 2, ReconnectMaxBackoff: 16, ReconnectMaxAttempts: 5,
		// WS 高级字段一并纳入「记住凭据」的写入/清除对称断言。
		WebSocket: true, WSPath: "/chat/", WSQuery: "q=1",
		WSSubprotocol: "chat.v2", WSPingInterval: 12, WSNoFallback: true,
		ALPNMode: "http1", Remember: true,
	}
	if err := PersistRemembered(cred, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, secretCipherFileName)); err != nil {
		t.Fatalf("remember=true 应生成密文文件: %v", err)
	}

	// 取消勾选：必须清掉全部被记住的字段与 remember 标记，同时保留私有字段。
	if err := PersistRemembered(cred, false); err != nil {
		t.Fatalf("PersistRemembered(false): %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]json.RawMessage
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	if _, ok := stored["remember"]; ok {
		t.Error("remember=false 后 prefs.json 仍含 remember 字段")
	}
	// 核心回归断言：这些键必须消失（此前 bug 只删了 remember 键）。
	for _, key := range []string{
		"server", "username", "route_mode", "auth", "fingerprint", "user_agent",
		"cert_file", "key_file", "ca_file", "mtu", "dns",
		"insecure", "dtls", "no_auto_reconnect",
		"reconnect_initial_backoff", "reconnect_max_backoff", "reconnect_max_attempts",
	} {
		if _, ok := stored[key]; ok {
			t.Errorf("remember=false 后 %q 仍残留在 prefs.json（会导致下次回填）", key)
		}
	}
	// 整份 remember 清单都应以共用键表为准逐一消失，防止将来新增键漏清。
	for key := range rememberedFields {
		if _, ok := stored[key]; ok {
			t.Errorf("rememberedFields 中的 %q 未被清除", key)
		}
	}
	// 主模块私有字段与主题必须保留。
	for key, want := range map[string]string{
		"theme": `"sage"`, "listen": `"127.0.0.1"`, "port": "8300", "token": `"private-token"`,
	} {
		if got := string(stored[key]); got != want {
			t.Errorf("remember=false 不应删 %s，got=%s want=%s", key, got, want)
		}
	}
	for _, name := range []string{secretKeyFileName, secretCipherFileName} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("remember=false 后 %s 未被删除（err=%v）", name, err)
		}
	}
	if _, err := LoadSecret(); err == nil {
		t.Error("remember=false 后 LoadSecret 应失败")
	}
}

// TestUncheckingRememberStopsBackfill 直接守护 QA 报告的用户可见症状：
// 取消勾选后下次打开登录页，地址/用户名输入框必须为空（不再被回填）。
func TestUncheckingRememberStopsBackfill(t *testing.T) {
	tempSecretDir(t)
	cred := Credentials{
		Password: "pw", Server: "vpn.example.com", Username: "alice",
		RouteMode: "global", DNS: []string{"10.0.0.1"}, Remember: true,
	}
	if err := PersistRemembered(cred, true); err != nil {
		t.Fatal(err)
	}
	if err := PersistRemembered(cred, false); err != nil {
		t.Fatal(err)
	}

	// loadPrefs 不应再读回被记住的字段。
	prefs := loadPrefs()
	if prefs.Server != "" || prefs.Username != "" || prefs.RouteMode != "" || len(prefs.DNS) != 0 {
		t.Errorf("取消勾选后 loadPrefs 仍读回字段: %+v", prefs)
	}
	if prefs.Remember {
		t.Error("取消勾选后 loadPrefs.Remember 应为 false")
	}

	// 渲染出的地址/用户名输入框 value 必须为空。
	htmlText := renderDialogHTMLWithWindow(prefs, "main")
	serverTag := findInputTagByID(t, htmlText, "server")
	userTag := findInputTagByID(t, htmlText, "username")
	if got := parseInputAttrs(serverTag)["value"]; got != "" {
		t.Errorf("取消勾选后地址输入框仍被回填: %q", got)
	}
	if got := parseInputAttrs(userTag)["value"]; got != "" {
		t.Errorf("取消勾选后用户名输入框仍被回填: %q", got)
	}
}

// TestRememberedFieldsClearWriteSymmetry 守护共用键清单的对称性：
// 写入后每个键都存在、清除后每个键都消失，防止写入与删效率表漂移。
func TestRememberedFieldsClearWriteSymmetry(t *testing.T) {
	dir := tempSecretDir(t)
	path := filepath.Join(dir, "prefs.json")
	cred := Credentials{
		Password: "pw", Server: "vpn.example.com", Username: "alice",
		RouteMode: "global", Auth: "userpass", Fingerprint: "chrome",
		UserAgent: "ua", CertFile: "c", KeyFile: "k", CAFile: "ca",
		MTU: 1400, DNS: []string{"10.0.0.1"}, Insecure: true, DTLS: true, NoAutoReconnect: true,
		ReconnectInitialBackoff: 2, ReconnectMaxBackoff: 16, ReconnectMaxAttempts: 5,
		// WS 高级字段一并纳入「记住凭据」的写入/清除对称断言。
		WebSocket: true, WSPath: "/chat/", WSQuery: "q=1",
		WSSubprotocol: "chat.v2", WSPingInterval: 12, WSNoFallback: true,
		ALPNMode: "http1", Remember: true,
	}
	if err := PersistRemembered(cred, true); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var written map[string]json.RawMessage
	if err := json.Unmarshal(data, &written); err != nil {
		t.Fatal(err)
	}
	for key := range rememberedFields {
		if _, ok := written[key]; !ok {
			t.Errorf("勾选后 %q 未写入", key)
		}
	}
	// WS 字段持久化断言：值必须与本次提交一致，反向字段 ws_no_fallback 保留勾选态。
	for key, want := range map[string]string{
		"websocket":        "true",
		"ws_path":          `"/chat/"`,
		"ws_query":         `"q=1"`,
		"ws_subprotocol":   `"chat.v2"`,
		"ws_ping_interval": "12",
		"ws_no_fallback":   "true",
	} {
		if got := string(written[key]); got != want {
			t.Errorf("WS 偏好 %s = %s, 期望 %s", key, got, want)
		}
	}
	if err := PersistRemembered(cred, false); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(path)
	var cleared map[string]json.RawMessage
	if err := json.Unmarshal(data, &cleared); err != nil {
		t.Fatal(err)
	}
	for key := range rememberedFields {
		if _, ok := cleared[key]; ok {
			t.Errorf("取消勾选后 %q 未清除", key)
		}
	}
}

func TestRenderDialogBackfillsRememberedPassword(t *testing.T) {
	tempSecretDir(t)
	const password = `p"&<script>alert(1)</script>`
	if err := SaveSecret(password); err != nil {
		t.Fatal(err)
	}

	htmlText := renderDialogHTMLWithWindow(localPrefs{Remember: true, Server: "vpn.example.com"}, "dialog")
	passwordTag := findInputTagByID(t, htmlText, "password")
	attrs := parseInputAttrs(passwordTag)
	// 属性值写入前经过 html.EscapeString，需反转义还原后与原文比较。
	if got := htmlpkg.UnescapeString(attrs["value"]); got != password {
		t.Errorf("密码回填反转义后 = %q，期望 %q", got, password)
	}
	// HTML 转义正确：原始尖括号脚本标签不得出现在渲染结果中。
	if strings.Contains(htmlText, "<script>alert(1)</script>") {
		t.Error("回填密码未经过 HTML 转义")
	}
	// 勾选框初始应为选中状态（checkedAttr 生成无值属性）。
	if !strings.Contains(htmlText, `id="remember" type="checkbox" checked`) {
		t.Error("prefs.Remember=true 时记住勾选框未选中")
	}
	// 副标题应反映本地加密保存的新行为。
	if !strings.Contains(htmlText, "凭据加密保存在本机") {
		t.Error("副标题未反映加密保存行为")
	}
	if strings.Contains(htmlText, "密码仅保存在本次会话内存中") {
		t.Error("副标题仍保留旧的不准确描述")
	}
	// 勾选框文案需准确披露密码也被存储（安全边界提示）。
	if !strings.Contains(htmlText, "记住凭据（地址、用户名与密码）") {
		t.Error("勾选框文案未准确说明密码会被记住")
	}
	if strings.Contains(htmlText, "<span>记住地址与用户名</span>") {
		t.Error("勾选框仍使用旧文案，未披露密码存储")
	}
}

func TestRenderDialogLeavesPasswordEmptyWhenSecretMissing(t *testing.T) {
	tempSecretDir(t) // 无凭据文件，LoadSecret 必失败
	htmlText := renderDialogHTMLWithWindow(localPrefs{Remember: true}, "dialog")
	passwordTag := findInputTagByID(t, htmlText, "password")
	if got := parseInputAttrs(passwordTag)["value"]; got != "" {
		t.Errorf("LoadSecret 失败时密码框应留空，实际 value=%q", got)
	}
}

func TestRenderDialogNoBackfillWhenNotRemembered(t *testing.T) {
	tempSecretDir(t)
	if err := SaveSecret("should-not-be-filled"); err != nil {
		t.Fatal(err)
	}
	htmlText := renderDialogHTMLWithWindow(localPrefs{Remember: false}, "dialog")
	passwordTag := findInputTagByID(t, htmlText, "password")
	if got := parseInputAttrs(passwordTag)["value"]; got != "" {
		t.Errorf("未勾选记住时不应回填密码，实际 value=%q", got)
	}
	if strings.Contains(htmlText, `id="remember" type="checkbox" checked`) {
		t.Error("prefs.Remember=false 时记住勾选框不应选中")
	}
}
