package credential

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestEncodeCredentialFrameRoundTrip(t *testing.T) {
	in := Credentials{
		Password:    "p@ss 中文",
		Server:      "vpn.example.com:443",
		Username:    "alice",
		Auth:        "cert",
		Fingerprint: "firefox", RouteMode: "global_exclude_lan",
		UserAgent: "govpn/1.9", CertFile: "/tmp/client.crt", KeyFile: "/tmp/client.key",
		CAFile: "/tmp/ca.crt", Insecure: true, MTU: 1400, DTLS: true,
		DNS:             []string{"10.0.0.1", "10.0.0.2"},
		NoAutoReconnect: true, ReconnectInitialBackoff: 2,
		ReconnectMaxBackoff: 16, ReconnectMaxAttempts: 5,
		Theme: "sage", Remember: true,
	}

	frame, err := encodeCredentialFrame(in)
	if err != nil {
		t.Fatalf("encodeCredentialFrame: %v", err)
	}
	if !bytes.HasPrefix(frame, []byte(credHeader)) {
		t.Fatalf("帧缺少版本头: %q", frame)
	}
	if !bytes.HasSuffix(frame, []byte("\n")) {
		t.Error("帧应以换行结束")
	}

	body := bytes.TrimSpace(frame[len(credHeader):])
	var decoded Credentials
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("JSON 非法: %v", err)
	}
	if !reflect.DeepEqual(decoded, in) {
		t.Fatalf("往返结果 = %+v，期望 %+v", decoded, in)
	}
}

func TestEncodeCredentialFrameRejectsInvalid(t *testing.T) {
	cases := map[string]Credentials{
		"empty":          {},
		"blank password": {Password: "   "},
		"nul password":   {Password: "abc\x00def"},
		"long password":  {Password: strings.Repeat("x", maxPasswordRunes+1)},
		"nul user agent": {Password: "pw", UserAgent: "bad\x00agent"},
		"nul dns entry":  {Password: "pw", DNS: []string{"10.0.0.1", "bad\x00dns"}},
		"long cert path": {Password: "pw", CertFile: strings.Repeat("x", maxFieldRunes+1)},
	}
	for name, credentials := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := encodeCredentialFrame(credentials); err == nil {
				t.Error("期望编码失败，实际成功")
			}
		})
	}
}

func TestConnectBodyHasNoPasswordField(t *testing.T) {
	typ := reflect.TypeOf(connectBody{})
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		if strings.Contains(strings.ToLower(field.Name), "password") {
			t.Errorf("连接请求体含 password 字段: %s", field.Name)
		}
		tag := strings.ToLower(field.Tag.Get("json"))
		if strings.Contains(tag, "password") {
			t.Errorf("连接请求体含 password json 标签: %s", tag)
		}
	}

	data, err := json.Marshal(connectBody{
		Server: "vpn.example.com", Username: "alice",
		CertFile: ptrOf("/tmp/c.crt"), KeyFile: ptrOf("/tmp/c.key"), UserAgent: ptrOf("govpn/1.9"),
		CAFile: ptrOf("/tmp/ca.crt"), Insecure: ptrOf(true), MTU: ptrOf(1400), DTLS: ptrOf(true),
		DNS: ptrOf([]string{"10.0.0.1"}), NoAutoReconnect: ptrOf(true),
		ReconnectInitialBackoff: ptrOf(2), ReconnectMaxBackoff: ptrOf(16), ReconnectMaxAttempts: ptrOf(5),
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(data)), "password") {
		t.Errorf("连接请求体序列化后含密码字段: %s", data)
	}
}

func TestConnectBodyJSONTagsMatchContract(t *testing.T) {
	want := []string{
		"route_mode", "server", "username", "auth", "fingerprint",
		"cert_file", "key_file", "user_agent", "ca_file", "insecure", "mtu",
		"dtls", "dns", "no_auto_reconnect",
		"reconnect_initial_backoff", "reconnect_max_backoff", "reconnect_max_attempts",
		"websocket", "ws_path", "ws_query", "ws_subprotocol",
		"ws_ping_interval", "ws_fallback", "alpn_mode",
	}
	got := make(map[string]bool)
	typ := reflect.TypeOf(connectBody{})
	for i := 0; i < typ.NumField(); i++ {
		tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		got[tag] = true
	}
	for _, tag := range want {
		if !got[tag] {
			t.Errorf("connectBody 缺少契约字段 %q", tag)
		}
	}
	if len(got) != len(want) {
		t.Errorf("connectBody 字段数 = %d，期望 %d（%v）", len(got), len(want), got)
	}
}

// ptrOf 返回任意值的指针，方便单测构造三态指针 body。
func ptrOf[T any](v T) *T { return &v }

// TestFillFromPrefs 守护 fillFromPrefs 只做规范化，不再用偏好回填表单字段：
// 登录页已用 prefs 渲染初值，用户清空后的提交必须原样进入 REST body。
func TestFillFromPrefs(t *testing.T) {
	prefs := localPrefs{
		Server: "saved.example.com", Username: "saved", RouteMode: "tunnel_only",
		Auth: "userpass", Fingerprint: "chrome", UserAgent: "saved-agent",
		MTU: 1400, DNS: []string{"10.0.0.1"}, Theme: "terracotta",
	}
	got := Credentials{Password: "pw", Theme: "sage"}
	fillFromPrefs(&got, prefs)

	if got.Server != "" || got.Username != "" || got.UserAgent != "" || got.Auth != "" {
		t.Errorf("空表单字段不应被偏好回填: %+v", got)
	}
	if got.MTU != 0 || len(got.DNS) != 0 {
		t.Errorf("MTU/DNS 不应被偏好回填: %+v", got)
	}
	if got.Theme != "sage" {
		t.Errorf("表单主题应优先于偏好，实际 = %q", got.Theme)
	}
	if got.Password != "pw" {
		t.Error("fillFromPrefs 不应修改密码")
	}

	// 规范化守护：有值的字段照常 trim，DNS 每项 trim，主题归一化。
	trimmed := Credentials{
		Server: "  vpn.example.com  ", UserAgent: "  ua  ",
		DNS: []string{" 8.8.8.8 ", " 1.1.1.1 "}, Theme: " SAGE ",
	}
	fillFromPrefs(&trimmed, prefs)
	if trimmed.Server != "vpn.example.com" || trimmed.UserAgent != "ua" ||
		!reflect.DeepEqual(trimmed.DNS, []string{"8.8.8.8", "1.1.1.1"}) || trimmed.Theme != "sage" {
		t.Errorf("规范化失败: %+v", trimmed)
	}
}

func TestNormalizeTheme(t *testing.T) {
	cases := map[string]string{
		"": themeInkBlue, "unknown": themeInkBlue,
		"TERRACOTTA": themeTerracotta, "sage": themeSage, " charcoal ": themeCharcoal,
	}
	for in, want := range cases {
		if got := normalizeTheme(in); got != want {
			t.Errorf("normalizeTheme(%q) = %q，期望 %q", in, got, want)
		}
	}
}

func TestParseThemeMessage(t *testing.T) {
	for name := range map[string]bool{themeInkBlue: true, themeTerracotta: true, themeSage: true, themeCharcoal: true} {
		got, ok := ParseThemeMessage("govpn:theme:" + name)
		if !ok || got != name {
			t.Errorf("ParseThemeMessage(%q) = (%q,%v)", name, got, ok)
		}
	}
	if _, ok := ParseThemeMessage("govpn:theme:unknown"); ok {
		t.Error("未知主题应被拒绝")
	}
	if _, ok := ParseThemeMessage("govpn:cred:{}"); ok {
		t.Error("凭据消息不应被当作主题消息")
	}
}

func TestRenderDialogHTMLRedesign(t *testing.T) {
	htmlText := renderDialogHTML(localPrefs{Theme: "sage", Server: "vpn.example.com", Username: "alice"})

	if !strings.Contains(htmlText, `"govpn:theme:" + name`) {
		t.Error("渲染 HTML 缺少主题通知协议 govpn:theme:<name>")
	}
	for _, theme := range []string{themeInkBlue, themeTerracotta, themeSage, themeCharcoal} {
		if !strings.Contains(htmlText, `data-theme="`+theme+`"`) {
			t.Errorf("渲染 HTML 缺少主题色点 %q", theme)
		}
		if !strings.Contains(htmlText, `"`+theme+`":`) {
			t.Errorf("渲染 HTML 的 JS 色表缺少主题 %q", theme)
		}
	}
	for _, id := range []string{
		"server", "username", "password", "remember", "auth", "fingerprint",
		"userAgent", "routeMode", "mtu", "dtls", "certFile", "keyFile", "caFile",
		"insecure", "noAutoReconnect", "reconnectInitialBackoff", "reconnectMaxBackoff",
		"reconnectMaxAttempts", "dns",
	} {
		if !strings.Contains(htmlText, `id="`+id+`"`) {
			t.Errorf("渲染 HTML 缺少控件 id %q", id)
		}
	}
	for _, token := range []string{"#F5F1E9", "#FDFBF6", "#F0EADF", "#E4DCCD", "#292524", "#57534E", "#8A8172"} {
		if !strings.Contains(htmlText, token) {
			t.Errorf("渲染 HTML 缺少设计令牌 %q", token)
		}
	}
	if !strings.Contains(htmlText, `type="password"`) {
		t.Error("弹窗缺少密码输入框")
	}
	if !strings.Contains(htmlText, "govpn:cred:") || !strings.Contains(htmlText, "govpn:cred:cancel") {
		t.Error("弹窗缺少提交/取消桥接消息")
	}
	if strings.Contains(htmlText, "<script src=") || strings.Contains(htmlText, "<link ") {
		t.Error("弹窗不应引用外部资源")
	}
	if !strings.Contains(htmlText, "#6E7A55") {
		t.Error("sage 主题初始强调色未生效")
	}
}

func TestRenderLoginHTML(t *testing.T) {
	htmlText := RenderLoginHTML()
	if strings.TrimSpace(htmlText) == "" {
		t.Fatal("RenderLoginHTML 返回空内容")
	}
	if !strings.Contains(htmlText, "连接 VPN") || !strings.Contains(htmlText, `id="password"`) {
		t.Error("登录首屏缺少标题或密码输入")
	}
}

// cssRule 返回 HTML 中首个以 selector+"{" 起始的 CSS 规则块（含花括号）。
// 用于精确断言某条规则的布局属性，避免被其它规则的同名属性干扰。
func cssRule(htmlText, selector string) string {
	start := strings.Index(htmlText, selector+"{")
	if start < 0 {
		return ""
	}
	end := strings.Index(htmlText[start:], "}")
	if end < 0 {
		return ""
	}
	return htmlText[start : start+end+1]
}

// TestRenderLoginHTMLCardLayout 守护"窗口本身就是登录小框"的样式契约：
// 主窗口已是 440x540 小窗，.wrap 必须是紧凑容器而非全屏背景，.card 必须贴合窗宽；
// 任何回退到 min-height:100vh + max-width:480px 的改动都会被本测试抓住。
func TestRenderLoginHTMLCardLayout(t *testing.T) {
	htmlText := RenderLoginHTML()

	wrap := cssRule(htmlText, ".wrap")
	for _, token := range []string{"display:block", "padding:14px 16px"} {
		if !strings.Contains(wrap, token) {
			t.Errorf(".wrap 缺少紧凑容器布局 %q，登录页会退回全屏大框: %s", token, wrap)
		}
	}
	for _, forbidden := range []string{"min-height:100vh", "max-height:100vh", "padding:40px 24px", "justify-content:center", "align-items:flex-start"} {
		if strings.Contains(wrap, forbidden) {
			t.Errorf(".wrap 含全屏大框残留 %q: %s", forbidden, wrap)
		}
	}

	card := cssRule(htmlText, ".card")
	for _, token := range []string{"width:100%", "max-width:none", "box-sizing:border-box"} {
		if !strings.Contains(card, token) {
			t.Errorf(".card 缺少贴合小窗的布局 %q: %s", token, card)
		}
	}
	if strings.Contains(card, "max-width:480px") {
		t.Errorf(".card 仍按大窗卡片限宽 480px: %s", card)
	}
}

// TestRenderLoginHTMLAdvancedResize 守护高级参数展开/折叠的窗口高度桥接：
// 仅主窗口登录页发 govpn:size:440:<h>；凭据弹窗共用 HTML 但不得改变主窗口。
func TestRenderLoginHTMLAdvancedResize(t *testing.T) {
	mainHTML := RenderLoginHTML()
	for _, token := range []string{
		`data-window="main"`,
		`"govpn:size:" + w + ":" + h`,
		`var w = 440;`,
		`addEventListener("toggle"`,
		`advanced.open ? 640 : 540`,
		"window._wails && typeof window._wails.invoke === \"function\"",
	} {
		if !strings.Contains(mainHTML, token) {
			t.Errorf("登录首屏缺少高级参数尺寸桥接 %q", token)
		}
	}

	dialogHTML := renderDialogHTML(localPrefs{})
	if !strings.Contains(dialogHTML, `data-window="dialog"`) {
		t.Error("凭据弹窗应标记为 dialog，避免折叠参数时误改主窗口尺寸")
	}
}

// TestRenderLoginHTMLHeadLayout 守护登录卡片头部布局，防止回归真机上的挤压 bug：
// 全局 button{min-width:82px} 会把主题色点拉成椭圆，色点各自占位又会挤压标题容器导致中文竖排。
// .dot 必须覆盖 min-width/min-height 并保持 flex:none 与正圆比例；
// 标题容器必须带 class="title" 且规则含 flex:1;min-width:0；色点容器必须 flex:none。
func TestRenderLoginHTMLHeadLayout(t *testing.T) {
	htmlText := RenderLoginHTML()

	dot := cssRule(htmlText, ".dot")
	for _, token := range []string{"min-width:0", "min-height:0", "flex:none", "aspect-ratio:1", "border-radius:50%"} {
		if !strings.Contains(dot, token) {
			t.Errorf(".dot 缺少 %q，主题色点会被全局 button 规则拉成椭圆: %s", token, dot)
		}
	}

	titleRule := cssRule(htmlText, ".head .title")
	for _, token := range []string{"flex:1", "min-width:0"} {
		if !strings.Contains(titleRule, token) {
			t.Errorf(".head .title 缺少 %q，标题会被色点挤压成竖排: %s", token, titleRule)
		}
	}

	themes := cssRule(htmlText, ".themes")
	if !strings.Contains(themes, "flex:none") {
		t.Errorf(".themes 缺少 flex:none，色点容器可能被压缩变形: %s", themes)
	}

	if !strings.Contains(htmlText, `<div class="title"><h1>连接 VPN</h1>`) {
		t.Error("标题容器缺少 class=\"title\"，头部布局规则无法生效，标题会被挤压竖排")
	}
}

func TestPersistThemePreservesOtherFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "govpn", "prefs.json")
	original := prefsPathFn
	prefsPathFn = func() string { return path }
	defer func() { prefsPathFn = original }()

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	initial := []byte(`{"server":"vpn.example.com","port":8300,"listen":"127.0.0.1","route_mode":"tunnel_only"}`)
	if err := os.WriteFile(path, initial, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := PersistTheme("sage"); err != nil {
		t.Fatalf("PersistTheme: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]json.RawMessage
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	if got := string(stored["theme"]); got != `"sage"` {
		t.Errorf("theme = %s，期望 \"sage\"", got)
	}
	if got := string(stored["port"]); got != "8300" {
		t.Errorf("port 被覆盖: %s", got)
	}
	if _, ok := stored["password"]; ok {
		t.Error("偏好文件不应出现 password 字段")
	}
	if err := PersistTheme("bogus"); err == nil {
		t.Error("未知主题应返回错误")
	}
}

func TestRenderDialogHTMLEscapesPrefs(t *testing.T) {
	htmlText := renderDialogHTML(localPrefs{Server: `"><script>alert(1)</script>`, Username: `a"b`})
	if strings.Contains(htmlText, "<script>alert(1)</script>") {
		t.Error("偏好值未经过 HTML 转义")
	}
	if !strings.Contains(htmlText, `type="password"`) {
		t.Error("弹窗缺少密码输入框")
	}
}

// TestLoginErrorStripContract 守护登录卡片内嵌错误条的完整契约：样式、元素与
// 提交前清除逻辑，且在两种 windowKind（主窗口登录首屏 / 凭据弹窗）都必须存在。
// Go 侧双通道写入：ExecJS 直写 DOM（见 TestLoginErrorJS）+ EmitEvent 交给 Wails
// 官方 inline event shim 的 window.wails.Events.On 兜底，另有主动 runtime:ready
// 握手保证 ExecJS 队列 flush；因此这里断言 shim 监听与握手都必须存在，同时禁止
// 内嵌页 import /wails/runtime.js（origin=null 用不了）。
func TestLoginErrorStripContract(t *testing.T) {
	for name, htmlText := range map[string]string{
		"主窗口":  RenderLoginHTML(),
		"凭据弹窗": renderDialogHTML(localPrefs{}),
	} {
		t.Run(name, func(t *testing.T) {
			for _, token := range []string{
				`.login-error`,               // 样式类
				`id="loginError"`,            // 提示条元素
				`class="login-error"`,        // 元素引用样式
				`hidden`,                     // 默认隐藏
				`white-space:pre-wrap`,       // 多行错误可换行
				`function clearLoginError()`, // 清除逻辑
				`clearLoginError();`,         // 提交前调用清除
				`window.wails.Events.On`,     // 官方 shim 事件监听（非 runtime.js import）
				`"govpn:login-error"`,        // 与 LoginErrorEvent / EmitEvent 对齐
				`ev.data`,                    // CustomEvent 的 json:"data" 字段
				`wails:runtime:ready`,        // 主动握手，兜底 flush ExecJS 队列
			} {
				if !strings.Contains(htmlText, token) {
					t.Errorf("登录 HTML 缺少 %q", token)
				}
			}
			// 内嵌页 origin=null，import('/wails/runtime.js') 必然失败，禁止死代码回归。
			if strings.Contains(htmlText, `/wails/runtime.js`) {
				t.Error("登录 HTML 不应引用内嵌页不可用的 /wails/runtime.js")
			}
			// CustomEvent 只有 data 字段，禁止再回退到不存在的 payload。
			if strings.Contains(htmlText, `ev.payload`) {
				t.Error("登录 HTML 不应使用 ev.payload（CustomEvent 字段名为 data）")
			}
			// 提交前清除必须在「连接」按钮与密码 Enter 两处都发生（定义处无分号，不计入）。
			if n := strings.Count(htmlText, `clearLoginError();`); n < 2 {
				t.Errorf("clearLoginError() 调用次数 = %d，期望 >=2（按钮/回车提交前清除）", n)
			}
		})
	}
}

// TestLoginErrorJS 守护 ExecJS 直写 DOM 的 JS：定位 #loginError、写 textContent、
// 置 hidden=false，且 strconv.Quote 正确转义引号/换行/反斜杠/中文，不产生 JS 注入。
func TestLoginErrorJS(t *testing.T) {
	msg := "tls: failed to verify certificate: x509: unknown authority\n\"quoted\" \\ path 中文"
	js := LoginErrorJS(msg)

	for _, token := range []string{
		`document.getElementById('loginError')`,
		`b.textContent=`,
		`b.hidden=false`,
		`(function(){`,
		`})()`,
	} {
		if !strings.Contains(js, token) {
			t.Errorf("LoginErrorJS 输出缺少 %q: %s", token, js)
		}
	}

	// strconv.Quote 产生的字面量必须是合法 JS 字符串：双引号/换行/反斜杠被转义，
	// 原文不被原样嵌入（否则会破坏 JS 语法或注入）。
	quoted := strconv.Quote(msg)
	if !strings.Contains(js, quoted) {
		t.Fatalf("LoginErrorJS 未使用 strconv.Quote 字面量: %s", js)
	}
	if strings.Contains(msg, "\n") && strings.Contains(js, "authority\n") {
		t.Error("换行未被转义，JS 字面量会被截断")
	}
	if !strings.Contains(quoted, `\"quoted\"`) {
		t.Error("引号转义失败")
	}
	if !strings.Contains(quoted, `\\ path`) {
		t.Error("反斜杠转义失败")
	}

	// 空文案也生成合法 JS（写空字符串），showLoginErrorOnWindow 自身会拦空文案。
	if empty := LoginErrorJS(""); !strings.Contains(empty, `b.textContent=""`) {
		t.Errorf("空文案应生成 b.textContent=\"\"，实际: %s", empty)
	}
}

// promptSource 读取 dialog.go 源码，供 Prompt 关窗时序契约守护。
func promptSource(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("无法定位测试文件")
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(file), "dialog.go"))
	if err != nil {
		t.Fatalf("读取 dialog.go 失败: %v", err)
	}
	return string(data)
}

// TestLoginErrorDwellBeforeDialogClose 守护凭据弹窗“emit→驻留→关窗”时序，
// 防止回归成 emit 后立即 Close 导致内嵌提示条来不及渲染。
// 用源码契约守护而非强造 IPC/HTTP 失败：确认两处失败分支里
// showLoginErrorOnWindow 之后、return 之前都调用了 loginErrorDwell()。
func TestLoginErrorDwellBeforeDialogClose(t *testing.T) {
	src := promptSource(t)

	// 注入变量必须存在且带 1500ms 默认驻留。
	if !strings.Contains(src, "var loginErrorDwell = func() { time.Sleep(1500 * time.Millisecond) }") {
		t.Error("缺少可注入的 loginErrorDwell（默认 1500ms 驻留）")
	}

	// 逐段检查两处失败分支：从 showLoginErrorOnWindow(dialog,...) 到紧随其后的 return，
	// 这段窗口内必须出现 loginErrorDwell()。
	const emit = "showLoginErrorOnWindow(dialog, err.Error())"
	rest := src
	branches := 0
	for {
		i := strings.Index(rest, emit)
		if i < 0 {
			break
		}
		branches++
		after := rest[i+len(emit):]
		dwell := strings.Index(after, "loginErrorDwell()")
		ret := strings.Index(after, "return Credentials{}, false")
		if dwell < 0 || ret < 0 || dwell > ret {
			t.Errorf("第 %d 处失败分支：emit 之后、return 之前未调用 loginErrorDwell()", branches)
		}
		rest = after
	}
	if branches != 2 {
		t.Fatalf("Prompt 失败分支 showLoginErrorOnWindow(dialog,..) 出现 %d 次，期望 2", branches)
	}
}

// TestLoginErrorDwellIsInjectable 守护 dwell 是可替换的函数变量（而非硬编码 Sleep 调用），
// 用桩验证其可被零等待替换并可断言调用次数。
func TestLoginErrorDwellIsInjectable(t *testing.T) {
	orig := loginErrorDwell
	defer func() { loginErrorDwell = orig }()

	calls := 0
	loginErrorDwell = func() { calls++ }
	loginErrorDwell()
	if calls != 1 {
		t.Fatalf("loginErrorDwell 桩调用次数 = %d，期望 1", calls)
	}
}

// TestCredentialLoginErrorChannelSource 守护凭据弹窗侧的事件通道契约：导出常量、
// showLoginErrorOnWindow 双通道写入，以及弹窗自身开启 AllowSimpleEventEmit。
func TestCredentialLoginErrorChannelSource(t *testing.T) {
	src := promptSource(t)

	if !strings.Contains(src, `LoginErrorEvent = "govpn:login-error"`) {
		t.Error("缺少导出的 LoginErrorEvent 常量")
	}
	start := strings.Index(src, "func showLoginErrorOnWindow(")
	if start < 0 {
		t.Fatal("dialog.go 未找到 showLoginErrorOnWindow 定义")
	}
	block := src[start:]
	if end := strings.Index(block, "\n}\n"); end >= 0 {
		block = block[:end]
	}
	for _, token := range []string{
		`win.ExecJS(LoginErrorJS(msg))`,
		`win.EmitEvent(LoginErrorEvent, msg)`,
	} {
		if !strings.Contains(block, token) {
			t.Errorf("showLoginErrorOnWindow 缺少 %q", token)
		}
	}

	start = strings.Index(src, "app.Window.NewWithOptions(")
	if start < 0 {
		t.Fatal("dialog.go 未找到凭据弹窗 NewWithOptions 调用")
	}
	block = src[start:]
	if end := strings.Index(block, "\n\t})"); end >= 0 {
		block = block[:end]
	}
	if !strings.Contains(block, `AllowSimpleEventEmit: true`) {
		t.Error("凭据弹窗 HTML 内嵌页未开启 AllowSimpleEventEmit")
	}
}
