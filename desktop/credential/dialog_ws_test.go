package credential

import (
	"encoding/json"
	"html"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
)

// TestBuildConnectBodyWSDisabledOmitsAllWSKeys 守护零回归铁律：
// WebSocket 未勾选时，即使结构体里残留 WS 值，REST body 也不得出现任何 ws_* 键。
func TestBuildConnectBodyWSDisabledOmitsAllWSKeys(t *testing.T) {
	credentials := Credentials{
		Server:         "vpn.example.com",
		WebSocket:      false,
		WSPath:         "/custom/",
		WSQuery:        "custom=1",
		WSSubprotocol:  "custom.v1",
		WSPingInterval: 7,
		WSNoFallback:   true,
	}
	prefs := localPrefs{
		WSPath: "/prefs/", WSQuery: "prefs=1", WSSubprotocol: "prefs.v1",
		WSPingInterval: 30, WSNoFallback: true,
	}
	body := buildConnectBody(credentials, prefs)
	if body.WebSocket || body.WSPingInterval != nil || body.WSFallback != nil {
		t.Fatalf("WS 关闭时 body 的 WS 字段必须为零值/nil: %+v", body)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("序列化 body 失败: %v", err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("解析 body 失败: %v", err)
	}
	for key := range decoded {
		if key == "websocket" || strings.HasPrefix(key, "ws_") {
			t.Errorf("WS 关闭时 body 不应出现键 %q: %s", key, raw)
		}
	}
	if got := string(decoded["server"]); got != `"vpn.example.com"` {
		t.Errorf("非 WS 字段被意外改动: server=%s", got)
	}
	if _, ok := decoded["password"]; ok {
		t.Errorf("REST body 不得包含 password: %s", raw)
	}
}

// TestBuildConnectBodyWSEnabledMatrix 覆盖 WS 启用时的表单优先、偏好回退、
// 显式 0 心跳与 ws_no_fallback → ws_fallback 的取反转换。
func TestBuildConnectBodyWSEnabledMatrix(t *testing.T) {
	cases := []struct {
		name         string
		credentials  Credentials
		prefs        localPrefs
		fillFromPref bool
		wantPath     string
		wantQuery    string
		wantSub      string
		wantPing     int
		wantFallback bool
	}{
		{
			name: "表单值优先且显式禁用降级",
			credentials: Credentials{
				WebSocket: true, WSPath: "/chat/", WSQuery: "EIO=4",
				WSSubprotocol: "chat.v2", WSPingInterval: 10, WSNoFallback: true,
			},
			prefs: localPrefs{
				WSPath: "/prefs/", WSQuery: "prefs=1", WSSubprotocol: "prefs.v1", WSPingInterval: 30,
			},
			wantPath: "/chat/", wantQuery: "EIO=4", wantSub: "chat.v2",
			wantPing: 10, wantFallback: false,
		},
		{
			name:        "偏好回退且默认允许降级",
			credentials: Credentials{WebSocket: true},
			prefs: localPrefs{
				WSPath: "/prefs/", WSQuery: "prefs=1", WSSubprotocol: "prefs.v1", WSPingInterval: 30,
			},
			wantPath: "/prefs/", wantQuery: "prefs=1", wantSub: "prefs.v1",
			wantPing: 30, wantFallback: true,
		},
		{
			name:        "显式零心跳",
			credentials: Credentials{WebSocket: true},
			prefs:       localPrefs{},
			wantPath:    "", wantQuery: "", wantSub: "",
			wantPing: 0, wantFallback: true,
		},
		{
			name:         "偏好里的禁用降级经 fillFromPrefs 生效",
			credentials:  Credentials{WebSocket: true},
			prefs:        localPrefs{WSNoFallback: true},
			fillFromPref: true,
			wantPath:     "", wantQuery: "", wantSub: "",
			wantPing: 0, wantFallback: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			credentials := tc.credentials
			if tc.fillFromPref {
				fillFromPrefs(&credentials, tc.prefs)
			}
			body := buildConnectBody(credentials, tc.prefs)
			if !body.WebSocket {
				t.Error("WS 启用时 body.websocket 应为 true")
			}
			if body.WSPath != tc.wantPath || body.WSQuery != tc.wantQuery || body.WSSubprotocol != tc.wantSub {
				t.Errorf("WS 字符串参数 = (%q,%q,%q), 期望 (%q,%q,%q)",
					body.WSPath, body.WSQuery, body.WSSubprotocol, tc.wantPath, tc.wantQuery, tc.wantSub)
			}
			if body.WSPingInterval == nil || *body.WSPingInterval != tc.wantPing {
				t.Errorf("WSPingInterval = %v, 期望 &%d", body.WSPingInterval, tc.wantPing)
			}
			if body.WSFallback == nil || *body.WSFallback != tc.wantFallback {
				t.Errorf("WSFallback = %v, 期望 &%v", body.WSFallback, tc.wantFallback)
			}
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("序列化 body 失败: %v", err)
			}
			var decoded map[string]json.RawMessage
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("解析 body 失败: %v", err)
			}
			if string(decoded["websocket"]) != "true" {
				t.Errorf("body.websocket = %s, 期望 true", decoded["websocket"])
			}
			wantFallback := "true"
			if !tc.wantFallback {
				wantFallback = "false"
			}
			if string(decoded["ws_fallback"]) != wantFallback {
				t.Errorf("body.ws_fallback = %s, 期望 %s（omitempty 对 &false 不应省略）",
					decoded["ws_fallback"], wantFallback)
			}
			wantPing := strconv.Itoa(tc.wantPing)
			if string(decoded["ws_ping_interval"]) != wantPing {
				t.Errorf("body.ws_ping_interval = %s, 期望 %s（&0 不应被省略）",
					decoded["ws_ping_interval"], wantPing)
			}
		})
	}
}

// TestFillFromPrefsWSFallback 验证 WS 六个字段的偏好回退与现有高级参数同构。
func TestFillFromPrefsWSFallback(t *testing.T) {
	credentials := Credentials{
		WSPath: "/form/", WSPingInterval: 12,
	}
	prefs := localPrefs{
		WebSocket: true, WSPath: "/prefs/", WSQuery: "prefs=1",
		WSSubprotocol: "prefs.v1", WSPingInterval: 30, WSNoFallback: true,
	}
	fillFromPrefs(&credentials, prefs)
	if !credentials.WebSocket || !credentials.WSNoFallback {
		t.Errorf("WS 布尔偏好未回填: %+v", credentials)
	}
	if credentials.WSPath != "/form/" {
		t.Errorf("表单 WSPath 应优先: %q", credentials.WSPath)
	}
	if credentials.WSQuery != "prefs=1" || credentials.WSSubprotocol != "prefs.v1" {
		t.Errorf("WS 字符串偏好未回填: %+v", credentials)
	}
	if credentials.WSPingInterval != 12 {
		t.Errorf("表单 WSPingInterval 应优先: %d", credentials.WSPingInterval)
	}

	blank := Credentials{}
	fillFromPrefs(&blank, prefs)
	if blank.WSPath != "/prefs/" || blank.WSPingInterval != 30 || !blank.WebSocket {
		t.Errorf("全空表单应完全采用偏好: %+v", blank)
	}
}

// TestRenderedWSDefaultsComeFromConfig 验证 GUI 渲染默认值取自 config.Default*，
// 不存在第二套硬编码默认值；未勾选时两个 checkbox 均不带 checked。
func TestRenderedWSDefaultsComeFromConfig(t *testing.T) {
	rendered := renderDialogHTMLWithWindow(localPrefs{}, "dialog")
	wantValues := map[string]string{
		"wsPath":         config.DefaultWSPath,
		"wsQuery":        html.EscapeString(config.DefaultWSQuery),
		"wsSubprotocol":  config.DefaultWSSubprotocol,
		"wsPingInterval": strconv.Itoa(config.DefaultWSPingInterval),
	}
	for id, want := range wantValues {
		attrs := parseInputAttrs(findInputTagByID(t, rendered, id))
		if got := attrs["value"]; got != want {
			t.Errorf("input#%s value = %q, 期望 config 默认值 %q", id, got, want)
		}
	}
	for _, id := range []string{"webSocket", "wsNoFallback"} {
		tag := findInputTagByID(t, rendered, id)
		attrs := parseInputAttrs(tag)
		if attrs["type"] != "checkbox" {
			t.Errorf("input#%s type = %q, 期望 checkbox", id, attrs["type"])
		}
		// checked 是无值布尔属性，namedAttrRE 不会捕获，直接看标签文本。
		if strings.Contains(tag, " checked") {
			t.Errorf("WS 默认关闭时 input#%s 不应勾选", id)
		}
	}

	prefs := localPrefs{
		WebSocket: true, WSPath: "/saved/", WSQuery: "saved=1",
		WSSubprotocol: "saved.v1", WSPingInterval: 40, WSNoFallback: true,
	}
	withPrefs := renderDialogHTMLWithWindow(prefs, "dialog")
	for _, id := range []string{"webSocket", "wsNoFallback"} {
		tag := findInputTagByID(t, withPrefs, id)
		if !strings.Contains(tag, " checked") {
			t.Errorf("偏好勾选时 input#%s 应带 checked: %s", id, tag)
		}
	}
	if attrs := parseInputAttrs(findInputTagByID(t, withPrefs, "wsPath")); attrs["value"] != "/saved/" {
		t.Errorf("偏好 WSPath 未回填: %q", attrs["value"])
	}
}

// TestRenderedWSPayloadKeys 守护 JS payload() 把六个 WS 键回传给壳侧。
func TestRenderedWSPayloadKeys(t *testing.T) {
	rendered := renderDialogHTMLWithWindow(localPrefs{}, "dialog")
	for _, want := range []string{
		`websocket: checked("webSocket")`,
		`ws_path: val("wsPath")`,
		`ws_query: val("wsQuery")`,
		`ws_subprotocol: val("wsSubprotocol")`,
		`ws_ping_interval: num("wsPingInterval")`,
		`ws_no_fallback: checked("wsNoFallback")`,
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("登录页 JS payload() 缺少 %q", want)
		}
	}
}

// TestRememberedFieldsWSKeys 验证「记住凭据」清单覆盖六个 WS 键且提取函数指向正确字段。
func TestRememberedFieldsWSKeys(t *testing.T) {
	credentials := Credentials{
		WebSocket: true, WSPath: "/saved/", WSQuery: "saved=1",
		WSSubprotocol: "saved.v1", WSPingInterval: 33, WSNoFallback: true,
	}
	want := map[string]any{
		"websocket":        true,
		"ws_path":          "/saved/",
		"ws_query":         "saved=1",
		"ws_subprotocol":   "saved.v1",
		"ws_ping_interval": 33,
		"ws_no_fallback":   true,
	}
	for key, expected := range want {
		extract, ok := rememberedFields[key]
		if !ok {
			t.Errorf("rememberedFields 缺少键 %q", key)
			continue
		}
		if got := extract(credentials); got != expected {
			t.Errorf("rememberedFields[%q] = %v, 期望 %v", key, got, expected)
		}
	}
}

// TestWSRememberedFieldPersistence 验证 WS 偏好写入与零值删除共用同一清单：
// 勾选「禁用降级」持久化 true，取消勾选后该键被删除（下次默认允许降级）。
func TestWSRememberedFieldPersistence(t *testing.T) {
	stored := make(map[string]json.RawMessage)
	credentials := Credentials{
		WebSocket: true, WSPath: "/saved/", WSQuery: "saved=1",
		WSSubprotocol: "saved.v1", WSPingInterval: 33, WSNoFallback: true,
	}
	if err := applyRememberFields(stored, credentials); err != nil {
		t.Fatalf("写入 WS 偏好失败: %v", err)
	}
	for key, expected := range map[string]string{
		"websocket":        "true",
		"ws_path":          `"/saved/"`,
		"ws_query":         `"saved=1"`,
		"ws_subprotocol":   `"saved.v1"`,
		"ws_ping_interval": "33",
		"ws_no_fallback":   "true",
	} {
		if got := string(stored[key]); got != expected {
			t.Errorf("prefs[%q] = %s, 期望 %s", key, got, expected)
		}
	}

	if err := applyRememberFields(stored, Credentials{}); err != nil {
		t.Fatalf("重写 WS 偏好失败: %v", err)
	}
	for key := range map[string]bool{
		"websocket": true, "ws_path": true, "ws_query": true,
		"ws_subprotocol": true, "ws_ping_interval": true, "ws_no_fallback": true,
	} {
		if _, ok := stored[key]; ok {
			t.Errorf("零值 WS 字段不应留在偏好里: %q", key)
		}
	}

	stored["ws_no_fallback"] = json.RawMessage("true")
	clearRememberedFields(stored)
	if _, ok := stored["ws_no_fallback"]; ok {
		t.Error("取消记住凭据时应删除 ws_no_fallback")
	}
}

// TestLoadPrefsTrimsWSStringFields 验证 WS 字符串偏好与 certFile 等一样被 TrimSpace 清洗。
func TestLoadPrefsTrimsWSStringFields(t *testing.T) {
	oldPathFn := prefsPathFn
	dir := t.TempDir()
	prefsPathFn = func() string { return filepath.Join(dir, "prefs.json") }
	defer func() { prefsPathFn = oldPathFn }()

	data := `{"ws_path":"  /saved/  ","ws_query":"  q=1  ","ws_subprotocol":"  saved.v1  "}`
	if err := os.WriteFile(prefsPathFn(), []byte(data), 0o600); err != nil {
		t.Fatalf("写入偏好文件失败: %v", err)
	}
	prefs := loadPrefs()
	if prefs.WSPath != "/saved/" || prefs.WSQuery != "q=1" || prefs.WSSubprotocol != "saved.v1" {
		t.Errorf("WS 字符串偏好未清洗: %+v", prefs)
	}
}
