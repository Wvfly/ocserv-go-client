package web

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/model"
)

// snakeCaseJSONTag 与既有前端契约守护同一约定：全小写段，单下划线分隔。
var snakeCaseJSONTag = regexp.MustCompile(`^[a-z0-9]+(?:_[a-z0-9]+)*$`)

// TestConnectRequestDTOAdvancedFieldContract 守护登录页 11 个高级参数字段：
// json tag 必须 snake_case 且带 omitempty，防止前端 PascalCase / camelCase 漂移。
func TestConnectRequestDTOAdvancedFieldContract(t *testing.T) {
	want := map[string]string{
		"CertFile":                "cert_file",
		"KeyFile":                 "key_file",
		"UserAgent":               "user_agent",
		"CAFile":                  "ca_file",
		"Insecure":                "insecure",
		"MTU":                     "mtu",
		"NoAutoReconnect":         "no_auto_reconnect",
		"ReconnectInitialBackoff": "reconnect_initial_backoff",
		"ReconnectMaxBackoff":     "reconnect_max_backoff",
		"ReconnectMaxAttempts":    "reconnect_max_attempts",
		"DNS":                     "dns",
		"WebSocket":               "websocket",
		"WSPath":                  "ws_path",
		"WSQuery":                 "ws_query",
		"WSSubprotocol":           "ws_subprotocol",
		"WSPingInterval":          "ws_ping_interval",
		"WSFallback":              "ws_fallback",
		"ALPNMode":                "alpn_mode",
	}
	typ := reflect.TypeOf(model.ConnectRequestDTO{})
	for field, tag := range want {
		f, ok := typ.FieldByName(field)
		if !ok {
			t.Errorf("ConnectRequestDTO 缺少字段 %q", field)
			continue
		}
		full := f.Tag.Get("json")
		name := strings.Split(full, ",")[0]
		if name != tag {
			t.Errorf("ConnectRequestDTO.%s json tag = %q, 期望 %q", field, name, tag)
		}
		if !snakeCaseJSONTag.MatchString(name) {
			t.Errorf("ConnectRequestDTO.%s json tag %q 不是 snake_case", field, name)
		}
		if !strings.Contains(full, "omitempty") {
			t.Errorf("ConnectRequestDTO.%s json tag %q 缺少 omitempty（空值会覆盖 daemon 配置）", field, full)
		}
	}
	if len(want) != 18 {
		t.Fatalf("守护字段数应为 18，实际 %d", len(want))
	}
	// 三态指针语义：nil=未指定；非 nil=用户明确值（含空串/空列表/0/false），
	// 必须能被 omitempty 正常下发，否则清空字段会被吞掉并粘住上一轮配置。
	for field, wantKind := range map[string]reflect.Kind{
		"DTLS":                    reflect.Pointer,
		"CertFile":                reflect.Pointer,
		"KeyFile":                 reflect.Pointer,
		"UserAgent":               reflect.Pointer,
		"CAFile":                  reflect.Pointer,
		"Insecure":                reflect.Pointer,
		"MTU":                     reflect.Pointer,
		"NoAutoReconnect":         reflect.Pointer,
		"ReconnectInitialBackoff": reflect.Pointer,
		"ReconnectMaxBackoff":     reflect.Pointer,
		"ReconnectMaxAttempts":    reflect.Pointer,
		"DNS":                     reflect.Pointer,
		"WebSocket":               reflect.Pointer,
		"WSPath":                  reflect.Pointer,
		"WSQuery":                 reflect.Pointer,
		"WSSubprotocol":           reflect.Pointer,
		"WSPingInterval":          reflect.Pointer,
		"WSFallback":              reflect.Pointer,
		"ALPNMode":                reflect.Pointer,
	} {
		f, ok := typ.FieldByName(field)
		if !ok {
			t.Errorf("ConnectRequestDTO 缺少字段 %q", field)
			continue
		}
		if f.Type.Kind() != wantKind {
			t.Errorf("ConnectRequestDTO.%s 类型 = %s, 期望指针类型", field, f.Type)
		}
	}
}

// TestConnectRequestDTONoCredentialFields 铁律：密码只走凭据 IPC，
// REST 请求体不得出现任何 password/token/secret 字段（含 json tag）。
func TestConnectRequestDTONoCredentialFields(t *testing.T) {
	typ := reflect.TypeOf(model.ConnectRequestDTO{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		haystack := strings.ToLower(f.Name + " " + f.Tag.Get("json"))
		for _, forbidden := range []string{"password", "token", "secret"} {
			if strings.Contains(haystack, forbidden) {
				t.Errorf("ConnectRequestDTO 不得包含凭据字段 %q（命中 %q）", f.Name, forbidden)
			}
		}
	}
}

// TestThemeDTOFieldContract 守护第 12 个新增字段：ThemeDTO.Theme 的 snake_case tag。
func TestThemeDTOFieldContract(t *testing.T) {
	typ := reflect.TypeOf(model.ThemeDTO{})
	f, ok := typ.FieldByName("Theme")
	if !ok {
		t.Fatal("ThemeDTO 缺少 Theme 字段")
	}
	if got := f.Tag.Get("json"); got != "theme" || !snakeCaseJSONTag.MatchString(got) {
		t.Errorf("ThemeDTO.Theme json tag = %q, 期望 %q", got, "theme")
	}
}

// TestThemeWhitelistStable 守护 web 本地四值白名单与默认值，
// 与 ui.DefaultTheme / ui.ValidTheme 必须一致（web 不 import ui 以避免依赖环）。
func TestThemeWhitelistStable(t *testing.T) {
	if webDefaultTheme != "ink_blue" {
		t.Errorf("默认主题 = %q, 期望 ink_blue", webDefaultTheme)
	}
	for _, theme := range []string{"ink_blue", "terracotta", "sage", "charcoal"} {
		if !validWebTheme(theme) {
			t.Errorf("合法主题 %q 被拒绝", theme)
		}
		if !validWebTheme(strings.ToUpper(theme)) || !validWebTheme("  "+theme+"  ") {
			t.Errorf("主题 %q 的大小写/空白归一化失败", theme)
		}
	}
	for _, bad := range []string{"", "bogus", "ink-blue", "navy"} {
		if validWebTheme(bad) {
			t.Errorf("非法主题 %q 被接受", bad)
		}
	}
}

// TestThemeFrontendContract 守护状态页（T2 实现）与主题 REST 契约的对接：
// 四色按钮、GET 读取、POST 写回缺一不可。页面文件不由本测试修改。
func TestThemeFrontendContract(t *testing.T) {
	data, err := os.ReadFile("app.html")
	if err != nil {
		t.Fatalf("读取 app.html 失败: %v", err)
	}
	html := string(data)
	for _, want := range []string{
		`api("/api/theme")`,
		`api("/api/theme", {method:"POST"`,
		`d.theme`,
		`data-theme="ink_blue"`,
		`data-theme="terracotta"`,
		`data-theme="sage"`,
		`data-theme="charcoal"`,
		`id="themeDot_ink_blue"`,
		`id="themeDot_terracotta"`,
		`id="themeDot_sage"`,
		`id="themeDot_charcoal"`,
		`events.On("govpn:theme-changed"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("app.html 缺少主题契约调用/标识 %q", want)
		}
	}
}

// TestThemeEndpointRegistered 只守护后端路由注册（页面按钮由 T2 负责）。
// 自主读文件，不依赖 contract_test.go 的 helper，避免与并行前端任务互相干扰。
func TestThemeEndpointRegistered(t *testing.T) {
	data, err := os.ReadFile("api.go")
	if err != nil {
		t.Fatalf("读取 api.go 失败: %v", err)
	}
	if !strings.Contains(string(data), `"/api/theme"`) {
		t.Error("api.go 未注册 /api/theme")
	}
}
