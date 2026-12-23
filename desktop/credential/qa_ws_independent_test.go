package credential

// QA 独立验证用例（严过关）：不复用工程师的断言，针对 7 个风险点自行设计边界场景。
// 本文件只新增测试，不改动任何源码。

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// TestQAZeroRegressionRealisticFreshUser 模拟真实 GUI 的"零回归"场景：
// fresh 用户未勾选 WS，但 HTML 已把 config.Default* 预填进 wsPath/wsQuery/
// wsSubprotocol/wsPingInterval 输入框，payload() 会原样带回这些默认值。
// 此时即便 Credentials 里残留这些 WS 字符串/数字，只要 WebSocket 未勾选，
// REST body 必须显式带 websocket:false（供后端关闭上一轮 WS），
// 但不得出现任何 ws_* 详细键，也不得出现 password。
func TestQAZeroRegressionRealisticFreshUser(t *testing.T) {
	creds := Credentials{
		Password:       "super-secret-pw",
		Server:         "vpn.example.com",
		Username:       "alice",
		WebSocket:      false,
		WSPath:         "/socket.io/",
		WSQuery:        "EIO=4&transport=websocket",
		WSSubprotocol:  "chat.v1",
		WSPingInterval: 25,
		WSNoFallback:   false,
	}
	body := buildConnectBody(creds, localPrefs{})

	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("序列化 body 失败: %v", err)
	}
	rawStr := string(raw)
	for _, forbidden := range []string{"password", "super-secret-pw", "token", "secret", "cookie"} {
		if strings.Contains(strings.ToLower(rawStr), forbidden) {
			t.Errorf("REST body 泄漏敏感信息 %q: %s", forbidden, rawStr)
		}
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("解析 body 失败: %v", err)
	}
	if got := string(decoded["websocket"]); got != "false" {
		t.Errorf("取消勾选时 body.websocket = %s, 期望 false: %s", got, rawStr)
	}
	for key := range decoded {
		if strings.HasPrefix(key, "ws_") {
			t.Errorf("WS 关闭时 body 不应出现详细键 %q: %s", key, rawStr)
		}
	}
	if got := string(decoded["server"]); got != `"vpn.example.com"` {
		t.Errorf("非 WS 字段 server 被改动: %s", got)
	}
}

// TestQAZeroRegressionWithRememberedWSPrefs 更狠的零回归边界：
// prefs 里残留了上次记住的 WS 字符串/数值（path/query/subprotocol/ping），
// 但 WebSocket 开关从未被记住为开 —— body 应显式带 websocket:false，
// 且不得出现任何 ws_* 详细键。
// （设计 §8 的零回归基准是 fresh 用户无偏好；此处额外验证开关关时残留值不泄漏。）
func TestQAZeroRegressionWithRememberedWSPrefs(t *testing.T) {
	creds := Credentials{
		Password:  "pw",
		Server:    "vpn.example.com",
		WebSocket: false,
	}
	prefs := localPrefs{
		WebSocket: false, WSPath: "/old/", WSQuery: "old=1",
		WSSubprotocol: "old.v1", WSPingInterval: 7, WSNoFallback: true,
	}
	// 真实链路会先 fillFromPrefs 再 buildConnectBody；这里完整复刻。
	fillFromPrefs(&creds, prefs)
	body := buildConnectBody(creds, prefs)
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("序列化 body 失败: %v", err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("解析 body 失败: %v", err)
	}
	if got := string(decoded["websocket"]); got != "false" {
		t.Errorf("取消勾选时 body.websocket = %s, 期望 false: %s", got, raw)
	}
	for key := range decoded {
		if strings.HasPrefix(key, "ws_") {
			t.Errorf("WS 关闭时 body 不应出现详细键 %q（prefs 残留）: %s", key, raw)
		}
	}
}

// TestQAWSStringFieldsLengthAndNUL 安全铁律：三个 WS 字符串纳入长度 + NUL 校验。
func TestQAWSStringFieldsLengthAndNUL(t *testing.T) {
	long := strings.Repeat("a", maxFieldRunes+1)
	cases := []struct {
		name   string
		mutate func(*Credentials)
	}{
		{"ws_path 超长", func(c *Credentials) { c.WSPath = long }},
		{"ws_query 超长", func(c *Credentials) { c.WSQuery = long }},
		{"ws_subprotocol 超长", func(c *Credentials) { c.WSSubprotocol = long }},
		{"ws_path 含 NUL", func(c *Credentials) { c.WSPath = "a\x00b" }},
		{"ws_query 含 NUL", func(c *Credentials) { c.WSQuery = "a\x00b" }},
		{"ws_subprotocol 含 NUL", func(c *Credentials) { c.WSSubprotocol = "a\x00b" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Credentials{Password: "pw"}
			tc.mutate(&c)
			if err := validateCredentials(c); err == nil {
				t.Errorf("validateCredentials 应拒绝 %s", tc.name)
			}
		})
	}
	// 反向守护：合法默认值必须通过，避免校验过严导致正常 WS 登录失败。
	ok := Credentials{
		Password: "pw", WSPath: "/socket.io/",
		WSQuery: "EIO=4&transport=websocket", WSSubprotocol: "chat.v1",
	}
	if err := validateCredentials(ok); err != nil {
		t.Errorf("合法 WS 默认值被误拒绝: %v", err)
	}
}

// TestQAConnectBodyTagsMatchDTOContract 逐字段核对 connectBody 的 WS json tag
// 与 DTO 契约（web/connect_dto_contract_test.go 守护的 6 个键）完全一致，防拼写漂移。
func TestQAConnectBodyTagsMatchDTOContract(t *testing.T) {
	want := map[string]string{
		"WebSocket":      "websocket",
		"WSPath":         "ws_path",
		"WSQuery":        "ws_query",
		"WSSubprotocol":  "ws_subprotocol",
		"WSPingInterval": "ws_ping_interval",
		"WSFallback":     "ws_fallback",
	}
	typ := reflect.TypeOf(connectBody{})
	for field, tag := range want {
		f, ok := typ.FieldByName(field)
		if !ok {
			t.Errorf("connectBody 缺少字段 %q", field)
			continue
		}
		full := f.Tag.Get("json")
		got := strings.Split(full, ",")[0]
		if got != tag {
			t.Errorf("connectBody.%s json tag = %q, 期望 %q", field, got, tag)
		}
		if !strings.Contains(full, "omitempty") {
			t.Errorf("connectBody.%s 缺少 omitempty: %q", field, full)
		}
	}
	// 三态指针语义守护：所有高级参数与开关键都为指针，空串/空列表/0/false 可被 omitempty 正常下发。
	for _, field := range []string{
		"CertFile", "KeyFile", "UserAgent", "CAFile", "Insecure", "MTU", "DTLS",
		"DNS", "NoAutoReconnect", "ReconnectInitialBackoff", "ReconnectMaxBackoff",
		"ReconnectMaxAttempts", "WebSocket", "WSPath", "WSQuery", "WSSubprotocol",
		"WSPingInterval", "WSFallback",
	} {
		f, _ := typ.FieldByName(field)
		if f.Type.Kind() != reflect.Pointer {
			t.Errorf("connectBody.%s 应为指针类型，实际 %s", field, f.Type)
		}
	}
}

// TestQAExplicitFalseZeroSurviveJSONRoundTrip body 层 &true / &false / &0 经 JSON
// 序列化后必须仍然出现（这是引入指针的核心动机），且 marshaled 值精确为 true/false/0。
func TestQAExplicitFalseZeroSurviveJSONRoundTrip(t *testing.T) {
	ping, fallback := 0, false
	body := connectBody{
		WebSocket: ptrOf(true), WSPath: ptrOf("/socket.io/"),
		WSPingInterval: &ping, WSFallback: &fallback,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("序列化 body 失败: %v", err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("解析 body 失败: %v", err)
	}
	if got := string(decoded["websocket"]); got != "true" {
		t.Errorf("body.websocket = %s, 期望 true（&true 不应被 omitempty 省略）", got)
	}
	if got := string(decoded["ws_fallback"]); got != "false" {
		t.Errorf("body.ws_fallback = %s, 期望 false（&false 不应被 omitempty 省略）", got)
	}
	if got := string(decoded["ws_ping_interval"]); got != "0" {
		t.Errorf("body.ws_ping_interval = %s, 期望 0（&0 不应被 omitempty 省略）", got)
	}
}

// TestQAUncheckedWebsocketKeySurviveJSONRoundTrip 是本次 bug 的独立回归守护：
// buildConnectBody 产出的 &false 经 JSON 序列化后必须仍然带 websocket:false，
// 否则后端把缺失键当作「未指定」，沿用上一轮的 WS=true 配置。
func TestQAUncheckedWebsocketKeySurviveJSONRoundTrip(t *testing.T) {
	body := buildConnectBody(Credentials{WebSocket: false}, localPrefs{})
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("序列化 body 失败: %v", err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("解析 body 失败: %v", err)
	}
	if got := string(decoded["websocket"]); got != "false" {
		t.Errorf("body.websocket = %s, 期望 false: %s", got, raw)
	}
	for key := range decoded {
		if strings.HasPrefix(key, "ws_") {
			t.Errorf("取消勾选后不应下发详细键 %q: %s", key, raw)
		}
	}
}
