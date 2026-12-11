// T04 Web API 单测：用 fake StateProvider/Controller 覆盖 §3.2 端点表与统一 envelope。
package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
)

// ---- fake：由 T05 的 Session / PolicyManager 在真实环境实现 ----

type fakeState struct {
	status model.WebStatus
	policy model.PolicyViewDTO
}

func (f *fakeState) Snapshot() model.WebStatus   { return f.status }
func (f *fakeState) Policy() model.PolicyViewDTO { return f.policy }

type applyCall struct {
	mode      string
	confirmed bool
}

type fakeController struct {
	applies    []applyCall
	added      []string
	deleted    []string
	lanAdded   []string
	lanDeleted []string
	result     model.ApplyResultDTO
}

func (f *fakeController) ApplyPolicy(ctx context.Context, mode string, sshConfirmed bool) model.ApplyResultDTO {
	f.applies = append(f.applies, applyCall{mode: mode, confirmed: sshConfirmed})
	if f.result.Status != "" {
		return f.result
	}
	return model.ApplyResultDTO{Status: "applied", Message: "ok"}
}

func (f *fakeController) AddRoute(ctx context.Context, cidr string) model.ApplyResultDTO {
	f.added = append(f.added, cidr)
	return model.ApplyResultDTO{Status: "applied", Message: "added " + cidr}
}

func (f *fakeController) DelRoute(ctx context.Context, cidr string) model.ApplyResultDTO {
	f.deleted = append(f.deleted, cidr)
	return model.ApplyResultDTO{Status: "applied", Message: "deleted " + cidr}
}

func (f *fakeController) AddLANExclude(ctx context.Context, cidr string) model.ApplyResultDTO {
	f.lanAdded = append(f.lanAdded, cidr)
	return model.ApplyResultDTO{Status: "applied", Message: "added lan " + cidr}
}

func (f *fakeController) DelLANExclude(ctx context.Context, cidr string) model.ApplyResultDTO {
	f.lanDeleted = append(f.lanDeleted, cidr)
	return model.ApplyResultDTO{Status: "applied", Message: "deleted lan " + cidr}
}

func newTestServer(t *testing.T, token string) (*Server, *fakeState, *fakeController) {
	t.Helper()
	st := &fakeState{
		status: model.WebStatus{
			Connected: true, Server: "vpn.example.com:443", LocalIP: "172.25.4.15",
			Tunnel: "cstp", MTU: 1406, UptimeSec: 120, RXBytes: 4096, TXBytes: 1024,
			Mode: ModeTunnelOnly, ApplyStatus: "applied",
			Routes: []model.RouteView{{CIDR: "10.10.5.0/24", Via: "tun", Origin: "server"}},
		},
		policy: model.PolicyViewDTO{
			Mode: ModeTunnelOnly, ApplyStatus: "applied",
			Rules: []model.RouteView{{CIDR: "10.10.5.0/24", Via: "tun", Origin: "server"}},
		},
	}
	ctl := &fakeController{}
	srv, err := New(config.WebConfig{Listen: "127.0.0.1", Port: 8300, Token: token}, st, ctl)
	if err != nil {
		t.Fatalf("New() 失败: %v", err)
	}
	return srv, st, ctl
}

func doRequest(t *testing.T, h http.Handler, method, path, body, token string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// decodeEnvelope 读取并校验统一信封格式。
func decodeEnvelope(t *testing.T, rec *httptest.ResponseRecorder) model.APIEnvelope {
	t.Helper()
	var env model.APIEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("响应不是合法 JSON envelope: %q, err=%v", rec.Body.String(), err)
	}
	return env
}

// TestIndexEmbeddedAndNoMockData 验证 go:embed 页面可访问且原型模拟数据已清除。
func TestIndexEmbeddedAndNoMockData(t *testing.T) {
	srv, _, _ := newTestServer(t, "")
	rec := doRequest(t, srv.Handler(), http.MethodGet, "/", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
		t.Errorf("Content-Type = %q", rec.Header().Get("Content-Type"))
	}
	body := rec.Body.String()
	for _, want := range []string{"路由策略", "/api/status", "govpn"} {
		if !strings.Contains(body, want) {
			t.Errorf("页面缺少 %q", want)
		}
	}
	for _, mock := range []string{"vpn.example.com", "172.25.4.15", "02:14:37", "12.4 MB", "Math.random"} {
		if strings.Contains(body, mock) {
			t.Errorf("页面仍残留原型模拟数据 %q", mock)
		}
	}
}

// TestAuthAndStatusEnvelope 验证探测端点、状态/策略端点与 code=0 信封。
func TestAuthAndStatusEnvelope(t *testing.T) {
	srv, _, _ := newTestServer(t, "")
	rec := doRequest(t, srv.Handler(), http.MethodGet, "/api/auth", "", "")
	if env := decodeEnvelope(t, rec); env.Code != 0 || env.Data == nil {
		t.Fatalf("/api/auth = %+v", env)
	}

	rec = doRequest(t, srv.Handler(), http.MethodGet, "/api/status", "", "")
	env := decodeEnvelope(t, rec)
	if rec.Code != http.StatusOK || env.Code != 0 {
		t.Fatalf("/api/status = %d, %+v", rec.Code, env)
	}
	data, _ := json.Marshal(env.Data)
	if !strings.Contains(string(data), `"local_ip":"172.25.4.15"`) {
		t.Errorf("WebStatus JSON 字段不符: %s", data)
	}

	rec = doRequest(t, srv.Handler(), http.MethodGet, "/api/routes", "", "")
	env = decodeEnvelope(t, rec)
	if rec.Code != http.StatusOK || env.Code != 0 {
		t.Fatalf("/api/routes = %d, %+v", rec.Code, env)
	}
}

// TestStatusReconnectFieldsJSONContract 验证 GET /api/status 的 5 个自动重连链路字段
// 以 snake_case json tag 输出、取值正确，且响应中绝不出现 PascalCase 键
// （对齐 §3.4 与 web/contract_test.go 的前端字段守护）。
func TestStatusReconnectFieldsJSONContract(t *testing.T) {
	srv, st, _ := newTestServer(t, "")
	// 重连中快照：链路态 reconnecting，策略态仍 applied（二者正交，互不覆盖）。
	st.status = model.WebStatus{
		Connected:            false, // Status != connected 时派生为 false
		Server:               "vpn.example.com:443",
		LocalIP:              "172.25.4.15",
		Status:               model.LinkStatusReconnecting,
		ReconnectAttempt:     3,
		ReconnectMaxAttempts: 5,
		NextRetryInSec:       4,
		LastError:            "读取超时（已脱敏，不含任何凭据）",
		ApplyStatus:          "applied",
	}

	rec := doRequest(t, srv.Handler(), http.MethodGet, "/api/status", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status = %d: %s", rec.Code, rec.Body.String())
	}
	env := decodeEnvelope(t, rec)
	if env.Code != 0 || env.Data == nil {
		t.Fatalf("/api/status 信封异常: %+v", env)
	}

	dataBytes, err := json.Marshal(env.Data)
	if err != nil {
		t.Fatalf("序列化 /api/status data 失败: %v", err)
	}
	var got map[string]interface{}
	if err := json.Unmarshal(dataBytes, &got); err != nil {
		t.Fatalf("解析 /api/status data 失败: %v", err)
	}

	// snake_case tag 与取值断言；数字经 JSON 往返后为 float64。
	for _, tc := range []struct {
		key  string
		want interface{}
	}{
		{"status", model.LinkStatusReconnecting},
		{"reconnect_attempt", float64(3)},
		{"reconnect_max_attempts", float64(5)},
		{"next_retry_in_sec", float64(4)},
		{"last_error", "读取超时（已脱敏，不含任何凭据）"},
		{"connected", false},
		{"apply_status", "applied"}, // 策略态未被链路态覆盖
	} {
		v, ok := got[tc.key]
		if !ok {
			t.Errorf("WebStatus JSON 缺少字段 %q: %s", tc.key, dataBytes)
			continue
		}
		if v != tc.want {
			t.Errorf("WebStatus JSON 字段 %q = %v, 期望 %v", tc.key, v, tc.want)
		}
	}

	// 禁止 PascalCase 键混入：前端以 snake_case 读取，PascalCase 会得到 undefined。
	for _, bad := range []string{
		"Status", "ReconnectAttempt", "ReconnectMaxAttempts",
		"NextRetryInSec", "LastError", "Connected", "ApplyStatus",
	} {
		if _, ok := got[bad]; ok {
			t.Errorf("WebStatus JSON 出现 PascalCase 键 %q（应为 snake_case）: %s", bad, dataBytes)
		}
	}

	// 失败态：Status=failed，Connected 仍为 false，字段同样齐全。
	st.status.Status = model.LinkStatusFailed
	st.status.LastError = "自动重连次数耗尽"
	st.status.NextRetryInSec = 0
	rec = doRequest(t, srv.Handler(), http.MethodGet, "/api/status", "", "")
	env = decodeEnvelope(t, rec)
	dataBytes, _ = json.Marshal(env.Data)
	if !strings.Contains(string(dataBytes), `"status":"failed"`) ||
		!strings.Contains(string(dataBytes), `"last_error":"自动重连次数耗尽"`) {
		t.Errorf("failed 态 JSON 契约不符: %s", dataBytes)
	}
}

// TestPolicyEndpoints 验证策略切换校验（未知 mode、global 二次确认）与 Controller 调用。
func TestPolicyEndpoints(t *testing.T) {
	srv, _, ctl := newTestServer(t, "")
	tests := []struct {
		name     string
		body     string
		want     int
		wantMode string
	}{
		{name: "tunnel_only", body: `{"mode":"tunnel_only","sshConfirmed":false}`, want: 200, wantMode: ModeTunnelOnly},
		{name: "custom uppercase", body: `{"mode":"CUSTOM"}`, want: 200, wantMode: ModeCustom},
		{name: "global without confirmation", body: `{"mode":"global"}`, want: 400},
		{name: "global with confirmation", body: `{"mode":"global","sshConfirmed":true}`, want: 200, wantMode: ModeGlobal},
		{name: "custom LAN mode without confirmation", body: `{"mode":"global_exclude_custom"}`, want: 400},
		{name: "custom LAN mode with confirmation", body: `{"mode":"global_exclude_custom","sshConfirmed":true}`, want: 200, wantMode: ModeGlobalExcludeCustom},
		{name: "unknown mode", body: `{"mode":"magic"}`, want: 400},
		{name: "bad json", body: `{oops`, want: 400},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := doRequest(t, srv.Handler(), http.MethodPost, "/api/policy", tt.body, "")
			if rec.Code != tt.want {
				t.Fatalf("POST /api/policy = %d, body=%s", rec.Code, rec.Body.String())
			}
			env := decodeEnvelope(t, rec)
			if tt.want == 200 && env.Code != 0 {
				t.Errorf("成功响应 code 应为 0: %+v", env)
			}
			if tt.want == 400 && env.Code == 0 {
				t.Error("失败响应 code 应非 0")
			}
		})
	}
	if len(ctl.applies) != 4 {
		t.Fatalf("Controller.ApplyPolicy 应被调用 4 次, 实际 %d", len(ctl.applies))
	}
	if ctl.applies[2].mode != ModeGlobal || !ctl.applies[2].confirmed {
		t.Errorf("global 调用参数异常: %+v", ctl.applies[2])
	}
	if ctl.applies[3].mode != ModeGlobalExcludeCustom || !ctl.applies[3].confirmed {
		t.Errorf("global_exclude_custom 调用参数异常: %+v", ctl.applies[3])
	}
}

// TestRouteEndpoints 验证 CIDR 规范化、0.0.0.0/0 拦截、URL 转义删除。
func TestRouteEndpoints(t *testing.T) {
	srv, _, ctl := newTestServer(t, "")
	rec := doRequest(t, srv.Handler(), http.MethodPost, "/api/routes", `{"cidr":"10.20.5.1/24"}`, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST 合法 CIDR = %d: %s", rec.Code, rec.Body.String())
	}
	if len(ctl.added) != 1 || ctl.added[0] != "10.20.5.0/24" {
		t.Errorf("CIDR 未规范化: %+v", ctl.added)
	}

	for _, bad := range []string{`{"cidr":"0.0.0.0/0"}`, `{"cidr":"not-a-cidr"}`, `{"cidr":"::/0"}`, `{"cidr":""}`} {
		rec = doRequest(t, srv.Handler(), http.MethodPost, "/api/routes", bad, "")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("POST %s 应 400, 实际 %d", bad, rec.Code)
		}
		if env := decodeEnvelope(t, rec); env.Code == 0 || env.Message == "" {
			t.Errorf("错误信封异常: %+v", env)
		}
	}

	escaped := url.PathEscape("10.20.5.0/24")
	rec = doRequest(t, srv.Handler(), http.MethodDelete, "/api/routes/"+escaped, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE = %d: %s", rec.Code, rec.Body.String())
	}
	if len(ctl.deleted) != 1 || ctl.deleted[0] != "10.20.5.0/24" {
		t.Errorf("DelRoute 参数异常: %+v", ctl.deleted)
	}
	rec = doRequest(t, srv.Handler(), http.MethodDelete, "/api/routes/0.0.0.0%2F0", "", "")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("默认路由删除应被拦截, 实际 %d", rec.Code)
	}
}

// TestLANExcludeEndpoints 验证 LAN 例外 GET/POST/DELETE 端点：CIDR 规范化、
// 默认路由 400、URL 转义删除、以及 Controller 调用参数正确。
func TestLANExcludeEndpoints(t *testing.T) {
	srv, _, ctl := newTestServer(t, "")

	// GET 返回完整策略视图（含 lan_excludes 字段，供页面单独拉取）。
	rec := doRequest(t, srv.Handler(), http.MethodGet, "/api/lan-excludes", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/lan-excludes = %d: %s", rec.Code, rec.Body.String())
	}
	data, _ := json.Marshal(decodeEnvelope(t, rec).Data)
	if !strings.Contains(string(data), `"lan_excludes"`) {
		t.Errorf("GET 视图应含 lan_excludes 字段: %s", data)
	}

	// POST 规范化非规范 CIDR。
	rec = doRequest(t, srv.Handler(), http.MethodPost, "/api/lan-excludes", `{"cidr":"192.168.88.1/24"}`, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST 合法 CIDR = %d: %s", rec.Code, rec.Body.String())
	}
	if len(ctl.lanAdded) != 1 || ctl.lanAdded[0] != "192.168.88.0/24" {
		t.Errorf("LAN 例外 CIDR 未规范化: %+v", ctl.lanAdded)
	}

	// 默认路由 / IPv6 / 非法 CIDR 一律 400，不得调用 Controller。
	lanAddedBefore := len(ctl.lanAdded)
	for _, bad := range []string{`{"cidr":"0.0.0.0/0"}`, `{"cidr":"::/0"}`, `{"cidr":"not-a-cidr"}`, `{"cidr":""}`} {
		rec = doRequest(t, srv.Handler(), http.MethodPost, "/api/lan-excludes", bad, "")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("POST %s 应 400, 实际 %d", bad, rec.Code)
		}
		if env := decodeEnvelope(t, rec); env.Code == 0 || env.Message == "" {
			t.Errorf("错误信封异常: %+v", env)
		}
	}
	if len(ctl.lanAdded) != lanAddedBefore {
		t.Errorf("非法 CIDR 不应调用 Controller: %+v", ctl.lanAdded)
	}

	// DELETE URL 转义的 CIDR。
	escaped := url.PathEscape("10.20.5.0/24")
	rec = doRequest(t, srv.Handler(), http.MethodDelete, "/api/lan-excludes/"+escaped, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE = %d: %s", rec.Code, rec.Body.String())
	}
	if len(ctl.lanDeleted) != 1 || ctl.lanDeleted[0] != "10.20.5.0/24" {
		t.Errorf("DelLANExclude 参数异常: %+v", ctl.lanDeleted)
	}

	// DELETE 默认路由必须 400。
	rec = doRequest(t, srv.Handler(), http.MethodDelete, "/api/lan-excludes/0.0.0.0%2F0", "", "")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("默认路由删除应被拦截, 实际 %d", rec.Code)
	}
	if len(ctl.lanDeleted) != 1 {
		t.Errorf("默认路由删除不应调用 Controller: %+v", ctl.lanDeleted)
	}

	// 错误方法返回 405。
	rec = doRequest(t, srv.Handler(), http.MethodPut, "/api/lan-excludes", "", "")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("PUT /api/lan-excludes 应 405, 实际 %d", rec.Code)
	}
}

// TestApplyAndLoginEndpoints 验证 /api/apply、登录/登出端点。
func TestApplyAndLoginEndpoints(t *testing.T) {
	srv, _, ctl := newTestServer(t, "")
	rec := doRequest(t, srv.Handler(), http.MethodPost, "/api/apply", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/apply = %d", rec.Code)
	}
	if len(ctl.applies) != 1 || ctl.applies[0].mode != ModeTunnelOnly {
		t.Errorf("apply 应以当前策略重新应用: %+v", ctl.applies)
	}

	// 未启用 token 时 login 直接返回 enabled:false；logout 清 Cookie。
	rec = doRequest(t, srv.Handler(), http.MethodPost, "/api/login", `{"token":"x"}`, "")
	if rec.Code != http.StatusOK {
		t.Errorf("login = %d", rec.Code)
	}
	rec = doRequest(t, srv.Handler(), http.MethodPost, "/api/logout", "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Set-Cookie"), "Max-Age=0") {
		t.Errorf("logout 应清除 Cookie: %d %q", rec.Code, rec.Header().Get("Set-Cookie"))
	}
}

// TestMethodGuards 验证错误方法返回 405 envelope，不 panic。
func TestMethodGuards(t *testing.T) {
	srv, _, _ := newTestServer(t, "")
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/status"},
		{http.MethodGet, "/api/policy"},
		{http.MethodPut, "/api/routes"},
		{http.MethodGet, "/api/login"},
	} {
		rec := doRequest(t, srv.Handler(), tc.method, tc.path, "", "")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s = %d, 期望 405", tc.method, tc.path, rec.Code)
		}
	}
}
