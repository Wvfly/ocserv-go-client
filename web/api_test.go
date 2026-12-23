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
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
)

// ---- fake：由 T05 的 Session / PolicyManager 在真实环境实现 ----

type fakeState struct {
	status model.WebStatus
	policy model.PolicyViewDTO
	dns    model.DNSViewDTO
}

func (f *fakeState) Snapshot() model.WebStatus   { return f.status }
func (f *fakeState) Policy() model.PolicyViewDTO { return f.policy }
func (f *fakeState) DNS() model.DNSViewDTO       { return f.dns }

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
	dnsSets    [][]string
	dnsResets  int
	dnsResult  model.DNSApplyResultDTO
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

func (f *fakeController) SetDNS(_ context.Context, servers []string) model.DNSApplyResultDTO {
	f.dnsSets = append(f.dnsSets, append([]string(nil), servers...))
	if f.dnsResult.Status != "" {
		return f.dnsResult
	}
	return model.DNSApplyResultDTO{Status: "ok", Message: "DNS 已更新"}
}

func (f *fakeController) ResetDNS(context.Context) model.DNSApplyResultDTO {
	f.dnsResets++
	if f.dnsResult.Status != "" {
		return f.dnsResult
	}
	return model.DNSApplyResultDTO{Status: "ok", Message: "已恢复系统原始 DNS"}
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
		dns: model.DNSViewDTO{
			Servers: []string{"8.8.8.8"}, Source: model.DNSSourceCustom,
			Custom: []string{"8.8.8.8"}, Server: []string{"10.10.5.1"},
			BackupExists: true, BackupSavedAt: "2026-12-12T10:00:00Z",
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

// dnsDataMap 把 envelope.data 解析为通用 map，便于直接断言 json tag。
func dnsDataMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	env := decodeEnvelope(t, rec)
	raw, err := json.Marshal(env.Data)
	if err != nil {
		t.Fatalf("序列化 envelope.data 失败: %v", err)
	}
	var got map[string]interface{}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("解析 envelope.data 失败: %v", err)
	}
	return got
}

// TestDNSEndpoints 覆盖三端点：GET 视图、POST 即时设置（含空列表回退）、POST reset。
func TestDNSEndpoints(t *testing.T) {
	srv, st, ctl := newTestServer(t, "")

	// GET /api/dns：DNSViewDTO 全 snake_case 字段，且无 PascalCase 键。
	rec := doRequest(t, srv.Handler(), http.MethodGet, "/api/dns", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/dns = %d: %s", rec.Code, rec.Body.String())
	}
	got := dnsDataMap(t, rec)
	for key, want := range map[string]interface{}{
		"source":          model.DNSSourceCustom,
		"backup_exists":   true,
		"backup_saved_at": "2026-12-12T10:00:00Z",
	} {
		if got[key] != want {
			t.Errorf("GET /api/dns 字段 %q = %v, 期望 %v", key, got[key], want)
		}
	}
	for _, key := range []string{"servers", "custom", "server"} {
		if _, ok := got[key]; !ok {
			t.Errorf("GET /api/dns 缺少 snake_case 字段 %q: %v", key, got)
		}
	}
	for _, bad := range []string{"Servers", "Source", "Custom", "BackupExists", "BackupSavedAt"} {
		if _, ok := got[bad]; ok {
			t.Errorf("GET /api/dns 出现 PascalCase 键 %q", bad)
		}
	}

	// POST 合法列表：非法 IPv4 在 Web 层过滤并告警，Controller 收到规范化后的列表。
	st.dns.Source = model.DNSSourceCustom
	rec = doRequest(t, srv.Handler(), http.MethodPost, "/api/dns",
		`{"servers":["1.1.1.1"," not-ip ","::1"]}`, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/dns = %d: %s", rec.Code, rec.Body.String())
	}
	env := decodeEnvelope(t, rec)
	if env.Code != 0 || env.Message == "" || !strings.Contains(env.Message, "已忽略 2 项非法 IPv4 DNS") {
		t.Errorf("POST 告警语义异常: %+v", env)
	}
	if len(ctl.dnsSets) != 1 || len(ctl.dnsSets[0]) != 1 || ctl.dnsSets[0][0] != "1.1.1.1" {
		t.Errorf("SetDNS 参数异常: %+v", ctl.dnsSets)
	}

	// POST 空数组 = 回退服务端 DNS（Done 语义），必须被接受并透传空列表。
	rec = doRequest(t, srv.Handler(), http.MethodPost, "/api/dns", `{"servers":[]}`, "")
	if rec.Code != http.StatusOK || decodeEnvelope(t, rec).Code != 0 {
		t.Errorf("POST 空数组应成功: %d %s", rec.Code, rec.Body.String())
	}
	if len(ctl.dnsSets) != 2 || len(ctl.dnsSets[1]) != 0 {
		t.Errorf("空数组应透传给 Controller: %+v", ctl.dnsSets)
	}

	// POST 全非法：Controller 仍收到空列表（回退语义），Web 层把状态标成 fallback。
	rec = doRequest(t, srv.Handler(), http.MethodPost, "/api/dns", `{"servers":["bad","::1"]}`, "")
	result := dnsDataMap(t, rec)
	if result["status"] != "fallback" || !strings.Contains(decodeEnvelope(t, rec).Message, "全部非法") {
		t.Errorf("全非法应标注 fallback: %+v / %s", result, rec.Body.String())
	}
	if len(ctl.dnsSets) != 3 || len(ctl.dnsSets[2]) != 0 {
		t.Errorf("全非法应传空列表触发回退: %+v", ctl.dnsSets)
	}

	// POST /api/dns/reset：调用 Controller.ResetDNS，连接保持语义由 Controller 实现。
	rec = doRequest(t, srv.Handler(), http.MethodPost, "/api/dns/reset", "", "")
	if rec.Code != http.StatusOK || decodeEnvelope(t, rec).Code != 0 {
		t.Errorf("POST /api/dns/reset = %d: %s", rec.Code, rec.Body.String())
	}
	if ctl.dnsResets != 1 {
		t.Errorf("ResetDNS 应被调用 1 次, 实际 %d", ctl.dnsResets)
	}
}

// TestDNSRequestGuards 验证非法 JSON / 未知字段 / 超长列表 / 错误方法都有护栏且不会误调 Controller。
func TestDNSRequestGuards(t *testing.T) {
	srv, _, ctl := newTestServer(t, "")

	tooMany := make([]string, maxDNSServers+1)
	for i := range tooMany {
		tooMany[i] = "8.8.8.8"
	}
	longBody, err := json.Marshal(map[string][]string{"servers": tooMany})
	if err != nil {
		t.Fatalf("构造超长请求体失败: %v", err)
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "非法 JSON", body: `{oops`},
		{name: "未知字段", body: `{"servers":[],"oops":1}`},
		{name: "额外 JSON 值", body: `{"servers":[]}{"servers":[]}`},
		{name: "字段类型错误", body: `{"servers":"8.8.8.8"}`},
		{name: "超过 16 项", body: string(longBody)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := doRequest(t, srv.Handler(), http.MethodPost, "/api/dns", tc.body, "")
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("应 400, 实际 %d: %s", rec.Code, rec.Body.String())
			}
			if env := decodeEnvelope(t, rec); env.Code == 0 || env.Message == "" {
				t.Errorf("错误信封异常: %+v", env)
			}
		})
	}
	if len(ctl.dnsSets) != 0 || ctl.dnsResets != 0 {
		t.Errorf("非法请求不应调用 Controller: sets=%d resets=%d", len(ctl.dnsSets), ctl.dnsResets)
	}

	for _, tc := range []struct{ method, path string }{
		{http.MethodPut, "/api/dns"},
		{http.MethodGet, "/api/dns/reset"},
	} {
		rec := doRequest(t, srv.Handler(), tc.method, tc.path, "", "")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s 应 405, 实际 %d", tc.method, tc.path, rec.Code)
		}
	}
}

// TestDNSControllerFailureEnvelope 验证 Controller 返回 failed 时不 panic，
// 沿用既有"HTTP 200 + envelope.message"范式把失败原因交给前端提示。
func TestDNSControllerFailureEnvelope(t *testing.T) {
	srv, _, ctl := newTestServer(t, "")
	ctl.dnsResult = model.DNSApplyResultDTO{Status: "failed", Message: "当前平台不支持 DNS 设置"}
	rec := doRequest(t, srv.Handler(), http.MethodPost, "/api/dns", `{"servers":["8.8.8.8"]}`, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/dns = %d", rec.Code)
	}
	env := decodeEnvelope(t, rec)
	if env.Message != "当前平台不支持 DNS 设置" {
		t.Errorf("失败消息透传异常: %+v", env)
	}
	got := dnsDataMap(t, rec)
	if got["status"] != "failed" {
		t.Errorf("failed 状态应透传: %+v", got)
	}
}

// ---- fake ConnectController：由常驻管理后端（ui.Manager）在真实环境实现 ----

type fakeConnectController struct {
	connectCalls     int
	disconnectCalls  int
	lastReq          model.ConnectRequestDTO
	connectResult    model.ConnectResultDTO
	disconnectResult model.DisconnectResultDTO
}

func (f *fakeConnectController) Connect(_ context.Context, req model.ConnectRequestDTO) model.ConnectResultDTO {
	f.connectCalls++
	f.lastReq = req
	if f.connectResult.Status != "" {
		return f.connectResult
	}
	return model.ConnectResultDTO{Status: "connecting", Message: "连接已发起", PID: 4242}
}

func (f *fakeConnectController) Disconnect(context.Context) model.DisconnectResultDTO {
	f.disconnectCalls++
	if f.disconnectResult.Status != "" {
		return f.disconnectResult
	}
	return model.DisconnectResultDTO{Status: "disconnected", Message: "已断开"}
}

// TestConnectEndpoints 覆盖连接控制两端点：方法护栏、未注入 501、
// route_mode 规范化/非法值拦截、正常信封与 snake_case 字段契约。
func TestConnectEndpoints(t *testing.T) {
	cfg := config.WebConfig{Listen: "127.0.0.1", Port: 8300}
	st := &fakeState{}

	// 未注入 connectCtl：用原 New 构造，两个端点都应返回 501。
	base, err := New(cfg, st, &fakeController{})
	if err != nil {
		t.Fatalf("New() 失败: %v", err)
	}
	for _, path := range []string{"/api/connect", "/api/disconnect"} {
		rec := doRequest(t, base.Handler(), http.MethodPost, path, `{}`, "")
		if rec.Code != http.StatusNotImplemented {
			t.Errorf("未注入控制器 POST %s 应 501, 实际 %d: %s", path, rec.Code, rec.Body.String())
		}
		if env := decodeEnvelope(t, rec); env.Code == 0 || env.Message == "" {
			t.Errorf("501 信封异常: %+v", env)
		}
	}

	ctl := &fakeConnectController{}
	srv, err := NewWithConnect(cfg, st, &fakeController{}, ctl)
	if err != nil {
		t.Fatalf("NewWithConnect() 失败: %v", err)
	}

	// 错误方法一律 405（先于控制器调用）。
	for _, path := range []string{"/api/connect", "/api/disconnect"} {
		rec := doRequest(t, srv.Handler(), http.MethodGet, path, "", "")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s 应 405, 实际 %d", path, rec.Code)
		}
	}
	if ctl.connectCalls != 0 || ctl.disconnectCalls != 0 {
		t.Errorf("非法方法不应调用控制器: connect=%d disconnect=%d", ctl.connectCalls, ctl.disconnectCalls)
	}

	// 正常 connect：200 + code=0，data 字段全 snake_case，route_mode 规范化。
	rec := doRequest(t, srv.Handler(), http.MethodPost, "/api/connect",
		`{"route_mode":" CUSTOM ","server":"vpn.example.com:443","username":"alice","auth":"pwd","fingerprint":"SHA256:abc","dtls":true}`, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/connect = %d: %s", rec.Code, rec.Body.String())
	}
	env := decodeEnvelope(t, rec)
	if env.Code != 0 {
		t.Fatalf("成功响应 code 应为 0: %+v", env)
	}
	if ctl.connectCalls != 1 || ctl.lastReq.RouteMode != ModeCustom ||
		ctl.lastReq.DTLS == nil || !*ctl.lastReq.DTLS {
		t.Errorf("Connect 参数异常: calls=%d req=%+v", ctl.connectCalls, ctl.lastReq)
	}
	if ctl.lastReq.Server != "vpn.example.com:443" || ctl.lastReq.Username != "alice" ||
		ctl.lastReq.Auth != "pwd" || ctl.lastReq.Fingerprint != "SHA256:abc" {
		t.Errorf("Connect 请求字段透传异常: %+v", ctl.lastReq)
	}
	raw, err := json.Marshal(env.Data)
	if err != nil {
		t.Fatalf("序列化 /api/connect data 失败: %v", err)
	}
	var got map[string]interface{}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("解析 /api/connect data 失败: %v", err)
	}
	for key, want := range map[string]interface{}{
		"status":  "connecting",
		"message": "连接已发起",
		"pid":     float64(4242),
	} {
		if got[key] != want {
			t.Errorf("POST /api/connect 字段 %q = %v, 期望 %v: %s", key, got[key], want, raw)
		}
	}
	for _, bad := range []string{"Status", "Message", "PID"} {
		if _, ok := got[bad]; ok {
			t.Errorf("POST /api/connect 出现 PascalCase 键 %q: %s", bad, raw)
		}
	}

	// 省略 route_mode 也应成功（空值交给后端默认），且不含 password/token 键。
	rec = doRequest(t, srv.Handler(), http.MethodPost, "/api/connect", `{}`, "")
	if rec.Code != http.StatusOK || decodeEnvelope(t, rec).Code != 0 {
		t.Errorf("空请求体应成功: %d %s", rec.Code, rec.Body.String())
	}
	if ctl.connectCalls != 2 || ctl.lastReq.RouteMode != "" {
		t.Errorf("空 route_mode 应透传空串: %+v", ctl.lastReq)
	}

	// 非法 route_mode：400，且不调用控制器。
	before := ctl.connectCalls
	for _, body := range []string{`{"route_mode":"bogus"}`, `{oops`} {
		rec = doRequest(t, srv.Handler(), http.MethodPost, "/api/connect", body, "")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("POST %s 应 400, 实际 %d: %s", body, rec.Code, rec.Body.String())
		}
		if env := decodeEnvelope(t, rec); env.Code == 0 || env.Message == "" {
			t.Errorf("错误信封异常: %+v", env)
		}
	}
	if ctl.connectCalls != before {
		t.Errorf("非法请求不应调用 Connect: %d", ctl.connectCalls)
	}

	// 正常 disconnect：200 + code=0 + snake_case data。
	rec = doRequest(t, srv.Handler(), http.MethodPost, "/api/disconnect", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/disconnect = %d: %s", rec.Code, rec.Body.String())
	}
	env = decodeEnvelope(t, rec)
	if env.Code != 0 || ctl.disconnectCalls != 1 {
		t.Fatalf("disconnect 信封/调用异常: %+v calls=%d", env, ctl.disconnectCalls)
	}
	got = dnsDataMap(t, rec)
	if got["status"] != "disconnected" || got["message"] != "已断开" {
		t.Errorf("disconnect data 异常: %+v", got)
	}
	for _, bad := range []string{"Status", "Message"} {
		if _, ok := got[bad]; ok {
			t.Errorf("POST /api/disconnect 出现 PascalCase 键 %q", bad)
		}
	}
}

// ---- fake ThemeController（真实实现在 ui.Manager，web 测试不 import ui）----

type fakeThemeController struct {
	theme    string
	getCalls int
	setCalls int
}

func (f *fakeThemeController) GetTheme() model.ThemeDTO {
	f.getCalls++
	return model.ThemeDTO{Theme: f.theme}
}

func (f *fakeThemeController) SetTheme(theme string) model.ThemeDTO {
	f.setCalls++
	f.theme = theme
	return model.ThemeDTO{Theme: theme}
}

// TestThemeEndpoints 覆盖 /api/theme：nil 控制器默认回退、GET/POST 往返、
// 四值白名单校验、大小写归一化、非法值 400、坏 JSON 400 与方法 405。
func TestThemeEndpoints(t *testing.T) {
	cfg := config.WebConfig{Listen: "127.0.0.1", Port: 8300}
	st := &fakeState{}

	// 未注入控制器：GET 默认深墨蓝；POST 合法值回显但不落盘。
	base, err := New(cfg, st, &fakeController{})
	if err != nil {
		t.Fatalf("New() 失败: %v", err)
	}
	rec := doRequest(t, base.Handler(), http.MethodGet, "/api/theme", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/theme（nil 控制器）= %d: %s", rec.Code, rec.Body.String())
	}
	got := dnsDataMap(t, rec)
	if got["theme"] != "ink_blue" {
		t.Errorf("nil 控制器应回退默认主题: %+v", got)
	}
	if _, ok := got["Theme"]; ok {
		t.Errorf("ThemeDTO 出现 PascalCase 键: %+v", got)
	}
	rec = doRequest(t, base.Handler(), http.MethodPost, "/api/theme", `{"theme":"sage"}`, "")
	if rec.Code != http.StatusOK || dnsDataMap(t, rec)["theme"] != "sage" {
		t.Errorf("nil 控制器 POST 应回显规范值: %d %s", rec.Code, rec.Body.String())
	}

	// 注入控制器后验证真实读写路径。
	ctl := &fakeThemeController{theme: "ink_blue"}
	srv, err := New(cfg, st, &fakeController{})
	if err != nil {
		t.Fatalf("New() 失败: %v", err)
	}
	srv.SetThemeController(ctl)

	rec = doRequest(t, srv.Handler(), http.MethodGet, "/api/theme", "", "")
	if rec.Code != http.StatusOK || ctl.getCalls != 1 {
		t.Fatalf("GET /api/theme = %d, getCalls=%d", rec.Code, ctl.getCalls)
	}
	if got := dnsDataMap(t, rec); got["theme"] != "ink_blue" {
		t.Errorf("GET data = %+v", got)
	}

	for _, tc := range []struct{ body, want string }{
		{`{"theme":"terracotta"}`, "terracotta"},
		{`{"theme":"SAGE"}`, "sage"},
		{`{"theme":"  charcoal  "}`, "charcoal"},
		{`{"theme":"ink_blue"}`, "ink_blue"},
	} {
		rec = doRequest(t, srv.Handler(), http.MethodPost, "/api/theme", tc.body, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("POST %s = %d: %s", tc.body, rec.Code, rec.Body.String())
		}
		env := decodeEnvelope(t, rec)
		if env.Code != 0 {
			t.Errorf("成功响应 code 应为 0: %+v", env)
		}
		got := dnsDataMap(t, rec)
		if got["theme"] != tc.want {
			t.Errorf("POST %s data = %+v, 期望 theme=%q", tc.body, got, tc.want)
		}
	}
	if ctl.setCalls != 4 || ctl.theme != "ink_blue" {
		t.Errorf("SetTheme 调用异常: calls=%d theme=%q", ctl.setCalls, ctl.theme)
	}

	// 非法值/坏 JSON 一律 400，绝不调用控制器。
	before := ctl.setCalls
	for _, body := range []string{`{"theme":"bogus"}`, `{"theme":""}`, `{oops`} {
		rec = doRequest(t, srv.Handler(), http.MethodPost, "/api/theme", body, "")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("POST %s 应 400, 实际 %d: %s", body, rec.Code, rec.Body.String())
		}
		if env := decodeEnvelope(t, rec); env.Code == 0 || env.Message == "" {
			t.Errorf("错误信封异常: %+v", env)
		}
	}
	if ctl.setCalls != before {
		t.Errorf("非法请求不应调用 SetTheme: %d", ctl.setCalls)
	}

	// 错误方法 405。
	rec = doRequest(t, srv.Handler(), http.MethodPut, "/api/theme", `{"theme":"sage"}`, "")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("PUT /api/theme 应 405, 实际 %d", rec.Code)
	}
}

// TestQuitEndpoint 覆盖 /api/quit：仅 POST 触发优雅退出、返回 code=0 信封；
// 非 POST（含 GET 守护）一律 405 且不得触发关闭；RequestShutdown/Close 幂等不 panic。
// 每个用例使用独立 Server 实例，避免退出信号关闭 httptest 共享的服务影响其它测试。
func TestQuitEndpoint(t *testing.T) {
	// POST：200 + code=0，并触发 done 关闭（Start 会据此收尾退出）。
	srv, _, _ := newTestServer(t, "")
	rec := doRequest(t, srv.Handler(), http.MethodPost, "/api/quit", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/quit = %d: %s", rec.Code, rec.Body.String())
	}
	if env := decodeEnvelope(t, rec); env.Code != 0 {
		t.Errorf("成功响应 code 应为 0: %+v", env)
	}
	select {
	case <-srv.done:
	case <-time.After(2 * time.Second):
		t.Fatal("POST /api/quit 后应触发关闭（done 未关闭）")
	}
	// 退出端点再次调用 + 显式 Close 都不得 panic（幂等）。
	rec = doRequest(t, srv.Handler(), http.MethodPost, "/api/quit", "", "")
	if rec.Code != http.StatusOK {
		t.Errorf("重复 POST /api/quit = %d", rec.Code)
	}
	if err := srv.Close(); err != nil {
		t.Errorf("RequestShutdown 后 Close 不应报错: %v", err)
	}

	// 守护：GET /api/quit 必须是 405，且不得触发关闭（退出端点不能暴露成 GET）。
	srvGet, _, _ := newTestServer(t, "")
	rec = doRequest(t, srvGet.Handler(), http.MethodGet, "/api/quit", "", "")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/quit = %d, 期望 405: %s", rec.Code, rec.Body.String())
	}
	if env := decodeEnvelope(t, rec); env.Code == 0 {
		t.Errorf("405 响应 code 应非 0: %+v", env)
	}
	select {
	case <-srvGet.done:
		t.Fatal("GET /api/quit 不应触发关闭")
	default:
	}

	// 其它非 POST 方法同样 405 且不触发关闭。
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		guard, _, _ := newTestServer(t, "")
		rec = doRequest(t, guard.Handler(), method, "/api/quit", "", "")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /api/quit = %d, 期望 405", method, rec.Code)
		}
		select {
		case <-guard.done:
			t.Errorf("%s /api/quit 不应触发关闭", method)
		default:
		}
	}
}
