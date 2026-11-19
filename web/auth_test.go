// T04 认证与限流单测：token 默认关闭、Bearer/Cookie、401 矩阵、非回环无 token 可启动且鉴权关闭、令牌桶。
package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
)

const authTokenValue = "s3cr3t-token"

// TestTokenDisabledByDefault 验证 token 为空时所有 API 直接放行。
func TestTokenDisabledByDefault(t *testing.T) {
	srv, _, _ := newTestServer(t, "")
	if srv.auth.Enabled() {
		t.Error("空 token 时认证应默认关闭")
	}
	for _, path := range []string{"/api/status", "/api/routes", "/api/auth"} {
		rec := doRequest(t, srv.Handler(), http.MethodGet, path, "", "")
		if rec.Code != http.StatusOK {
			t.Errorf("认证关闭时 %s 应 200, 实际 %d", path, rec.Code)
		}
	}
}

// TestBearerAuthMatrix 验证无/错/对 token 的 401/200 矩阵与 WWW-Authenticate。
func TestBearerAuthMatrix(t *testing.T) {
	srv, _, _ := newTestServer(t, authTokenValue)
	tests := []struct {
		name  string
		token string
		want  int
	}{
		{name: "missing", token: "", want: http.StatusUnauthorized},
		{name: "wrong", token: "wrong-token", want: http.StatusUnauthorized},
		{name: "correct", token: authTokenValue, want: http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := doRequest(t, srv.Handler(), http.MethodGet, "/api/status", "", tt.token)
			if rec.Code != tt.want {
				t.Fatalf("GET /api/status token=%q = %d, 期望 %d", tt.token, rec.Code, tt.want)
			}
			env := decodeEnvelope(t, rec)
			if tt.want == http.StatusUnauthorized {
				if env.Code != http.StatusUnauthorized || env.Message == "" {
					t.Errorf("401 信封异常: %+v", env)
				}
				if rec.Header().Get("WWW-Authenticate") != "Bearer" {
					t.Errorf("401 应带 WWW-Authenticate: %q", rec.Header().Get("WWW-Authenticate"))
				}
			}
		})
	}
}

// TestCookieAuthAndLogin 验证 Bearer 之外的 httpOnly Cookie 登录态与登录/登出。
func TestCookieAuthAndLogin(t *testing.T) {
	srv, _, _ := newTestServer(t, authTokenValue)

	// 探测端点无需认证。
	if rec := doRequest(t, srv.Handler(), http.MethodGet, "/api/auth", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("/api/auth = %d", rec.Code)
	}

	wrong := doRequest(t, srv.Handler(), http.MethodPost, "/api/login", `{"token":"bad"}`, "")
	if wrong.Code != http.StatusUnauthorized {
		t.Fatalf("错误 token 登录 = %d", wrong.Code)
	}
	ok := doRequest(t, srv.Handler(), http.MethodPost, "/api/login", `{"token":"`+authTokenValue+`"}`, "")
	if ok.Code != http.StatusOK {
		t.Fatalf("正确 token 登录 = %d: %s", ok.Code, ok.Body.String())
	}
	cookie := ok.Header().Get("Set-Cookie")
	for _, want := range []string{"govpn_token=", "HttpOnly", "SameSite=Strict"} {
		if !strings.Contains(cookie, want) {
			t.Errorf("Set-Cookie 缺少 %q: %s", want, cookie)
		}
	}

	// 用登录态 Cookie 访问受保护端点。
	req := httptest.NewRequest(http.MethodGet, "/api/status", strings.NewReader(""))
	req.AddCookie(&http.Cookie{Name: cookieName, Value: authTokenValue})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("Cookie 认证应成功, 实际 %d", rec.Code)
	}

	// 错误 Cookie 仍 401。
	req = httptest.NewRequest(http.MethodGet, "/api/status", strings.NewReader(""))
	req.AddCookie(&http.Cookie{Name: cookieName, Value: "bad"})
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("错误 Cookie 应 401, 实际 %d", rec.Code)
	}
}

// TestSubtleCompare 直接校验常量时间比较封装。
func TestSubtleCompare(t *testing.T) {
	a := newAuthenticator(authTokenValue, newTokenLimiter(10, 1))
	if !a.CheckToken(authTokenValue) || a.CheckToken(authTokenValue+"x") || a.CheckToken("") {
		t.Error("CheckToken 比较结果异常")
	}
	disabled := newAuthenticator("", newTokenLimiter(10, 1))
	if disabled.Enabled() || disabled.CheckToken("anything") {
		t.Error("空 token 的认证器应关闭且拒绝所有比较")
	}
}

// TestNonLoopbackWithoutTokenStarts 验证非回环监听无 token 也能正常启动且鉴权关闭；
// 配置 token 时鉴权仍正常启用。是否鉴权由使用者自担风险，启动不再强制要求 token。
func TestNonLoopbackWithoutTokenStarts(t *testing.T) {
	st := &fakeState{}
	ctl := &fakeController{}
	for _, listen := range []string{"0.0.0.0", "192.168.1.10"} {
		srv, err := New(config.WebConfig{Listen: listen, Port: 8300, Token: ""}, st, ctl)
		if err != nil {
			t.Errorf("非回环 %s 无 token 应可正常启动: %v", listen, err)
			continue
		}
		if srv.auth.Enabled() {
			t.Errorf("非回环 %s 无 token 时鉴权应关闭", listen)
		}
		if _, err := New(config.WebConfig{Listen: listen, Port: 8300, Token: authTokenValue}, st, ctl); err != nil {
			t.Errorf("非回环配置 token 后应可启动: %v", err)
		}
	}
	// 端口与空依赖校验与 token 无关，保持原有约束不变。
	if _, err := New(config.WebConfig{Listen: "127.0.0.1", Port: 0, Token: ""}, st, ctl); err == nil {
		t.Error("非法端口应被拒绝")
	}
	if _, err := New(config.WebConfig{Listen: "127.0.0.1", Port: 8300, Token: ""}, nil, ctl); err == nil {
		t.Error("nil provider 应被拒绝")
	}
}

// TestIsLoopback 验证回环判定（含 IPv6/localhost/空值）。
func TestIsLoopback(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "::1", "[::1]", "localhost", " 127.0.0.1 "} {
		if !IsLoopback(addr) {
			t.Errorf("IsLoopback(%q) 应为 true", addr)
		}
	}
	for _, addr := range []string{"0.0.0.0", "192.168.1.1", "2001:db8::1", "example.com"} {
		if IsLoopback(addr) {
			t.Errorf("IsLoopback(%q) 应为 false", addr)
		}
	}
}

// TestRateLimiter 验证令牌桶耗尽后返回 429（限流生效）。
func TestRateLimiter(t *testing.T) {
	srv, _, _ := newTestServer(t, authTokenValue)
	srv.auth = newAuthenticator(authTokenValue, newTokenLimiter(2, 0)) // 容量 2、不补充
	srv.httpSrv.Handler = srv.auth.Middleware(srv.routes())            // handler 捕获的是构造时的 auth，需重建

	for i := 0; i < 2; i++ {
		rec := doRequest(t, srv.Handler(), http.MethodGet, "/api/status", "", authTokenValue)
		if rec.Code != http.StatusOK {
			t.Fatalf("第 %d 次请求应通过, 实际 %d", i+1, rec.Code)
		}
	}
	rec := doRequest(t, srv.Handler(), http.MethodGet, "/api/status", "", authTokenValue)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("第 3 次请求应 429, 实际 %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("429 应带 Retry-After")
	}
	if env := decodeEnvelope(t, rec); env.Code != http.StatusTooManyRequests || env.Message == "" {
		t.Errorf("429 信封异常: %+v", env)
	}

	// 不同 IP 分桶互不影响。
	req := httptest.NewRequest(http.MethodGet, "/api/status", strings.NewReader(""))
	req.RemoteAddr = "203.0.113.9:1234"
	req.Header.Set("Authorization", "Bearer "+authTokenValue)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("新 IP 应重新获得配额, 实际 %d", rec.Code)
	}
}

// TestProbeEndpointsExemptFromAuth 验证 /api/auth、/api/login、/api/logout 不受限流与鉴权阻断。
func TestProbeEndpointsExemptFromAuth(t *testing.T) {
	srv, _, _ := newTestServer(t, authTokenValue)
	srv.auth = newAuthenticator(authTokenValue, newTokenLimiter(1, 0))
	srv.httpSrv.Handler = srv.auth.Middleware(srv.routes())
	for _, path := range []string{"/api/auth", "/api/login", "/api/logout"} {
		for i := 0; i < 3; i++ {
			rec := doRequest(t, srv.Handler(), http.MethodGet, path, "", "")
			// 方法不匹配会 405，但不应是 401/429。
			if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusTooManyRequests {
				t.Errorf("%s 探测端点不应被鉴权/限流拦截: %d", path, rec.Code)
			}
		}
	}
}
