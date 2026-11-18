package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
)

// seenRequest 记录测试服务器收到的一次请求的方法与 User-Agent。
type seenRequest struct {
	Method string
	UA     string
}

// newUACaptureServer 启动一个 HTTP 测试服务器并记录每次请求的 User-Agent。
// cookieFor 决定某种方法的响应是否下发 webvpn cookie，用于驱动
// "Basic GET 直接成功" 与 "GET 无 cookie 回退表单 POST" 两条路径。
func newUACaptureServer(t *testing.T, cookieFor func(method string) bool) (*httptest.Server, func() []seenRequest) {
	t.Helper()
	var mu sync.Mutex
	seen := make([]seenRequest, 0, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, seenRequest{Method: r.Method, UA: r.Header.Get("User-Agent")})
		mu.Unlock()
		if cookieFor == nil || cookieFor(r.Method) {
			http.SetCookie(w, &http.Cookie{Name: "webvpn", Value: "abc123", Path: "/"})
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []seenRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]seenRequest(nil), seen...)
	}
}

// TestUserpassBasicAuthSendsUserAgent 验证 userpass.go 第一处注入点：Basic Auth GET。
func TestUserpassBasicAuthSendsUserAgent(t *testing.T) {
	srv, seen := newUACaptureServer(t, nil)
	cfg := config.Default()
	cfg.Username = "alice"
	cfg.Password = "secret"

	res, err := (&userpassAuth{}).Authenticate(context.Background(), srv.Client(), srv.URL, cfg, nil)
	if err != nil {
		t.Fatalf("Authenticate() 非预期错误: %v", err)
	}
	if res == nil || res.SessionID == "" {
		t.Fatalf("期望认证成功并取得 webvpn cookie, got %+v", res)
	}
	reqs := seen()
	if len(reqs) != 1 {
		t.Fatalf("请求数 = %d, 期望 1（Basic GET 直接成功）: %+v", len(reqs), reqs)
	}
	if reqs[0].Method != http.MethodGet {
		t.Errorf("Method = %s, 期望 GET", reqs[0].Method)
	}
	if reqs[0].UA != config.DefaultUserAgent {
		t.Errorf("User-Agent = %q, 期望 %q", reqs[0].UA, config.DefaultUserAgent)
	}
}

// TestUserpassFormLoginSendsUserAgent 验证 userpass.go 第二处注入点：表单 POST。
// 第一次 GET 不下发 cookie，Authenticate 回退到 POST /auth 表单登录。
func TestUserpassFormLoginSendsUserAgent(t *testing.T) {
	srv, seen := newUACaptureServer(t, func(method string) bool {
		return method == http.MethodPost
	})
	cfg := config.Default()
	cfg.Username = "alice"
	cfg.Password = "secret"

	res, err := (&userpassAuth{}).Authenticate(context.Background(), srv.Client(), srv.URL, cfg, nil)
	if err != nil {
		t.Fatalf("Authenticate() 非预期错误: %v", err)
	}
	if res == nil || res.SessionID == "" {
		t.Fatalf("期望表单登录成功并取得 webvpn cookie, got %+v", res)
	}
	reqs := seen()
	if len(reqs) != 2 {
		t.Fatalf("请求数 = %d, 期望 2（GET + POST）: %+v", len(reqs), reqs)
	}
	if reqs[0].Method != http.MethodGet || reqs[1].Method != http.MethodPost {
		t.Errorf("请求方法序列 = %s,%s, 期望 GET,POST", reqs[0].Method, reqs[1].Method)
	}
	for i, r := range reqs {
		if r.UA != config.DefaultUserAgent {
			t.Errorf("请求[%d](%s) User-Agent = %q, 期望 %q", i, r.Method, r.UA, config.DefaultUserAgent)
		}
	}
}

// TestCertAuthSendsUserAgent 验证 cert.go 唯一注入点：证书认证 GET。
func TestCertAuthSendsUserAgent(t *testing.T) {
	srv, seen := newUACaptureServer(t, nil)
	cfg := config.Default()

	res, err := (&certAuth{}).Authenticate(context.Background(), srv.Client(), srv.URL, cfg, nil)
	if err != nil {
		t.Fatalf("Authenticate() 非预期错误: %v", err)
	}
	if res == nil || res.SessionID == "" {
		t.Fatalf("期望证书认证成功并取得 webvpn cookie, got %+v", res)
	}
	reqs := seen()
	if len(reqs) != 1 {
		t.Fatalf("请求数 = %d, 期望 1: %+v", len(reqs), reqs)
	}
	if reqs[0].UA != config.DefaultUserAgent {
		t.Errorf("User-Agent = %q, 期望 %q", reqs[0].UA, config.DefaultUserAgent)
	}
}

// TestAuthZeroValueConfigStillSendsDefaultUserAgent 验证 fallback：
// 直接构造空 Config{}（未走 Default()）时，认证请求仍发出默认 UA。
func TestAuthZeroValueConfigStillSendsDefaultUserAgent(t *testing.T) {
	srv, seen := newUACaptureServer(t, nil)
	zero := &config.Config{}

	if _, err := (&userpassAuth{}).Authenticate(context.Background(), srv.Client(), srv.URL, zero, nil); err != nil {
		t.Fatalf("userpass 零值配置认证错误: %v", err)
	}
	if _, err := (&certAuth{}).Authenticate(context.Background(), srv.Client(), srv.URL, zero, nil); err != nil {
		t.Fatalf("cert 零值配置认证错误: %v", err)
	}
	reqs := seen()
	if len(reqs) != 2 {
		t.Fatalf("请求数 = %d, 期望 2: %+v", len(reqs), reqs)
	}
	for i, r := range reqs {
		if r.UA != config.DefaultUserAgent {
			t.Errorf("零值配置请求[%d](%s) User-Agent = %q, 期望 %q", i, r.Method, r.UA, config.DefaultUserAgent)
		}
	}
}

// TestAuthCustomUserAgent 验证注入点使用 EffectiveUserAgent() 而非硬编码常量：
// 显式设置的自定义 UA 应被原样发出。
func TestAuthCustomUserAgent(t *testing.T) {
	const custom = "MyCustomAgent/1.0"
	srv, seen := newUACaptureServer(t, nil)
	cfg := config.Default()
	cfg.UserAgent = custom
	cfg.Username = "alice"
	cfg.Password = "secret"

	if _, err := (&userpassAuth{}).Authenticate(context.Background(), srv.Client(), srv.URL, cfg, nil); err != nil {
		t.Fatalf("认证错误: %v", err)
	}
	for i, r := range seen() {
		if r.UA != custom {
			t.Errorf("请求[%d] User-Agent = %q, 期望自定义值 %q", i, r.UA, custom)
		}
	}
}
