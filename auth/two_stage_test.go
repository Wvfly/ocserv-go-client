package auth

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/logger"
)

// capturedAuthRequest 记录测试服务器收到的认证请求关键字段（不含敏感值日志）。
type capturedAuthRequest struct {
	Method        string
	Path          string
	UA            string
	WebVPNContext string
	ContentType   string
	Username      string
	Password      string
}

// authRequestRecorder 并发安全地收集测试服务器收到的请求。
type authRequestRecorder struct {
	mu   sync.Mutex
	seen []capturedAuthRequest
}

func (rr *authRequestRecorder) record(r *http.Request) {
	c := capturedAuthRequest{
		Method:      r.Method,
		Path:        r.URL.Path,
		UA:          r.Header.Get("User-Agent"),
		ContentType: r.Header.Get("Content-Type"),
	}
	if ck, err := r.Cookie("webvpncontext"); err == nil {
		c.WebVPNContext = ck.Value
	}
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		c.Username = r.FormValue("username")
		c.Password = r.FormValue("password")
	}
	rr.mu.Lock()
	rr.seen = append(rr.seen, c)
	rr.mu.Unlock()
}

func (rr *authRequestRecorder) snapshot() []capturedAuthRequest {
	rr.mu.Lock()
	defer rr.mu.Unlock()
	return append([]capturedAuthRequest(nil), rr.seen...)
}

// TestUserpassTwoStageOcservFlow 模拟 ocserv 标准两阶段密码流程：
// GET / → 200 + webvpncontext + 登录表单；POST /auth → 200 + webvpn。
// 断言认证成功、CookieHeader 含完整 webvpn、POST 携带 webvpncontext、路径为 /auth、UA 正确。
func TestUserpassTwoStageOcservFlow(t *testing.T) {
	const (
		sid     = "SID123"
		session = "SESSIONBASE64"
	)
	rec := &authRequestRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/":
			http.SetCookie(w, &http.Cookie{Name: "webvpncontext", Value: sid, Path: "/"})
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<form method="post" action="/auth"><input name="username"><input type="password" name="password"></form>`))
		case r.Method == http.MethodPost && r.URL.Path == "/auth":
			http.SetCookie(w, &http.Cookie{Name: "webvpn", Value: session, Path: "/", Secure: true, HttpOnly: true})
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Username = "alice"
	cfg.Password = "s3cr3t"

	res, err := (&userpassAuth{}).Authenticate(context.Background(), srv.Client(), srv.URL, cfg, nil)
	if err != nil {
		t.Fatalf("Authenticate() 非预期错误: %v", err)
	}
	if !hasWebvpn(res) {
		t.Fatalf("期望取得 webvpn, got %+v", res)
	}
	if got, want := res.Cookies["webvpn"], session; got != want {
		t.Errorf("Cookies[webvpn] = %q, 期望 %q", got, want)
	}
	if !strings.Contains(res.CookieHeader, "webvpn="+session) {
		t.Errorf("CookieHeader = %q, 期望包含 webvpn=%s", res.CookieHeader, session)
	}

	reqs := rec.snapshot()
	if len(reqs) != 2 {
		t.Fatalf("请求数 = %d, 期望 2（GET + POST）: %+v", len(reqs), reqs)
	}
	if reqs[0].Method != http.MethodGet || reqs[0].Path != "/" {
		t.Errorf("请求[0] = %s %s, 期望 GET /", reqs[0].Method, reqs[0].Path)
	}
	if reqs[1].Method != http.MethodPost || reqs[1].Path != "/auth" {
		t.Errorf("请求[1] = %s %s, 期望 POST /auth", reqs[1].Method, reqs[1].Path)
	}
	if got, want := reqs[1].WebVPNContext, sid; got != want {
		t.Errorf("POST 携带的 webvpncontext = %q, 期望 %q", got, want)
	}
	if got, want := reqs[1].ContentType, "application/x-www-form-urlencoded"; got != want {
		t.Errorf("POST Content-Type = %q, 期望 %q", got, want)
	}
	if got, want := reqs[1].Username, cfg.Username; got != want {
		t.Errorf("POST username = %q, 期望 %q", got, want)
	}
	if got, want := reqs[1].Password, cfg.Password; got != want {
		t.Errorf("POST password = %q, 期望 %q", got, want)
	}
	for i, rq := range reqs {
		if want := cfg.EffectiveUserAgent(); rq.UA != want {
			t.Errorf("请求[%d] User-Agent = %q, 期望 %q", i, rq.UA, want)
		}
	}
}

// TestUserpassBasicAuthDirectWebvpnSkipsPost 验证兼容性：
// GET / 直接下发 webvpn 时不再发 POST。
func TestUserpassBasicAuthDirectWebvpnSkipsPost(t *testing.T) {
	rec := &authRequestRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		http.SetCookie(w, &http.Cookie{Name: "webvpn", Value: "DIRECT", Path: "/"})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Username = "alice"
	cfg.Password = "s3cr3t"

	res, err := (&userpassAuth{}).Authenticate(context.Background(), srv.Client(), srv.URL, cfg, nil)
	if err != nil {
		t.Fatalf("Authenticate() 非预期错误: %v", err)
	}
	if got, want := res.Cookies["webvpn"], "DIRECT"; got != want {
		t.Errorf("Cookies[webvpn] = %q, 期望 %q", got, want)
	}
	reqs := rec.snapshot()
	if len(reqs) != 1 || reqs[0].Method != http.MethodGet {
		t.Fatalf("期望仅 1 次 GET, got %+v", reqs)
	}
}

// TestUserpassMissingWebvpnReturnsClearError 验证只有 webvpncontext、POST 也失败时
// 返回明确错误，绝不误判为成功。
func TestUserpassMissingWebvpnReturnsClearError(t *testing.T) {
	rec := &authRequestRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if r.Method == http.MethodGet {
			http.SetCookie(w, &http.Cookie{Name: "webvpncontext", Value: "SID123", Path: "/"})
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Username = "alice"
	cfg.Password = "s3cr3t"

	res, err := (&userpassAuth{}).Authenticate(context.Background(), srv.Client(), srv.URL, cfg, nil)
	if err == nil {
		t.Fatalf("期望认证失败, 实际成功: %+v", res)
	}
	if !strings.Contains(err.Error(), "未取得 webvpn") {
		t.Errorf("错误信息应含 '未取得 webvpn': %v", err)
	}
	if !strings.Contains(err.Error(), "webvpncontext") {
		t.Errorf("错误信息应列出实际拿到的 cookie 名字 webvpncontext: %v", err)
	}
	reqs := rec.snapshot()
	if len(reqs) != 2 {
		t.Fatalf("请求数 = %d, 期望 2（GET + POST /auth）: %+v", len(reqs), reqs)
	}
}

// TestTwoStageLogsNeverLeakCookieValues 验证两阶段流程的 debug 日志
// 只出现 cookie 名字，不出现任何 cookie 值。
func TestTwoStageLogsNeverLeakCookieValues(t *testing.T) {
	const (
		sid     = "SID123_SECRET"
		session = "SESSIONBASE64_SECRET"
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			http.SetCookie(w, &http.Cookie{Name: "webvpncontext", Value: sid, Path: "/"})
		} else {
			http.SetCookie(w, &http.Cookie{Name: "webvpn", Value: session, Path: "/"})
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var logBuf bytes.Buffer
	logger.SetDebug(true)
	logger.SetOutput(&logBuf)
	t.Cleanup(func() {
		logger.SetOutput(os.Stderr)
		logger.SetDebug(false)
	})

	cfg := config.Default()
	cfg.Username = "alice"
	cfg.Password = "s3cr3t"
	if _, err := (&userpassAuth{}).Authenticate(context.Background(), srv.Client(), srv.URL, cfg, nil); err != nil {
		t.Fatalf("Authenticate() 非预期错误: %v", err)
	}

	logs := logBuf.String()
	for _, needle := range []string{"webvpncontext", "method=GET", "method=POST", "hasWebvpn=true"} {
		if !strings.Contains(logs, needle) {
			t.Errorf("debug 日志应包含 %q: %s", needle, logs)
		}
	}
	for _, secret := range []string{sid, session} {
		if strings.Contains(logs, secret) {
			t.Errorf("debug 日志泄露了 cookie 值 %q: %s", secret, logs)
		}
	}
}

// TestUserpassMultiStepFormStopsAfterMaxAttempts 验证多步表单不会无限循环：
// POST /auth 反复返回密码表单且始终无 webvpn 时，最多尝试 maxAuthPostAttempts 次后明确失败。
func TestUserpassMultiStepFormStopsAfterMaxAttempts(t *testing.T) {
	rec := &authRequestRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if r.Method == http.MethodGet {
			http.SetCookie(w, &http.Cookie{Name: "webvpncontext", Value: "SID123", Path: "/"})
			return
		}
		_, _ = w.Write([]byte(`<form action="/auth"><input type="password" name="password"></form>`))
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Username = "alice"
	cfg.Password = "s3cr3t"

	res, err := (&userpassAuth{}).Authenticate(context.Background(), srv.Client(), srv.URL, cfg, nil)
	if err == nil {
		t.Fatalf("期望认证失败, 实际成功: %+v", res)
	}
	if !strings.Contains(err.Error(), "未取得 webvpn") {
		t.Errorf("错误信息应含 '未取得 webvpn': %v", err)
	}
	reqs := rec.snapshot()
	if len(reqs) != 1+maxAuthPostAttempts {
		t.Fatalf("请求数 = %d, 期望 1+maxAuthPostAttempts=%d: %+v", len(reqs), 1+maxAuthPostAttempts, reqs)
	}
	for i, rq := range reqs[1:] {
		if rq.Method != http.MethodPost || rq.Path != "/auth" {
			t.Errorf("请求[%d] = %s %s, 期望 POST /auth", i+1, rq.Method, rq.Path)
		}
	}
}

// TestCertAuthTwoStageFallback 验证证书认证在 GET 仅有 webvpncontext 时
// 会 POST /auth（空 body + 携带 cookie）兜底取得 webvpn。
func TestCertAuthTwoStageFallback(t *testing.T) {
	rec := &authRequestRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if r.Method == http.MethodGet {
			http.SetCookie(w, &http.Cookie{Name: "webvpncontext", Value: "SID123", Path: "/"})
		} else {
			http.SetCookie(w, &http.Cookie{Name: "webvpn", Value: "CERTSESSION", Path: "/"})
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := config.Default()
	res, err := (&certAuth{}).Authenticate(context.Background(), srv.Client(), srv.URL, cfg, nil)
	if err != nil {
		t.Fatalf("证书认证非预期错误: %v", err)
	}
	if got, want := res.Cookies["webvpn"], "CERTSESSION"; got != want {
		t.Errorf("Cookies[webvpn] = %q, 期望 %q", got, want)
	}
	reqs := rec.snapshot()
	if len(reqs) != 2 {
		t.Fatalf("请求数 = %d, 期望 2: %+v", len(reqs), reqs)
	}
	if reqs[1].Method != http.MethodPost || reqs[1].Path != "/auth" {
		t.Errorf("请求[1] = %s %s, 期望 POST /auth", reqs[1].Method, reqs[1].Path)
	}
	if got, want := reqs[1].WebVPNContext, "SID123"; got != want {
		t.Errorf("POST 携带的 webvpncontext = %q, 期望 %q", got, want)
	}
}
