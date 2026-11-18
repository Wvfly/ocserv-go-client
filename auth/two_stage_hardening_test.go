package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/cstp"
)

// hardeningRequest 记录一次认证请求的关键字段，用于严格断言两阶段流程。
type hardeningRequest struct {
	Method        string
	Path          string
	WebVPNContext string
	Authorization string
	BasicUser     string
	BasicPass     string
	BasicOK       bool
}

// hardeningRecorder 并发安全地收集测试服务器收到的请求。
type hardeningRecorder struct {
	mu   sync.Mutex
	seen []hardeningRequest
}

func (h *hardeningRecorder) record(r *http.Request) {
	x := hardeningRequest{Method: r.Method, Path: r.URL.Path}
	if ck, err := r.Cookie("webvpncontext"); err == nil {
		x.WebVPNContext = ck.Value
	}
	x.Authorization = r.Header.Get("Authorization")
	x.BasicUser, x.BasicPass, x.BasicOK = r.BasicAuth()
	h.mu.Lock()
	h.seen = append(h.seen, x)
	h.mu.Unlock()
}

func (h *hardeningRecorder) snapshot() []hardeningRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]hardeningRequest(nil), h.seen...)
}

// TestTwoStageMissingWebvpnErrorDoesNotLeakValue 验证失败路径的错误信息
// 只列出 cookie 名字（webvpncontext），绝不携带其真实值（会话令牌）。
// 对应验证点：cookie 值不泄漏（错误侧），成功判据必须有 webvpn。
func TestTwoStageMissingWebvpnErrorDoesNotLeakValue(t *testing.T) {
	const secretSID = "SID_SUPER_SECRET_VALUE_9876"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// GET / 与 POST /auth 都只下发 webvpncontext，永不下发 webvpn。
		http.SetCookie(w, &http.Cookie{Name: "webvpncontext", Value: secretSID, Path: "/"})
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
	msg := err.Error()
	if !strings.Contains(msg, "webvpn") {
		t.Errorf("错误信息应含 'webvpn' 字样: %v", err)
	}
	if !strings.Contains(msg, "webvpncontext") {
		t.Errorf("错误信息应列出 cookie 名字 webvpncontext: %v", err)
	}
	if strings.Contains(msg, secretSID) {
		t.Errorf("错误信息泄露了 webvpncontext 值 %q: %s", secretSID, msg)
	}
}

// TestHasWebvpnSuccessCriterion 直接验证成功判据谓词：
// 只有非空 webvpn 才算成功；nil、空、纯空白、仅 webvpncontext 都不算。
// 对应验证点：成功判据必须有 webvpn。
func TestHasWebvpnSuccessCriterion(t *testing.T) {
	cases := []struct {
		name string
		res  *AuthResult
		want bool
	}{
		{"nil结果", nil, false},
		{"空cookie映射", &AuthResult{Cookies: map[string]string{}}, false},
		{"仅webvpncontext", &AuthResult{Cookies: map[string]string{"webvpncontext": "SID"}}, false},
		{"webvpn空值", &AuthResult{Cookies: map[string]string{"webvpn": ""}}, false},
		{"webvpn纯空白", &AuthResult{Cookies: map[string]string{"webvpn": "   "}}, false},
		{"webvpn有值", &AuthResult{Cookies: map[string]string{"webvpncontext": "SID", "webvpn": "SESSION"}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasWebvpn(tc.res); got != tc.want {
				t.Errorf("hasWebvpn() = %t, 期望 %t (result=%+v)", got, tc.want, tc.res)
			}
		})
	}
}

// TestUserpassTwoStageSplitWebvpnInPost 验证两阶段流程中，POST /auth 响应
// 分块下发的 webvpn 能被按序拼接并识别为成功（v1.3 分块拼接兼容不被破坏）。
// 对应验证点：两阶段完整流程正确性 + 分块拼接不回退。
func TestUserpassTwoStageSplitWebvpnInPost(t *testing.T) {
	const sid = "SID123"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			http.SetCookie(w, &http.Cookie{Name: "webvpncontext", Value: sid, Path: "/"})
		} else {
			w.Header().Add("Set-Cookie", "webvpn=PART1; Path=/; HttpOnly")
			w.Header().Add("Set-Cookie", "webvpn=PART2; Path=/; HttpOnly")
			w.Header().Add("Set-Cookie", "lang=en; Path=/")
		}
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
	if got, want := res.Cookies["webvpn"], "PART1PART2"; got != want {
		t.Errorf("Cookies[webvpn] = %q, 期望 %q", got, want)
	}
	if got, want := res.SessionID, "PART1PART2"; got != want {
		t.Errorf("SessionID = %q, 期望 %q", got, want)
	}
	if !strings.Contains(res.CookieHeader, "webvpn=PART1PART2") {
		t.Errorf("CookieHeader = %q, 期望包含拼接后的完整 webvpn", res.CookieHeader)
	}
	if got := len(res.CookieValues["webvpn"]); got != 2 {
		t.Errorf("webvpn 分块数 = %d, 期望 2", got)
	}
}

// TestUserpassTwoStageBasicAuthOnGetAndPost 验证 Basic Auth 凭据在 GET / 与
// POST /auth 两步都携带（两阶段完整流程正确性）。
func TestUserpassTwoStageBasicAuthOnGetAndPost(t *testing.T) {
	rec := &hardeningRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if r.Method == http.MethodGet {
			http.SetCookie(w, &http.Cookie{Name: "webvpncontext", Value: "SID", Path: "/"})
		} else {
			http.SetCookie(w, &http.Cookie{Name: "webvpn", Value: "SESSION", Path: "/"})
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Username = "alice"
	cfg.Password = "s3cr3t"

	if _, err := (&userpassAuth{}).Authenticate(context.Background(), srv.Client(), srv.URL, cfg, nil); err != nil {
		t.Fatalf("Authenticate() 非预期错误: %v", err)
	}
	reqs := rec.snapshot()
	if len(reqs) != 2 {
		t.Fatalf("请求数 = %d, 期望 2: %+v", len(reqs), reqs)
	}
	for i, rq := range reqs {
		if !rq.BasicOK || rq.BasicUser != cfg.Username || rq.BasicPass != cfg.Password {
			t.Errorf("请求[%d](%s) Basic Auth = (ok=%t,user=%q,pass=%q), 期望 (%q,%q): %q",
				i, rq.Method, rq.BasicOK, rq.BasicUser, rq.BasicPass, cfg.Username, cfg.Password, rq.Authorization)
		}
	}
}

// incrementingResponder 每次返回不同的答案，用于驱动多步质询循环。
type incrementingResponder struct {
	mu    sync.Mutex
	count int
}

func (r *incrementingResponder) Respond(ctx context.Context, ch *Challenge) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.count++
	return fmt.Sprintf("answer-%d", r.count), nil
}

// TestUserpassChallengeLoopCapped 验证多步质询分支也被 maxAuthPostAttempts 限流：
// 服务端每次 POST 都返回新质询（X-Reason）， responder 每次给新答案，
// 仍不得无限循环，POST 次数上限为 3。
// 对应验证点：多步/防循环。
func TestUserpassChallengeLoopCapped(t *testing.T) {
	rec := &hardeningRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if r.Method == http.MethodGet {
			http.SetCookie(w, &http.Cookie{Name: "webvpncontext", Value: "SID", Path: "/"})
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("X-Reason", "need-answer")
		w.WriteHeader(http.StatusOK) // 永不下发 webvpn
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Username = "alice"
	cfg.Password = "s3cr3t"

	res, err := (&userpassAuth{}).Authenticate(context.Background(), srv.Client(), srv.URL, cfg, &incrementingResponder{})
	if err == nil {
		t.Fatalf("期望认证失败, 实际成功: %+v", res)
	}
	var posts int
	for _, rq := range rec.snapshot() {
		if rq.Method == http.MethodPost {
			posts++
		}
	}
	if posts != maxAuthPostAttempts {
		t.Errorf("POST 次数 = %d, 期望上限 %d", posts, maxAuthPostAttempts)
	}
}

// TestAuthResultCookieHeaderFeedsConnect 端到端验证：两阶段认证取得的 webvpn
// CookieHeader 原样注入 CSTP CONNECT 请求（v1.3 不回退的核心链路）。
// 若此处丢 cookie，CONNECT 就会命中 503 / no cookie found。
// 对应验证点：v1.3 不回退（CookieHeader → CONNECT 传递）。
func TestAuthResultCookieHeaderFeedsConnect(t *testing.T) {
	const header = "lang=en; webvpn=PART1PART2"
	res := &AuthResult{CookieHeader: header}
	req := cstp.BuildConnectRequestWithCookieHeader("https://vpn.example.com", config.Default(), res.CookieHeader)
	if got := req.Header.Get("Cookie"); got != header {
		t.Errorf("CONNECT Cookie = %q, 期望原样 %q", got, header)
	}
	if req.Method != http.MethodConnect || req.URL.Path != cstp.ConnectPath {
		t.Errorf("CONNECT 请求 = %s %s, 期望 CONNECT %s", req.Method, req.URL.Path, cstp.ConnectPath)
	}
}
