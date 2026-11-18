package auth

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/logger"
)

// responseWithCookies 用给定的 Set-Cookie 头构造响应。
func responseWithCookies(cookies ...string) *http.Response {
	h := http.Header{}
	for _, c := range cookies {
		h.Add("Set-Cookie", c)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: h}
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// TestExtractCookiesConcatenatesSameName 验证多个同名 Set-Cookie 的分块被拼接而非覆盖。
func TestExtractCookiesConcatenatesSameName(t *testing.T) {
	resp := responseWithCookies(
		"webvpn=PART1; Path=/; HttpOnly",
		"webvpn=PART2; Path=/; HttpOnly",
		"other=ok; Path=/",
	)
	cookies := ExtractCookies(resp)
	if got, want := cookies["webvpn"], "PART1PART2"; got != want {
		t.Errorf("拼接后的 webvpn = %q, 期望 %q", got, want)
	}
	if got, want := cookies["other"], "ok"; got != want {
		t.Errorf("other = %q, 期望 %q", got, want)
	}
	values := ExtractCookieValues(resp)
	if got, want := len(values["webvpn"]), 2; got != want {
		t.Errorf("webvpn 分块数 = %d, 期望 %d", got, want)
	}
	if got, want := JoinCookieValues(values["webvpn"]), "PART1PART2"; got != want {
		t.Errorf("JoinCookieValues = %q, 期望 %q", got, want)
	}
}

// TestExtractCookiesPackedSameName 验证同一条 Set-Cookie 头里用分号串联的
// 同名 cookie 也能被完整保留（Go 标准库会把第二个当成属性丢弃）。
func TestExtractCookiesPackedSameName(t *testing.T) {
	resp := responseWithCookies("webvpn=PART1; webvpn=PART2; Path=/")
	cookies := ExtractCookies(resp)
	if got, want := cookies["webvpn"], "PART1PART2"; got != want {
		t.Errorf("拼接后的 webvpn = %q, 期望 %q", got, want)
	}
}

// TestExtractCookiesSemicolonList 验证 "包含 webvpn 的分号分隔 cookie 列表" 也能保留全部项。
func TestExtractCookiesSemicolonList(t *testing.T) {
	resp := responseWithCookies("webvpn=ABC; token=XYZ; Path=/")
	cookies := ExtractCookies(resp)
	if got, want := cookies["webvpn"], "ABC"; got != want {
		t.Errorf("webvpn = %q, 期望 %q", got, want)
	}
	if got, want := cookies["token"], "XYZ"; got != want {
		t.Errorf("token = %q, 期望 %q", got, want)
	}
}

// TestExtractCookieValuesMixedLinesKeepByteOrder 回归：打包行与独立行混合时，
// 同名值必须严格按原始字节出现顺序排列（P1、P2 来自同一行，P3 来自后续行）。
func TestExtractCookieValuesMixedLinesKeepByteOrder(t *testing.T) {
	resp := responseWithCookies(
		"webvpn=P1; webvpn=P2; Path=/",
		"webvpn=P3; Path=/",
		"lang=en; Path=/",
	)
	values := ExtractCookieValues(resp)
	want := []string{"P1", "P2", "P3"}
	got := values["webvpn"]
	if len(got) != len(want) {
		t.Fatalf("webvpn 分块数 = %d, 期望 %d, got %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("webvpn[%d] = %q, 期望 %q（完整: %v）", i, got[i], want[i], got)
		}
	}
	if joined := JoinCookieValues(got); joined != "P1P2P3" {
		t.Errorf("拼接结果 = %q, 期望 P1P2P3", joined)
	}
}

// TestExtractCookieValuesQuotedSegment 验证引号内的分号不会被误切分。
func TestExtractCookieValuesQuotedSegment(t *testing.T) {
	resp := responseWithCookies(`webvpn="P1;P2"; Path=/`)
	values := ExtractCookieValues(resp)
	if got, want := JoinCookieValues(values["webvpn"]), "P1;P2"; got != want {
		t.Errorf("带引号分块拼接 = %q, 期望 %q", got, want)
	}
}

// TestNewAuthResultFromResponse 验证 AuthResult 的三种 cookie 表达都保留完整分块值。
func TestNewAuthResultFromResponse(t *testing.T) {
	resp := responseWithCookies(
		"webvpn=PART1; Path=/",
		"webvpn=PART2; Path=/",
		"other=ok; Path=/",
	)
	result := NewAuthResultFromResponse(resp)
	if result == nil {
		t.Fatal("NewAuthResultFromResponse 返回 nil")
	}
	if got, want := result.SessionID, "PART1PART2"; got != want {
		t.Errorf("SessionID = %q, 期望完整拼接值 %q", got, want)
	}
	if got, want := result.CookieHeader, "other=ok; webvpn=PART1PART2"; got != want {
		t.Errorf("CookieHeader = %q, 期望 %q", got, want)
	}
	if got := len(result.CookieValues["webvpn"]); got != 2 {
		t.Errorf("CookieValues[webvpn] 分块数 = %d, 期望 2", got)
	}
	names := result.CookieNames()
	if !containsString(names, "webvpn") || !containsString(names, "other") {
		t.Errorf("CookieNames() = %v, 期望包含 webvpn 与 other", names)
	}
	if containsString(names, "PART1PART2") {
		t.Errorf("CookieNames() 不应包含 cookie 值: %v", names)
	}
}

// TestUserpassAuthPreservesSplitCookies 端到端验证 userpass 认证路径不再丢失 webvpn 分块。
func TestUserpassAuthPreservesSplitCookies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "webvpn=AAA; Path=/; HttpOnly")
		w.Header().Add("Set-Cookie", "webvpn=BBB; Path=/; HttpOnly")
		w.Header().Add("Set-Cookie", "lang=en; Path=/")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Username = "alice"
	cfg.Password = "secret"
	res, err := (&userpassAuth{}).Authenticate(context.Background(), srv.Client(), srv.URL, cfg, nil)
	if err != nil {
		t.Fatalf("Authenticate() 非预期错误: %v", err)
	}
	if got, want := res.SessionID, "AAABBB"; got != want {
		t.Errorf("SessionID = %q, 期望 %q", got, want)
	}
	if !strings.Contains(res.CookieHeader, "webvpn=AAABBB") {
		t.Errorf("CookieHeader = %q, 期望包含完整 webvpn 值", res.CookieHeader)
	}
	if got := len(res.CookieValues["webvpn"]); got != 2 {
		t.Errorf("webvpn 分块数 = %d, 期望 2", got)
	}
}

// TestAuthDebugLogsOnlyCookieNames 验证认证阶段 debug 日志只出现 cookie 名字，不出现值。
func TestAuthDebugLogsOnlyCookieNames(t *testing.T) {
	const secret = "VERY_SECRET_WEBVPN_VALUE"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "webvpn", Value: secret, Path: "/"})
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
	cfg.Password = "secret"
	if _, err := (&userpassAuth{}).Authenticate(context.Background(), srv.Client(), srv.URL, cfg, nil); err != nil {
		t.Fatalf("Authenticate() 非预期错误: %v", err)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "webvpn") {
		t.Errorf("debug 日志应包含 cookie 名字 webvpn: %s", logs)
	}
	if strings.Contains(logs, secret) {
		t.Errorf("debug 日志泄露了 cookie 值 %q: %s", secret, logs)
	}
}

// TestExtractCookiesNilResponse 验证 nil 响应不 panic。
func TestExtractCookiesNilResponse(t *testing.T) {
	if got := ExtractCookies(nil); len(got) != 0 {
		t.Errorf("nil 响应应返回空映射, 实际 %v", got)
	}
	if got := ExtractCookieValues(nil); len(got) != 0 {
		t.Errorf("nil 响应应返回空 CookieValues, 实际 %v", got)
	}
}
