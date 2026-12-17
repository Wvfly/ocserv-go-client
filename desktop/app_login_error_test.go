package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// statusServer 返回一个只服务 /api/status 的桩后端，body 为完整 envelope JSON。
func statusServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/status" {
			t.Errorf("路径 = %s，期望 /api/status", r.URL.Path)
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// statusBody 构造 /api/status 的 envelope；lastError 为空时省略该字段。
func statusBody(connected bool, status, lastError string) string {
	le := ""
	if lastError != "" {
		// 失败文案来自后端且已脱敏，用 strconv.Quote 转义为合法 JSON 字符串。
		le = `,"last_error":` + strconv.Quote(lastError)
	}
	return fmt.Sprintf(`{"code":0,"data":{"connected":%t,"status":%q%s},"message":"ok"}`,
		connected, status, le)
}

// stubShowLoginError 替换“ExecJS 写登录卡片 DOM”注入点为记录调用，返回恢复函数
// （包级变量，测试不可并行）。测试断言的是写入文案与次数，不再假设 Dialog。
func stubShowLoginError(capture func(msg string)) func() {
	orig := showLoginErrorFn
	showLoginErrorFn = func(_ *application.WebviewWindow, msg string) { capture(msg) }
	return func() { showLoginErrorFn = orig }
}

// TestWatchStatusPageFailedCertificateShowsGuidance 证明：后端 failed + 证书错误文本时，
// watcher 在登录页弹一次错误，文案含脱敏原文与“跳过证书校验”引导。
func TestWatchStatusPageFailedCertificateShowsGuidance(t *testing.T) {
	const certErr = "session: 建立 CSTP TLS 连接失败: network error: TLS 握手失败: x509: certificate signed by unknown authority"
	srv := statusServer(t, statusBody(false, "failed", certErr))

	var msgs []string
	restore := stubShowLoginError(func(msg string) { msgs = append(msgs, msg) })
	defer restore()

	shell := &desktopShell{ctx: context.Background()}
	shell.watchStatusPage(srv.URL) // failed 终态首轮即发提示并返回

	if len(msgs) != 1 {
		t.Fatalf("发提示次数 = %d，期望 1", len(msgs))
	}
	if !strings.Contains(msgs[0], certErr) {
		t.Errorf("发提示文案缺少失败原文: %q", msgs[0])
	}
	if !strings.Contains(msgs[0], "跳过证书校验") {
		t.Errorf("证书失败发提示缺少可操作引导: %q", msgs[0])
	}
}

// TestWatchStatusPageFailedSameErrorNotifiedOnce 证明：相同失败原因只弹一次，
// 即便 watcher 被再次唤醒（每次 watchStatusPage 是一轮新的 watcher）。
func TestWatchStatusPageFailedSameErrorNotifiedOnce(t *testing.T) {
	srv := statusServer(t, statusBody(false, "failed", "x509: certificate signed by unknown authority"))

	count := 0
	restore := stubShowLoginError(func(string) { count++ })
	defer restore()

	shell := &desktopShell{ctx: context.Background()}
	shell.watchStatusPage(srv.URL)
	shell.watchStatusPage(srv.URL)

	if count != 1 {
		t.Fatalf("相同错误发提示次数 = %d，期望 1（去重）", count)
	}
}

// TestHandleRawMessageResetsErrorNotice 证明：收到新的 govpn:cred: 提交时清零去重标志，
// 使用户改配置重试后能再次看到失败原因。
func TestHandleRawMessageResetsErrorNotice(t *testing.T) {
	srv := statusServer(t, statusBody(false, "failed", "x509: certificate signed by unknown authority"))

	count := 0
	restore := stubShowLoginError(func(string) { count++ })
	defer restore()

	// baseURL 留空：startStatusWatch 会安全跳过，不启动真实 watcher。
	shell := &desktopShell{ctx: context.Background()}
	shell.watchStatusPage(srv.URL) // 第一次失败发提示
	if count != 1 {
		t.Fatalf("首次失败发提示次数 = %d，期望 1", count)
	}

	// 模拟用户重新提交凭据（撤回/重连消息前缀匹配即可清零标志）。
	shell.handleRawMessage(nil, credMessagePrefix+`{"server":"x","password":"y"}`, nil)
	shell.watchStatusPage(srv.URL) // 新一轮失败应能再次发提示

	if count != 2 {
		t.Fatalf("重新提交后发提示次数 = %d，期望 2", count)
	}
}

// TestWatchStatusPageConnectedDoesNotShowError 证明：connected=true 走切页路径，不弹错误；
// 通过置 onStatusPage=true 跳过真实窗口操作以隔离 GUI。
func TestWatchStatusPageConnectedDoesNotShowError(t *testing.T) {
	srv := statusServer(t, statusBody(true, "connected", ""))

	count := 0
	restore := stubShowLoginError(func(string) { count++ })
	defer restore()

	shell := &desktopShell{ctx: context.Background()}
	shell.mu.Lock()
	shell.onStatusPage = true // 已在状态页：跳过 switchToStatusPage，避免调用未初始化的 Wails 主线程。
	shell.mu.Unlock()
	shell.watchStatusPage(srv.URL)

	if count != 0 {
		t.Fatalf("连接成功不应弹错误，实际发提示 %d 次", count)
	}
}

// TestWatchStatusPageNonCertificateErrorNoGuidance 证明：非证书类失败只显示原文，不追加引导。
func TestWatchStatusPageNonCertificateErrorNoGuidance(t *testing.T) {
	const plainErr = "authentication failed: 用户名或密码错误"
	srv := statusServer(t, statusBody(false, "failed", plainErr))

	var msgs []string
	restore := stubShowLoginError(func(msg string) { msgs = append(msgs, msg) })
	defer restore()

	shell := &desktopShell{ctx: context.Background()}
	shell.watchStatusPage(srv.URL)

	if len(msgs) != 1 {
		t.Fatalf("发提示次数 = %d，期望 1", len(msgs))
	}
	if strings.Contains(msgs[0], "跳过证书校验") {
		t.Errorf("非证书错误不应追加证书引导: %q", msgs[0])
	}
	if !strings.Contains(msgs[0], plainErr) {
		t.Errorf("发提示文案缺少失败原文: %q", msgs[0])
	}
}

// TestIsCertificateError 覆盖证书特征的各关键词与大小写不敏感匹配。
func TestIsCertificateError(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"x509: certificate signed by unknown authority", true},
		{"TLS handshake failed", true},
		{"tls 握手失败", true},
		{"证书校验失败", true},
		{"CERTIFICATE_VERIFY_FAILED", true},
		{"authentication failed: 密码错误", false},
		{"", false},
	} {
		if got := isCertificateError(tc.in); got != tc.want {
			t.Errorf("isCertificateError(%q) = %v，期望 %v", tc.in, got, tc.want)
		}
	}
}
