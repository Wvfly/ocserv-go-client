package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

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

// withFailConfirmPolls 在测试期间设置“连续失败确认”阈值，结束时恢复。
// 生产默认 2；设为 1 可保持既有“单轮即弹”断言不变。
func withFailConfirmPolls(t *testing.T, n int) {
	t.Helper()
	orig := statusFailConfirmPolls
	statusFailConfirmPolls = n
	t.Cleanup(func() { statusFailConfirmPolls = orig })
}

// withPollInterval 在测试期间设置轮询间隔，结束时恢复。
// 用极小值驱动多轮确认，避免真实等待 1 秒。
func withPollInterval(t *testing.T, d time.Duration) {
	t.Helper()
	orig := statusPollInterval
	statusPollInterval = d
	t.Cleanup(func() { statusPollInterval = orig })
}

// sequenceStatusServer 按序返回 /api/status 响应：第 i 次请求返回 bodies[min(i, len-1)]，
// 并可通过返回的计数函数读取实际请求次数。用于驱动多轮确认逻辑且断言 watcher 何时退出。
func sequenceStatusServer(t *testing.T, bodies ...string) (*httptest.Server, func() int) {
	t.Helper()
	var mu sync.Mutex
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/status" {
			t.Errorf("路径 = %s，期望 /api/status", r.URL.Path)
		}
		mu.Lock()
		requests++
		idx := requests - 1
		mu.Unlock()
		if len(bodies) == 0 {
			_, _ = w.Write([]byte(statusBody(false, "", "")))
			return
		}
		if idx >= len(bodies) {
			idx = len(bodies) - 1
		}
		_, _ = w.Write([]byte(bodies[idx]))
	}))
	t.Cleanup(srv.Close)
	return srv, func() int {
		mu.Lock()
		defer mu.Unlock()
		return requests
	}
}

// TestWatchStatusPageFailedCertificateShowsGuidance 证明：后端 failed + 证书错误文本时，
// watcher 在登录页弹一次错误，文案含脱敏原文与“跳过证书校验”引导。
func TestWatchStatusPageFailedCertificateShowsGuidance(t *testing.T) {
	withFailConfirmPolls(t, 1) // 旧断言：单轮失败即弹提示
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
	withFailConfirmPolls(t, 1) // 旧断言：单轮失败即弹提示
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
	withFailConfirmPolls(t, 1) // 旧断言：单轮失败即弹提示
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
	withFailConfirmPolls(t, 1) // 旧断言：单轮失败即弹提示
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

// TestWatchStatusPageResidualFailedThenConnected 是本次真机 bug 的核心回归守护：
// 凭据提交后 /api/status 仍残留上一次 failed，但下一轮后端已 connected。
// 旧逻辑首轮读到残留失败即弹提示并退出 watcher，导致后端连上后无人切页；
// 新逻辑必须撑到第 2 轮读到 connected 并走到切页分支。
func TestWatchStatusPageResidualFailedThenConnected(t *testing.T) {
	withPollInterval(t, time.Millisecond)
	withFailConfirmPolls(t, 2)

	srv, requests := sequenceStatusServer(t,
		statusBody(false, "failed", "上一轮残留的证书失败"),
		statusBody(true, "connected", ""),
	)

	var msgs []string
	restore := stubShowLoginError(func(msg string) { msgs = append(msgs, msg) })
	defer restore()

	shell := &desktopShell{ctx: context.Background()}
	shell.mu.Lock()
	shell.onStatusPage = true // 已在状态页：跳过真实窗口操作；请求次数证明走到了切页分支
	shell.mu.Unlock()

	shell.watchStatusPage(srv.URL)

	if got := requests(); got != 2 {
		t.Fatalf("/api/status 请求次数 = %d，期望 2（残留单轮 failed 不应让 watcher 首轮退出）", got)
	}
	if len(msgs) != 0 {
		t.Fatalf("残留单轮 failed 不应弹提示，实际 %v", msgs)
	}
	shell.mu.RLock()
	shown := shell.lastShownError
	shell.mu.RUnlock()
	if shown != "" {
		t.Fatalf("残留失败不应写入 lastShownError，实际 %q", shown)
	}
}

// TestWatchStatusPageConsecutiveSameFailureNotifiedOnce 证明：连续两轮相同失败
// 达到阈值后只弹一次提示并退出 watcher（保持“真失败后退出、靠下次提交唤醒”语义）。
func TestWatchStatusPageConsecutiveSameFailureNotifiedOnce(t *testing.T) {
	withPollInterval(t, time.Millisecond)
	withFailConfirmPolls(t, 2)

	const reason = "authentication failed: 用户名或密码错误"
	srv, requests := sequenceStatusServer(t,
		statusBody(false, "failed", reason),
		statusBody(false, "failed", reason),
		statusBody(true, "connected", ""), // 若 watcher 未按时退出会读到并放大请求次数
	)

	var msgs []string
	restore := stubShowLoginError(func(msg string) { msgs = append(msgs, msg) })
	defer restore()

	shell := &desktopShell{ctx: context.Background()}
	shell.watchStatusPage(srv.URL)

	if got := requests(); got != 2 {
		t.Fatalf("/api/status 请求次数 = %d，期望 2（连续两轮确认后即退出）", got)
	}
	if len(msgs) != 1 || msgs[0] != reason {
		t.Fatalf("确认失败发提示 = %v，期望仅一次且文案为 %q", msgs, reason)
	}
}

// TestWatchStatusPageDifferentFailuresRestartConfirmation 证明：上一轮残留失败 A
// 与本轮真失败 B 不同时，不误弹 A，计数从 B 重新开始，连续两轮 B 才弹 B。
func TestWatchStatusPageDifferentFailuresRestartConfirmation(t *testing.T) {
	withPollInterval(t, time.Millisecond)
	withFailConfirmPolls(t, 2)

	const residual = "上一轮残留的错误 A"
	const real = "本轮真实失败 B"
	srv, requests := sequenceStatusServer(t,
		statusBody(false, "failed", residual), // 第 1 轮：残留 A，pending=A, count=1
		statusBody(false, "failed", real),     // 第 2 轮：真失败 B，A!=B → pending=B, count 重置为 1
		statusBody(false, "failed", real),     // 第 3 轮：B==B → count=2，确认并弹 B
		statusBody(true, "connected", ""),
	)

	var msgs []string
	restore := stubShowLoginError(func(msg string) { msgs = append(msgs, msg) })
	defer restore()

	shell := &desktopShell{ctx: context.Background()}
	shell.watchStatusPage(srv.URL)

	if got := requests(); got != 3 {
		t.Fatalf("/api/status 请求次数 = %d，期望 3（前两轮不同失败不应确认）", got)
	}
	if len(msgs) != 1 || msgs[0] != real {
		t.Fatalf("发提示 = %v，期望仅一次且文案为本轮真实失败 %q（不应误弹残留 %q）", msgs, real, residual)
	}
	shell.mu.RLock()
	shown := shell.lastShownError
	shell.mu.RUnlock()
	if shown != real {
		t.Fatalf("lastShownError = %q，期望 %q", shown, real)
	}
}

// TestWatchStatusPageOtherStatusResetsConfirmation 证明：非失败状态（reconnecting）
// 会清空连续失败计数，其后再次出现的相同失败必须重新累计两轮才确认。
func TestWatchStatusPageOtherStatusResetsConfirmation(t *testing.T) {
	withPollInterval(t, time.Millisecond)
	withFailConfirmPolls(t, 2)

	const reason = "authentication failed: 密码错误"
	srv, requests := sequenceStatusServer(t,
		statusBody(false, "failed", reason),   // 第 1 轮：pending=A, count=1
		statusBody(false, "reconnecting", ""), // 第 2 轮：非 failed → 清零
		statusBody(false, "failed", reason),   // 第 3 轮：重新 pending=A, count=1
		statusBody(false, "failed", reason),   // 第 4 轮：count=2，确认
		statusBody(true, "connected", ""),
	)

	count := 0
	restore := stubShowLoginError(func(string) { count++ })
	defer restore()

	shell := &desktopShell{ctx: context.Background()}
	shell.watchStatusPage(srv.URL)

	if got := requests(); got != 4 {
		t.Fatalf("/api/status 请求次数 = %d，期望 4（中间非 failed 应清零重计）", got)
	}
	if count != 1 {
		t.Fatalf("发提示次数 = %d，期望 1", count)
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
