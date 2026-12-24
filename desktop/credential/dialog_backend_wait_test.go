package credential

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/govpn/ocserv-go-client/desktop/attach"
)

// stubBackendWait 注入所有后端等待相关依赖，确保单测零真实 sleep、零真实 IPC/HTTP、
// 不触碰真实用户偏好目录。
func stubBackendWait(t *testing.T) {
	t.Helper()
	origTimeout := backendReadyTimeout
	origInterval := backendReadyPollInterval
	origMarker := readBackendMarker
	origAlive := checkBackendAlive
	origWaitMsg := showBackendWaitMessage
	origErrMsg := showDirectLoginError
	origLogHint := backendLogHint
	origSend := directSendCredential
	origPost := directPostConnect
	origPrefs := prefsPathFn
	t.Cleanup(func() {
		backendReadyTimeout = origTimeout
		backendReadyPollInterval = origInterval
		readBackendMarker = origMarker
		checkBackendAlive = origAlive
		showBackendWaitMessage = origWaitMsg
		showDirectLoginError = origErrMsg
		backendLogHint = origLogHint
		directSendCredential = origSend
		directPostConnect = origPost
		prefsPathFn = origPrefs
	})

	backendReadyTimeout = 60 * time.Millisecond
	backendReadyPollInterval = 2 * time.Millisecond
	backendLogHint = func() string {
		return filepath.Join(t.TempDir(), "ui-daemon.log") + " 与 " +
			filepath.Join(t.TempDir(), "desktop.log")
	}
	prefsPathFn = func() string { return filepath.Join(t.TempDir(), "prefs.json") }
	showBackendWaitMessage = func(application.Window, string) {}
	showDirectLoginError = func(application.Window, string) {}
}

// TestSubmitLoginDirectlyWaitsForDelayedMarker 验证 marker 延迟出现时最终成功，
// 且等待期间展示授权提示、sendCredential 与 postConnect 按原顺序执行。
func TestSubmitLoginDirectlyWaitsForDelayedMarker(t *testing.T) {
	stubBackendWait(t)
	backendReadyTimeout = 500 * time.Millisecond

	calls := 0
	readBackendMarker = func() (*attach.BackendInfo, error) {
		calls++
		if calls < 3 {
			return nil, fmt.Errorf("读取 ui-daemon 标记文件失败: no such file or directory")
		}
		return &attach.BackendInfo{PID: 4242, Port: 18300}, nil
	}
	aliveCalls := 0
	checkBackendAlive = func(_ context.Context, port int) bool {
		aliveCalls++
		return port == 18300
	}
	var waitMsgs []string
	showBackendWaitMessage = func(_ application.Window, msg string) { waitMsgs = append(waitMsgs, msg) }
	var errMsgs []string
	showDirectLoginError = func(_ application.Window, msg string) { errMsgs = append(errMsgs, msg) }

	var order []string
	var sentPID int
	var sentPassword string
	directSendCredential = func(pid int, c Credentials) error {
		order = append(order, "send")
		sentPID = pid
		sentPassword = c.Password
		return nil
	}
	directPostConnect = func(c Credentials, _ localPrefs) error {
		order = append(order, "post")
		if c.Password != "" {
			t.Errorf("postConnect 请求体不得携带密码，实际 %q", c.Password)
		}
		return nil
	}

	submitLoginDirectly(Credentials{Password: "secret", Remember: false}, nil)

	if len(waitMsgs) == 0 || waitMsgs[0] != backendWaitMessage {
		t.Fatalf("等待提示 = %q，期望 %q", waitMsgs, backendWaitMessage)
	}
	if len(errMsgs) != 0 {
		t.Fatalf("成功路径不应报错: %q", errMsgs)
	}
	if calls < 3 || aliveCalls == 0 {
		t.Errorf("marker/alive 轮询次数异常: calls=%d alive=%d", calls, aliveCalls)
	}
	if sentPID != 4242 || sentPassword != "secret" {
		t.Errorf("sendCredential = (pid=%d, password=%q)", sentPID, sentPassword)
	}
	if strings.Join(order, ",") != "send,post" {
		t.Errorf("提交链路顺序 = %q，期望 send,post", order)
	}
}

// TestSubmitLoginDirectlyTimeoutShowsActionableHint 验证 marker 一直缺失时超时提示
// 含错误摘要、密码框授权提示与两份日志路径，且不裸露原始 Go 路径错误、不误报成功。
func TestSubmitLoginDirectlyTimeoutShowsActionableHint(t *testing.T) {
	stubBackendWait(t)
	const rawPath = "/Users/testuser/Library/Application Support/govpn/ui-daemon.json"
	readBackendMarker = func() (*attach.BackendInfo, error) {
		return nil, fmt.Errorf("读取 ui-daemon 标记文件 %s 失败: open %s: no such file or directory", rawPath, rawPath)
	}
	checkBackendAlive = func(context.Context, int) bool { return false }
	var waitMsgs, errMsgs []string
	showBackendWaitMessage = func(_ application.Window, msg string) { waitMsgs = append(waitMsgs, msg) }
	showDirectLoginError = func(_ application.Window, msg string) { errMsgs = append(errMsgs, msg) }
	sendCalled, postCalled := false, false
	directSendCredential = func(int, Credentials) error { sendCalled = true; return nil }
	directPostConnect = func(Credentials, localPrefs) error { postCalled = true; return nil }

	submitLoginDirectly(Credentials{Password: "secret", Remember: false}, nil)

	if len(waitMsgs) == 0 || waitMsgs[0] != backendWaitMessage {
		t.Fatalf("等待提示 = %q，期望 %q", waitMsgs, backendWaitMessage)
	}
	if len(errMsgs) != 1 {
		t.Fatalf("超时应仅展示一条可操作提示，实际 %q", errMsgs)
	}
	msg := errMsgs[0]
	for _, want := range []string{
		"标记文件尚未生成", "系统密码框", "ui-daemon.log", "desktop.log",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("超时提示缺少 %q: %s", want, msg)
		}
	}
	if strings.Contains(msg, rawPath) || strings.Contains(msg, "no such file or directory") {
		t.Errorf("超时提示不得裸露原始 Go 路径错误: %s", msg)
	}
	if sendCalled || postCalled {
		t.Error("后端未就绪时不得调用 sendCredential/postConnect")
	}
}

// TestSubmitLoginDirectlyImmediateMarkerNoRegression 验证原有登录提交链路零回归：
// marker 有效且后端判活成功时，立即走 sendCredential → postConnect，无等待提示。
func TestSubmitLoginDirectlyImmediateMarkerNoRegression(t *testing.T) {
	stubBackendWait(t)
	readBackendMarker = func() (*attach.BackendInfo, error) {
		return &attach.BackendInfo{PID: 9001, Port: 18300}, nil
	}
	checkBackendAlive = func(context.Context, int) bool { return true }
	var waitMsgs, errMsgs []string
	showBackendWaitMessage = func(_ application.Window, msg string) { waitMsgs = append(waitMsgs, msg) }
	showDirectLoginError = func(_ application.Window, msg string) { errMsgs = append(errMsgs, msg) }

	var order []string
	directSendCredential = func(pid int, c Credentials) error {
		if pid != 9001 || c.Password != "secret" {
			t.Errorf("sendCredential 入参异常: pid=%d password=%q", pid, c.Password)
		}
		order = append(order, "send")
		return nil
	}
	directPostConnect = func(c Credentials, _ localPrefs) error {
		if c.Password != "" {
			t.Errorf("postConnect 不得携带密码: %q", c.Password)
		}
		order = append(order, "post")
		return nil
	}

	submitLoginDirectly(Credentials{Password: "secret", Remember: false}, nil)

	if len(waitMsgs) != 0 {
		t.Errorf("后端已就绪时不应展示等待提示: %q", waitMsgs)
	}
	if len(errMsgs) != 0 {
		t.Errorf("成功路径不应报错: %q", errMsgs)
	}
	if strings.Join(order, ",") != "send,post" {
		t.Errorf("提交链路顺序 = %q，期望 send,post", order)
	}
}

// TestBackendErrorSummaryAndLogHint 验证错误摘要不含路径且日志提示由运行时推导。
func TestBackendErrorSummaryAndLogHint(t *testing.T) {
	if got := backendErrorSummary(os.ErrNotExist); got != "标记文件尚未生成" {
		t.Errorf("os.ErrNotExist 摘要 = %q", got)
	}
	if got := backendErrorSummary(errors.New("permission denied")); got != "标记文件无访问权限" {
		t.Errorf("permission 摘要 = %q", got)
	}
	if got := backendErrorSummary(nil); got != "标记文件尚未生成" {
		t.Errorf("nil 摘要 = %q", got)
	}
	hint := defaultBackendLogHint()
	if !strings.Contains(hint, "ui-daemon.log") || !strings.Contains(hint, "desktop.log") {
		t.Errorf("日志提示缺少文件名: %q", hint)
	}
	if strings.Contains(hint, "testuser") {
		t.Errorf("日志提示不得硬编码用户名: %q", hint)
	}
}
