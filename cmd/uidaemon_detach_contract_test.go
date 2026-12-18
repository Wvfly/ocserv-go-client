package cmd

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// readUIDaemonSource 读取 cmd 包内源文件全文；文件缺失即契约漂移。
func readUIDaemonSource(t *testing.T, name string) string {
	t.Helper()
	src, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", name, err)
	}
	return string(src)
}

// uiDaemonFuncBody 返回源文件 src 中指定函数（首个匹配）的完整函数体文本。
func uiDaemonFuncBody(t *testing.T, src, name, file string) string {
	t.Helper()
	re := regexp.MustCompile(`(?s)func\s+` + regexp.QuoteMeta(name) + `\b.*?\n\}`)
	body := re.FindString(src)
	if body == "" {
		t.Fatalf("%s 中未找到函数 %s，契约漂移", file, name)
	}
	return body
}

// TestUIDaemonDetachConsoleContract 守护 ui-daemon 不再弹出 cmd 黑窗口：
// Windows 版必须重定向 logger 并调用 FreeConsole，非 Windows 版不得包含 FreeConsole，
// 且 runUIDaemon 必须在 ui.NewManager 之前调用 detachUIDaemonConsole。
// 采用读源码断言（无 build tag，Windows/Linux 均执行），与 platform 的闪窗契约风格一致。
func TestUIDaemonDetachConsoleContract(t *testing.T) {
	winSrc := readUIDaemonSource(t, "uidaemon_windows.go")
	otherSrc := readUIDaemonSource(t, "uidaemon_other.go")
	daemonSrc := readUIDaemonSource(t, "uidaemon.go")

	if !strings.Contains(winSrc, "//go:build windows") {
		t.Error("uidaemon_windows.go 必须声明 //go:build windows")
	}
	if !strings.Contains(otherSrc, "//go:build !windows") {
		t.Error("uidaemon_other.go 必须声明 //go:build !windows")
	}

	winBody := uiDaemonFuncBody(t, winSrc, "detachUIDaemonConsole", "uidaemon_windows.go")
	if !regexp.MustCompile(`NewProc\(\s*"FreeConsole"\s*\)`).MatchString(winSrc) {
		t.Error("Windows 实现必须通过 NewProc(\"FreeConsole\") 绑定 Windows API")
	}
	if !regexp.MustCompile(`\bfreeConsoleProc\.Call\s*\(`).MatchString(winBody) {
		t.Error("detachUIDaemonConsole 必须调用 freeConsoleProc.Call() 关闭控制台黑窗口")
	}
	if !regexp.MustCompile(`\bSetOutput\b`).MatchString(winBody) {
		t.Error("Windows detachUIDaemonConsole 必须先用 logger.SetOutput 把日志重定向到文件")
	}

	otherBody := uiDaemonFuncBody(t, otherSrc, "detachUIDaemonConsole", "uidaemon_other.go")
	if regexp.MustCompile(`\bFreeConsole\b`).MatchString(otherBody) {
		t.Error("非 Windows detachUIDaemonConsole 不得包含 FreeConsole")
	}

	runBody := uiDaemonFuncBody(t, daemonSrc, "runUIDaemon", "uidaemon.go")
	detachIdx := strings.Index(runBody, "detachUIDaemonConsole(")
	mgrIdx := strings.Index(runBody, "ui.NewManager(")
	if detachIdx < 0 {
		t.Error("runUIDaemon 必须调用 detachUIDaemonConsole")
	} else if mgrIdx < 0 || detachIdx > mgrIdx {
		t.Error("runUIDaemon 必须在 ui.NewManager 之前调用 detachUIDaemonConsole（越早关窗口越好）")
	}
}
