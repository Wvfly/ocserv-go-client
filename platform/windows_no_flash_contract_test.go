// Package platform 静态契约测试：守护 Windows 后台运行（-D）时外部命令不得闪窗。
// 本机无法直接观察控制台窗口，故采用读源码断言的静态测试：
// 一旦把 CREATE_NO_WINDOW 从执行路径移除，或误与 DETACHED_PROCESS 同设，
// 该测试立即失败。无 build tag，Windows/Linux 下均执行静态检查。
package platform

import (
	"os"
	"regexp"
	"testing"
)

// readSourceBody 读取源文件并返回第一个匹配 re 的文本；找不到即契约漂移。
func readSourceBody(t *testing.T, file string, re *regexp.Regexp) string {
	t.Helper()
	src, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", file, err)
	}
	body := re.FindString(string(src))
	if body == "" {
		t.Fatalf("%s 中未找到目标函数/变量定义，契约漂移", file)
	}
	return body
}

// TestWindowsDefaultCommandRunnerNoFlash 断言 netsh/ipconfig 执行器设置
// CREATE_NO_WINDOW，且不与 DETACHED_PROCESS 同设（两者互斥，Windows 会报错）。
func TestWindowsDefaultCommandRunnerNoFlash(t *testing.T) {
	body := readSourceBody(t, "windows_netsh.go",
		regexp.MustCompile(`(?s)var\s+defaultCommandRunner\b.*?\n\}`))

	if !regexp.MustCompile(`\bCREATE_NO_WINDOW\b`).MatchString(body) {
		t.Errorf("defaultCommandRunner 必须设置 CREATE_NO_WINDOW，避免后台进程执行 netsh/ipconfig 时闪窗；实际: %q", body)
	}
	if regexp.MustCompile(`\bDETACHED_PROCESS\b`).MatchString(body) {
		t.Errorf("defaultCommandRunner 不得设置 DETACHED_PROCESS（与 CREATE_NO_WINDOW 互斥，同设创建进程失败）；实际: %q", body)
	}
}

// TestDiagnosticsDefaultRunnerPlatformSplit 断言 diagnostics.DefaultRunner 已按平台拆分：
// Windows 版抑制控制台窗口，非 Windows 版保持裸 exec 语义。
func TestDiagnosticsDefaultRunnerPlatformSplit(t *testing.T) {
	fnRe := regexp.MustCompile(`(?s)func\s+DefaultRunner\b.*?\n\}`)

	win := readSourceBody(t, "../diagnostics/runner_windows.go", fnRe)
	if !regexp.MustCompile(`\bCREATE_NO_WINDOW\b`).MatchString(win) {
		t.Errorf("Windows DefaultRunner 必须设置 CREATE_NO_WINDOW 以避免只读命令闪窗；实际: %q", win)
	}

	other := readSourceBody(t, "../diagnostics/runner_other.go", fnRe)
	if regexp.MustCompile(`\bCREATE_NO_WINDOW\b`).MatchString(other) {
		t.Errorf("非 Windows DefaultRunner 不应设置 CREATE_NO_WINDOW（保持裸 exec 语义）；实际: %q", other)
	}
}
