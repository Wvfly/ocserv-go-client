// Package daemon 静态契约测试：锁定「-D 后台启动 ready 信号机制」的 Unix 全链路约定。
// 本机为 Windows，daemon_unix.go（//go:build !windows）不参与编译，无法直接跑运行时测试，
// 故采用读源码断言：Unix 侧实现一旦漂移（漏开 fd4、漏超时、漏 Kill 清理、漏前台 no-op 守卫），
// 或公共钩子/成功点埋点被删，这些测试立即失败。
package daemon

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// readSource 读取相对当前测试包目录的源码文件，失败即终止测试。
func readSource(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", name, err)
	}
	return string(data)
}

// TestPublicReadyHookContract 断言公共钩子在 daemon.go 中逐字实现：
// 常量值、Once 语义、以及 ready/failed 两条上报分支的固定 kind。
func TestPublicReadyHookContract(t *testing.T) {
	src := readSource(t, "daemon.go")
	for _, want := range []string{
		"DefaultReadyTimeout = 30 * time.Second",
		"ReadyFD = 4",
		"childSignalOnce sync.Once",
		`childSignalOnce.Do(func() { childSignalPlatform("ready", "") })`,
		`childSignalOnce.Do(func() { childSignalPlatform("failed", reason) })`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("daemon.go 缺少公共契约 %q", want)
		}
	}
}

// TestUnixReadyPipeContract 断言 Spawn 用 ExtraFiles 传两个 fd（fd3 凭据读、fd4 ready 写），
// 且父进程用 DefaultReadyTimeout 设置读超时，防止子进程崩溃时永久阻塞。
func TestUnixReadyPipeContract(t *testing.T) {
	src := readSource(t, "daemon_unix.go")

	if !regexp.MustCompile(`cmd\.ExtraFiles\s*=\s*\[\]\*os\.File\{credR,\s*readyW\}`).MatchString(src) {
		t.Error("cmd.ExtraFiles 必须按 {credR, readyW} 顺序传入（fd3=凭据读、fd4=ready 写）")
	}
	if !regexp.MustCompile(`readyR,\s*readyW,\s*err\s*:=\s*os\.Pipe\(\)`).MatchString(src) {
		t.Error("Spawn 必须创建 ready 管道 readyR/readyW")
	}
	if !strings.Contains(src, "SetReadDeadline") || !strings.Contains(src, "DefaultReadyTimeout") {
		t.Error("父进程等待 ready 必须用 DefaultReadyTimeout 设置 SetReadDeadline 超时")
	}
	// 成功文案需体现"已连接"，失败/超时需有明确中文报错，杜绝误报成功。
	for _, want := range []string{"后台进程已连接 pid=%d", "后台连接失败", "等待后台连接就绪超时"} {
		if !strings.Contains(src, want) {
			t.Errorf("daemon_unix.go 缺少结果文案 %q", want)
		}
	}
}

// TestUnixChildSignalContract 断言子进程信号实现：前台 no-op 守卫、fd4 写通道、
// ready/failed 两类协议，以及 reason 的换行剥离。
func TestUnixChildSignalContract(t *testing.T) {
	src := readSource(t, "daemon_unix.go")

	if !regexp.MustCompile(`func childSignalPlatform\(kind, reason string\)`).MatchString(src) {
		t.Error("daemon_unix.go 必须实现 childSignalPlatform(kind, reason string)")
	}
	if !regexp.MustCompile(`if\s+!IsChild\(\)\s*\{\s*return\s*\}`).MatchString(src) {
		t.Error("childSignalPlatform 必须先做 !IsChild() 前台 no-op 守卫")
	}
	if !strings.Contains(src, `os.NewFile(uintptr(ReadyFD)`) {
		t.Error("childSignalPlatform 必须用 ReadyFD(fd4) 构造写文件")
	}
	if !regexp.MustCompile(`WriteString\(kind\s*\+\s*" "\s*\+\s*reason\s*\+\s*"\\n"\)`).MatchString(src) {
		t.Error("childSignalPlatform 写协议必须是 kind + 空格 + reason + 换行")
	}
	if !strings.Contains(src, `strings.ReplaceAll`) {
		t.Error("childSignalPlatform 必须剥离 reason 中的换行/控制字符")
	}
}

// TestUnixKillAndCleanupContract 断言失败路径 Kill + Wait 回收 + RemovePID + state.Clear 齐备。
func TestUnixKillAndCleanupContract(t *testing.T) {
	src := readSource(t, "daemon_unix.go")

	if !regexp.MustCompile(`func killAndCleanup\(cmd \*exec\.Cmd\)`).MatchString(src) {
		t.Error("daemon_unix.go 必须实现 killAndCleanup(cmd *exec.Cmd)")
	}
	for _, want := range []string{
		"cmd.Process.Kill()",
		"cmd.Process.Wait()",
		"RemovePID()",
		"state.Clear()",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("killAndCleanup 缺少清理动作 %q", want)
		}
	}
}

// TestSessionSignalsReadyAtSavePoint 断言 session.go 在 state.Save 成功点（s.stateOK = true 之后）
// 调用 daemon.SignalChildReady，且全程只调用一次（只在成功点发）。
func TestSessionSignalsReadyAtSavePoint(t *testing.T) {
	src := readSource(t, filepath.Join("..", "session", "session.go"))

	if !strings.Contains(src, "if err := state.Save(st); err != nil {") {
		t.Error("session.go 未找到 state.Save 成功点判据")
	}
	// 允许 stateOK 与 SignalChildReady 之间有注释行（限定在 300 字节内，避免跨作用域误匹配）。
	re := regexp.MustCompile(`(?s)s\.stateOK\s*=\s*true.{0,300}?daemon\.SignalChildReady\(\)`)
	if !re.MatchString(src) {
		t.Error("session.go 必须在 s.stateOK = true（state.Save 成功点）之后调用 daemon.SignalChildReady()")
	}
	if n := strings.Count(src, "daemon.SignalChildReady()"); n != 1 {
		t.Errorf("session.go 中 daemon.SignalChildReady() 调用次数 = %d, 期望 1（仅成功点）", n)
	}
}

// TestWindowsWritePIDFailureFallsThroughToCleanup 锁定 P1 修复：
// Windows 成功路径 case "ready" 中若 WritePID 失败，必须落入统一失败兜底清理
// （Kill + Wait + RemovePID + state.Clear），绝不能裸 return 0, err——
// 否则子进程已 state.Save 却无 PID 文件，status 谎报连接中且无法干净断开。
// 用正则在 case "ready" 分支范围内精确匹配 break，避免被别处的 return 或注释字面量误满足。
func TestWindowsWritePIDFailureFallsThroughToCleanup(t *testing.T) {
	src := readSource(t, "daemon_windows.go")

	// 截取 case "ready": 到下一个 case "failed": 之间的分支体。
	re := regexp.MustCompile(`(?s)case "ready":(.*?)case "failed":`)
	m := re.FindStringSubmatch(src)
	if m == nil {
		t.Fatal("daemon_windows.go 未找到 case \"ready\" 分支，契约漂移")
	}
	body := m[1]
	if !strings.Contains(body, "WritePID(pid)") {
		t.Error("case \"ready\" 分支必须调用 WritePID(pid)")
	}
	// WritePID 失败分支必须 break（跳出 switch 落入兜底），不能是裸 return 0, err。
	if !regexp.MustCompile(`if err := WritePID\(pid\); err != nil`).MatchString(body) {
		t.Error("case \"ready\" 未找到 WritePID 失败判据")
	}
	if !regexp.MustCompile(`(?s)err != nil \{.*?break`).MatchString(body) {
		t.Error("WritePID 失败后必须 break 落入统一失败清理，不能裸 return 0, err（P1 回归）")
	}
	// 兜底清理四件套必须存在（在 case 之后的统一失败段）。
	for _, want := range []string{
		"cmd.Process.Kill()",
		"cmd.Process.Wait()",
		"RemovePID()",
		"state.Clear()",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("daemon_windows.go 失败兜底缺少清理动作 %q", want)
		}
	}
}
