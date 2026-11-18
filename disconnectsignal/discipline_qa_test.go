package disconnectsignal

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// repoRoot 定位模块根目录（go.mod 所在目录）。优先用 runtime.Caller，
// 若被 -trimpath 编译成相对路径则回退到当前工作目录向上查找，保证测试稳健。
func repoRoot(t *testing.T) string {
	t.Helper()
	findUp := func(start string) string {
		dir := start
		for i := 0; i < 8; i++ {
			if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
				return dir
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
		return ""
	}
	if _, file, _, ok := runtime.Caller(0); ok {
		if root := findUp(filepath.Dir(file)); root != "" {
			return root
		}
	}
	if cwd, err := os.Getwd(); err == nil {
		if root := findUp(cwd); root != "" {
			return root
		}
	}
	t.Fatal("未能定位模块根 go.mod")
	return ""
}

// readGoFiles 读取目录下所有非测试 .go 源码。
func readGoFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("读取目录 %s 失败: %v", dir, err)
	}
	out := make(map[string]string)
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("读取 %s 失败: %v", name, err)
		}
		out[name] = string(b)
	}
	return out
}

// TestNoGOOSBranchOutsideBuildTagFiles 锁定架构 §8.6 纪律：
// cmd/session 的非测试源码不得出现 runtime.GOOS，也不得出现任何强杀原语；
// cmd 层不得直接使用 syscall.SIGTERM（session:227 的 watchSignals 为原有保留，不检查）。
// GOOS 分流只允许收敛在 disconnectsignal 的 build-tag 文件中。
func TestNoGOOSBranchOutsideBuildTagFiles(t *testing.T) {
	root := repoRoot(t)
	for _, rel := range []string{"cmd", "session"} {
		for name, src := range readGoFiles(t, filepath.Join(root, rel)) {
			for _, forbidden := range []string{"runtime.GOOS", "taskkill", "SIGKILL", "TerminateProcess", ".Kill("} {
				if strings.Contains(src, forbidden) {
					t.Errorf("%s/%s 含被禁止的 %q：GOOS 分流/强杀必须收敛到 disconnectsignal 的 build-tag 文件", rel, name, forbidden)
				}
			}
			if rel == "cmd" && strings.Contains(src, "syscall.SIGTERM") {
				t.Errorf("cmd/%s 不应直接使用 syscall.SIGTERM", name)
			}
			// session 中 SIGTERM 仅允许 watchSignals 原有那 1 处（session.go:227），
			// 多出一处即视为新增了平台分支，违反收敛纪律。
			if rel == "session" {
				if n := strings.Count(src, "syscall.SIGTERM"); n != 1 {
					t.Errorf("session/%s 中 syscall.SIGTERM 出现 %d 次，期望仅 watchSignals 原有 1 处", name, n)
				}
			}
		}
	}
}

// TestDisconnectListenerStartsBeforePrivilegeCheck 锁定 session.Connect 的启动顺序：
// 断开监听必须在权限预检之前启动，消除"state 已写但管道未监听"的竞态窗口；
// 且 stop 必须以 defer 注册，覆盖成功/失败/取消等所有退出路径。
func TestDisconnectListenerStartsBeforePrivilegeCheck(t *testing.T) {
	root := repoRoot(t)
	b, err := os.ReadFile(filepath.Join(root, "session", "session.go"))
	if err != nil {
		t.Fatalf("读取 session.go: %v", err)
	}
	src := string(b)
	const startCall = "s.startDisconnectMonitor()"
	const privCheck = "s.pf.CheckPrivilege()"
	iStart := strings.Index(src, startCall)
	iPriv := strings.Index(src, privCheck)
	if iStart < 0 {
		t.Fatalf("session.Connect 未调用 %q", startCall)
	}
	if iPriv < 0 {
		t.Fatalf("session.Connect 未调用 %q", privCheck)
	}
	if iStart > iPriv {
		t.Fatalf("断开监听启动（偏移 %d）必须早于权限预检（偏移 %d）", iStart, iPriv)
	}
	if !strings.Contains(src, "defer stopDisc()") {
		t.Error("断开监听 stop 必须以 defer 注册，确保所有退出路径都关闭监听器")
	}
}

// TestPlatformSplitUsesBuildTags 验证平台实现严格由 build tag 分流：
// Unix 文件带 !windows 且不 import go-winio；Windows 文件带 windows 且 import go-winio。
func TestPlatformSplitUsesBuildTags(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "disconnectsignal")
	unixSrc, err := os.ReadFile(filepath.Join(dir, "signal_unix.go"))
	if err != nil {
		t.Fatalf("读取 signal_unix.go: %v", err)
	}
	winSrc, err := os.ReadFile(filepath.Join(dir, "signal_windows.go"))
	if err != nil {
		t.Fatalf("读取 signal_windows.go: %v", err)
	}
	if !strings.Contains(string(unixSrc), "//go:build !windows") {
		t.Error("signal_unix.go 缺少 //go:build !windows")
	}
	if strings.Contains(string(unixSrc), "go-winio") {
		t.Error("signal_unix.go 不应 import go-winio（否则 Linux 二进制会被污染）")
	}
	if !strings.Contains(string(winSrc), "//go:build windows") {
		t.Error("signal_windows.go 缺少 //go:build windows")
	}
	if !strings.Contains(string(winSrc), "github.com/Microsoft/go-winio") {
		t.Error("signal_windows.go 应 import go-winio")
	}
}

// TestGoWinioVersionPinned 追认主理人裁决：go-winio 锁定 v0.6.2
// （架构原写 v0.6.4 要求更高 Go 版本，本机 Go 1.22.5 不兼容；
// v0.6.2 与 v0.6.4 的 ListenPipe/DialPipe API 一致，build/test 全绿即接受）。
func TestGoWinioVersionPinned(t *testing.T) {
	root := repoRoot(t)
	b, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("读取 go.mod: %v", err)
	}
	var line string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "go-winio") {
			line = l
			break
		}
	}
	if line == "" {
		t.Fatal("go.mod 未声明 go-winio")
	}
	if !strings.Contains(line, "v0.6.2") {
		t.Fatalf("go-winio 应锁定主理人裁决的 v0.6.2，实际: %q", strings.TrimSpace(line))
	}
}
