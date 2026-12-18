package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// writeFakeBackend 在 dir 下写一个空文件模拟后端/壳二进制，不依赖真实部署目录。
func writeFakeBackend(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("fake binary"), 0o600); err != nil {
		t.Fatalf("写入模拟二进制 %s 失败: %v", path, err)
	}
	return path
}

// resolvedPath 返回与 daemonExecutableFor 相同的路径形态。
// Windows 的 t.TempDir() 可能给出 8.3 短路径，而 EvalSymlinks 会解析为长路径，
// 断言前统一解析，避免仅因路径写法不同产生假失败。
func resolvedPath(t *testing.T, path string) string {
	t.Helper()
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return path
}

// TestDaemonExecutableWindowsPrefersGUI 守护 Windows 下 GUI 子系统后端的优先选择：
// 同目录同时存在 govpn-ui.exe 与 govpn.exe 时必须选 govpn-ui.exe，
// 否则提权拉起 CUI 后端会复现“UAC 后终端一闪而过”。空白环境变量视为未指定。
func TestDaemonExecutableWindowsPrefersGUI(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows 提权后端优先级只需在 Windows 校验")
	}
	t.Setenv("GOVPN_DAEMON_EXE", "   ")

	dir := t.TempDir()
	want := resolvedPath(t, writeFakeBackend(t, dir, "govpn-ui.exe"))
	writeFakeBackend(t, dir, "govpn.exe")
	shell := writeFakeBackend(t, dir, "govpn-desktop.exe")

	got, err := daemonExecutableFor(shell)
	if err != nil {
		t.Fatalf("daemonExecutableFor 返回错误: %v", err)
	}
	if got != want {
		t.Fatalf("后端 = %q，期望 %q（GUI 子系统优先）", got, want)
	}
}

// TestDaemonExecutableWindowsFallsBackToCLI 守护旧部署兼容：没有 govpn-ui.exe 时
// 仍回退到同目录的 govpn.exe，不能因为新增二进制导致老安装无法启动后端。
func TestDaemonExecutableWindowsFallsBackToCLI(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows 提权后端回退只需在 Windows 校验")
	}
	t.Setenv("GOVPN_DAEMON_EXE", "")

	dir := t.TempDir()
	want := resolvedPath(t, writeFakeBackend(t, dir, "govpn.exe"))
	shell := writeFakeBackend(t, dir, "govpn-desktop.exe")

	got, err := daemonExecutableFor(shell)
	if err != nil {
		t.Fatalf("daemonExecutableFor 返回错误: %v", err)
	}
	if got != want {
		t.Fatalf("后端 = %q，期望回退 %q", got, want)
	}
}

// TestDaemonExecutableOverrideWins 守护 GOVPN_DAEMON_EXE 的最高优先级：
// 显式指定时既不选 govpn-ui.exe 也不选 govpn.exe；生产入口 daemonExecutable
// 与可注入测试入口 daemonExecutableFor 的行为必须一致。
func TestDaemonExecutableOverrideWins(t *testing.T) {
	dir := t.TempDir()
	override := writeFakeBackend(t, dir, "custom-daemon.exe")
	t.Setenv("GOVPN_DAEMON_EXE", override)
	writeFakeBackend(t, dir, "govpn-ui.exe")
	writeFakeBackend(t, dir, "govpn.exe")
	shell := writeFakeBackend(t, dir, "govpn-desktop.exe")

	for name, resolve := range map[string]func() (string, error){
		"daemonExecutableFor": func() (string, error) { return daemonExecutableFor(shell) },
		"daemonExecutable":    daemonExecutable,
	} {
		got, err := resolve()
		if err != nil {
			t.Fatalf("%s 返回错误: %v", name, err)
		}
		if got != override {
			t.Fatalf("%s = %q，期望显式覆盖 %q", name, got, override)
		}
	}
}

// TestDaemonExecutableMissingBackend 守护两者都不存在时给出可诊断的错误，
// 并且错误信息提示可用 GOVPN_DAEMON_EXE 指定。
func TestDaemonExecutableMissingBackend(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows 后端缺失诊断只需在 Windows 校验")
	}
	t.Setenv("GOVPN_DAEMON_EXE", "")

	dir := t.TempDir()
	shell := writeFakeBackend(t, dir, "govpn-desktop.exe")

	_, err := daemonExecutableFor(shell)
	if err == nil {
		t.Fatal("两个后端都不存在时应返回错误")
	}
	if !strings.Contains(err.Error(), "未找到管理后端") || !strings.Contains(err.Error(), "GOVPN_DAEMON_EXE") {
		t.Fatalf("错误信息应可诊断，实际: %v", err)
	}
}

// TestDaemonExecutableSourceGuard 是无平台依赖的源码守护：即使 CI 在非 Windows
// 平台运行（上面的运行时测试跳过），也能发现后端优先级选择或环境变量契约被移除。
func TestDaemonExecutableSourceGuard(t *testing.T) {
	src, err := os.ReadFile("app.go")
	if err != nil {
		t.Fatalf("读取 app.go 失败: %v", err)
	}
	for _, token := range []string{"govpn-ui.exe", "daemonExecutableFor", "GOVPN_DAEMON_EXE"} {
		if !strings.Contains(string(src), token) {
			t.Errorf("app.go 缺少 %q，Windows 免闪烁/后端选择契约漂移", token)
		}
	}
}
