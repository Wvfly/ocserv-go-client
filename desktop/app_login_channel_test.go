package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// desktopSource 读取 desktop 包内指定源码文件，供登录失败提示通道的源码契约守护。
func desktopSource(t *testing.T, name string) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("无法定位测试文件")
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(file), name))
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", name, err)
	}
	return string(data)
}

// TestMainLoginWindowAllowsInlineEventShim 守护主窗口开启 AllowSimpleEventEmit：
// 内嵌登录页靠该选项注入官方 shim 并触发 wails:runtime:ready，否则 ExecJS
// 写入的 JS 永远停留在 pendingJS 队列（真机无提示的根因）。
func TestMainLoginWindowAllowsInlineEventShim(t *testing.T) {
	src := desktopSource(t, "app.go")
	start := strings.Index(src, "shell.window = app.Window.NewWithOptions(")
	if start < 0 {
		t.Fatal("app.go 未找到主窗口 NewWithOptions 调用")
	}
	block := src[start:]
	if end := strings.Index(block, "\n\t})"); end >= 0 {
		block = block[:end]
	}
	for _, token := range []string{
		`"govpn-main"`,
		`loginHTML`,
		`AllowSimpleEventEmit: true`,
	} {
		if !strings.Contains(block, token) {
			t.Errorf("主窗口 NewWithOptions 缺少 %q", token)
		}
	}
}

// TestShowLoginErrorFnDualChannel 守护 showLoginErrorFn 同时走 ExecJS 直写 DOM
// 与 EmitEvent 官方 shim 事件兜底，且保留 nil 窗口安全。
func TestShowLoginErrorFnDualChannel(t *testing.T) {
	src := desktopSource(t, "app.go")
	start := strings.Index(src, "var showLoginErrorFn = func(")
	if start < 0 {
		t.Fatal("app.go 未找到 showLoginErrorFn 定义")
	}
	block := src[start:]
	if end := strings.Index(block, "\n}\n"); end >= 0 {
		block = block[:end]
	}
	for _, token := range []string{
		`if win == nil`,
		`win.ExecJS(credential.LoginErrorJS(msg))`,
		`win.EmitEvent(credential.LoginErrorEvent, msg)`,
	} {
		if !strings.Contains(block, token) {
			t.Errorf("showLoginErrorFn 缺少 %q", token)
		}
	}
	if strings.Contains(block, `/wails/runtime.js`) {
		t.Error("showLoginErrorFn 不应引用内嵌页不可用的 /wails/runtime.js")
	}
}
