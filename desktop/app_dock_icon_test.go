package main

import (
	"bytes"
	"image/png"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/desktop/assets"
)

// appSource helper 定义在 app_switch_test.go，本文件直接复用。

// TestAppIconForOSDarwinIsLauncherBadge 守护 macOS Dock 图标根因修复：
// Wails 在 macOS 启动时用 Options.Icon 调 setApplicationIconImage: 动态覆盖
// Dock 图标（盖住 icon.icns）。若这里给的是旧描边盾牌 assets.Icon()，Dock 就
// 会一直显示旧图。必须给与启动图标同源的彩色墨蓝徽章高清 PNG。
func TestAppIconForOSDarwinIsLauncherBadge(t *testing.T) {
	got := appIconForOS("darwin")
	if len(got) == 0 {
		t.Fatal("macOS 应用图标为空")
	}
	img, err := png.Decode(bytes.NewReader(got))
	if err != nil {
		t.Fatalf("PNG 解码失败: %v", err)
	}
	if b := img.Bounds(); b.Dx() != dockIconSize || b.Dy() != dockIconSize {
		t.Fatalf("macOS Dock 图标尺寸 = %dx%d, want %d", b.Dx(), b.Dy(), dockIconSize)
	}
	// 必须与启动图标（icon.ico/icon.icns）同一渲染函数、同一配色。
	want := assets.RenderBadgePNG(dockIconSize, assets.InkBlue, assets.WarmWhite)
	if !bytes.Equal(got, want) {
		t.Error("macOS Dock 图标不是墨蓝徽章 RenderBadgePNG(InkBlue,WarmWhite)")
	}
	// 绝不能是旧的描边盾牌——那正是真机 Dock 一直显示旧图的根因。
	if bytes.Equal(got, assets.Icon()) {
		t.Error("macOS Dock 图标仍是旧描边盾牌 assets.Icon()，会覆盖 icon.icns 导致图标不一致")
	}
}

// TestAppIconForOSWindowsUnchanged 守护 Windows 端零改动：用户已确认 Windows
// 托盘/窗口图标正常，appIconForOS 在非 darwin 平台必须保持原 assets.Icon()。
func TestAppIconForOSWindowsUnchanged(t *testing.T) {
	for _, goos := range []string{"windows", "linux"} {
		if got := appIconForOS(goos); !bytes.Equal(got, assets.Icon()) {
			t.Errorf("appIconForOS(%q) 应保持 assets.Icon() 不变", goos)
		}
	}
}

// TestAppOptionsIconWired 静态守护 app.go 的 Options.Icon 必须走平台分支函数，
// 且不再写死 assets.Icon()（否则 macOS 分支形同虚设）。
func TestAppOptionsIconWired(t *testing.T) {
	src := appSource(t)
	if !strings.Contains(src, "Icon:        appIconForOS(runtime.GOOS),") {
		t.Error("Options.Icon 未接 appIconForOS(runtime.GOOS)")
	}
	if !strings.Contains(src, "if goos == \"darwin\" {") {
		t.Error("appIconForOS 缺少 darwin 分支")
	}
	if !strings.Contains(src, "assets.RenderBadgePNG(dockIconSize, assets.InkBlue, assets.WarmWhite)") {
		t.Error("darwin 分支未使用墨蓝徽章高清 PNG")
	}
}
