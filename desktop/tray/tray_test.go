package tray

import (
	"os"
	"runtime"
	"strings"
	"testing"
)

// traySource 读取同目录 tray.go，供静态契约守护使用。
func traySource(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("无法定位测试文件")
	}
	data, err := os.ReadFile(strings.TrimSuffix(file, "_test.go") + ".go")
	if err != nil {
		t.Fatalf("读取 tray.go 失败: %v", err)
	}
	return string(data)
}

// macOSIconBranch 返回 Build 平台分支中的 macOS else 代码块（已去掉行注释），
// 用于静态守护菜单栏图标接线。去掉注释是为了避免注释里解释「绝不调用」的
// 文字干扰符号断言。
func macOSIconBranch(t *testing.T) string {
	t.Helper()
	src := traySource(t)
	win := strings.Index(src, `if runtime.GOOS == "windows" {`)
	if win < 0 {
		t.Fatal("Build 缺少 Windows 平台分支")
	}
	rel := strings.Index(src[win:], `} else {`)
	if rel < 0 {
		t.Fatal("Build 缺少 macOS else 分支")
	}
	start := win + rel + len(`} else {`)
	end := strings.Index(src[start:], "\n\t}")
	if end < 0 {
		t.Fatal("macOS else 分支未闭合")
	}
	lines := strings.Split(src[start:start+end], "\n")
	for i, line := range lines {
		if idx := strings.Index(line, "//"); idx >= 0 {
			lines[i] = line[:idx]
		}
	}
	return strings.Join(lines, "\n")
}

// TestLinkActive 守护「连接活跃期」判据：connected 或重连/建链中间态都算活跃，
// 这样重连期「断开」不会被误灰（用户既有裁决：重连期 disconnect 必须可用）。
func TestLinkActive(t *testing.T) {
	cases := []struct {
		name      string
		status    string
		connected bool
		want      bool
	}{
		{"已连接", "connected", true, true},
		{"已连接但status缺省", "", true, true},
		{"重连中", "reconnecting", false, true},
		{"建链中", "connecting", false, true},
		{"重连中大写", "RECONNECTING", false, true},
		{"重连中带空格", "  reconnecting ", false, true},
		{"未连接", "", false, false},
		{"断开态", "disconnected", false, false},
		{"失败终态", "failed", false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := linkActive(c.status, c.connected); got != c.want {
				t.Errorf("linkActive(%q,%v)=%v，期望 %v", c.status, c.connected, got, c.want)
			}
		})
	}
}

// TestMenuEnabled 守护托盘菜单置灰矩阵：
//   - 后端不可用：两项都灰；
//   - 已连接：连接灰、断开亮；
//   - 未连接/失败：连接亮、断开灰；
//   - 重连中/建链中：连接灰、断开亮（必须能取消重连）。
func TestMenuEnabled(t *testing.T) {
	type pair struct{ connect, disconnect bool }
	cases := []struct {
		name      string
		status    string
		connected bool
		online    bool
		want      pair
	}{
		{"后端不可用", "", false, false, pair{false, false}},
		{"后端不可用但connected残留", "connected", true, false, pair{false, false}},
		{"已连接", "connected", true, true, pair{false, true}},
		{"未连接", "", false, true, pair{true, false}},
		{"失败终态", "failed", false, true, pair{true, false}},
		{"重连中", "reconnecting", false, true, pair{false, true}},
		{"建链中", "connecting", false, true, pair{false, true}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			connect, disconnect := menuEnabled(c.status, c.connected, c.online)
			if connect != c.want.connect || disconnect != c.want.disconnect {
				t.Errorf("menuEnabled(%q,%v,%v)=(%v,%v)，期望 (%v,%v)",
					c.status, c.connected, c.online, connect, disconnect, c.want.connect, c.want.disconnect)
			}
		})
	}
}

// TestIconForState 守护「状态 → 托盘图标」映射（纯函数，不依赖 GUI）：
//   - 已连接 → 实心绿；
//   - 重连中/建链中 → 绿闪两帧（亮绿/暗绿）；
//   - 未连接/failed/后端不可用 → 实心红。
func TestIconForState(t *testing.T) {
	cases := []struct {
		name      string
		status    string
		connected bool
		online    bool
		phase     bool
		want      trayIconKind
	}{
		{"已连接", "connected", true, true, false, trayIconConnected},
		{"已连接但status缺省", "", true, true, false, trayIconConnected},
		{"已连接优先于重连status", "reconnecting", true, true, false, trayIconConnected},
		{"重连中亮帧", "reconnecting", false, true, true, trayIconReconnectingBright},
		{"重连中暗帧", "reconnecting", false, true, false, trayIconReconnectingDim},
		{"建链中亮帧", "  CONNECTING ", false, true, true, trayIconReconnectingBright},
		{"未连接", "", false, true, false, trayIconDisconnected},
		{"失败终态", "failed", false, true, true, trayIconDisconnected},
		{"后端不可用（陈旧status）", "reconnecting", false, false, true, trayIconDisconnected},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := iconForState(c.status, c.connected, c.online, c.phase); got != c.want {
				t.Errorf("iconForState(%q,%v,%v,%v)=%v，期望 %v",
					c.status, c.connected, c.online, c.phase, got, c.want)
			}
		})
	}
}

// TestTrayIconWiring 守护托盘变色接线：必须在 Windows 上动态 SetIcon、
// 闪烁 goroutine 幂等启停，且不改动 macOS 模板图标。
func TestTrayIconWiring(t *testing.T) {
	src := traySource(t)
	for _, symbol := range []string{
		"state.systray = systray",
		"applyTrayIcon(trayIconDisconnected)",
		"applyTrayIcon(iconForState(status, connected, online, false))",
		"runtime.GOOS != \"windows\"",
		"state.blinkCancel = nil",
		"context.WithCancel(ctx)",
		"case <-ctx.Done():",
		"assets.ConnectedIcon()",
		"assets.DisconnectedIcon()",
		"assets.ReconnectingIcon(true)",
		"assets.ReconnectingIcon(false)",
	} {
		if !strings.Contains(src, symbol) {
			t.Errorf("托盘源码缺少变色接线符号 %q", symbol)
		}
	}
}

// TestTrayIconUpdatesBothThemes 守护真机"托盘不变色"根因修复：
// Wails Windows 托盘按系统主题在 lightModeIcon/darkModeIcon 间选图，SetIcon
// 只写亮色槽且在暗色槽已是独立旧图标时不会同步，深色任务栏就永远显示旧图。
// 修复要求：所有运行时换图标必须经 setTrayIconBoth 同时写明暗两套；
// Build 初始在 Windows 上也要明暗同为实心红；macOS 保持原单色模板图标三件套。
func TestTrayIconUpdatesBothThemes(t *testing.T) {
	src := traySource(t)
	for _, symbol := range []string{
		"func setTrayIconBoth(systray *application.SystemTray, icon []byte) {",
		"systray.SetIcon(icon)",
		"systray.SetDarkModeIcon(icon)",
		"systray.SetTooltip(trayTooltip)",
		// 静态态与闪烁两帧都必须走双写，不能绕过 helper 直接 SetIcon。
		"setTrayIconBoth(systray, icon)",
		"setTrayIconBoth(systray, assets.ReconnectingIcon(true))",
		"setTrayIconBoth(systray, assets.ReconnectingIcon(false))",
		// Build 初始按平台分支：Windows 明暗同为 DisconnectedIcon。
		"if runtime.GOOS == \"windows\" {",
		"systray.SetIcon(assets.DisconnectedIcon()).",
		"SetDarkModeIcon(assets.DisconnectedIcon())",
		// macOS 菜单栏恢复原样：单色描边模板图标三件套。
		"systray.SetIcon(assets.Icon()).",
		"SetDarkModeIcon(assets.DarkIcon()).",
		"SetTemplateIcon(assets.TemplateIcon())",
	} {
		if !strings.Contains(src, symbol) {
			t.Errorf("托盘源码缺少双主题图标符号 %q", symbol)
		}
	}
}

// TestMacMenuBarKeepsTemplateIcon 守护 macOS 菜单栏恢复为原单色模板图标：
// 用户真正要改的是底部 Dock 图标（app.go 的 Options.Icon 控制），菜单栏必须
// 保持 Icon/DarkIcon/TemplateIcon 三件套，不得改用彩色徽章 MenuBarIcon。
func TestMacMenuBarKeepsTemplateIcon(t *testing.T) {
	macBranch := macOSIconBranch(t)
	for _, want := range []string{
		"systray.SetIcon(assets.Icon())",
		"SetDarkModeIcon(assets.DarkIcon())",
		"SetTemplateIcon(assets.TemplateIcon())",
	} {
		if !strings.Contains(macBranch, want) {
			t.Errorf("macOS 分支缺少原模板图标符号 %q，实际分支:\n%s", want, macBranch)
		}
	}
	if strings.Contains(macBranch, "MenuBarIcon") {
		t.Error("macOS 菜单栏仍在用彩色徽章 MenuBarIcon，应恢复原描边模板图标")
	}
}

// TestTrayTooltipRestoredOnIconChange 守护真机「悬停无文字」修复：
// Wails updateIcon 的 NIM_MODIFY(NIF_ICON) 携带空 SzTip，换图标后必须重新
// SetTooltip 才能恢复悬停文字；且 tooltip 常量为预期的中文文案。
func TestTrayTooltipRestoredOnIconChange(t *testing.T) {
	src := traySource(t)
	if trayTooltip != "govpn 安全接入客户端" {
		t.Errorf("tooltip 文案 = %q, want %q", trayTooltip, "govpn 安全接入客户端")
	}
	// setTrayIconBoth 函数体内必须在两次换图标之后调用 SetTooltip。
	start := strings.Index(src, "func setTrayIconBoth(")
	if start < 0 {
		t.Fatal("缺少 setTrayIconBoth")
	}
	end := strings.Index(src[start:], "\n}")
	if end < 0 {
		t.Fatal("setTrayIconBoth 函数体未闭合")
	}
	body := src[start : start+end]
	setIcon := strings.Index(body, "systray.SetIcon(icon)")
	setDark := strings.Index(body, "systray.SetDarkModeIcon(icon)")
	setTip := strings.Index(body, "systray.SetTooltip(trayTooltip)")
	if setIcon < 0 || setDark < 0 || setTip < 0 {
		t.Fatal("setTrayIconBoth 缺少 SetIcon/SetDarkModeIcon/SetTooltip 之一")
	}
	if setTip < setIcon || setTip < setDark {
		t.Error("SetTooltip 必须在两次换图标之后调用，否则会被空 SzTip 的 NIM_MODIFY 清掉")
	}
	// Build 里也必须用同一个常量设置 tooltip。
	if !strings.Contains(src, "systray.SetTooltip(trayTooltip)") {
		t.Error("Build 未使用 trayTooltip 常量设置初始 tooltip")
	}
}

// TestTrayConnectFocusesExistingWindow 守护「托盘连接聚焦已有登录框」契约：
// 托盘连接必须走 Show/Focus（必要时 Restore），绝不能再弹一个独立凭据窗
// （历史上调用 credential.Prompt 会新建 520x640 第二个登录框）。
func TestTrayConnectFocusesExistingWindow(t *testing.T) {
	src := traySource(t)
	for _, symbol := range []string{
		"win.IsMinimised()",  // 最小化判据
		"win.Restore()",      // 最小化时还原
		"win.Show().Focus()", // 聚焦已有窗口
	} {
		if !strings.Contains(src, symbol) {
			t.Errorf("托盘连接缺少聚焦契约符号 %q", symbol)
		}
	}
	// 反向守护：托盘源码不得再调用凭据弹窗。
	if strings.Contains(src, "credential.Prompt") {
		t.Error("托盘连接仍在调用 credential.Prompt，会弹出第二个登录框")
	}
	// 反向守护：托盘包不得再导入 credential 包。
	if strings.Contains(src, "desktop/credential") {
		t.Error("托盘包仍导入 credential，存在再次弹窗的风险")
	}
}

// TestTrayMenuItemsWired 守护连接/断开菜单项引用已接入 state，
// 防止后续重构漏存引用导致置灰逻辑静默失效（nil 时 SetEnabled 被跳过）。
func TestTrayMenuItemsWired(t *testing.T) {
	// 纯静态守护：源码中必须存在两处赋值与置灰调用。
	// 运行时菜单项需 GUI 环境，这里只锁定契约符号，避免无 GUI 构建漏测。
	src := traySource(t)
	for _, symbol := range []string{
		"state.connectItem = connectItem",
		"state.disconnectItem = disconnectItem",
		"connectItem.SetEnabled(connectEnabled)",
		"disconnectItem.SetEnabled(disconnectEnabled)",
	} {
		if !strings.Contains(src, symbol) {
			t.Errorf("托盘源码缺少契约符号 %q", symbol)
		}
	}
}

// TestTrayClickCentersWindow 守护「托盘左键/双击显示窗口必须居中」契约。
//
// 背景：Wails v3.1.0 的 AttachWindow 不注册左键回调，若只设 OnRightClick，
// applySmartDefaults 会把左键默认绑到 ToggleWindow，后者用 PositionWindow 把窗口
// 贴到任务栏托盘右下角（非居中）。修复必须在 Build 里显式注册 OnClick 与
// OnDoubleClick 接管左键路径，且统一走幂等的 showAndCenter（还原→居中→显示→聚焦）。
func TestTrayClickCentersWindow(t *testing.T) {
	src := traySource(t)
	for _, symbol := range []string{
		"systray.AttachWindow(win)",              // 保留窗口附着
		"systray.OnRightClick(systray.OpenMenu)", // 保留右键菜单
		"systray.OnClick(",                       // 接管左键单击
		"systray.OnDoubleClick(",                 // 接管左键双击
		"func showAndCenter(",                    // 幂等显示辅助函数
	} {
		if !strings.Contains(src, symbol) {
			t.Errorf("托盘源码缺少居中契约符号 %q", symbol)
		}
	}

	// OnClick 与 OnDoubleClick 都必须委托给同一个幂等显示函数，
	// 保证 Windows 双击（两次 LBUTTONUP + 一次 LBUTTONDBLCLK）多次触发也不 toggle。
	for _, delegate := range []string{
		"systray.OnClick(func() { showAndCenter(win) })",
		"systray.OnDoubleClick(func() { showAndCenter(win) })",
	} {
		if !strings.Contains(src, delegate) {
			t.Errorf("托盘左键回调未委托给 showAndCenter：期望 %q", delegate)
		}
	}

	// 居中必须在 Show 之前：先在托盘角闪现再跳中央会产生视觉抖动。
	centerIdx := strings.Index(src, "win.Center()")
	showIdx := strings.Index(src, "win.Show().Focus()")
	if centerIdx < 0 {
		t.Fatal("托盘源码缺少 win.Center()，无法显示前居中")
	}
	if showIdx < 0 {
		t.Fatal("托盘源码缺少 win.Show().Focus()，无法聚焦窗口")
	}
	if centerIdx > showIdx {
		t.Error("win.Center() 必须出现在 win.Show().Focus() 之前（先居中再显示）")
	}
}
