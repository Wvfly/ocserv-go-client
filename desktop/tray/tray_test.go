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
