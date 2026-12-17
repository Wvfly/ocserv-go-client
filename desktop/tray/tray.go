// Package tray 装配 Wails 系统托盘。
//
// 托盘只发与 Web 页面相同的 REST API，不持有任何业务状态；连接动作先走
// credential 弹窗完成一次性凭据投递，再由弹窗调用 POST /api/connect。
package tray

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/govpn/ocserv-go-client/desktop/api"
	"github.com/govpn/ocserv-go-client/desktop/assets"
)

const refreshInterval = 5 * time.Second

var state = struct {
	mu             sync.RWMutex
	base           string
	pid            int
	statusItem     *application.MenuItem
	connectItem    *application.MenuItem
	disconnectItem *application.MenuItem
}{}

// Build 创建托盘与菜单，并启动周期性状态刷新。
//
// baseURL 可为空（后端尚未就绪）；就绪后由 SetBackend 更新，回调读取的都是最新值。
func Build(app *application.App, win *application.WebviewWindow, baseURL string) (*application.SystemTray, *application.Menu) {
	if app == nil {
		return nil, nil
	}

	state.mu.Lock()
	state.base = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	state.mu.Unlock()

	systray := app.SystemTray.New()
	systray.SetIcon(assets.Icon()).
		SetDarkModeIcon(assets.DarkIcon()).
		SetTemplateIcon(assets.TemplateIcon())
	systray.SetLabel("govpn")
	systray.SetTooltip("govpn 安全接入客户端")

	menu := app.NewMenu()
	statusItem := menu.Add("状态：正在检查…")
	statusItem.SetEnabled(false)
	state.mu.Lock()
	state.statusItem = statusItem
	state.mu.Unlock()

	menu.AddSeparator()
	connectItem := menu.Add("连接")
	connectItem.OnClick(func(_ *application.Context) {
		onConnect(app, win)
	})
	disconnectItem := menu.Add("断开")
	disconnectItem.OnClick(func(_ *application.Context) {
		base, _ := currentBackend()
		callAPIAsync(base, "/api/disconnect", struct{}{})
	})
	state.mu.Lock()
	state.connectItem = connectItem
	state.disconnectItem = disconnectItem
	state.mu.Unlock()
	// 初始为未连接：断开放用置灰，连接保持可用（后端未就绪时连接项仍可点，
	// onConnect 会给出「后端尚未就绪」提示）。
	disconnectItem.SetEnabled(false)
	menu.Add("打开管理页").OnClick(func(_ *application.Context) {
		showAndCenter(win)
	})
	menu.AddSeparator()
	menu.Add("退出").OnClick(func(_ *application.Context) {
		app.Quit()
	})
	menu.Update()

	systray.SetMenu(menu)
	systray.AttachWindow(win)
	systray.OnRightClick(systray.OpenMenu)
	// 接管左键/双击显示：注册 OnClick 后 clickHandler 非 nil，Wails v3.1.0 的
	// applySmartDefaults(systemtray.go:157-168) 便不再把左键默认绑到 ToggleWindow
	// （后者用 PositionWindow 把窗口贴到任务栏托盘右下角，非屏幕居中）。
	// 双击在 Windows 会先触发两次 WM_LBUTTONUP + 一次 WM_LBUTTONDBLCLK，回调必须
	// 幂等：统一走 showAndCenter 的「还原→居中→显示→聚焦」，绝不做 toggle。
	systray.OnClick(func() { showAndCenter(win) })
	systray.OnDoubleClick(func() { showAndCenter(win) })
	startStatusLoop(app)

	return systray, menu
}

// showAndCenter 幂等地把已有主窗口还原、屏幕居中、显示并聚焦。
//
// 幂等是该函数的契约：托盘左键单击/双击、「打开管理页」菜单、onConnect 都复用它。
// Windows 双击托盘会先发两次 WM_LBUTTONUP 再发一次 WM_LBUTTONDBLCLK，回调会被
// 连续调用多次；因此这里只做「显示」不做「切换」，重复调用的结果与单次一致，
// 避免 ToggleWindow 那种 show→hide 反复翻转。
//
// 居中必须在 Show 之前：Wails 的 Center() 依据当前窗口尺寸计算屏幕坐标，
// 先显示再居中会出现「先在托盘角闪现再跳到中央」的视觉抖动。
// 整个动作放进 goroutine + InvokeSync，与 onConnect 一致，避免阻塞托盘消息分发。
func showAndCenter(win *application.WebviewWindow) {
	if win == nil {
		return
	}
	go func() {
		application.InvokeSync(func() {
			if win.IsMinimised() {
				win.Restore()
			}
			win.Center()
			win.Show().Focus()
		})
	}()
}

// SetBackend 在 ui-daemon 就绪后更新托盘使用的基址与 PID。
func SetBackend(baseURL string, pid int) {
	state.mu.Lock()
	state.base = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	state.pid = pid
	state.mu.Unlock()
	RefreshStatus()
}

// RefreshStatus 立即刷新托盘状态项文案。
func RefreshStatus() {
	base, _ := currentBackend()
	refreshStatus(base)
}

func currentBackend() (string, int) {
	state.mu.RLock()
	defer state.mu.RUnlock()
	return state.base, state.pid
}

// onConnect 把已有主窗口（登录框）带到前台，而不是再弹一个独立凭据窗。
//
// 主窗口本身就是登录框：双击启动时可见，关闭会转为隐藏（RegisterHook），
// 也可能被最小化。托盘「连接」的正确语义是复用这一个登录框：
//   - 已可见且未最小化：Center + Focus 提到前台（不新建第二个框）；
//   - 被隐藏或被其它窗口遮挡：Center + Show + Focus 恢复并居中；
//   - 被最小化：Restore 还原 + Center + Show + Focus。
//
// 凭据投递与 POST /api/connect 由登录框内的表单提交（govpn:cred:）负责，
// 不再在托盘这条路径上重复实现，避免"前台已有登录框却再弹一个"的体验问题。
func onConnect(app *application.App, win *application.WebviewWindow) {
	_, pid := currentBackend()
	if pid <= 0 {
		showError(app, fmt.Errorf("管理后端尚未就绪"))
		return
	}
	if win == nil {
		slog.Warn("主窗口尚未就绪，无法聚焦登录框")
		return
	}
	go func() {
		application.InvokeSync(func() {
			if win.IsMinimised() {
				win.Restore()
			}
			win.Center()
			win.Show().Focus()
		})
		slog.Debug("托盘连接：已居中聚焦已有登录框，不新建凭据窗")
	}()
}

// callAPI 是托盘到 ui-daemon 的 POST 通道；body 永不包含密码。
func callAPI(base string, path string, body any) error {
	if strings.TrimSpace(base) == "" {
		return fmt.Errorf("管理后端地址为空")
	}
	return api.Call(context.Background(), base, path, body)
}

// callAPIAsync 保证托盘回调不阻塞 UI 线程。
func callAPIAsync(base string, path string, body any) {
	go func() {
		if err := callAPI(base, path, body); err != nil {
			slog.Warn("托盘 API 调用失败", "path", path, "err", err)
		}
		RefreshStatus()
	}()
}

// linkActive 判定链路是否处于「连接活跃期」：此时「连接」项应置灰，「断开」项保持可用。
//
// 不能只看 connected：自动重连期 status=reconnecting、建链期 status=connecting 时
// connected=false，但用户仍需能从托盘「断开」以取消重连（用户既有裁决：重连期
// disconnect 必须可用）。failed 为终态、无活动链路，故按未连接处理，连接项可用。
func linkActive(status string, connected bool) bool {
	if connected {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "reconnecting", "connecting":
		return true
	default:
		return false
	}
}

// menuEnabled 返回「连接」「断开」两项的启用状态。
// 后端不可用时两项都置灰（无从判断也无法操作）；后端在线时按 linkActive 互斥启用。
func menuEnabled(status string, connected bool, online bool) (connectEnabled bool, disconnectEnabled bool) {
	if !online {
		return false, false
	}
	active := linkActive(status, connected)
	return !active, active
}

// refreshStatus 读取 /api/status 并更新菜单状态项文案与连接/断开项可用性。
// connected 来自 DTO；online 表示后端 HTTP 可达；status 用于区分重连/建链中间态。
func refreshStatus(base string) (connected bool, online bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	connected, online, status, err := api.StatusDetail(ctx, base)
	if err != nil {
		connected, online, status = false, false, ""
	}

	label := "状态：后端不可用"
	switch {
	case online && connected:
		label = "状态：已连接"
	case online && linkActive(status, false):
		label = "状态：重连中"
	case online:
		label = "状态：未连接"
	}

	connectEnabled, disconnectEnabled := menuEnabled(status, connected, online)

	state.mu.RLock()
	statusItem := state.statusItem
	connectItem := state.connectItem
	disconnectItem := state.disconnectItem
	state.mu.RUnlock()
	if statusItem != nil {
		statusItem.SetLabel(label)
	}
	if connectItem != nil {
		connectItem.SetEnabled(connectEnabled)
	}
	if disconnectItem != nil {
		disconnectItem.SetEnabled(disconnectEnabled)
	}
	return connected, online
}

func startStatusLoop(app *application.App) {
	ctx := app.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	go func() {
		ticker := time.NewTicker(refreshInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				base, _ := currentBackend()
				if base != "" {
					refreshStatus(base)
				}
			}
		}
	}()
}

func showError(app *application.App, err error) {
	if app == nil || err == nil {
		return
	}
	app.Dialog.Error().SetTitle("govpn").SetMessage(err.Error()).Show()
}
