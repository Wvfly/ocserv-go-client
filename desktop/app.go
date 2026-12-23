package main

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"github.com/govpn/ocserv-go-client/desktop/api"
	"github.com/govpn/ocserv-go-client/desktop/assets"
	"github.com/govpn/ocserv-go-client/desktop/attach"
	"github.com/govpn/ocserv-go-client/desktop/credential"
	"github.com/govpn/ocserv-go-client/desktop/elevate"
	"github.com/govpn/ocserv-go-client/desktop/tray"
)

//go:embed frontend/index.html
var loadingHTML string

const (
	backendReadyTimeout = 15 * time.Second
	// uiConnectMessage 是管理页/登录页「连接」按钮经 window._wails.invoke 发给壳侧的私有消息。
	uiConnectMessage = "govpn:ui-connect"
	// credMessagePrefix 是登录页/凭据弹窗经 window._wails.invoke 提交凭据的私有前缀。
	// 壳侧借此识别“连接请求已受理”，立即唤醒状态轮询（切页的双重保险）。
	credMessagePrefix = "govpn:cred:"
	// themeMessagePrefix 是主题色点通知壳侧写入偏好的私有前缀，形如 govpn:theme:ink_blue。
	themeMessagePrefix = "govpn:theme:"
	// themeChangedEvent 是壳侧写好主题后通知已加载状态页刷新的 Wails 事件名。
	themeChangedEvent = "govpn:theme-changed"
	// sizeMessagePrefix 是登录首屏请求调整主窗口高度的私有前缀，形如 govpn:size:440:640。
	sizeMessagePrefix = "govpn:size:"
	// 登录窗是真正的小窗：初始 440x540、最小 420x460；高级参数展开时高度增至 loginExpandedHeight（640），
	// 与凭据弹窗高度一致，超出视口的内容由登录页 .wrap 滚动容器承接。
	loginWindowWidth     = 440
	loginWindowHeight    = 540
	loginWindowMinWidth  = 420
	loginWindowMinHeight = 460
	loginExpandedHeight  = 640
	// 连接成功后主窗口放大为管理窗（与历史管理页尺寸一致）。
	statusWindowWidth     = 1120
	statusWindowHeight    = 760
	statusWindowMinWidth  = 860
	statusWindowMinHeight = 560
	// sizeMessage 允许的尺寸范围，防止页面误传异常值把窗口缩到不可用或撑满屏幕。
	sizeMinWidth  = 300
	sizeMaxWidth  = 1280
	sizeMinHeight = 300
	sizeMaxHeight = 1000
	// backendCleanupTimeout 是退出时通知后端断开的上限，避免长时间阻塞 Wails 退出流程。
	backendCleanupTimeout = 2 * time.Second
	// statusSwitchFade 是登录页遮罩淡入时长；先让登录表单淡出到背景色，
	// 再放大窗口并加载状态页，避免整页导航时"从左上角刷出"的突兀感。
	statusSwitchFade = 160 * time.Millisecond
	// failedLinkStatus 与后端 WebStatus.Status / model.LinkStatusFailed 的取值对齐：
	// 连接进入该终态表示后端已放弃重试，last_error 中带有脱敏后的失败原因。
	failedLinkStatus = "failed"
	// certificateErrorHint 是证书/TLS 类失败的固定引导，回答用户“为什么要勾跳过证书校验”。
	certificateErrorHint = "若为自签名或不受信任证书，请在登录页展开「高级配置」勾选「跳过证书校验」后重试。"
	// veilOnJS 给登录页盖一层与背景同色的遮罩并淡入。登录页若未定义 govpnVeil，
	// 这段 JS 自行创建一个覆盖层，确保凭据弹窗等共用 HTML 也能安全调用（无副作用）。
	veilOnJS = `(function(){var v=document.getElementById('govpn-veil');if(!v){v=document.createElement('div');v.id='govpn-veil';v.style.cssText='position:fixed;inset:0;background:#F5F1E9;opacity:0;transition:opacity .16s ease;pointer-events:none;z-index:2147483647';document.body.appendChild(v);}requestAnimationFrame(function(){v.style.opacity='1';});})()`
)

// 连接态轮询的可注入参数。做成包级变量而非常量，便于单测用极小间隔驱动多轮
// 确认、以阈值 1 保持“单轮即弹”的旧断言；生产默认行为保持不变。
var (
	// statusPollInterval 是连接态轮询间隔；仅连接成功后切页一次。
	statusPollInterval = 1 * time.Second
	// statusFailConfirmPolls 是“连续失败确认”阈值：连续读到相同失败达到该轮数
	// 才确认真失败并弹窗退出。默认 2 用于规避残留 failed 窗口——凭据提交后到
	// 后端处理 POST /api/connect 之间，/api/status 仍可能返回上一次的 failed +
	// last_error；若首轮读到就弹窗并退出，会误杀 watcher，后端随后连上却无人轮询切页。
	statusFailConfirmPolls = 2
)

// desktopShell 是桌面壳的应用对象，把入口文件的装配逻辑收敛到方法中。
type desktopShell struct {
	app    *application.App
	window *application.WebviewWindow
	tray   *application.SystemTray
	menu   *application.Menu // 持有托盘菜单引用，避免被 GC 回收导致托盘菜单失效

	ctx      context.Context
	cancel   context.CancelFunc
	stopOnce sync.Once
	promptMu sync.Mutex // 防止页面连续点击「连接」弹出多个凭据窗

	mu             sync.RWMutex
	baseURL        string
	pid            int
	onStatusPage   bool   // 主窗口当前是否已切到状态页，避免重复 SetURL
	lastShownError string // 已弹窗提示过的失败原因（脱敏），相同原因不重复弹；由 mu 保护

	// 状态页轮询的单实例保护。watcherAlive 为 true 时复用现有 watcher，
	// 避免重复 SetURL；watcher 退出后清零，允许连接提交后再次唤醒。
	watchMu       sync.Mutex
	watcherAlive  bool
	watchStarts   int          // 累计启动次数，供幂等单测断言
	watcherLaunch func(string) // 生产为 watchStatusPage，测试可替换为轻量桩
}

// showLoginErrorFn 是“登录失败在登录页给可见提示”的可注入点：双通道写入
// #loginError——ExecJS 直写 DOM，外加 EmitEvent 交给 Wails 官方 inline event shim
// 的 window.wails.Events.On 兜底。内嵌 HTML 页 origin=null 无法 import runtime.js，
// 因此主窗口必须开启 WebviewWindowOptions.AllowSimpleEventEmit：该选项既注入 shim，
// 又让 shim 发出 wails:runtime:ready，使此前排队未执行的 ExecJS 真正落地。
// 单测替换为记录调用，避免依赖真实 GUI。win 为 nil 时静默返回。
var showLoginErrorFn = func(win *application.WebviewWindow, msg string) {
	if win == nil {
		return
	}
	win.ExecJS(credential.LoginErrorJS(msg))
	win.EmitEvent(credential.LoginErrorEvent, msg)
}

// isCertificateError 以大小写不敏感的子串匹配判定失败原因是否命中证书/TLS 特征。
// 命中后追加可操作引导，回答用户“为什么没连上、要去勾哪个选项”。
func isCertificateError(lastError string) bool {
	lower := strings.ToLower(lastError)
	for _, kw := range []string{"certificate", "x509", "unknown authority", "tls", "证书"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// loginErrorNotice 在脱敏后的失败原文后按需追加证书引导；非证书错误保持原文不变。
func loginErrorNotice(lastError string) string {
	if isCertificateError(lastError) {
		return lastError + "\n\n" + certificateErrorHint
	}
	return lastError
}

// newDesktopShell 构造 Wails 应用、主窗口与托盘。
//
// 注意：RawMessageHandler 是 Options 字段，必须在 application.New 时注册；
// 这里注册 shell.handleRawMessage 做消息分发，运行时再读取 shell.app / shell.window，
// dockIconSize 是 macOS Dock 图标的 PNG 边长。Wails macOS 在 application.Run
// 时把 Options.Icon 交给 setApplicationIconImage: 动态覆盖 Dock 图标（源码
// application.go:790 → application_darwin.go:279 → NSApp setApplicationIconImage:），
// 该图标会盖住 Info.plist CFBundleIconFile 指向的 icon.icns。系统按需要缩放，
// 故用 512px 源图保证 Retina Dock 不糊。
const dockIconSize = 512

// appIconForOS 返回传给 application.Options.Icon 的图标字节。
//
// macOS：必须给与启动图标 icon.icns 同源的彩色墨蓝徽章（RenderBadgePNG），
// 否则 Wails 运行时会用旧描边盾牌覆盖 Dock 图标，导致 Dock 与程序图标不一致。
// Windows：保持原 assets.Icon() 不变——Windows 的窗口/托盘图标另有独立路径，
// 且用户已确认 Windows 端表现正常，不引入回归。
func appIconForOS(goos string) []byte {
	if goos == "darwin" {
		return assets.RenderBadgePNG(dockIconSize, assets.InkBlue, assets.WarmWhite)
	}
	return assets.Icon()
}

// 避免在注册时求值到尚未赋值的字段。
func newDesktopShell() (*application.App, *desktopShell) {
	shell := &desktopShell{}
	shell.ctx, shell.cancel = context.WithCancel(context.Background())

	// 登录页由 credential 包导出，内部读取 prefs 并注入当前主题；
	// 若导出为空（异常场景）则回退到内嵌启动页，保证窗口始终有可用 HTML。
	loginHTML := strings.TrimSpace(credential.RenderLoginHTML())
	if loginHTML == "" {
		slog.Warn("登录页 HTML 为空，回退到内嵌启动页")
		loginHTML = loadingHTML
	}

	opts := application.Options{
		Name:        "govpn 桌面端",
		Description: "ocserv 安全接入客户端桌面壳",
		Icon:        appIconForOS(runtime.GOOS),
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: false,
		},
		Windows: application.WindowsOptions{
			DisableQuitOnLastWindowClosed: true,
		},
		OnShutdown:        shell.shutdown,
		RawMessageHandler: shell.handleRawMessage,
	}
	app := application.New(opts)
	shell.app = app

	// 主窗口本身就是登录小框，而不是"大管理窗里放一张卡片"：
	// 连接成功后才由 watchStatusPage 放大为状态窗尺寸。
	shell.window = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:            "govpn-main",
		Title:           "govpn 登录",
		Width:           loginWindowWidth,
		Height:          loginWindowHeight,
		MinWidth:        loginWindowMinWidth,
		MinHeight:       loginWindowMinHeight,
		HTML:            loginHTML,
		Hidden:          false,
		HideOnEscape:    false,
		DevToolsEnabled: false,
		// 内嵌登录页靠官方 shim 安装 window.wails.Events 并触发 runtime:ready，
		// 否则 ExecJS 只会进 pendingJS 队列永不执行（真机无提示的根因）。
		AllowSimpleEventEmit: true,
	})

	// 关闭主窗口只隐藏，托盘常驻；RegisterHook 是同步 hook，可可靠取消默认关闭动作。
	shell.window.RegisterHook(events.Common.WindowClosing, func(event *application.WindowEvent) {
		event.Cancel()
		shell.window.Hide()
	})
	shell.window.OnWindowEvent(events.Common.WindowClosing, func(_ *application.WindowEvent) {
		slog.Debug("主窗口关闭请求已转为隐藏")
	})

	shell.tray, shell.menu = tray.Build(app, shell.window, "")
	return app, shell
}

// handleRawMessage 是 application 级 RawMessageHandler 的分发入口。
//
// 五类消息互不冲突：
//   - govpn:theme:<name>：主题色点，壳侧校验白名单后写偏好并通知状态页；
//   - govpn:size:<w>:<h>：登录首屏高级参数展开/折叠，调整主窗口高度；
//   - govpn:ui-connect：登录页/管理页的「连接」按钮，触发凭据弹窗；
//   - govpn:cred:<payload>：提交凭据（登录首屏直接提交或凭据弹窗确认）。
//     转给 credential 处理后，顺带唤醒状态轮询，形成切页双重保险；
//   - 其它消息：仍一律交给 credential 包的 broker。
func (s *desktopShell) handleRawMessage(window application.Window, message string, origin *application.OriginInfo) {
	trimmed := strings.TrimSpace(message)
	if strings.HasPrefix(trimmed, themeMessagePrefix) {
		// 主题名解析复用 credential 包导出契约，避免壳侧硬编码白名单漂移。
		name, ok := credential.ParseThemeMessage(trimmed)
		if !ok {
			slog.Warn("忽略非法主题消息", "message", trimmed)
			return
		}
		s.handleThemeMessage(name)
		return
	}
	if strings.HasPrefix(trimmed, sizeMessagePrefix) {
		// 高级参数展开/折叠改变窗口高度；非法尺寸只告警，不影响其它消息处理。
		width, height, ok := parseSizeMessage(trimmed)
		if !ok {
			slog.Warn("忽略非法窗口尺寸消息", "message", trimmed)
			return
		}
		s.resizeMainWindow(width, height)
		return
	}
	if trimmed != uiConnectMessage {
		credential.HandleRawMessage(window, message, origin)
		if strings.HasPrefix(trimmed, credMessagePrefix) {
			// 新一次凭据提交：清零上一次失败提示的去重标志，允许本次失败再次提示。
			s.mu.Lock()
			s.lastShownError = ""
			s.mu.Unlock()
			// “连接请求已受理”的第二条切页触发路径：登录首屏提交后会走这里。
			// 后端置位 connected 稍有延迟，无需在此 Sleep——watcher 会持续轮询直到成功。
			// RawMessageHandler 运行在 UI 回调线程，startStatusWatch 内只做加锁与启动，
			// 仍以 goroutine 调用以免任何阻塞。
			go s.startStatusWatch()
		}
		return
	}

	// 只允许主窗口发起连接，避免凭据弹窗或其它页面重复触发。
	if window == nil || s.window == nil || window.ID() != s.window.ID() {
		return
	}
	go s.promptCredentialFromPage()
}

// parseSizeMessage 解析 govpn:size:<width>:<height> 并校验合理范围。
// 宽 300–1280、高 300–1000；返回 ok=false 表示消息非法，调用方只需告警忽略。
func parseSizeMessage(message string) (int, int, bool) {
	if !strings.HasPrefix(message, sizeMessagePrefix) {
		return 0, 0, false
	}
	parts := strings.Split(strings.TrimPrefix(message, sizeMessagePrefix), ":")
	if len(parts) != 2 {
		return 0, 0, false
	}
	width, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return 0, 0, false
	}
	height, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil {
		return 0, 0, false
	}
	if width < sizeMinWidth || width > sizeMaxWidth || height < sizeMinHeight || height > sizeMaxHeight {
		return 0, 0, false
	}
	return width, height, true
}

// resizeMainWindowFn 是主窗口尺寸调整的可注入实现：生产默认在主线程同步调用
// WebviewWindow.SetSize；单测替换为记录桩，以验证消息解析与分发不依赖 GUI 环境。
var resizeMainWindowFn = func(window *application.WebviewWindow, width, height int) {
	if window == nil {
		slog.Warn("主窗口尚未就绪，忽略尺寸调整", "width", width, "height", height)
		return
	}
	// RawMessageHandler 可能运行在主线程；InvokeSync 内部对同线程调用直接执行，
	// 对其它线程则派发后等待，两种场景都不会阻塞 WebView 消息循环。
	application.InvokeSync(func() {
		window.SetSize(width, height)
	})
}

// resizeMainWindow 把登录页的尺寸请求应用到主窗口（不触碰凭据弹窗）。
func (s *desktopShell) resizeMainWindow(width, height int) {
	resizeMainWindowFn(s.window, width, height)
}

// handleThemeMessage 校验主题名、持久化偏好，并在状态页已加载时广播刷新事件。
//
// RawMessageHandler 运行在 UI 回调线程，磁盘写与事件广播都放入 goroutine，
// 避免阻塞 WebView 消息循环。
func (s *desktopShell) handleThemeMessage(name string) {
	go func() {
		if err := credential.PersistTheme(name); err != nil {
			slog.Warn("保存主题偏好失败", "theme", name, "err", err)
			return
		}
		s.mu.RLock()
		onStatus := s.onStatusPage
		s.mu.RUnlock()
		if !onStatus || s.window == nil {
			// 仍在登录页：登录页自身已即时应用主题，无需广播。
			return
		}
		if !s.window.EmitEvent(themeChangedEvent, name) {
			slog.Debug("主题变更事件未送达状态页", "theme", name)
		}
	}()
}

// promptCredentialFromPage 在后台弹出凭据窗：RawMessageHandler 运行在 UI 回调线程，
// Prompt 内部会 Show/Focus 并阻塞等待用户提交，必须放到 goroutine 中执行。
func (s *desktopShell) promptCredentialFromPage() {
	if !s.promptMu.TryLock() {
		slog.Debug("已有凭据弹窗在处理中，忽略重复连接请求")
		return
	}
	defer s.promptMu.Unlock()

	app, win := s.app, s.window
	if app == nil || win == nil {
		return
	}

	info, err := attach.ReadMarker()
	if err != nil || info == nil || info.PID <= 0 {
		s.showFatal(fmt.Sprintf("管理后端尚未就绪，无法连接：%v", err))
		return
	}

	// Prompt 内部完成 IPC 投递、清空本地密码并 POST /api/connect（body 无密码）。
	if _, ok := credential.Prompt(app, win, info.PID); !ok {
		slog.Warn("页面发起的连接未完成")
	}
	tray.RefreshStatus()
}

// start 在后台完成“附着或提权拉起后端”。后端就绪只保存地址并通知托盘，
// 主窗口保持登录页，直到 watchStatusPage 检测到 connected=true 才切到状态页。
func (s *desktopShell) start() {
	ctx, cancel := context.WithTimeout(s.ctx, backendReadyTimeout+2*time.Second)
	go func() {
		defer cancel()

		info, err := s.attachOrLaunch(ctx)
		if err != nil {
			slog.Error("管理后端启动失败", "err", err)
			s.showFatal("无法启动管理后端：" + err.Error())
			return
		}
		s.onBackendReady(info.Port, info.PID)
	}()
}

// attachOrLaunch 优先附着已有 ui-daemon；否则提权拉起并等待其写入新标记。
func (s *desktopShell) attachOrLaunch(ctx context.Context) (*attach.BackendInfo, error) {
	info, err := attach.ReadMarker()
	if err == nil && attach.Alive(ctx, info.Port) {
		return info, nil
	}

	exe, err := daemonExecutable()
	if err != nil {
		return nil, err
	}
	result, err := elevate.Launch(exe, []string{"ui-daemon"})
	if err != nil {
		return nil, err
	}
	if !result.Started {
		return nil, fmt.Errorf("提权启动器未报告成功")
	}

	// 旧标记可能仍指向已退出的进程，必须读到“标记存在且 HTTP 判活成功”才算就绪。
	waitCtx, cancel := context.WithTimeout(ctx, backendReadyTimeout)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		candidate, readErr := attach.ReadMarker()
		if readErr == nil && attach.Alive(waitCtx, candidate.Port) {
			slog.Info("已附着 ui-daemon", "pid", candidate.PID, "port", candidate.Port)
			return candidate, nil
		}
		select {
		case <-waitCtx.Done():
			return nil, fmt.Errorf("等待 ui-daemon 就绪失败: %w", waitCtx.Err())
		case <-ticker.C:
		}
	}
}

// onBackendReady 保存已就绪后端信息并广播给托盘，随后启动连接态轮询。
// 这里刻意不调用 SetURL：用户必须先看到登录页，连接成功后才切到状态页。
func (s *desktopShell) onBackendReady(port int, pid int) {
	base := api.BaseURL(port)
	s.mu.Lock()
	s.baseURL = base
	s.pid = pid
	s.mu.Unlock()

	tray.SetBackend(base, pid)
	tray.RefreshStatus()
	s.startStatusWatch()
}

// startStatusWatch 启动（或复用）唯一的状态页轮询 watcher。
//
// 幂等语义：任一时刻最多一个 watchStatusPage 实例在跑，避免重复 SetURL；
// watcher 正常退出后会清空 watcherAlive，因此连接提交后可再次调用本方法
// 重新唤醒，形成 onBackendReady + 连接提交两条触发路径的双重保险。
func (s *desktopShell) startStatusWatch() {
	s.mu.RLock()
	base := s.baseURL
	s.mu.RUnlock()
	if base == "" {
		// 后端尚未就绪：等待 onBackendReady 设置 baseURL 后再启动。
		slog.Debug("后端基址未就绪，暂不启动状态轮询")
		return
	}

	s.watchMu.Lock()
	if s.watcherAlive {
		s.watchMu.Unlock()
		return
	}
	s.watcherAlive = true
	s.watchStarts++
	launch := s.watcherLaunch
	s.watchMu.Unlock()

	if launch == nil {
		launch = s.watchStatusPage
	}
	go launch(base)
}

// statusPageURL 返回状态页 URL：后端基址加根路径。
// 必须是带 http 协议的绝对 URL，Wails 的 SetURL→GetStartURL 才会原样返回并交给
// Chromium 加载；若传相对路径，会被改写成 wails.localhost 的 asset 内部地址。
func statusPageURL(base string) string {
	return base + "/"
}

// watchStatusPage 持续检查连接态：首次 connected=true 时把主窗口切到状态页；
// 连接进入 failed 终态时停留在登录页并弹出可见的失败原因（证书类追加可操作引导）。
//
// 稳健性要点（针对真机“连接成功却卡在登录页 / 连接失败却毫无提示”）：
//   - 单次 /api/status 失败（err != nil）绝不退出，下一轮继续；
//   - 每轮以 debug 级记录 connected/online/status/err，便于真机日志确认后端真实返回；
//   - 成功切页前先 SetMinSize + SetSize 把登录小框放大为状态窗，再 Show 与 SetURL；
//   - 失败终态不切页（用户需留在登录页改配置/重试），确认后弹窗并结束本轮 watcher；
//   - 失败需连续两轮读到相同原因才确认，规避残留 failed 误杀 watcher（见下）；
//   - 退出时清空 watcherAlive，允许后续连接提交重新唤醒。
//
// 为何要连续失败确认：凭据提交（handleRawMessage 清 lastShownError + 唤醒 watcher）
// 与真正 POST /api/connect（credential 包另一个 goroutine）并不同步。后端在
// POST /api/connect 的同步路径里才把 status/last_error 清空，因此存在极短窗口，
// /api/status 仍返回上一次 failed。若 watcher 首轮读到就弹窗并 return，残留失败
// 会误杀 watcher，后端随后连上却无人轮询切页——真机“停在登录页+残留错误提示”的根因。
// 未达阈值时既不弹提示也不退出，等下一轮；若后端已清空或已 connected，pending 自然清零。
//
// 断开后不自动切回登录页：状态页上的操作（断开、重连、切换主题）不应被强制踢走；
// 如需重新登录，用户可经托盘「打开管理页」或再次点连接。
// switchFadeWaitFn 是可注入的淡出等待点：生产用 time.Sleep，单测替换为零等待，
// 避免测试因 160ms 延时变慢。它只负责等待，不做任何窗口操作。
var switchFadeWaitFn = func(d time.Duration) { time.Sleep(d) }

// switchToStatusPage 把登录小窗平滑切换为屏幕居中的状态管理窗。
//
// 两段式过渡（解决"从左上角刷出"的突兀感）：
//  1. UI 线程：给登录页盖同色遮罩淡入（盖住表单）→ 放大到状态窗尺寸 → Center 屏幕居中 → Show；
//     遮罩淡入期间窗体仍是暖白色，用户看到的是登录框"淡出"而非整页被替换。
//  2. 短暂等待遮罩淡入完成后，UI 线程 SetURL 加载状态页；状态页自带 CSS 入场淡入，
//     与登录页暖白背景无缝衔接，整体观感是"屏幕中央刷出状态页"。
//
// Center 必须在 SetSize 之后调用：Wails 依据当前尺寸计算居中坐标，
// 先居中再放大会导致状态窗偏出屏幕中心。
func (s *desktopShell) switchToStatusPage(base string) {
	application.InvokeSync(func() {
		if s.window == nil {
			return
		}
		// 第一步：遮罩淡入盖住登录表单，放大窗口并居中。
		s.window.ExecJS(veilOnJS)
		// 顺序至关重要：先放大到管理窗尺寸，再 Center，最后 Show。
		s.window.SetMinSize(statusWindowMinWidth, statusWindowMinHeight)
		s.window.SetSize(statusWindowWidth, statusWindowHeight)
		s.window.Center()
		s.window.Show()
	})
	// 等遮罩淡入完成，再在 UI 线程整页导航，避免与尺寸动画叠加产生撕裂。
	switchFadeWaitFn(statusSwitchFade)
	application.InvokeSync(func() {
		if s.window == nil {
			return
		}
		s.window.SetURL(statusPageURL(base))
	})
}

func (s *desktopShell) watchStatusPage(base string) {
	defer func() {
		s.watchMu.Lock()
		s.watcherAlive = false
		s.watchMu.Unlock()
	}()

	ticker := time.NewTicker(statusPollInterval)
	defer ticker.Stop()

	// 连续失败确认的局部状态（watcher 单实例，无需提升到 shell 字段）：
	// 残留 failed 只出现极短窗口，首轮读到就弹窗退出会误杀 watcher。
	pendingFailError := ""
	consecutiveFails := 0
	// 阈值至少为 1，防止误配置成 0/负数时破坏确认语义。
	confirmPolls := statusFailConfirmPolls
	if confirmPolls < 1 {
		confirmPolls = 1
	}

	for {
		connected, online, status, lastError, err := api.StatusFull(s.ctx, base)
		// 只记录连接态与错误，不含任何凭据。限频在 debug 级，真机排查时据此
		// 确认 /api/status 到底返回了什么（connected / online / status / err）。
		slog.Debug("连接态轮询", "base", base, "connected", connected,
			"online", online, "status", status, "err", err)

		if err == nil && connected {
			s.mu.RLock()
			already := s.onStatusPage
			s.mu.RUnlock()
			if !already {
				slog.Info("连接已建立，准备切换主窗口到状态页", "base", base)
				s.switchToStatusPage(base)
				s.mu.Lock()
				s.onStatusPage = true
				s.mu.Unlock()
				slog.Info("主窗口已切换到状态页", "base", base)
			}
			return
		}

		// 失败终态：last_error 是脱敏后的失败原因。连续读到相同失败达到阈值才
		// 确认真失败——未达阈值时既不弹提示也不退出，让下一轮有机会读到后端
		// 已清空（""）或已 connected 的新状态，避免残留 failed 误杀 watcher。
		if err == nil && status == failedLinkStatus && strings.TrimSpace(lastError) != "" {
			if lastError == pendingFailError {
				consecutiveFails++
			} else {
				pendingFailError = lastError
				consecutiveFails = 1
			}
			if consecutiveFails >= confirmPolls {
				// 确认真失败：用户仍停留在登录页，给可见提示（否则就是“点了连接
				// 毫无反应”）。不切到状态页，用户需留在登录页改配置后重试。
				// 相同原因只弹一次；弹窗后本轮 watcher 结束，下次 govpn:cred: 重新唤醒。
				s.mu.Lock()
				alreadyShown := s.lastShownError == lastError
				if !alreadyShown {
					s.lastShownError = lastError
				}
				s.mu.Unlock()
				if !alreadyShown {
					slog.Warn("连接失败，在登录页提示用户", "base", base,
						"lastError", lastError, "confirmPolls", consecutiveFails)
					showLoginErrorFn(s.window, loginErrorNotice(lastError))
				}
				return
			}
			slog.Debug("失败终态待确认，暂不弹提示也不退出 watcher", "base", base,
				"lastError", lastError, "consecutiveFails", consecutiveFails, "confirmPolls", confirmPolls)
		} else {
			// 任何非 failed 状态（含 ""、connected、reconnecting）或 err != nil：
			// 清空确认计数，避免跨状态残留的失败累计成“真失败”。
			pendingFailError = ""
			consecutiveFails = 0
		}

		// 单次读取失败或未达确认阈值，都继续下一轮，绝不因单次失败退出。
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// 退出清理的可注入依赖：生产指向真实实现，单测替换为轻量桩以隔离
// HTTP 请求、进程操作与文件删除，从而可断言调用顺序与参数。
var (
	backendReadMarker = attach.ReadMarker
	backendDisconnect = func(ctx context.Context, base string) error {
		return api.Call(ctx, base, "/api/disconnect", struct{}{})
	}
	// backendQuit 通知后端优雅自退：后端收到 /api/quit 后关闭 HTTP 服务，
	// 使 srv.Start 返回、ui-daemon 进程自然结束。这是结束提权后端的首选方式——
	// Windows 上普通权限的桌面壳无法 Kill 管理员权限进程（UAC 完整性级别边界）。
	backendQuit = func(ctx context.Context, base string) error {
		return api.Call(ctx, base, "/api/quit", struct{}{})
	}
	backendKill = func(pid int) error {
		if pid <= 0 {
			return nil
		}
		process, err := os.FindProcess(pid)
		if err != nil {
			return err
		}
		return process.Kill()
	}
	backendRemoveMarker = attach.RemoveMarker
)

// cleanupBackend 在桌面壳退出时清理提权常驻的 ui-daemon：
//  1. POST /api/disconnect 让后端断开连接、清理 state（后端仍存活时有效）；
//  2. POST /api/quit 让后端优雅自退（关闭 HTTP 服务 → srv.Start 返回 → 进程自然结束）；
//  3. 短暂等待后端完成优雅退出，再删除 attach 标记，避免下次壳启动附着到已死 PID；
//  4. 仅当 /api/quit 失败（例如用户用的是没有该端点的旧版后端）时，才退回 Kill PID 兜底。
//
// 为何以 /api/quit 为主、Kill 为兜底：Windows 上桌面壳是普通权限，而 ui-daemon 由
// ShellExecuteW(runas) 以管理员权限启动，低完整性级别进程无法 Kill 高完整性级别进程
// （os.FindProcess(pid).Kill() 会失败）。让后端自己退出不受该权限边界限制，是根治方案。
//
// 同步执行并给 HTTP 调用设置短超时，保证在进程退出前完成，同时不长时间
// 阻塞 Wails 的 OnShutdown 流程。托盘「退出」走 app.Quit()→OnShutdown→shutdown，
// 因此同样覆盖本清理。
func (s *desktopShell) cleanupBackend() {
	info, err := backendReadMarker()
	if err != nil || info == nil {
		slog.Debug("无有效 attach 标记，跳过 ui-daemon 清理", "err", err)
		return
	}
	base := api.BaseURL(info.Port)

	ctx, cancel := context.WithTimeout(context.Background(), backendCleanupTimeout)
	defer cancel()
	if err := backendDisconnect(ctx, base); err != nil {
		slog.Debug("退出前通知后端断开未成功", "base", base, "err", err)
	} else {
		slog.Info("退出前已通知后端断开", "base", base)
	}

	// 首选：让后端优雅自退。成功则无需 Kill。
	quitOK := true
	if err := backendQuit(ctx, base); err != nil {
		quitOK = false
		slog.Debug("通知后端优雅退出未成功，将尝试 Kill 兜底", "base", base, "err", err)
	} else {
		slog.Info("已通知后端优雅退出", "base", base)
		// 给后端一点时间完成 Shutdown 与收尾，再删标记。
		time.Sleep(300 * time.Millisecond)
	}

	// 兜底：仅当优雅退出端点不可用（旧版后端）时才 Kill；跨权限失败属预期，Debug 记录即可。
	if !quitOK && info.PID > 0 {
		if err := backendKill(info.PID); err != nil {
			slog.Debug("终止 ui-daemon 未成功（跨权限场景属预期）", "pid", info.PID, "err", err)
		} else {
			slog.Info("已终止 ui-daemon 进程", "pid", info.PID)
		}
	}

	if err := backendRemoveMarker(); err != nil {
		slog.Warn("删除 ui-daemon 标记失败", "err", err)
	} else {
		slog.Debug("已删除 ui-daemon 标记")
	}
}

// shutdown 在 Wails 退出时清理后端、销毁托盘并取消后台任务。
//
// Wails 自身也会遍历 systemTrays 做清理；这里调用 Destroy 会先从管理器移除，
// stopOnce 保证重复调用安全。cleanupBackend 为同步调用，确保提权常驻的
// ui-daemon 在桌面壳进程退出前被终止。
func (s *desktopShell) shutdown() {
	s.stopOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		s.cleanupBackend()
		if s.tray != nil {
			s.tray.Destroy()
		}
	})
}

func (s *desktopShell) showFatal(message string) {
	if s.app == nil {
		return
	}
	s.app.Dialog.Error().SetTitle("govpn 桌面端").SetMessage(message).Show()
}

// daemonExecutable 推导 ui-daemon 可执行文件：优先环境变量 GOVPN_DAEMON_EXE，
// 否则取与桌面壳同目录的后端。Windows 优先 govpn-ui.exe（GUI 子系统，提权时零闪烁），
// 不存在时回退 govpn.exe；非 Windows 仍为 govpn。
func daemonExecutable() (string, error) {
	if override := daemonExecutableOverride(); override != "" {
		return override, nil
	}

	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("无法定位桌面壳路径: %w", err)
	}
	return daemonExecutableFor(exe)
}

// daemonExecutableFor 在给定桌面壳路径的前提下解析后端可执行文件。
// 从 daemonExecutable 拆出这个极小函数，便于用临时目录守护 Windows 的优先级选择，
// 生产行为与 daemonExecutable 完全一致（环境变量优先、符号链接解析、同目录查找）。
func daemonExecutableFor(shellExe string) (string, error) {
	if override := daemonExecutableOverride(); override != "" {
		return override, nil
	}
	if resolved, err := filepath.EvalSymlinks(shellExe); err == nil {
		shellExe = resolved
	}
	dir := filepath.Dir(shellExe)

	if runtime.GOOS == "windows" {
		// ShellExecuteW(runas) 拉起 CUI 的 govpn.exe 时，Windows 会在进程执行代码前
		// 分配 conhost 窗口，事后的 FreeConsole 只能抑窗、不能免窗；GUI 子系统的
		// govpn-ui.exe 从创建起就没有控制台，才能做到零闪烁。旧部署没有它时保持回退。
		uiExe := filepath.Join(dir, "govpn-ui.exe")
		if info, err := os.Stat(uiExe); err == nil && !info.IsDir() {
			return uiExe, nil
		}
	}

	name := "govpn"
	if runtime.GOOS == "windows" {
		name = "govpn.exe"
	}
	path := filepath.Join(dir, name)
	if _, err := os.Stat(path); err != nil {
		return "", fmt.Errorf("未找到管理后端 %s（可用 GOVPN_DAEMON_EXE 指定）: %w", path, err)
	}
	return path, nil
}

// daemonExecutableOverride 返回显式指定的后端路径，去除首尾空白。
func daemonExecutableOverride() string {
	return strings.TrimSpace(os.Getenv("GOVPN_DAEMON_EXE"))
}
