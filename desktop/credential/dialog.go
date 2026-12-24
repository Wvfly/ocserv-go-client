package credential

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	// 主 module 的 config 包是 WS 默认值唯一来源；desktop 通过 go.mod 的本地
	// replace 引用仓库内源码，GUI 不得另写一套默认值。
	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/desktop/api"
	"github.com/govpn/ocserv-go-client/desktop/attach"
)

const (
	// rawMessagePrefix 是内联 HTML 弹窗通过 window._wails.invoke 回传的私有前缀。
	rawMessagePrefix = "govpn:cred:"
	rawMessageCancel = "cancel"
	// themeMessagePrefix 是主题色点通知壳侧写入偏好的私有前缀。
	themeMessagePrefix = "govpn:theme:"
	promptTimeout      = 2 * time.Minute
	// LoginErrorEvent 是 Go 侧失败提示事件名；内嵌登录页通过官方 shim
	// window.wails.Events.On 接收，事件对象的 data 字段即提示文案。
	LoginErrorEvent = "govpn:login-error"
	// inputTextCorrectionAttrs 关闭 WebView 输入法对文本类输入框的自动改写。
	// macOS WKWebView 默认开启首字母大写/自动更正/拼写检查，会把服务端地址、
	// 用户名、证书路径等改写得面目全非；Windows WebView2 默认关闭这三项，故需
	// 显式声明以对齐两端行为。autocomplete 的语义值在各 input 上单独保留。
	inputTextCorrectionAttrs = ` autocapitalize="off" autocorrect="off" spellcheck="false"`
)

// LoginErrorJS 返回一段自执行 JS：把失败原因写入登录卡片内嵌提示条并令其显示。
// 用 strconv.Quote 生成 JS 字符串字面量，正确转义引号/换行/反斜杠/控制字符，
// 避免注入与语法错误。作为 ExecJS 通道使用；事件通道由 LoginErrorEvent + 官方
// shim 的 window.wails.Events.On 兜底，内嵌页仍不能 import /wails/runtime.js。
func LoginErrorJS(msg string) string {
	return "(function(){var b=document.getElementById('loginError');if(b){b.textContent=" + strconv.Quote(msg) + ";b.hidden=false;}})()"
}

// showLoginErrorOnWindow 双通道把失败原因写进指定窗口登录卡片的内嵌提示条：
// ExecJS 直写 DOM + EmitEvent 经官方 inline event shim 写 DOM；取代突兀的模态 Dialog。
// 两个通道都要求窗口开启 AllowSimpleEventEmit，否则 ExecJS 排队不执行、事件无接收方。
// win 为 nil 时静默返回（无 GUI/后端未就绪场景）。
func showLoginErrorOnWindow(win application.Window, msg string) {
	if win == nil || msg == "" {
		return
	}
	win.ExecJS(LoginErrorJS(msg))
	win.EmitEvent(LoginErrorEvent, msg)
}

// loginErrorDwell 在 ExecJS 写入提示条之后、关闭凭据弹窗之前留出短暂驻留，
// 让 webview 渲染出内嵌警示条；否则注入后立即 Close 会让用户来不及看到失败原因。
// 可注入以便单测零等待并断言调用次数。
var loginErrorDwell = func() { time.Sleep(1500 * time.Millisecond) }

// 四套主题色，与登录卡片色点一一对应。
const (
	themeInkBlue    = "ink_blue"
	themeTerracotta = "terracotta"
	themeSage       = "sage"
	themeCharcoal   = "charcoal"
)

// themeAccent 返回主题强调色；未知主题回退到默认深墨蓝。
func themeAccent(name string) string {
	switch normalizeTheme(name) {
	case themeTerracotta:
		return "#A6553C"
	case themeSage:
		return "#6E7A55"
	case themeCharcoal:
		return "#3A3630"
	default:
		return "#2E4A62"
	}
}

// normalizeTheme 把偏好值收敛到四个合法主题名之一。
func normalizeTheme(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case themeTerracotta, themeSage, themeCharcoal:
		return strings.ToLower(strings.TrimSpace(name))
	default:
		return themeInkBlue
	}
}

// promptResult 是一次弹窗交互的结果；canceled=true 表示用户取消或窗口关闭。
type promptResult struct {
	credentials Credentials
	canceled    bool
}

// promptBroker 把 RawMessageHandler 收到的消息路由给当前等待中的弹窗。
type promptBroker struct {
	mu       sync.Mutex
	requests map[uint]*promptRequest
}

type promptRequest struct {
	ch   chan promptResult
	once sync.Once
}

func newPromptBroker() *promptBroker {
	return &promptBroker{requests: make(map[uint]*promptRequest)}
}

var defaultBroker = newPromptBroker()

func (b *promptBroker) register(windowID uint) <-chan promptResult {
	ch := make(chan promptResult, 1)
	b.mu.Lock()
	b.requests[windowID] = &promptRequest{ch: ch}
	b.mu.Unlock()
	return ch
}

// hasPending 报告该窗口是否有正在等待用户提交的凭据弹窗。
func (b *promptBroker) hasPending(windowID uint) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.requests[windowID]
	return ok
}

func (b *promptBroker) finish(windowID uint, result promptResult) bool {
	b.mu.Lock()
	req, ok := b.requests[windowID]
	if ok {
		delete(b.requests, windowID)
	}
	b.mu.Unlock()
	if !ok {
		return false
	}
	delivered := false
	req.once.Do(func() {
		req.ch <- result
		delivered = true
	})
	return delivered
}

// directSubmitMu 防止登录页连点导致并发提交两次凭据。
var directSubmitMu sync.Mutex

// HandleRawMessage 处理 govpn:cred: 消息，覆盖两种来源：
//   - 凭据弹窗本身：窗口已在 broker 注册，交给 Prompt 的等待通道；
//   - 主窗口登录首屏：未注册 broker，直接走 IPC + POST /api/connect（后台 goroutine）。
//
// 其它前缀一律忽略。壳侧只需把 govpn:theme: / govpn:ui-connect 之外的消息转到这里。
func HandleRawMessage(window application.Window, message string, _ *application.OriginInfo) {
	if window == nil || !strings.HasPrefix(message, rawMessagePrefix) {
		return
	}
	payload := strings.TrimPrefix(message, rawMessagePrefix)
	windowID := window.ID()

	if payload == rawMessageCancel {
		defaultBroker.finish(windowID, promptResult{canceled: true})
		return
	}

	var credentials Credentials
	if err := json.Unmarshal([]byte(payload), &credentials); err != nil {
		slog.Warn("忽略非法凭据消息", "err", err)
		return
	}
	if strings.TrimSpace(credentials.Password) == "" {
		slog.Warn("忽略空密码凭据消息")
		return
	}
	credentials.Server = strings.TrimSpace(credentials.Server)
	credentials.Username = strings.TrimSpace(credentials.Username)

	if defaultBroker.hasPending(windowID) {
		defaultBroker.finish(windowID, promptResult{credentials: credentials})
		return
	}
	// RawMessageHandler 运行在 UI 回调线程，IPC 与 HTTP 必须异步执行。
	go submitLoginDirectly(credentials, window)
}

// 后端就绪等待参数与依赖均可注入，便于单测零等待并断言提示文案；生产默认与
// desktop/app.go 的 backendReadyTimeout=15s、200ms 轮询保持一致。
var (
	backendReadyTimeout      = 15 * time.Second
	backendReadyPollInterval = 200 * time.Millisecond
	readBackendMarker        = attach.ReadMarker
	checkBackendAlive        = attach.Alive
	showBackendWaitMessage   = showLoginErrorOnWindow
	showDirectLoginError     = showLoginErrorOnWindow
	backendLogHint           = defaultBackendLogHint
	directSendCredential     = sendCredential
	directPostConnect        = postConnect
)

// backendWaitMessage 是等待系统密码框授权期间展示在登录卡片内的提示。
const backendWaitMessage = "正在等待管理后端就绪，请在系统密码框中授权…"

// defaultBackendLogHint 返回运行时推导的两份日志文件路径，避免硬编码用户名或绝对路径。
func defaultBackendLogHint() string {
	base, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(base) == "" {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil || strings.TrimSpace(home) == "" {
			home = "."
		}
		base = filepath.Join(home, ".config")
	}
	dir := filepath.Join(base, "govpn")
	return fmt.Sprintf("%s 与 %s", filepath.Join(dir, "ui-daemon.log"), filepath.Join(dir, "desktop.log"))
}

// backendErrorSummary 将底层 Go 错误收敛为不含路径的用户可读摘要，
// 避免把 "/Users/<user>/Library/... no such file or directory" 直接抛给用户。
func backendErrorSummary(err error) string {
	if err == nil {
		return "标记文件尚未生成"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "no such file"), strings.Contains(msg, "not exist"),
		strings.Contains(msg, "does not exist"):
		return "标记文件尚未生成"
	case strings.Contains(msg, "permission"):
		return "标记文件无访问权限"
	case strings.Contains(msg, "非法"), strings.Contains(msg, "invalid"), strings.Contains(msg, "pid"):
		return "标记文件内容非法"
	default:
		return "标记文件读取失败"
	}
}

// backendNotReadyMessage 构造超时后的可操作提示：错误摘要 + 密码框授权提示 + 日志路径。
func backendNotReadyMessage(err error) string {
	return fmt.Sprintf(
		"管理后端尚未就绪（%s）。请在弹出的系统授权框（macOS 系统密码框 / Windows UAC）中完成提权后重试；若仍失败，请查看日志：%s。",
		backendErrorSummary(err), backendLogHint())
}

// waitForBackendReady 轮询等待提权后端写出有效 marker 并通过 HTTP /api/status 判活。
// 期间通过 showBackendWaitMessage 提示用户授权；ctx 超时或取消时返回带日志路径的可操作错误。
func waitForBackendReady(ctx context.Context, window application.Window, initialErr error) (*attach.BackendInfo, error) {
	showBackendWaitMessage(window, backendWaitMessage)
	lastErr := initialErr
	for {
		info, err := readBackendMarker()
		if err == nil && info != nil && info.PID > 0 && checkBackendAlive(ctx, info.Port) {
			return info, nil
		}
		if err != nil {
			lastErr = err
		} else if info == nil || info.PID <= 0 {
			lastErr = fmt.Errorf("ui-daemon 标记文件内容非法")
		}
		timer := time.NewTimer(backendReadyPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, errors.New(backendNotReadyMessage(lastErr))
		case <-timer.C:
		}
	}
}

// submitLoginDirectly 处理登录首屏表单的直接提交：补足偏好默认值、等待提权后端就绪、
// IPC 投递密码、清空本地密码、再发不含密码的 POST /api/connect。状态页切换由壳侧状态轮询负责。
// 同步失败通过 window 事件把原因送到登录卡片内嵌提示条（不再弹模态框）。
func submitLoginDirectly(credentials Credentials, window application.Window) {
	if !directSubmitMu.TryLock() {
		slog.Debug("已有登录提交在处理中，忽略重复提交")
		return
	}
	defer directSubmitMu.Unlock()

	prefs := loadPrefs()
	fillFromPrefs(&credentials, prefs)

	info, err := readBackendMarker()
	if err == nil && (info == nil || info.PID <= 0) {
		err = fmt.Errorf("ui-daemon 标记文件内容非法")
	}
	if err != nil {
		slog.Warn("管理后端标记暂未就绪，等待提权后端启动", "err", err)
		waitCtx, cancel := context.WithTimeout(context.Background(), backendReadyTimeout)
		defer cancel()
		info, err = waitForBackendReady(waitCtx, window, err)
		if err != nil {
			slog.Error("登录提交失败", "err", err)
			showDirectLoginError(window, err.Error())
			return
		}
	}
	if err := directSendCredential(info.PID, credentials); err != nil {
		slog.Error("登录提交失败", "err", err)
		showDirectLoginError(window, err.Error())
		return
	}
	// 连接成功后才落盘凭据：先保留一份含原始密码的副本，随后清空对外可见的密码。
	rememberCreds := credentials
	credentials.Password = ""
	if err := directPostConnect(credentials, prefs); err != nil {
		slog.Error("登录提交失败", "err", err)
		showDirectLoginError(window, err.Error())
		return
	}
	// 记住偏好写入失败只告警，不回滚已经成功的连接。
	if err := PersistRemembered(rememberCreds, rememberCreds.Remember); err != nil {
		slog.Warn("保存记住凭据偏好失败", "err", err)
	}
}

// Prompt 弹出凭据窗口，成功后：
//  1. 经本地 IPC 把密码写入 ui-daemon 内存；
//  2. 立即丢弃本地密码变量；
//  3. 调用 POST /api/connect（请求体不含密码）。
//
// 取消、超时、IPC 失败或连接失败均返回 ok=false；返回的 Credentials.Password
// 恒为空，避免调用方意外持有敏感数据。
func Prompt(app *application.App, _ *application.WebviewWindow, pid int) (Credentials, bool) {
	if app == nil || pid <= 0 {
		return Credentials{}, false
	}

	prefs := loadPrefs()
	dialog := app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:          "govpn-credential-dialog",
		Title:         "连接 VPN",
		Width:         520,
		Height:        640,
		MinWidth:      480,
		MinHeight:     560,
		HTML:          renderDialogHTML(prefs),
		Hidden:        true,
		AlwaysOnTop:   true,
		Frameless:     false,
		DisableResize: true,
		// 凭据弹窗也是 HTML 内嵌页，需要 shim 打通 ExecJS 与事件双通道。
		AllowSimpleEventEmit: true,
	})

	windowID := dialog.ID()
	ch := defaultBroker.register(windowID)
	// 弹窗关闭不取消默认销毁动作（与主窗口常驻策略不同），只通知等待方取消。
	dialog.RegisterHook(events.Common.WindowClosing, func(_ *application.WindowEvent) {
		defaultBroker.finish(windowID, promptResult{canceled: true})
	})
	dialog.Show().Focus()
	defer dialog.Close()

	timer := time.NewTimer(promptTimeout)
	defer timer.Stop()

	select {
	case result := <-ch:
		if result.canceled || strings.TrimSpace(result.credentials.Password) == "" {
			return Credentials{}, false
		}

		credentials := result.credentials
		fillFromPrefs(&credentials, prefs)

		if err := sendCredential(pid, credentials); err != nil {
			slog.Error("凭据投递失败", "err", err)
			showLoginErrorOnWindow(dialog, err.Error())
			loginErrorDwell() // 留时间渲染内嵌提示条，再走 defer dialog.Close()
			return Credentials{}, false
		}
		// 连接成功后才落盘凭据：保留一份含原始密码的副本，随后清空对外可见的密码。
		rememberCreds := credentials
		// 密码已投递，立刻从本地变量清除；后续请求体不含该字段。
		credentials.Password = ""

		if err := postConnect(credentials, prefs); err != nil {
			slog.Error("连接请求失败", "err", err)
			showLoginErrorOnWindow(dialog, err.Error())
			loginErrorDwell() // 留时间渲染内嵌提示条，再走 defer dialog.Close()
			return Credentials{}, false
		}
		// 记住偏好写入失败只告警，不回滚已经成功的连接。
		if err := PersistRemembered(rememberCreds, rememberCreds.Remember); err != nil {
			slog.Warn("保存记住凭据偏好失败", "err", err)
		}
		return credentials, true

	case <-timer.C:
		defaultBroker.finish(windowID, promptResult{canceled: true})
		return Credentials{}, false
	}
}

// localPrefs 是桌面壳读取的非敏感连接偏好。
// 本结构没有 password 字段，从类型层面杜绝密码落盘；Theme 必须可持久化。
type localPrefs struct {
	Server      string `json:"server,omitempty"`
	Username    string `json:"username,omitempty"`
	RouteMode   string `json:"route_mode,omitempty"`
	Auth        string `json:"auth,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Theme       string `json:"theme,omitempty"`

	UserAgent               string   `json:"user_agent,omitempty"`
	CertFile                string   `json:"cert_file,omitempty"`
	KeyFile                 string   `json:"key_file,omitempty"`
	CAFile                  string   `json:"ca_file,omitempty"`
	Insecure                bool     `json:"insecure,omitempty"`
	MTU                     int      `json:"mtu,omitempty"`
	DTLS                    bool     `json:"dtls,omitempty"`
	DNS                     []string `json:"dns,omitempty"`
	NoAutoReconnect         bool     `json:"no_auto_reconnect,omitempty"`
	ReconnectInitialBackoff int      `json:"reconnect_initial_backoff,omitempty"`
	ReconnectMaxBackoff     int      `json:"reconnect_max_backoff,omitempty"`
	ReconnectMaxAttempts    int      `json:"reconnect_max_attempts,omitempty"`

	// WebSocket 高级参数：shell 层使用普通值类型，勾选「禁用降级」存 true，
	// 与 NoAutoReconnect 同构，复用「记住凭据」的零值删除机制。
	WebSocket      bool   `json:"websocket,omitempty"`
	WSPath         string `json:"ws_path,omitempty"`
	WSQuery        string `json:"ws_query,omitempty"`
	WSSubprotocol  string `json:"ws_subprotocol,omitempty"`
	WSPingInterval int    `json:"ws_ping_interval,omitempty"`
	WSNoFallback   bool   `json:"ws_no_fallback,omitempty"`

	// ALPNMode 是 TLS ALPN/ALPS 模式偏好（browser / http1），空串表示默认 browser。
	ALPNMode string `json:"alpn_mode,omitempty"`

	// Remember 表示用户勾选了「记住凭据」：地址、用户名、密码会被加密持久化。
	Remember bool `json:"remember,omitempty"`
}

// connectBody 是 POST /api/connect 的请求体，字段名与后端 ConnectRequestDTO 逐字对齐。
// 本结构没有 password 字段，密码绝不进入 REST 请求体。
type connectBody struct {
	RouteMode               string    `json:"route_mode,omitempty"`
	Server                  string    `json:"server,omitempty"`
	Username                string    `json:"username,omitempty"`
	Auth                    string    `json:"auth,omitempty"`
	Fingerprint             string    `json:"fingerprint,omitempty"`
	CertFile                *string   `json:"cert_file,omitempty"`
	KeyFile                 *string   `json:"key_file,omitempty"`
	UserAgent               *string   `json:"user_agent,omitempty"`
	CAFile                  *string   `json:"ca_file,omitempty"`
	Insecure                *bool     `json:"insecure,omitempty"`
	MTU                     *int      `json:"mtu,omitempty"`
	DTLS                    *bool     `json:"dtls,omitempty"`
	DNS                     *[]string `json:"dns,omitempty"`
	NoAutoReconnect         *bool     `json:"no_auto_reconnect,omitempty"`
	ReconnectInitialBackoff *int      `json:"reconnect_initial_backoff,omitempty"`
	ReconnectMaxBackoff     *int      `json:"reconnect_max_backoff,omitempty"`
	ReconnectMaxAttempts    *int      `json:"reconnect_max_attempts,omitempty"`

	// ---- WebSocket 高级参数（与 ConnectRequestDTO 逐字对齐）----
	// 所有字段三态指针：nil=省略（未指定），非 nil=用户明确值（含空串/空列表/0/false）。
	// WebSocket 无条件下发 &credentials.WebSocket；ws_* 详细键只在 WS 启用时下发。
	// 唯一改名点：shell 的 WSNoFallback 在 buildConnectBody 里取反写入 WSFallback。
	WebSocket      *bool   `json:"websocket,omitempty"`
	WSPath         *string `json:"ws_path,omitempty"`
	WSQuery        *string `json:"ws_query,omitempty"`
	WSSubprotocol  *string `json:"ws_subprotocol,omitempty"`
	WSPingInterval *int    `json:"ws_ping_interval,omitempty"`
	WSFallback     *bool   `json:"ws_fallback,omitempty"`

	// ALPNMode 三态指针：无条件下发，空串视为默认 browser（让后端收敛回原版指纹）。
	ALPNMode *string `json:"alpn_mode,omitempty"`
}

// firstNonEmpty 返回首个非空字符串，用于表单值回退到偏好值。
func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// firstNonZero 返回首个非零整数。
func firstNonZero(values ...int) int {
	for _, value := range values {
		if value != 0 {
			return value
		}
	}
	return 0
}

// fillFromPrefs 只做输入规范化（trim 字符串与 DNS 每项、normalize theme），不做偏好回填。
// 登录页 HTML 与凭据弹窗都已用 prefs 渲染了全部字段初值，表单提交即用户确认过的完整意图；
// 这里若再按偏好补齐，用户清空 DNS/UserAgent/证书路径/MTU/重连数值或取消勾选都会被旧值复活，
// 随后 PersistRemembered 又把旧值写回 prefs.json，导致「清空后下次仍被回填」。
func fillFromPrefs(c *Credentials, _ localPrefs) {
	c.Server = strings.TrimSpace(c.Server)
	c.Username = strings.TrimSpace(c.Username)
	c.Auth = strings.TrimSpace(c.Auth)
	c.Fingerprint = strings.TrimSpace(c.Fingerprint)
	c.RouteMode = strings.TrimSpace(c.RouteMode)
	c.UserAgent = strings.TrimSpace(c.UserAgent)
	c.CertFile = strings.TrimSpace(c.CertFile)
	c.KeyFile = strings.TrimSpace(c.KeyFile)
	c.CAFile = strings.TrimSpace(c.CAFile)
	for i := range c.DNS {
		c.DNS[i] = strings.TrimSpace(c.DNS[i])
	}
	c.WSPath = strings.TrimSpace(c.WSPath)
	c.WSQuery = strings.TrimSpace(c.WSQuery)
	c.WSSubprotocol = strings.TrimSpace(c.WSSubprotocol)
	c.ALPNMode = strings.TrimSpace(c.ALPNMode)
	c.Theme = normalizeTheme(c.Theme)
}

// wsTextDefault 给 HTML 输入框提供默认展示值：用户值优先，留空回退到 config 默认值。
func wsTextDefault(value string, fallback string) string {
	return firstNonEmpty(value, fallback)
}

// wsIntDefault 给数字输入框提供默认展示值：零值回退到 config 默认值。
func wsIntDefault(value int, fallback int) int {
	return firstNonZero(value, fallback)
}

// buildConnectBody 把表单凭据映射成 REST 请求体（不含密码）。
// 纯函数：所有高级参数与开关键无条件下发三态指针，明确区分「用户清空」与「未指定」；
// 仅 ws_* 详细键在 WS 启用时才下发，保持未启用 WS 时无 ws_* 详细键的零回归铁律。
func buildConnectBody(credentials Credentials, _ localPrefs) connectBody {
	trimmedPtr := func(s string) *string {
		v := strings.TrimSpace(s)
		return &v
	}
	// 显式清空 DNS 必须序列化为 [] 而非 null，使后端 *req.DNS 解出非空指针 + 空切片。
	dns := credentials.DNS
	if dns == nil {
		dns = []string{}
	}
	body := connectBody{
		RouteMode:               strings.TrimSpace(credentials.RouteMode),
		Server:                  strings.TrimSpace(credentials.Server),
		Username:                strings.TrimSpace(credentials.Username),
		Auth:                    strings.TrimSpace(credentials.Auth),
		Fingerprint:             strings.TrimSpace(credentials.Fingerprint),
		CertFile:                trimmedPtr(credentials.CertFile),
		KeyFile:                 trimmedPtr(credentials.KeyFile),
		UserAgent:               trimmedPtr(credentials.UserAgent),
		CAFile:                  trimmedPtr(credentials.CAFile),
		Insecure:                &credentials.Insecure,
		MTU:                     &credentials.MTU,
		DTLS:                    &credentials.DTLS,
		DNS:                     &dns,
		NoAutoReconnect:         &credentials.NoAutoReconnect,
		ReconnectInitialBackoff: &credentials.ReconnectInitialBackoff,
		ReconnectMaxBackoff:     &credentials.ReconnectMaxBackoff,
		ReconnectMaxAttempts:    &credentials.ReconnectMaxAttempts,
		WebSocket:               &credentials.WebSocket,
		ALPNMode:                &credentials.ALPNMode,
	}
	if credentials.WebSocket {
		body.WSPath = trimmedPtr(credentials.WSPath)
		body.WSQuery = trimmedPtr(credentials.WSQuery)
		body.WSSubprotocol = trimmedPtr(credentials.WSSubprotocol)
		pi := credentials.WSPingInterval
		body.WSPingInterval = &pi // &0 表示显式禁用心跳，必须下发
		// 唯一改名点：shell 层反向存 WSNoFallback（勾选=禁用降级），
		// REST 层是 WSFallback（true=允许降级），因此这里取反。
		f := !credentials.WSNoFallback
		body.WSFallback = &f
	}
	return body
}

// postConnect 在凭据投递成功后发起连接，使用标记文件中的当前端口。
func postConnect(credentials Credentials, prefs localPrefs) error {
	info, err := attach.ReadMarker()
	if err != nil {
		return fmt.Errorf("读取管理后端信息失败: %w", err)
	}

	body := buildConnectBody(credentials, prefs)
	// /api/connect 对同步校验失败（busy/already_connected/配置校验失败）仍以
	// HTTP 200 + code 0 返回，失败原因在 data.status / envelope.message 里。
	// 用 CallResult 读取二者：accepted 才视为受理成功，其余状态回传给用户提示。
	status, message, err := api.CallResult(context.Background(), api.BaseURL(info.Port), "/api/connect", body)
	if err != nil {
		return err
	}
	if status != "" && status != "accepted" {
		if strings.TrimSpace(message) == "" {
			message = "连接请求被拒绝（" + status + "）"
		}
		return fmt.Errorf("%s", message)
	}
	return nil
}

// loadPrefs 读取 <UserConfigDir>/govpn/prefs.json；不存在或损坏时返回零值。
func loadPrefs() localPrefs {
	var prefs localPrefs
	path := prefsPath()
	if path == "" {
		return prefs
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return prefs
	}
	if err := json.Unmarshal(data, &prefs); err != nil {
		return prefs
	}

	stringFields := []*string{
		&prefs.Server, &prefs.Username, &prefs.RouteMode, &prefs.Auth, &prefs.Fingerprint,
		&prefs.UserAgent, &prefs.CertFile, &prefs.KeyFile, &prefs.CAFile,
		&prefs.WSPath, &prefs.WSQuery, &prefs.WSSubprotocol, &prefs.ALPNMode,
	}
	for _, field := range stringFields {
		*field = strings.TrimSpace(*field)
	}
	for i := range prefs.DNS {
		prefs.DNS[i] = strings.TrimSpace(prefs.DNS[i])
	}
	prefs.Theme = normalizeTheme(prefs.Theme)
	return prefs
}

// prefsPathFn 可替换，便于单测使用临时偏好文件。
var prefsPathFn = defaultPrefsPath

func prefsPath() string { return prefsPathFn() }

func defaultPrefsPath() string {
	base, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(base) == "" {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil || strings.TrimSpace(home) == "" {
			home = "."
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "govpn", "prefs.json")
}

// PersistTheme 把主题名写入偏好文件，保留文件里其它字段（含主模块私有字段）。
//
// 只用 raw map 合并 theme 键，避免 localPrefs 的结构覆盖掉 listen/port 等未知配置；
// 写入使用 0600 临时文件 + rename，密码不参与本流程。
func PersistTheme(name string) error {
	theme, ok := ParseThemeMessage(themeMessagePrefix + name)
	if !ok {
		return fmt.Errorf("未知主题: %s", name)
	}

	path := prefsPath()
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("无法解析偏好文件路径")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("创建偏好目录失败: %w", err)
	}

	stored := make(map[string]json.RawMessage)
	if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
		if err := json.Unmarshal(data, &stored); err != nil {
			return fmt.Errorf("解析偏好文件失败: %w", err)
		}
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("读取偏好文件失败: %w", err)
	}

	value, err := json.Marshal(theme)
	if err != nil {
		return fmt.Errorf("序列化主题失败: %w", err)
	}
	stored["theme"] = value

	data, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化偏好失败: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".govpn-theme-*.tmp")
	if err != nil {
		return fmt.Errorf("创建临时偏好文件失败: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		_ = tmp.Close()
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("设置偏好文件权限失败: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("写入偏好文件失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭临时偏好文件失败: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("提交偏好文件失败: %w", err)
	}
	committed = true
	return nil
}

// PersistRemembered 在连接成功后持久化「记住凭据」偏好。
//
// remember=true：以 raw map 合并方式把非敏感连接字段与 remember:true 写入
// prefs.json（保留 listen/port/token 等未知字段），并把密码加密保存到本地；
// remember=false：清除 remember 标记、全部被记住的非敏感字段与加密凭据文件，
// 但保留 theme/listen/port/token 等由其它路径管理的字段，避免下次仍被回填。
// 任一步失败都返回 error，由调用方告警；绝不回滚已经成功的连接。
func PersistRemembered(c Credentials, remember bool) error {
	path := prefsPath()
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("无法解析偏好文件路径")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("创建偏好目录失败: %w", err)
	}

	// 只用 raw map 合并，避免 localPrefs 结构覆盖主模块私有字段。
	stored := make(map[string]json.RawMessage)
	if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
		if err := json.Unmarshal(data, &stored); err != nil {
			return fmt.Errorf("解析偏好文件失败: %w", err)
		}
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("读取偏好文件失败: %w", err)
	}

	if remember {
		if err := applyRememberFields(stored, c); err != nil {
			return err
		}
		stored["remember"] = json.RawMessage("true")
	} else {
		delete(stored, "remember")
		// 取消勾选即不再记住任何连接字段，否则下次打开仍会被回填。
		clearRememberedFields(stored)
	}

	data, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化偏好失败: %w", err)
	}
	data = append(data, '\n')
	if err := atomicWriteFile(path, data, 0o600); err != nil {
		return err
	}

	if remember {
		if err := SaveSecret(c.Password); err != nil {
			return fmt.Errorf("保存加密密码失败: %w", err)
		}
	} else if err := ClearSecret(); err != nil {
		return fmt.Errorf("清除加密密码失败: %w", err)
	}
	return nil
}

// rememberedFields 是「记住凭据」管理的全部非敏感字段的单一来源清单：
// 键为写入 prefs.json 的 json 键名，值为从 Credentials 提取当前值的函数。
// applyRememberFields（写入）与 clearRememberedFields（清除）共用本清单，
// 保证取消勾选时删除的键集合与勾选时写入的键集合完全一致，避免两处漂移。
// theme/listen/port/token 等主模块私有字段不在清单内，绝不被 remembering 流程触碰。
var rememberedFields = map[string]func(Credentials) any{
	"server":                    func(c Credentials) any { return c.Server },
	"username":                  func(c Credentials) any { return c.Username },
	"route_mode":                func(c Credentials) any { return c.RouteMode },
	"auth":                      func(c Credentials) any { return c.Auth },
	"fingerprint":               func(c Credentials) any { return c.Fingerprint },
	"user_agent":                func(c Credentials) any { return c.UserAgent },
	"cert_file":                 func(c Credentials) any { return c.CertFile },
	"key_file":                  func(c Credentials) any { return c.KeyFile },
	"ca_file":                   func(c Credentials) any { return c.CAFile },
	"mtu":                       func(c Credentials) any { return c.MTU },
	"dns":                       func(c Credentials) any { return c.DNS },
	"insecure":                  func(c Credentials) any { return c.Insecure },
	"dtls":                      func(c Credentials) any { return c.DTLS },
	"no_auto_reconnect":         func(c Credentials) any { return c.NoAutoReconnect },
	"reconnect_initial_backoff": func(c Credentials) any { return c.ReconnectInitialBackoff },
	"reconnect_max_backoff":     func(c Credentials) any { return c.ReconnectMaxBackoff },
	"reconnect_max_attempts":    func(c Credentials) any { return c.ReconnectMaxAttempts },
	// WS 字段沿用同一清单：写入与清除共用，零值（false/0/空串）自动删键。
	"websocket":        func(c Credentials) any { return c.WebSocket },
	"ws_path":          func(c Credentials) any { return c.WSPath },
	"ws_query":         func(c Credentials) any { return c.WSQuery },
	"ws_subprotocol":   func(c Credentials) any { return c.WSSubprotocol },
	"ws_ping_interval": func(c Credentials) any { return c.WSPingInterval },
	// 反向字段：勾选「禁用降级」才持久化，未勾选删键 → 下次默认允许降级。
	"ws_no_fallback": func(c Credentials) any { return c.WSNoFallback },
	"alpn_mode":      func(c Credentials) any { return c.ALPNMode },
}

// applyRememberFields 把凭据里的非敏感字段以 JSON RawMessage 写入 stored。
// 零值（空串/0/false/空 DNS 列表）删除对应键，使偏好文件反映最近一次提交；
// 密码与 remember 标记由 PersistRemembered 单独处理，绝不进入本函数。
func applyRememberFields(stored map[string]json.RawMessage, c Credentials) error {
	for key, extract := range rememberedFields {
		value := extract(c)
		// 字符串按 trim 后的值写入，与 loadPrefs 的清洗规则保持一致。
		if str, ok := value.(string); ok {
			value = strings.TrimSpace(str)
		}
		if isRememberedFieldZero(value) {
			delete(stored, key)
			continue
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return fmt.Errorf("序列化偏好 %s 失败: %w", key, err)
		}
		stored[key] = encoded
	}
	return nil
}

// clearRememberedFields 从 stored 删除 rememberedFields 清单中的全部键。
// 只做删除：绝不动 theme/listen/port/token 等由其它路径管理的字段。
func clearRememberedFields(stored map[string]json.RawMessage) {
	for key := range rememberedFields {
		delete(stored, key)
	}
}

// isRememberedFieldZero 判断某字段当前值是否为「未设置」，供 applyRememberFields
// 决定是否删除对应键；仅覆盖 rememberedFields 中出现的四种类型。
func isRememberedFieldZero(value any) bool {
	switch typed := value.(type) {
	case string:
		return typed == ""
	case int:
		return typed == 0
	case bool:
		return !typed
	case []string:
		return len(typed) == 0
	default:
		return true
	}
}

// ParseThemeMessage 解析 govpn:theme:<name> 消息，供壳侧持久化主题偏好。
// 返回 false 表示消息不是合法主题切换通知。
func ParseThemeMessage(message string) (string, bool) {
	if !strings.HasPrefix(message, themeMessagePrefix) {
		return "", false
	}
	name := strings.TrimSpace(strings.TrimPrefix(message, themeMessagePrefix))
	switch name {
	case themeInkBlue, themeTerracotta, themeSage, themeCharcoal:
		return name, true
	default:
		return "", false
	}
}

// themeLabel 返回色点的无障碍标签。
func themeLabel(name string) string {
	switch normalizeTheme(name) {
	case themeTerracotta:
		return "陶土棕"
	case themeSage:
		return "鼠尾草绿"
	case themeCharcoal:
		return "炭黑"
	default:
		return "深墨蓝"
	}
}

// themeDot 生成一个主题色点按钮；当前主题带 active 高亮。
func themeDot(name string, current string) string {
	class := "dot"
	pressed := "false"
	if name == current {
		class = "dot active"
		pressed = "true"
	}
	return `<button type="button" class="` + class + `" data-theme="` + name +
		`" style="--dot:` + themeAccent(name) + `" aria-label="` + themeLabel(name) +
		`" aria-pressed="` + pressed + `"></button>`
}

// selected 生成 <option> 的选中属性。
func selected(value string, current string) string {
	if value == current {
		return " selected"
	}
	return ""
}

// selectedAttr 与 selected 同义，供新增选项以「当前值来自偏好、先转义再比较」的方式使用。
func selectedAttr(value string, current string) string {
	return selected(value, current)
}

// checkedAttr 生成勾选属性。
func checkedAttr(checked bool) string {
	if checked {
		return " checked"
	}
	return ""
}

// intAttr 生成数字输入框的值；零值留空让后端使用默认配置。
func intAttr(value int) string {
	if value == 0 {
		return ""
	}
	return fmt.Sprintf("%d", value)
}

// RenderLoginHTML 导出登录首屏 HTML，供桌面壳作为主窗口初始页加载。
// 与凭据弹窗共用样式，但标记为"主窗口"：只有它会请求调整主窗口尺寸。
// 主题、地址、用户名等默认值来自本地偏好文件；仅在勾选记住且解密成功时回填密码。
func RenderLoginHTML() string {
	return renderDialogHTMLWithWindow(loadPrefs(), "main")
}

// renderDialogHTML 生成凭据弹窗的暖白风格内联卡片；弹窗固定尺寸，不请求调整主窗口。
func renderDialogHTML(prefs localPrefs) string {
	return renderDialogHTMLWithWindow(prefs, "dialog")
}

// renderDialogHTMLWithWindow 生成无外部资源的内联登录卡片。
// 所有来自偏好文件的值都经过 HTML 转义后再写入属性；windowKind 仅用于 JS 判断
// 是否允许通过 govpn:size: 消息改变主窗口高度。
func renderDialogHTMLWithWindow(prefs localPrefs, windowKind string) string {
	theme := normalizeTheme(prefs.Theme)
	// 仅在勾选记住时回填密码；解密失败静默留空，不阻断登录页渲染。
	rememberedPassword := ""
	if prefs.Remember {
		if secret, err := LoadSecret(); err == nil {
			rememberedPassword = secret
		}
	}
	rememberChecked := checkedAttr(prefs.Remember)
	// 空偏好视为默认 browser；来自偏好文件的值先做 HTML 转义再参与选中态渲染。
	alpnCurrent := prefs.ALPNMode
	if strings.TrimSpace(alpnCurrent) == "" {
		alpnCurrent = config.DefaultALPNMode
	}
	alpnCurrent = html.EscapeString(alpnCurrent)
	return `<!DOCTYPE html>
<html lang="zh-CN" style="--accent:` + themeAccent(theme) + `">
<head>
<meta charset="utf-8">
<title>连接 VPN</title>
<style>
  :root{--bg:#F5F1E9;--card:#FDFBF6;--input:#F0EADF;--border:#E4DCCD;--text:#292524;--muted:#57534E;--faint:#8A8172}
  *{box-sizing:border-box}
  html,body{height:100%;margin:0;min-height:100%;overflow:hidden;background:var(--bg);color:var(--text);font-family:"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;font-size:13px}
  .wrap{display:block;height:100%;overflow-y:auto;overscroll-behavior:contain;background:var(--bg);padding:14px 16px}
  .card{background:var(--card);border:1px solid var(--border);border-radius:6px;padding:16px 18px;width:100%;max-width:none;box-sizing:border-box}
  .head{display:flex;align-items:flex-start;gap:12px;margin-bottom:18px}
  .head svg{width:30px;height:30px;flex:none;margin-top:2px}
  .head .title{flex:1;min-width:0}
  h1{font-size:18px;font-weight:600;margin:0 0 3px}
  .sub{font-size:12px;color:var(--muted);margin:0}
  .themes{display:flex;gap:10px;align-items:center;margin-left:auto;flex:none}
  .dot{width:18px;height:18px;min-width:0;min-height:0;flex:none;aspect-ratio:1;padding:0;border:1.5px solid var(--border);border-radius:50%;background:var(--dot);cursor:pointer}
  .dot.active{outline:1.5px solid var(--accent);outline-offset:2px}
  label.field{display:block;margin-bottom:13px}
  .label{display:block;margin-bottom:5px;color:var(--muted);font-size:12px}
  input[type=text],input[type=password],input[type=number],select{width:100%;height:34px;padding:0 10px;border:1.5px solid var(--border);border-radius:4px;background:var(--input);color:var(--text);font-size:13px;outline:none}
  input:focus,select:focus{border-color:var(--accent)}
  .check{display:flex;align-items:center;gap:7px;color:var(--muted);margin:2px 0 14px}
  .check input{width:15px;height:15px;accent-color:var(--accent)}
  details{border-top:1px solid var(--border);border-bottom:1px solid var(--border);padding:10px 0;margin-bottom:14px}
  summary{cursor:pointer;color:var(--muted);font-size:13px}
  .grid{display:grid;grid-template-columns:1fr 1fr;gap:0 14px;margin-top:12px}
  .grid .full{grid-column:1 / -1}
  .hint{font-size:11px;color:var(--faint);margin-top:4px;line-height:1.5}
  /* 登录失败提示条：卡片内的浅色警示条，替代突兀的模态弹窗。 */
  .login-error{margin:0 0 13px;padding:8px 10px;border:1px solid #E7C4BC;border-radius:4px;background:#FBF0EC;color:#9A3B2E;font-size:12px;line-height:1.55;white-space:pre-wrap;word-break:break-word}
  .login-error[hidden]{display:none}
  .buttons{display:flex;justify-content:flex-end;gap:10px;margin-top:6px}
  button{height:34px;min-width:82px;border:1.5px solid var(--border);border-radius:4px;background:var(--card);color:var(--text);font-size:13px;cursor:pointer}
  button.primary{background:var(--accent);border-color:var(--accent);color:#FDFBF6}
</style>
</head>
<body data-window="` + windowKind + `">
<div class="wrap"><div class="card">
  <div class="head">
    <svg viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2.5 20 6v5.5c0 5-3.3 8.4-8 10-4.7-1.6-8-5-8-10V6l8-3.5Z"/><path d="m9 12 2 2 4-4"/></svg>
    <div class="title"><h1>连接 VPN</h1><p class="sub">请输入连接信息，勾选记住后，凭据加密保存在本机。</p></div>
    <div class="themes" role="group" aria-label="主题色">` +
		themeDot(themeInkBlue, theme) + themeDot(themeTerracotta, theme) +
		themeDot(themeSage, theme) + themeDot(themeCharcoal, theme) + `</div>
  </div>
  <form id="credForm" onsubmit="return false">
    <label class="field"><span class="label">服务端地址</span><input id="server" type="text" autocomplete="off"` + inputTextCorrectionAttrs + ` value="` + html.EscapeString(prefs.Server) + `"></label>
    <label class="field"><span class="label">用户名</span><input id="username" type="text" autocomplete="username"` + inputTextCorrectionAttrs + ` value="` + html.EscapeString(prefs.Username) + `"></label>
    <label class="field"><span class="label">密码</span><input id="password" type="password" autocomplete="current-password"` + inputTextCorrectionAttrs + ` value="` + html.EscapeString(rememberedPassword) + `"></label>
    <div id="loginError" class="login-error" hidden></div>
    <label class="check"><input id="remember" type="checkbox"` + rememberChecked + `><span>记住凭据（地址、用户名与密码）</span></label>

    <details id="advanced">
      <summary>高级参数</summary>
      <div class="grid">
        <label class="field"><span class="label">认证方式</span><select id="auth">
          <option value="userpass"` + selected("userpass", prefs.Auth) + `>用户名密码</option>
          <option value="cert"` + selected("cert", prefs.Auth) + `>客户端证书</option>
        </select></label>
        <label class="field"><span class="label">伪装指纹</span><select id="fingerprint">
          <option value="chrome"` + selected("chrome", prefs.Fingerprint) + `>Chrome</option>
          <option value="firefox"` + selected("firefox", prefs.Fingerprint) + `>Firefox</option>
        </select></label>
        <label class="field full"><span class="label">User-Agent</span><input id="userAgent" type="text"` + inputTextCorrectionAttrs + ` value="` + html.EscapeString(prefs.UserAgent) + `" placeholder="留空使用默认值"></label>
        <label class="field full"><span class="label">路由模式</span><select id="routeMode">
          <option value="tunnel_only"` + selected("tunnel_only", prefs.RouteMode) + `>仅隧道</option>
          <option value="global"` + selected("global", prefs.RouteMode) + `>全局代理</option>
          <option value="global_exclude_lan"` + selected("global_exclude_lan", prefs.RouteMode) + `>全局排除局域网</option>
          <option value="global_exclude_custom"` + selected("global_exclude_custom", prefs.RouteMode) + `>全局排除自定义</option>
          <option value="custom"` + selected("custom", prefs.RouteMode) + `>自定义</option>
        </select></label>
        <label class="field full"><span class="label">TLS ALPN/ALPS 模式</span><select id="alpnMode" data-alpn-pref="` + alpnCurrent + `">
          <option value="` + config.ALPNModeBrowser + `"` + selectedAttr(config.ALPNModeBrowser, alpnCurrent) + `>browser（保留浏览器原版指纹，默认）</option>
          <option value="` + config.ALPNModeHTTP1 + `"` + selectedAttr(config.ALPNModeHTTP1, alpnCurrent) + `>http1（强制 http/1.1，适配服务端套 CDN）</option>
        </select></label>
        <label class="field"><span class="label">MTU</span><input id="mtu" type="number" min="0"` + inputTextCorrectionAttrs + ` value="` + intAttr(prefs.MTU) + `" placeholder="默认"></label>
        <label class="check"><input id="dtls" type="checkbox"` + checkedAttr(prefs.DTLS) + `><span>启用 DTLS</span></label>
        <label class="field full"><span class="label">客户端证书</span><input id="certFile" type="text"` + inputTextCorrectionAttrs + ` value="` + html.EscapeString(prefs.CertFile) + `" placeholder="证书文件路径"></label>
        <label class="field full"><span class="label">私钥</span><input id="keyFile" type="text"` + inputTextCorrectionAttrs + ` value="` + html.EscapeString(prefs.KeyFile) + `" placeholder="私钥文件路径"></label>
        <label class="field full"><span class="label">CA 证书</span><input id="caFile" type="text"` + inputTextCorrectionAttrs + ` value="` + html.EscapeString(prefs.CAFile) + `" placeholder="CA 文件路径"></label>
        <label class="check"><input id="insecure" type="checkbox"` + checkedAttr(prefs.Insecure) + `><span>跳过证书校验</span></label>
        <label class="check"><input id="noAutoReconnect" type="checkbox"` + checkedAttr(prefs.NoAutoReconnect) + `><span>关闭自动重连</span></label>
        <label class="field"><span class="label">初次重连退避（秒）</span><input id="reconnectInitialBackoff" type="number" min="0"` + inputTextCorrectionAttrs + ` value="` + intAttr(prefs.ReconnectInitialBackoff) + `"></label>
        <label class="field"><span class="label">最大重连退避（秒）</span><input id="reconnectMaxBackoff" type="number" min="0"` + inputTextCorrectionAttrs + ` value="` + intAttr(prefs.ReconnectMaxBackoff) + `"></label>
        <label class="field"><span class="label">最大重连次数</span><input id="reconnectMaxAttempts" type="number" min="0"` + inputTextCorrectionAttrs + ` value="` + intAttr(prefs.ReconnectMaxAttempts) + `"></label>
        <label class="field full"><span class="label">自定义 DNS</span><input id="dns" type="text"` + inputTextCorrectionAttrs + ` value="` + html.EscapeString(strings.Join(prefs.DNS, ", ")) + `" placeholder="多个地址用逗号分隔"></label>
        <label class="check"><input id="webSocket" type="checkbox"` + checkedAttr(prefs.WebSocket) + `><span>启用 WebSocket 承载</span></label>
        <label class="field"><span class="label">WS 路径</span><input id="wsPath" type="text"` + inputTextCorrectionAttrs + ` value="` + html.EscapeString(wsTextDefault(prefs.WSPath, config.DefaultWSPath)) + `" placeholder="留空使用默认值"></label>
        <label class="field"><span class="label">WS 查询串</span><input id="wsQuery" type="text"` + inputTextCorrectionAttrs + ` value="` + html.EscapeString(wsTextDefault(prefs.WSQuery, config.DefaultWSQuery)) + `" placeholder="留空使用默认值"></label>
        <label class="field"><span class="label">WS 子协议</span><input id="wsSubprotocol" type="text"` + inputTextCorrectionAttrs + ` value="` + html.EscapeString(wsTextDefault(prefs.WSSubprotocol, config.DefaultWSSubprotocol)) + `" placeholder="留空使用默认值"></label>
        <label class="field"><span class="label">WS Ping 间隔（秒）</span><input id="wsPingInterval" type="number" min="0"` + inputTextCorrectionAttrs + ` value="` + intAttr(wsIntDefault(prefs.WSPingInterval, config.DefaultWSPingInterval)) + `" placeholder="默认"></label>
        <label class="check"><input id="wsNoFallback" type="checkbox"` + checkedAttr(prefs.WSNoFallback) + `><span>禁用 WS 降级（仅 WS 生效时）</span></label>
      </div>
      <div class="hint">证书路径与 DNS 仅在本机使用；勾选记住后密码加密保存在本机。</div>
    </details>

    <div class="buttons">
      <button type="button" id="cancelBtn">取消</button>
      <button type="button" class="primary" id="okBtn">连接</button>
    </div>
  </form>
</div></div>
<script>
(function () {
  var colors = {"ink_blue":"#2E4A62","terracotta":"#A6553C","sage":"#6E7A55","charcoal":"#3A3630"};
  var currentTheme = "` + theme + `";
  function invoke(message) {
    var send = function () {
      if (window._wails && typeof window._wails.invoke === "function") {
        window._wails.invoke(message);
      } else {
        setTimeout(send, 30);
      }
    };
    send();
  }
  function val(id) { var el = document.getElementById(id); return el ? el.value.trim() : ""; }
  function checked(id) { var el = document.getElementById(id); return !!(el && el.checked); }
  function num(id) { var n = parseInt(val(id), 10); return isNaN(n) ? 0 : n; }
  function list(id) { return val(id).split(/[,，\s]+/).filter(function (s) { return s.length > 0; }); }
  function clearLoginError() {
    var box = document.getElementById("loginError");
    if (box) { box.hidden = true; box.textContent = ""; }
  }
  // 登录失败提示双通道写入 #loginError：Go 侧 ExecJS 直写 DOM（见 credential.LoginErrorJS），
  // 另一路走官方 inline event shim 的 window.wails.Events.On。内嵌页 origin=null，
  // 不能用 HTTP 运行时模块 import；shim 由 AllowSimpleEventEmit 注入，故此处只
  // 做防御性注册：window.wails 尚未注入或 On 不存在时静默跳过，不影响提交逻辑。
  // 事件对象字段名为 data（Wails CustomEvent 的 json:"data"），不用 payload。
  try {
    if (window.wails && window.wails.Events && typeof window.wails.Events.On === "function") {
      window.wails.Events.On("govpn:login-error", function (ev) {
        var text = ev && ev.data != null ? String(ev.data) : "";
        if (!text) return;
        var box = document.getElementById("loginError");
        if (box) { box.textContent = text; box.hidden = false; }
      });
    }
  } catch (_) { /* 事件通道不可用时保留 ExecJS 通道，不阻断页面其它逻辑 */ }
  // 主动向 Wails 报到：让 runtimeLoaded=true 并 flush pendingJS（ExecJS 通道）。
  // 与 AllowSimpleEventEmit 注入的官方 shim 自动握手幂等：第二次队列为空、无监听者。
  function announceRuntimeReady() {
    if (window._wails && typeof window._wails.invoke === "function") {
      window._wails.invoke("wails:runtime:ready");
    } else {
      setTimeout(announceRuntimeReady, 30);
    }
  }
  announceRuntimeReady();
  function applyTheme(name, notify) {
    if (!colors[name]) return;
    currentTheme = name;
    document.documentElement.style.setProperty("--accent", colors[name]);
    var dots = document.querySelectorAll(".dot");
    for (var i = 0; i < dots.length; i++) {
      var on = dots[i].getAttribute("data-theme") === name;
      dots[i].className = on ? "dot active" : "dot";
      dots[i].setAttribute("aria-pressed", on ? "true" : "false");
    }
    if (notify) invoke("govpn:theme:" + name);
  }
  function payload() {
    return JSON.stringify({
      password: document.getElementById("password").value,
      server: val("server"),
      username: val("username"),
      remember: checked("remember"),
      auth: val("auth"),
      fingerprint: val("fingerprint"),
      user_agent: val("userAgent"),
      route_mode: val("routeMode"),
      cert_file: val("certFile"),
      key_file: val("keyFile"),
      ca_file: val("caFile"),
      insecure: checked("insecure"),
      mtu: num("mtu"),
      dtls: checked("dtls"),
      dns: list("dns"),
      no_auto_reconnect: checked("noAutoReconnect"),
      reconnect_initial_backoff: num("reconnectInitialBackoff"),
      reconnect_max_backoff: num("reconnectMaxBackoff"),
      reconnect_max_attempts: num("reconnectMaxAttempts"),
      websocket: checked("webSocket"),
      ws_path: val("wsPath"),
      ws_query: val("wsQuery"),
      ws_subprotocol: val("wsSubprotocol"),
      ws_ping_interval: num("wsPingInterval"),
      ws_no_fallback: checked("wsNoFallback"),
      alpn_mode: val("alpnMode"),
      theme: currentTheme
    });
  }
  var dots = document.querySelectorAll(".dot");
  for (var i = 0; i < dots.length; i++) {
    dots[i].onclick = function () { applyTheme(this.getAttribute("data-theme"), true); };
  }
  document.getElementById("okBtn").onclick = function () {
    clearLoginError(); // 重新连接先清掉上一次的失败提示，结果由 Go 侧 ExecJS 回填。
    invoke("govpn:cred:" + payload());
  };
  document.getElementById("cancelBtn").onclick = function () { invoke("govpn:cred:cancel"); };
  document.getElementById("password").onkeydown = function (e) {
    if (e.key === "Enter") {
      clearLoginError();
      invoke("govpn:cred:" + payload());
    }
  };
  applyTheme(currentTheme, false);
  // 只有主窗口登录页会请求改变主窗口高度：折叠 440x540、展开 440x640
  // （展开高度与凭据弹窗一致，超出视口的内容由 .wrap 滚动容器承接）。
  // 凭据弹窗复用同一份 HTML，但不应改变背后的状态窗尺寸。
  if (document.body.getAttribute("data-window") === "main") {
    var advanced = document.getElementById("advanced");
    if (advanced) {
      advanced.addEventListener("toggle", function () {
        var w = 440;
        var h = advanced.open ? 640 : 540;
        if (window._wails && typeof window._wails.invoke === "function") {
          window._wails.invoke("govpn:size:" + w + ":" + h);
        }
      });
    }
  }
})();
</script>
</body>
</html>`
}
