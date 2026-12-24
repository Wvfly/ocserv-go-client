package ui

import (
	"context"
	"strings"
	"sync"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/reconnect"
	"github.com/govpn/ocserv-go-client/session"
	"github.com/govpn/ocserv-go-client/web"
)

// Phase 是常驻后端连接生命周期的粗粒度阶段。
type Phase int

const (
	PhaseIdle Phase = iota
	PhaseConnecting
	PhaseConnected
	PhaseReconnecting
	PhaseDisconnecting
)

// String 返回便于日志/排障的阶段名。
func (p Phase) String() string {
	switch p {
	case PhaseConnecting:
		return "connecting"
	case PhaseConnected:
		return "connected"
	case PhaseReconnecting:
		return "reconnecting"
	case PhaseDisconnecting:
		return "disconnecting"
	default:
		return "idle"
	}
}

// Manager 实现 Web 的三个依赖接口：状态提供、策略控制、连接生命周期。
//
// 线程模型：mu 只保护 Manager 自身的 phase / 配置 / 后台取消函数 / 当前 Session；
// 链路元数据由 reconnect.StatusProvider 独立加锁持有，Web 绑定 Provider 一次即可，
// 每轮新 Session 通过 Provider.SetSession 切换，不必重建 Web Server。
type Manager struct {
	mu       sync.Mutex
	phase    Phase
	cfg      config.Config
	provider *reconnect.StatusProvider
	sess     reconnect.SessionLike
	cred     *sessionCredentials
	bgCancel context.CancelFunc
	pid      int

	// newSessionFn 可注入，单测用 fake session 替换；生产为 session.New(cfg)。
	// 常驻进程自己管理生命周期，因此不传 session.Managed()：信号/IPC/资源清理
	// 仍由 Session 自身负责，Manager 只负责"何时开始下一轮"。
	newSessionFn func(*config.Config) reconnect.SessionLike
}

// 编译期契约：Web 只用这三个接口看待 Manager，避免反向依赖。
var (
	_ web.StateProvider     = (*Manager)(nil)
	_ web.Controller        = (*Manager)(nil)
	_ web.ConnectController = (*Manager)(nil)
)

// NewManager 构造常驻后端管理器。base 为启动时偏好，pid 写入连接结果供 GUI 核对。
func NewManager(base config.Config, pid int) *Manager {
	m := &Manager{
		phase:    PhaseIdle,
		cfg:      base,
		provider: reconnect.NewStatusProvider(&base),
		cred:     &sessionCredentials{},
		pid:      pid,
	}
	m.newSessionFn = func(cfg *config.Config) reconnect.SessionLike {
		return session.New(cfg)
	}
	return m
}

// SetCredential 接收 GUI 通过凭据 IPC 投递的密码，只写入进程内存。
// 空闲阶段顺带清零上一轮失败/重连元数据，使新一次连接从干净状态开始；
// 连接中调用只更新密码，不干扰当前会话展示。
func (m *Manager) SetCredential(password string) {
	m.cred.Set(password)
	m.mu.Lock()
	idle := m.phase == PhaseIdle
	m.mu.Unlock()
	if idle {
		m.provider.MarkDisconnected()
	}
}

// Connect 受理一次连接请求。请求体按契约不含密码：调用前必须先通过
// credctl 投递凭据，否则直接拒绝。真正的连接发生在后台 goroutine。
func (m *Manager) Connect(ctx context.Context, req model.ConnectRequestDTO) model.ConnectResultDTO {
	_ = ctx // 后台会话使用独立生命周期 context，与单个 HTTP 请求解耦
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.phase != PhaseIdle {
		if m.phase == PhaseConnected {
			return model.ConnectResultDTO{
				Status: "already_connected", Message: "连接已建立，请先断开", PID: m.pid,
			}
		}
		return model.ConnectResultDTO{
			Status: "busy", Message: "连接正在处理中（" + m.phase.String() + "），请稍后", PID: m.pid,
		}
	}
	if !m.cred.Present() {
		return model.ConnectResultDTO{
			Status: "failed", Message: "请先输入连接凭据", PID: m.pid,
		}
	}

	cfg := m.cfg
	if v := strings.TrimSpace(req.Server); v != "" {
		cfg.Server = v
	}
	if v := strings.TrimSpace(req.Username); v != "" {
		cfg.Username = v
	}
	if v := strings.TrimSpace(req.RouteMode); v != "" {
		cfg.RouteMode = strings.ToLower(v)
	}
	if v := strings.TrimSpace(req.Auth); v != "" {
		cfg.Auth = strings.ToLower(v)
	}
	if v := strings.TrimSpace(req.Fingerprint); v != "" {
		cfg.Fingerprint = strings.ToLower(v)
	}
	// 登录页高级参数三态指针：nil=未指定（沿用 m.cfg 基础配置，Web 直连零回归）；
	// 非 nil=用户明确值（含空串/空列表/0/false），必须写回 cfg，否则清空粘住。
	if req.DTLS != nil {
		cfg.DTLS = *req.DTLS
	}
	if req.CertFile != nil {
		cfg.CertFile = *req.CertFile
	}
	if req.KeyFile != nil {
		cfg.KeyFile = *req.KeyFile
	}
	if req.UserAgent != nil {
		cfg.UserAgent = *req.UserAgent
	}
	if req.CAFile != nil {
		cfg.CAFile = *req.CAFile
	}
	if req.Insecure != nil {
		cfg.Insecure = *req.Insecure
	}
	if req.MTU != nil {
		// cfg.Validate 要求 MTU 在 1..65535；表单留空（&0）语义是回到默认值，
		// 直接写 0 会让桌面壳每次登录都被校验拒绝。
		if *req.MTU > 0 {
			cfg.MTU = *req.MTU
		} else {
			cfg.MTU = config.DefaultMTU
		}
	}
	if req.DNS != nil {
		cfg.DNS = append([]string(nil), (*req.DNS)...)
	}
	if req.NoAutoReconnect != nil {
		cfg.Reconnect.Enabled = !*req.NoAutoReconnect
	}
	// 退避数值即便同时要求关闭重连也照写：下次开启时可直接复用用户设定。
	// 0 由 config.ReconnectCfg 回退到默认值（Validate 的既有约定）。
	if req.ReconnectInitialBackoff != nil {
		cfg.Reconnect.InitialBackoff = *req.ReconnectInitialBackoff
	}
	if req.ReconnectMaxBackoff != nil {
		cfg.Reconnect.MaxBackoff = *req.ReconnectMaxBackoff
	}
	if req.ReconnectMaxAttempts != nil {
		cfg.Reconnect.MaxAttempts = *req.ReconnectMaxAttempts
	}
	// WebSocket 三态指针：nil=未指定（沿用 m.cfg 里上一轮的基础配置），
	// &true=显式启用，&false=显式关闭；Web 页面直连不带该键时保持零回归。
	if req.WebSocket != nil {
		cfg.WebSocket = *req.WebSocket
	}
	if req.WSPath != nil {
		cfg.WSPath = *req.WSPath
	}
	if req.WSQuery != nil {
		cfg.WSQuery = *req.WSQuery
	}
	if req.WSSubprotocol != nil {
		cfg.WSSubprotocol = *req.WSSubprotocol
	}
	if req.WSPingInterval != nil {
		cfg.WSPingInterval = *req.WSPingInterval
	}
	if req.WSFallback != nil {
		cfg.WSFallback = *req.WSFallback
	}
	// ALPN 三态指针：nil=沿用基础配置；非 nil 即写回（含显式空串，由 Validate/tlsutil 视为 browser）。
	if req.ALPNMode != nil {
		cfg.ALPNMode = *req.ALPNMode
	}
	if err := cfg.Validate(); err != nil {
		return model.ConnectResultDTO{
			Status: "failed", Message: reconnect.SanitizeReason(err.Error()), PID: m.pid,
		}
	}

	m.cfg = cfg
	m.phase = PhaseConnecting
	m.provider.MarkDisconnected() // 清掉上一轮的 failed/reconnecting 元数据
	bgCtx, cancel := context.WithCancel(context.Background())
	m.bgCancel = cancel
	go m.runSession(bgCtx, cfg)
	return model.ConnectResultDTO{
		Status: "accepted", Message: "连接请求已受理", PID: m.pid,
	}
}

// Disconnect 主动断开当前会话：取消后台 context + 调用 Session.RequestDisconnect，
// 让 Session 的 defer Close 走正常清理路径，重连循环因用户意图停止。
func (m *Manager) Disconnect(ctx context.Context) model.DisconnectResultDTO {
	_ = ctx // 断开是本地取消，不依赖 HTTP 请求体或请求超时
	m.mu.Lock()
	switch m.phase {
	case PhaseConnected, PhaseConnecting, PhaseReconnecting:
	default:
		m.mu.Unlock()
		return model.DisconnectResultDTO{Status: "not_connected", Message: "当前没有可断开的连接"}
	}
	m.phase = PhaseDisconnecting
	cancel := m.bgCancel
	sess := m.sess
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if s, ok := sess.(interface{ RequestDisconnect() }); ok {
		s.RequestDisconnect()
	}
	m.provider.ArchiveAndClear()
	m.provider.MarkDisconnected()
	m.cred.Clear()

	m.mu.Lock()
	m.sess = nil
	m.bgCancel = nil
	m.phase = PhaseIdle
	m.mu.Unlock()
	return model.DisconnectResultDTO{Status: "accepted", Message: "断开请求已受理"}
}

// Snapshot 返回叠加重连元数据的状态快照。
func (m *Manager) Snapshot() model.WebStatus { return m.provider.Snapshot() }

// Policy 返回当前策略视图。
func (m *Manager) Policy() model.PolicyViewDTO { return m.provider.Policy() }

// DNS 返回当前 DNS 视图。
func (m *Manager) DNS() model.DNSViewDTO { return m.provider.DNS() }

// ---- web.Controller 七个方法逐字委派给跨轮稳定的 Provider ----

func (m *Manager) ApplyPolicy(ctx context.Context, mode string, sshConfirmed bool) model.ApplyResultDTO {
	return m.provider.ApplyPolicy(ctx, mode, sshConfirmed)
}

func (m *Manager) AddRoute(ctx context.Context, cidr string) model.ApplyResultDTO {
	return m.provider.AddRoute(ctx, cidr)
}

func (m *Manager) DelRoute(ctx context.Context, cidr string) model.ApplyResultDTO {
	return m.provider.DelRoute(ctx, cidr)
}

func (m *Manager) AddLANExclude(ctx context.Context, cidr string) model.ApplyResultDTO {
	return m.provider.AddLANExclude(ctx, cidr)
}

func (m *Manager) DelLANExclude(ctx context.Context, cidr string) model.ApplyResultDTO {
	return m.provider.DelLANExclude(ctx, cidr)
}

func (m *Manager) SetDNS(ctx context.Context, servers []string) model.DNSApplyResultDTO {
	return m.provider.SetDNS(ctx, servers)
}

func (m *Manager) ResetDNS(ctx context.Context) model.DNSApplyResultDTO {
	return m.provider.ResetDNS(ctx)
}

// Phase 返回当前阶段快照，供管理端与单测观察。
func (m *Manager) Phase() Phase {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.phase
}

// currentSession 返回当前会话引用（单测/内部断言用，nil 安全）。
func (m *Manager) currentSession() reconnect.SessionLike {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sess
}

// storeSession 记录本轮会话，使 Disconnect 在连接建立中也能拿到取消目标。
func (m *Manager) storeSession(sess reconnect.SessionLike) {
	m.mu.Lock()
	m.sess = sess
	m.mu.Unlock()
}

// publishConnectedBeforeLink 在阻塞的 Session.Connect 之前发布 connected 态。
//
// Session.Connect 在链路存活期间一直阻塞，只有断线才返回；若等到返回后再发布，
// 桌面壳的 /api/status 永远不会读到 connected=true，状态页也永不切换。
// 这与 reconnect.Runner 的步 8/10 时序完全一致：先注入 Session + MarkConnected，
// 建链失败时由后续的 MarkReconnecting / MarkFailed / MarkDisconnected 覆盖。
//
// 双重守卫：发布前后都检查 ctx 与阶段，避免 Disconnect 与后台 goroutine 竞态
// 把已断开的连接重新标成已连接；第二道守卫失败时回滚 Provider，杜绝残留的
// 假连接态。
func (m *Manager) publishConnectedBeforeLink(ctx context.Context, sess reconnect.SessionLike) bool {
	if sess == nil {
		return false
	}
	m.mu.Lock()
	if ctx.Err() != nil || m.phase == PhaseDisconnecting || m.phase == PhaseIdle {
		m.mu.Unlock()
		return false
	}
	m.mu.Unlock()

	// 先发布 Provider 再翻 phase：Web 绑定的是 Provider，调用方观察到 connected
	// 阶段时 Controller/Snapshot 必须已经可用，避免出现"显示已连接但操作被拒"的窗口。
	m.provider.SetSession(sess)
	m.provider.MarkConnected()

	m.mu.Lock()
	if ctx.Err() != nil || m.phase == PhaseDisconnecting || m.phase == PhaseIdle {
		m.mu.Unlock()
		// 发布窗口内发生了断开/收口：回滚刚写入的 connected，
		// 避免状态页停留在"链路已断但 UI 仍显示已连接"的假态。
		m.provider.MarkDisconnected()
		return false
	}
	m.phase = PhaseConnected
	m.sess = sess
	m.mu.Unlock()
	return true
}

// enterReconnecting 发布重连中阶段；断开请求优先，防止覆盖 disconnecting。
func (m *Manager) enterReconnecting(ctx context.Context) bool {
	m.mu.Lock()
	if ctx.Err() != nil || m.phase == PhaseDisconnecting {
		m.mu.Unlock()
		return false
	}
	m.phase = PhaseReconnecting
	m.mu.Unlock()
	return true
}

// finishIdle 收敛到空闲：清凭据、清后台取消函数；disconnecting 由 Disconnect 自己收口。
func (m *Manager) finishIdle() {
	m.mu.Lock()
	if m.phase != PhaseDisconnecting {
		m.phase = PhaseIdle
	}
	m.sess = nil
	m.bgCancel = nil
	m.mu.Unlock()
	m.cred.Clear()
}

// finishUserDisconnect 收敛用户主动断开：归档最后一帧、清空链路态、释放 Session
// 引用（避免已关闭的 Session 仍被 web.Controller 操作），再清凭据回空闲。
func (m *Manager) finishUserDisconnect() {
	m.provider.ArchiveAndClear()
	m.provider.MarkDisconnected()
	m.finishIdle()
}

// failNow 发布确定性失败终态并立即回到空闲，不做任何重试。
// 失败终态刻意保留最后一帧与 Session 引用：状态页可展示失败原因，
// Provider 在 failed 态下会拒绝一切策略/路由变更。
func (m *Manager) failNow(err error) {
	m.provider.MarkFailed(reconnect.SanitizeReason(reconnect.ClassifyReason(err)))
	m.finishIdle()
}
