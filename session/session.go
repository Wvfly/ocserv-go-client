// Package session 编排连接的全生命周期：权限预检 → uTLS 认证 → CSTP CONNECT →
// 可选 DTLS（失败回退 CSTP）→ TUN 配置 → 写状态 → 启动转发，并处理信号与资源清理。
package session

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/govpn/ocserv-go-client/auth"
	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/cstp"
	"github.com/govpn/ocserv-go-client/daemon"
	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/disconnectsignal"
	"github.com/govpn/ocserv-go-client/dnsctl"
	"github.com/govpn/ocserv-go-client/dtls"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/policy"
	"github.com/govpn/ocserv-go-client/processalive"
	"github.com/govpn/ocserv-go-client/state"
	"github.com/govpn/ocserv-go-client/tlsutil"
	"github.com/govpn/ocserv-go-client/tunnel"
	"github.com/govpn/ocserv-go-client/web"
)

// Session 是连接的唯一资源 owner，所有创建的资源即时登记以便 Close 逆序清理。
type Session struct {
	cfg     *config.Config
	profile *tlsutil.FingerprintProfile
	tlsCfg  *tls.Config
	pf      platform.Platform
	tun     platform.TUNDevice
	control cstp.Tunnel
	data    tunnel.Tunnel
	authCli *http.Client
	stateOK bool

	// WS ping 保活协程（仅 WebSocket 隧道启用）；Close/ctx 取消时停止，避免泄漏。
	wsPingMu   sync.Mutex
	wsPingStop chan struct{}
	wsPingDone chan struct{}

	// ---- 自动重连托管模式（v1.1，仅 Managed() 构造时置位）----
	// managed=true 时 Close 保留 state/PID、信号与 Web 由 Runner 进程级接管。
	managed bool
	// userDisconnect 记录 IPC 回调 / ctx 取消导致的正常断开，供 Runner 判定用户意图。
	userDisconnect atomic.Bool

	cancel    context.CancelFunc
	closeOnce sync.Once
	closeErr  error
	sigMu     sync.Mutex
	sigStop   chan struct{}

	// ---- v1.8 Web/策略集成（只追加，不改上面的连接字段与注入点）----
	// snapshot 存 model.WebStatus 值，Session 单写、Web handler 多读。
	snapshot   atomic.Value
	policyMgr  *policy.PolicyManager
	webSrv     *web.Server
	connServer string
	connLocal  string
	connTunnel string
	connMTU    int
	connStart  time.Time

	// forwarder 持有当前转发器实例，供 Snapshot 实时读取累计流量字节数。
	// 用 atomic.Pointer 保护：内置 Web 的 goroutine 可能在 Connect 赋值前就读取快照。
	forwarder atomic.Pointer[tunnel.Forwarder]

	// ---- 逐条路由「真实生效」反查（展示层只读，不触碰路由增删逻辑）----
	// routeInspector 可注入 mock；生产为 nil 时回退到从 s.pf 做可选接口断言。
	routeInspector platform.RouteInspector
	// activeCIDRs 是策略变更后反查系统路由表得到的 CIDR 集合缓存。
	// Snapshot() 每次 GET /api/status 只读缓存，不重复跑 netsh / netlink。
	activeCIDRsMu    sync.RWMutex
	activeCIDRs      map[string]bool
	activeCIDRsKnown bool // 是否至少成功查询过一次；false 时降级为乐观展示

	// ---- DNS 自定义配置与回退（只追加，不改既有连接字段与清理顺序）----
	// dnsMu 保护下面所有 DNS 展示字段与 dnsctlStop：即时改 DNS 与快照/页面读取并发安全。
	dnsMu sync.RWMutex
	// dnsSource 是当前生效 DNS 来源（model.DNSSource* 或 "unknown"）。
	dnsSource string
	// dnsServers 是当前生效服务器缓存，避免 DNS() 每次反推平台状态。
	dnsServers []net.IP
	// dnsServerServers / dnsServerSearch 是本轮服务端下发值（回退源）。
	dnsServerServers []net.IP
	dnsServerSearch  []string
	// dnsctlStop 是本轮 DNS IPC 的停止函数；nil 表示未启动。
	dnsctlStop func()
}

// 编译期断言：Session 满足 Web 的依赖倒置接口（Web 不反向依赖 Session）。
var (
	_ web.StateProvider = (*Session)(nil)
	_ web.Controller    = (*Session)(nil)
)

// 隧道建立依赖倒置：单测注入 stub 验证 WS 优先/降级矩阵，生产路径保持原实现。
type wsHandshaker interface {
	cstp.Tunnel
	DoWSHandshake(cookieHeader string) (*http.Response, error)
}

type cstpConnector interface {
	cstp.Tunnel
	DoConnect(req *http.Request) (*http.Response, error)
}

type tunnelConnDialer func(ctx context.Context, addr, serverName string,
	profile *tlsutil.FingerprintProfile, tlsCfg *tls.Config) (*utls.UConn, error)

var (
	sessionDialTunnelConn = tunnelConnDialer(tlsutil.Dial)
	sessionNewWSTunnel    = func(conn *utls.UConn, mtu int, cfg *config.Config) wsHandshaker {
		return cstp.NewWSTunnel(conn, mtu, cfg)
	}
	sessionNewCSTPTunnel = func(conn *utls.UConn, mtu int) cstpConnector {
		return cstp.NewCSTPTunnel(conn, mtu)
	}
)

// New 构造 Session。可选 Option 仅用于增量能力；不传任何 Option 时
// 与历史签名 session.New(cfg) 行为完全一致。
func New(cfg *config.Config, opts ...Option) *Session {
	s := &Session{cfg: cfg}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// UserInitiated 返回是否已经确认是用户主动断开（IPC 回调或 ctx 取消）。
// Runner 用它把"正常断开"与"异常掉线"区分开，避免误触发重连。
func (s *Session) UserInitiated() bool {
	return s != nil && s.userDisconnect.Load()
}

// RequestDisconnect 供常驻管理后端主动断开当前会话：置 userDisconnect 标记并取消 runCtx，
// 使 Connect 的 defer Close 走正常清理路径，不被 reconnect 误判为异常掉线。幂等。
func (s *Session) RequestDisconnect() {
	if s == nil {
		return
	}
	s.userDisconnect.Store(true)
	if s.cancel != nil {
		s.cancel()
	}
}

// ---- web.StateProvider 实现：进程内快照，零 IPC ----

// publishSnapshot 发布连接快照（由 Connect 单写）。
// 流量字节计数与链路延迟是实时值，不在快照里固化：由 Snapshot() 每次读取时
// 分别从 forwarder.Stats() 与 forwarder.LatencyMS() 取最新值，避免策略切换/
// 连接建立等 publish 时机导致读数滞后。
func (s *Session) publishSnapshot(connected bool) {
	if s == nil {
		return
	}
	view := s.policyView()
	// 策略/路由变更后才反查系统路由表并缓存；断线快照不展示生效路由，跳过查询。
	// 这样 Snapshot() 每次 GET /api/status（约 2 秒一次）只读缓存，不重复跑 netsh。
	if connected {
		s.refreshActiveCIDRs()
	}
	linkStatus := ""
	if connected {
		linkStatus = model.LinkStatusConnected
	}
	st := model.WebStatus{
		Connected:   connected,
		Status:      linkStatus,
		Server:      s.connServer,
		LocalIP:     s.connLocal,
		Tunnel:      s.connTunnel,
		MTU:         s.connMTU,
		RXBytes:     0, // 占位：实时值由 Snapshot() 从 forwarder.Stats() 覆盖
		TXBytes:     0, // 占位：同上
		LatencyMS:   0, // 占位：实时值由 Snapshot() 从 forwarder.LatencyMS() 覆盖
		Mode:        view.Mode,
		ApplyStatus: view.ApplyStatus,
		Routes:      s.annotateRouteActivity(view.Rules),
	}
	s.snapshot.Store(st)
}

// refreshActiveCIDRs 在策略变更后反查系统 IPv4 路由表，整体替换缓存。
// 只读查询：RouteInspector 只运行 show / dump 命令，绝不修改系统路由。
// 能力缺失（平台未实现）或查询失败（返回 nil）时保留上一次成功结果；
// 首次即失败则 activeCIDRsKnown 保持 false，由 annotateRouteActivity 乐观降级。
func (s *Session) refreshActiveCIDRs() {
	insp := s.routeInspector
	if insp == nil {
		insp, _ = platform.AsRouteInspector(s.pf)
	}
	if insp == nil {
		return
	}
	cidrs := insp.ActiveRouteCIDRs()
	if cidrs == nil {
		return
	}
	s.activeCIDRsMu.Lock()
	s.activeCIDRs = cidrs
	s.activeCIDRsKnown = true
	s.activeCIDRsMu.Unlock()
}

// cachedActiveCIDRs 返回缓存引用与是否曾成功查询过。
// 返回的 map 由 inspector 一次性构造、之后只读，替换缓存时整体换引用，
// 因此读者持旧引用也不会与写者产生数据竞争。
func (s *Session) cachedActiveCIDRs() (map[string]bool, bool) {
	s.activeCIDRsMu.RLock()
	defer s.activeCIDRsMu.RUnlock()
	return s.activeCIDRs, s.activeCIDRsKnown
}

// annotateRouteActivity 按缓存给每条路由打上真实生效标志，复制输入切片，
// 不修改 PolicyManager 内部规则。
//
// 三态语义：
//   - Deleted=true：本连接已移除，固定未生效（灰色），绝不拿系统查询结果覆盖；
//   - 未成功查询过（能力缺失/失败）：乐观置 true，避免整表从「误报待应用」
//     变成「误报未生效」——展示层宁可乐观；
//   - 查询成功：map 中存在该 CIDR 才是已生效，与全局 apply_status 完全解耦。
func (s *Session) annotateRouteActivity(rules []model.RouteView) []model.RouteView {
	active, known := s.cachedActiveCIDRs()
	routes := make([]model.RouteView, len(rules))
	copy(routes, rules)
	for i := range routes {
		switch {
		case routes[i].Deleted:
			routes[i].Active = false
		case !known:
			routes[i].Active = true
		default:
			routes[i].Active = active[routes[i].CIDR]
		}
	}
	return routes
}

// Snapshot 返回连接状态快照；uptime 在读取时按连接起点计算，无需轮询写入。
func (s *Session) Snapshot() model.WebStatus {
	if s == nil {
		return model.WebStatus{}
	}
	v := s.snapshot.Load()
	st, ok := v.(model.WebStatus)
	if !ok {
		st = model.WebStatus{}
	}
	if st.Connected && !s.connStart.IsZero() {
		st.UptimeSec = int64(time.Since(s.connStart).Seconds())
	}
	// 流量计数持续增长、链路延迟随每次 DPD 响应更新，每次 GET /api/status
	// 都从 forwarder 读最新值：不依赖 publishSnapshot 的时机（它可能早于转发器
	// 创建，也不会随流量/心跳刷新）。forwarder 为 nil（未连接或 Close 已清空）
	// 时保留快照占位 0，因此断线后延迟与流量一样天然归零。
	if fw := s.forwarder.Load(); fw != nil {
		st.RXBytes, st.TXBytes = fw.Stats()
		st.LatencyMS = fw.LatencyMS()
	}
	return st
}

// policyView 从 PolicyManager 读取深拷贝视图；未初始化时按配置模式返回空策略。
func (s *Session) policyView() model.PolicyViewDTO {
	mode := ""
	if s.cfg != nil {
		mode = s.cfg.RouteMode
	}
	if s.policyMgr == nil {
		return model.PolicyViewDTO{
			Mode:        mode,
			ApplyStatus: string(policy.StatusApplied),
			LANExcludes: policy.DefaultLANExcludes(),
		}
	}
	v := s.policyMgr.Current()
	rules := make([]model.RouteView, 0, len(v.Rules))
	for _, r := range v.Rules {
		rules = append(rules, model.RouteView{CIDR: r.CIDR, Via: r.Via, Origin: r.Origin, Deleted: r.Deleted})
	}
	return model.PolicyViewDTO{
		Mode:        string(v.Mode),
		ApplyStatus: string(v.ApplyStatus),
		Rules:       rules,
		LANExcludes: append([]string(nil), v.LANExcludes...),
	}
}

// Policy 返回当前策略视图（Web handler 只读）。
func (s *Session) Policy() model.PolicyViewDTO { return s.policyView() }

// ---- DNS：连接期注入、即时设置、主动回退与只读视图 ----

// startDNSListener 可注入，便于单测用 fake 替代真实 IPC。
// 生产实现为 dnsctl.Serve（Unix socket / Windows 命名管道），本包不出现平台分支。
var startDNSListener = dnsctl.Serve

// ipsToStrings 把 IP 列表转成非 nil 的字符串切片（DTO 字段不使用 omitempty，
// 返回 nil 会让前端收到 null 而不是空数组）。
func ipsToStrings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		out = append(out, ip.String())
	}
	return out
}

// hasValidIPv4 判断字符串列表中是否至少有一项合法 IPv4，用于区分 custom/fallback。
func hasValidIPv4(raw []string) bool {
	for _, item := range raw {
		// 与 DNSEffective 保持一致：先 TrimSpace 再判定 IPv4。
		ip := net.ParseIP(strings.TrimSpace(item))
		if ip != nil && ip.To4() != nil {
			return true
		}
	}
	return false
}

// dnsSourceFromConfig 按设计 §8 判定来源：配置有合法项=custom；配置非空但全非法
// =fallback；配置为空且服务端有值=server；两侧都无值=unknown（保留历史字面量）。
func dnsSourceFromConfig(cfg *config.Config, effective []net.IP) string {
	if cfg == nil || len(cfg.DNS) == 0 {
		if len(effective) > 0 {
			return model.DNSSourceServer
		}
		return "unknown"
	}
	if hasValidIPv4(cfg.DNS) {
		return model.DNSSourceCustom
	}
	return model.DNSSourceFallback
}

// setDNSState 在 dnsMu 保护下整体替换"来源 + 当前生效值"，避免读者看到半更新状态。
func (s *Session) setDNSState(source string, servers []net.IP) {
	s.dnsMu.Lock()
	s.dnsSource = source
	s.dnsServers = append([]net.IP(nil), servers...)
	s.dnsMu.Unlock()
}

// connectDNS 是 Connect 第 6 步中 SetDNS 的唯一决策入口：
// 先按 cfg.DNSEffective 算出有效值（自定义覆盖/非法回退/空配置用服务端值），
// 记录服务端下发值与来源，再把有效值交给平台层 SetDNS（平台内部先记账后改）。
func (s *Session) connectDNS(server model.DNSConfig) error {
	serverIPs := append([]net.IP(nil), server.Servers...)
	serverSearch := append([]string(nil), server.Search...)

	effective, search, warnings := s.cfg.DNSEffective(serverIPs, serverSearch)
	for _, warning := range warnings {
		logger.WithStage(logger.StageSession).Warnf("DNS 配置告警: %s", warning)
	}
	source := dnsSourceFromConfig(s.cfg, effective)

	s.dnsMu.Lock()
	s.dnsServerServers = serverIPs
	s.dnsServerSearch = serverSearch
	s.dnsSource = source
	s.dnsServers = append([]net.IP(nil), effective...)
	s.dnsMu.Unlock()

	if err := s.pf.SetDNS(model.DNSConfig{Servers: effective, Search: search}); err != nil {
		// 止血：DNS 是辅助能力，配置失败绝不能阻断/回滚 VPN 主连接，更不能让
		// 托管重连循环把成功建立的 CSTP 隧道判定为异常断线并反复重建。
		// 上面的 DNSEffective 决策链与来源/快照已完整记录，这里只降级为告警。
		logger.WithStage(logger.StageSession).Warnf("配置 DNS 失败（不影响 VPN 连接，可继续手动 dns set）: %v", err)
	}
	return nil
}

// SetDNSNow 在不重连的前提下即时改生效 DNS（Web / dnsctl 共用入口）。
// 传入列表视为"临时自定义覆盖"：空列表回退本轮服务端下发值；非法项被过滤并告警；
// 全部非法时按 fallback 处理。不修改 cfg.DNS，也不触碰 TUN/路由。
func (s *Session) SetDNSNow(ips []net.IP, search []string) model.DNSApplyResultDTO {
	manager, ok := platform.AsDNSManager(s.pf)
	if !ok || manager == nil {
		return model.DNSApplyResultDTO{Status: "failed", Message: "当前平台不支持 DNS 即时设置"}
	}

	raw := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			raw = append(raw, "")
			continue
		}
		raw = append(raw, ip.String())
	}

	s.dnsMu.RLock()
	serverIPs := append([]net.IP(nil), s.dnsServerServers...)
	serverSearch := append([]string(nil), s.dnsServerSearch...)
	s.dnsMu.RUnlock()

	// 复用 DNSEffective 的 IPv4 过滤与 16 项护栏，保证连接期与即时改决策一致。
	effective, effectiveSearch, warnings := (&config.Config{DNS: raw}).DNSEffective(serverIPs, serverSearch)
	for _, warning := range warnings {
		logger.WithStage(logger.StageSession).Warnf("DNS 即时设置告警: %s", warning)
	}

	status, message, source := "ok", "DNS 已更新", model.DNSSourceCustom
	switch {
	case len(raw) == 0:
		source, message = model.DNSSourceServer, "已回退服务端下发 DNS"
		if len(effective) == 0 {
			source = "unknown"
			message = "无可用 DNS 服务器，未改动 DNS"
		}
	case !hasValidIPv4(raw):
		status, source = "fallback", model.DNSSourceFallback
		message = "自定义 DNS 全部非法，已回退服务端下发 DNS"
	case len(effective) == 0:
		source, message = "unknown", "无可用 DNS 服务器，未改动 DNS"
	}
	if len(effectiveSearch) > 0 {
		search = effectiveSearch
	}

	if err := manager.ApplyDNS(model.DNSConfig{Servers: effective, Search: search}); err != nil {
		return model.DNSApplyResultDTO{Status: "failed", Message: fmt.Sprintf("设置 DNS 失败: %v", err)}
	}
	s.setDNSState(source, effective)
	s.publishSnapshot(true)
	return model.DNSApplyResultDTO{Status: status, Message: message}
}

// ResetDNSNow 主动回退到系统原始 DNS（CLI/Web 同源），连接保持不变。
// 无记账不是错误：明确提示"无原始备份，未改动 DNS"，绝不猜测原值。
func (s *Session) ResetDNSNow() model.DNSApplyResultDTO {
	manager, ok := platform.AsDNSManager(s.pf)
	if !ok || manager == nil {
		return model.DNSApplyResultDTO{Status: "failed", Message: "当前平台不支持 DNS 回退"}
	}
	if err := manager.RestoreDNS(); err != nil {
		if errors.Is(err, diagnostics.ErrDNSNoBackup) {
			return model.DNSApplyResultDTO{Status: "ok", Message: "无原始备份，未改动 DNS"}
		}
		return model.DNSApplyResultDTO{Status: "failed", Message: fmt.Sprintf("恢复系统 DNS 失败: %v", err)}
	}
	s.setDNSState(model.DNSSourceSystem, nil)
	s.publishSnapshot(true)
	return model.DNSApplyResultDTO{Status: "ok", Message: "已恢复系统原始 DNS（连接保持）"}
}

// DNS 返回 Web/CLI 只读的 DNS 视图：生效值、来源、自定义/服务端值与备份状态。
// 备份信息只读 ledger，不修改任何 DNS 配置；连接间隙由 reconnect.StatusProvider 兜底。
func (s *Session) DNS() model.DNSViewDTO {
	view := model.DNSViewDTO{Servers: []string{}, Custom: []string{}, Server: []string{}, Source: "unknown"}
	if s == nil {
		return view
	}

	s.dnsMu.RLock()
	view.Source = s.dnsSource
	view.Servers = ipsToStrings(s.dnsServers)
	view.Server = ipsToStrings(s.dnsServerServers)
	if s.cfg != nil {
		view.Custom = append(view.Custom, s.cfg.DNS...)
	}
	s.dnsMu.RUnlock()
	if view.Source == "" {
		view.Source = "unknown"
	}

	if ledger, err := diagnostics.LoadDNSLedger(); err == nil && ledger != nil {
		view.BackupExists = true
		view.BackupSavedAt = ledger.SavedAt
	}
	return view
}

// SetDNS 实现 web.Controller 的字符串入口：把 REST 传来的 IPv4 文本解析为 net.IP，
// 再委派给 SetDNSNow。非法项在此过滤（与 reconnect.StatusProvider 同口径），
// 空列表保留"回退服务端下发 DNS"语义，不视为错误。
func (s *Session) SetDNS(_ context.Context, servers []string) model.DNSApplyResultDTO {
	ips := make([]net.IP, 0, len(servers))
	for _, raw := range servers {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil || ip.To4() == nil {
			logger.WithStage(logger.StageSession).Warnf("忽略非法 IPv4 DNS 项 %q", raw)
			continue
		}
		ips = append(ips, ip.To4())
	}
	return s.SetDNSNow(ips, nil)
}

// ResetDNS 实现 web.Controller 的回退入口，语义等同 CLI `govpn dns reset`。
func (s *Session) ResetDNS(_ context.Context) model.DNSApplyResultDTO {
	return s.ResetDNSNow()
}

// onDNSCommand 把 dnsctl 命令映射到 Session 的 DNS 控制入口。
// show 通过 Message 返回 JSON 视图（CLI 通常离线读 ledger；此分支仅作便利补充）。
func (s *Session) onDNSCommand(cmd dnsctl.Command) dnsctl.Reply {
	switch cmd.Op {
	case dnsctl.OpSet:
		ips := make([]net.IP, 0, len(cmd.Servers))
		for _, raw := range cmd.Servers {
			ip := net.ParseIP(strings.TrimSpace(raw))
			if ip == nil || ip.To4() == nil {
				logger.WithStage(logger.StageSession).Warnf("忽略非法 IPv4 DNS 项 %q", raw)
				continue
			}
			ips = append(ips, ip.To4())
		}
		res := s.SetDNSNow(ips, nil)
		return dnsctl.Reply{Status: res.Status, Message: res.Message}
	case dnsctl.OpReset:
		res := s.ResetDNSNow()
		return dnsctl.Reply{Status: res.Status, Message: res.Message}
	case dnsctl.OpShow:
		data, err := json.Marshal(s.DNS())
		if err != nil {
			return dnsctl.Reply{Status: "failed", Message: fmt.Sprintf("读取 DNS 视图失败: %v", err)}
		}
		return dnsctl.Reply{Status: "ok", Message: string(data)}
	default:
		return dnsctl.Reply{Status: "failed", Message: "未知的 DNS 控制命令"}
	}
}

// startDNSControl 启动本轮 DNS IPC 监听（早于 state 写入，与 disconnect 监听同纪律）。
// 托管模式下每轮 Session 启停自己的通道，Web 由 Runner 跨轮常驻持有，互不干扰。
func (s *Session) startDNSControl() error {
	stop, err := startDNSListener(os.Getpid(), s.onDNSCommand)
	if err != nil {
		return fmt.Errorf("session: 启动 DNS 控制通道失败: %w", err)
	}
	if stop == nil {
		stop = func() {} // 防御性兜底：注入实现若返回 nil，stop 不应 panic
	}
	s.dnsMu.Lock()
	s.dnsctlStop = stop
	s.dnsMu.Unlock()
	return nil
}

// stopDNSControl 幂等停止 DNS IPC：defer 与 Close 都可能调用，取走后置 nil。
func (s *Session) stopDNSControl() {
	s.dnsMu.Lock()
	stop := s.dnsctlStop
	s.dnsctlStop = nil
	s.dnsMu.Unlock()
	if stop != nil {
		stop()
	}
}

// ---- web.Controller 实现：委派 PolicyManager，状态机统一在那里维护 ----

// ApplyPolicy 切换策略；mode/sshConfirmed 来自 Web POST /api/policy。
func (s *Session) ApplyPolicy(ctx context.Context, mode string, sshConfirmed bool) model.ApplyResultDTO {
	if s.policyMgr == nil {
		return model.ApplyResultDTO{
			Status:  string(policy.StatusFailed),
			Message: "策略管理器尚未初始化（连接建立后才能切换策略）",
		}
	}
	current := s.policyMgr.Current()
	res := s.policyMgr.Apply(ctx, policy.Policy{
		Mode:         policy.RouteMode(mode),
		Rules:        current.Rules,
		LANExcludes:  current.LANExcludes,
		SSHConfirmed: sshConfirmed,
	})
	s.publishSnapshot(true)
	return model.ApplyResultDTO{
		Status:        string(res.Status),
		Message:       res.Message,
		NeedReconnect: res.NeedReconnect,
	}
}

// AddRoute 增加用户路由，委派 PolicyManager 后刷新快照。
func (s *Session) AddRoute(ctx context.Context, cidr string) model.ApplyResultDTO {
	if s.policyMgr == nil {
		return model.ApplyResultDTO{Status: string(policy.StatusFailed), Message: "策略管理器尚未初始化"}
	}
	res := s.policyMgr.AddRoute(ctx, cidr)
	s.publishSnapshot(true)
	return model.ApplyResultDTO{Status: string(res.Status), Message: res.Message, NeedReconnect: res.NeedReconnect}
}

// DelRoute 删除路由，委派 PolicyManager 后刷新快照。
func (s *Session) DelRoute(ctx context.Context, cidr string) model.ApplyResultDTO {
	if s.policyMgr == nil {
		return model.ApplyResultDTO{Status: string(policy.StatusFailed), Message: "策略管理器尚未初始化"}
	}
	res := s.policyMgr.DelRoute(ctx, cidr)
	s.publishSnapshot(true)
	return model.ApplyResultDTO{Status: string(res.Status), Message: res.Message, NeedReconnect: res.NeedReconnect}
}

// AddLANExclude 增加 LAN 例外（走物理网关），委派 PolicyManager 后刷新快照。
func (s *Session) AddLANExclude(ctx context.Context, cidr string) model.ApplyResultDTO {
	if s.policyMgr == nil {
		return model.ApplyResultDTO{Status: string(policy.StatusFailed), Message: "策略管理器尚未初始化"}
	}
	res := s.policyMgr.AddLANExclude(ctx, cidr)
	s.publishSnapshot(true)
	return model.ApplyResultDTO{Status: string(res.Status), Message: res.Message, NeedReconnect: res.NeedReconnect}
}

// DelLANExclude 删除 LAN 例外，委派 PolicyManager 后刷新快照。
func (s *Session) DelLANExclude(ctx context.Context, cidr string) model.ApplyResultDTO {
	if s.policyMgr == nil {
		return model.ApplyResultDTO{Status: string(policy.StatusFailed), Message: "策略管理器尚未初始化"}
	}
	res := s.policyMgr.DelLANExclude(ctx, cidr)
	s.publishSnapshot(true)
	return model.ApplyResultDTO{Status: string(res.Status), Message: res.Message, NeedReconnect: res.NeedReconnect}
}

// injectRouteContext 把 TUN/服务端 IP 注入 Linux 策略路由执行器。
// platform.RouteContext 定义在 T02 的 *_linux.go 中（Windows 编译不存在该类型），
// 因此这里用反射按字段名填充，保持 session 平台无关、双平台均可编译；
// 未实现该 setter 的平台（含 Windows 降级路径）静默跳过。
func injectRouteContext(pf platform.Platform, tunIP, serverIP net.IP) {
	exec, ok := platform.AsExecutor(pf)
	if !ok {
		return
	}
	setter := reflect.ValueOf(exec).MethodByName("SetRouteContext")
	if !setter.IsValid() || setter.Type().NumIn() != 1 {
		return
	}
	ctx := reflect.New(setter.Type().In(0)).Elem()
	if ctx.Kind() != reflect.Struct {
		return
	}
	values := map[string]net.IP{"TunIP": tunIP, "ServerIP": serverIP}
	for name, ip := range values {
		if ip == nil {
			continue
		}
		f := ctx.FieldByName(name)
		if f.IsValid() && f.CanSet() && f.Type() == reflect.TypeOf(net.IP{}) {
			f.Set(reflect.ValueOf(ip))
		}
	}
	setter.Call([]reflect.Value{ctx})
}

// attachPolicyAndWeb 在网络配置完成（第 6 步之后）追加：上下文注入 → 策略管理器 → 内置 Web。
// 该函数只在 Connect 中被追加调用，既有 1–8 步顺序与全部 mock 注入点保持不变。
func (s *Session) attachPolicyAndWeb(ctx context.Context, tunIP net.IP, serverRoutes []model.Route, tunnelName string, tunnelAll bool) error {
	mode, err := policy.ParseMode(s.cfg.RouteMode)
	if err != nil {
		mode = policy.ModeTunnelOnly
	}

	// Linux 全局策略需要 tunIP/physIP/physGW/serverIP；后三者由平台层 best-effort 发现，
	// 这里只注入能可靠取得的两项，缺失项由 route_linux.go 的 DiscoverContext 补齐。
	var serverIP net.IP
	if host := s.cfg.ServerName(); host != "" {
		if addr, e := net.ResolveIPAddr("ip4", host); e == nil {
			serverIP = addr.IP
		} else {
			logger.WithStage(logger.StageSession).Warnf("解析 VPN 服务端 IP 失败（跳过 /32 钉住）: %v", e)
		}
	}
	injectRouteContext(s.pf, tunIP, serverIP)

	mgr := policy.NewManager(s.pf, policy.ConfigSnapshot{
		ServerIP:     serverIP,
		TunnelIP:     tunIP,
		ServerRoutes: serverRoutes,
		TunnelName:   tunnelName,
		RouteMode:    mode,
		TunnelAll:    tunnelAll,
	})
	s.policyMgr = mgr
	// 用户已通过 --route-mode 显式选择，global 类视为已确认（页面切换仍需二次确认）。
	// 传入 NewManager 构造的当前规则集（含服务端下发路由，以及 tunnelall 下自造的
	// 0.0.0.0/0 基础规则），避免初始 Apply 用空 Rules 覆盖 current.Rules 导致页面路由表空白。
	initial := policy.Policy{
		Mode:         mode,
		Rules:        mgr.Current().Rules,
		SSHConfirmed: true,
		LANExcludes:  policy.DefaultLANExcludes(),
	}
	if res := mgr.Apply(ctx, initial); res.Status == policy.StatusFailed {
		logger.WithStage(logger.StageSession).Warnf("初始路由策略 %s 应用失败: %s", mode, res.Message)
	}

	// 托管模式下 Web 由 Runner 跨轮常驻持有，本轮 Session 不再创建/关闭它，
	// 避免每轮重连重复绑定同一端口；publishSnapshot 仍照常发布供 Provider 读取。
	if !s.cfg.Web || s.managed {
		s.publishSnapshot(true)
		return nil
	}
	srv, err := web.New(s.cfg.WebCfg(), s, s)
	if err != nil {
		return fmt.Errorf("session: 启动 Web 服务失败: %w", err)
	}
	s.webSrv = srv
	go func() {
		if e := srv.Start(ctx); e != nil {
			logger.WithStage(logger.StageSession).Warnf("Web 服务异常退出: %v", e)
		}
	}()
	logger.WithStage(logger.StageSession).Infof("内置 Web 已启动 %s（mode=%s）", srv.Addr(), mode)
	s.publishSnapshot(true)
	return nil
}

// startDisconnectListener 可注入，便于单测用 fake 替代真实 IPC。
// 生产构建下即 disconnectsignal.Serve（Unix 为空操作，Windows 为命名管道）。
// 平台差异全部封装在 disconnectsignal 包内，本包不出现任何平台判断分支。
var startDisconnectListener = disconnectsignal.Serve

// startDisconnectMonitor 启动断开监听，并把合法 shutdown 回调接到 s.cancel()。
// 返回的 stop 由 Connect 以 defer 调用；真实实现内部用 sync.Once 保证幂等，
// 可与 Close() / stopSignals() 的多次调用安全共存。
// 抽成私有方法仅为可测试性，不改变 Connect 的清理语义。
func (s *Session) startDisconnectMonitor() (stop func(), err error) {
	// 托管模式：Runner 已在进程级注册 signal + IPC，本 Session 不再监听，
	// 防止 Windows 命名管道双重监听争抢同一个 shutdown 命令。
	if s.managed {
		return func() {}, nil
	}
	stop, err = startDisconnectListener(os.Getpid(), func(reason string) {
		s.userDisconnect.Store(true)
		logger.WithStage(logger.StageSession).Infof("收到断开请求(%s)，正在断开", reason)
		if s.cancel != nil {
			s.cancel()
		}
	})
	if err != nil {
		return nil, fmt.Errorf("session: 启动断开监听失败: %w", err)
	}
	if stop == nil {
		stop = func() {} // 防御性兜底：注入实现若返回 nil，defer 调用不应 panic
	}
	return stop, nil
}

// 启动残留清理的可注入点：单测用 fake 覆盖平台能力/PID 判定/快照读取，
// 生产实现分别对应 platform 类型断言、processalive 与 diagnostics 读盘。
var (
	startupCleaner      = func(pf platform.Platform) (platform.ResidualCleaner, bool) { return platform.AsResidualCleaner(pf) }
	startupProcessCheck = processalive.Check
	startupReadSnapshot = diagnostics.ReadLastRecord
)

// cleanResidualOnStartup 检测上次连接的异常退出残留并精确清理。
// 触发条件必须同时满足：平台实现 ResidualCleaner + state 文件存在 + PID 判定为 Gone。
// 进程存活 / EPERM / 判定失败一律跳过，绝不误删正在使用的连接资源。
// 本方法永不返回错误：清理失败只告警，不阻断本次新连接。
func (s *Session) cleanResidualOnStartup() {
	st, stateErr := state.Load()
	var aliveState processalive.State
	checked := false
	if stateErr == nil && st != nil && st.PID > 0 {
		if got, e := startupProcessCheck(st.PID); e == nil {
			aliveState, checked = got, true
		}
	}

	// 崩溃自愈第一项：恢复上次按源选路期间调整的 rp_filter。
	// 只在"确有上次连接记录且进程判定明确为 Gone"时触碰。判定失败（checked=false）、
	// Alive、NoAccess、Unknown 一律跳过：processalive 契约要求 Unknown 保守当作存活，
	// 误恢复会把正在跑 PBR 的活跃连接打回 strict 并直接断网（QA BUG-1）。
	if checked && stateErr == nil && st != nil && st.PID > 0 && aliveState == processalive.Gone {
		if mgr, ok := platform.AsRpFilterManager(s.pf); ok {
			if adj := mgr.RestoreOriginals(); adj != nil {
				if adj.Warning != "" {
					logger.WithStage(logger.StageSession).Warnf("rp_filter 启动自愈: %s", adj.Warning)
				}
				if len(adj.Changed) > 0 {
					logger.WithStage(logger.StageSession).Warnf("rp_filter 启动自愈已恢复原值: %v", adj.Changed)
				}
			}
		}
	}

	if stateErr != nil || st == nil || st.PID <= 0 || !checked || processalive.IsAlive(aliveState) {
		return
	}
	cleaner, ok := startupCleaner(s.pf)
	if !ok {
		return
	}
	snap := &diagnostics.PlanSnapshot{}
	if rec, readErr := startupReadSnapshot(diagnostics.DefaultPath()); readErr == nil && rec.Snapshot != nil {
		snap = rec.Snapshot
	}
	report := cleaner.CleanResidual(snap)
	if clearErr := state.Clear(); clearErr != nil {
		logger.WithStage(logger.StageSession).Warnf("清除残留状态文件失败: %v", clearErr)
	}
	logger.WithStage(logger.StageSession).Warnf(
		"检测到上次连接进程 PID %d 已退出，已自动清理残留网络配置（清理 %d 项，告警 %d 条）",
		st.PID, len(report.Removed), len(report.Warnings))
	for _, warning := range report.Warnings {
		logger.WithStage(logger.StageSession).Warnf("残留清理: %s", warning)
	}
}

// dialTunnel 完成隧道升级：WebSocket=false 时逐字保留传统 CSTP CONNECT 路径；
// WebSocket=true 时先试 WS，按契约 §10 的失败矩阵决定是否降级到 CONNECT。
func (s *Session) dialTunnel(ctx context.Context, baseURL, serverName, cookieHeader string) (cstp.Tunnel, *cstp.TunnelConfig, error) {
	cfg := s.cfg
	if cfg == nil {
		cfg = config.Default()
	}
	if cfg.WebSocket {
		tun, tc, err, fallback := s.tryWSTunnel(ctx, baseURL, serverName, cookieHeader)
		if err == nil {
			return tun, tc, nil
		}
		// 直接使用 tryWSTunnel 的判定：解析 101 头失败等非握手错误不能由 err 重算。
		if !fallback || !cfg.WSFallback {
			return nil, nil, err
		}
		logger.WithStage(logger.StageSession).Warnf("WebSocket 隧道建立失败，降级传统 CSTP CONNECT: %v", err)
	}
	return s.dialCSTPTunnel(ctx, baseURL, serverName, cookieHeader)
}

// tryWSTunnel 发起一次 WS 隧道尝试。第四个返回值表示是否属于可降级失败类别。
func (s *Session) tryWSTunnel(ctx context.Context, _ string, serverName, cookieHeader string) (cstp.Tunnel, *cstp.TunnelConfig, error, bool) {
	cfg := s.cfg
	if cfg == nil {
		cfg = config.Default()
	}
	conn, err := sessionDialTunnelConn(ctx, cfg.ServerAddr(), serverName, s.profile, s.tlsCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("session: 建立 WS TLS 连接失败: %w", err), true
	}
	wt := sessionNewWSTunnel(conn, cfg.MTU, cfg)
	resp, err := wt.DoWSHandshake(cookieHeader)
	if err != nil {
		// 握手尚未升级，直接关闭底层连接（不发 WS close 帧）。
		if conn != nil {
			_ = conn.Close()
		}
		wrapped := fmt.Errorf("session: WS 握手失败: %w", err)
		return nil, nil, wrapped, wsFallbackAllowed(err)
	}
	if resp.Body != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	tc, err := cstp.ParseConnectResponse(resp.Header)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, nil, fmt.Errorf("session: 解析 WS 101 响应失败: %w", err), true
	}
	return wt, tc, nil, false
}

// wsFallbackAllowed 实现契约 §10 的降级判定：
// 未开启/路径错/版本不匹配/网络失败可降级；cookie 失效与 bad-request 不降级。
func wsFallbackAllowed(err error) bool {
	if errors.Is(err, tlsutil.ErrNetwork) || errors.Is(err, cstp.ErrWSNetwork) {
		return true
	}
	var wsErr *cstp.WSHandshakeError
	if !errors.As(err, &wsErr) {
		return false
	}
	switch wsErr.Kind {
	case cstp.WSErrUnavailable, cstp.WSErrSubprotocol, cstp.WSErrNetwork:
		return true
	default:
		return false
	}
}

// dialCSTPTunnel 是改动前的传统 CONNECT 路径，零回归。
func (s *Session) dialCSTPTunnel(ctx context.Context, baseURL, serverName, cookieHeader string) (cstp.Tunnel, *cstp.TunnelConfig, error) {
	cfg := s.cfg
	if cfg == nil {
		cfg = config.Default()
	}
	conn, err := sessionDialTunnelConn(ctx, cfg.ServerAddr(), serverName, s.profile, s.tlsCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("session: 建立 CSTP TLS 连接失败: %w", err)
	}
	ct := sessionNewCSTPTunnel(conn, cfg.MTU)
	req := cstp.BuildConnectRequestWithCookieHeader(baseURL, cfg, cookieHeader)
	resp, err := ct.DoConnect(req)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, nil, fmt.Errorf("session: CSTP CONNECT 失败: %w", err)
	}
	if resp.Body != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	tc, err := cstp.ParseConnectResponse(resp.Header)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, nil, fmt.Errorf("session: 解析 CONNECT 响应失败: %w", err)
	}
	return ct, tc, nil
}

// wsPinger 是 WSTunnel 暴露给 session 的保活能力；仅在 WS 隧道上断言成功。
type wsPinger interface {
	Ping() error
}

// startWSPingLoop 按配置周期发送 WS ping（0=禁用）。契约 §4.5：该心跳独立于
// CSTP DPD，专门穿透 nginx proxy_read_timeout；非 WS 隧道不启动任何协程。
func (s *Session) startWSPingLoop(ctx context.Context, tun cstp.Tunnel) {
	interval := 0
	if s.cfg != nil {
		interval = s.cfg.WSEffective().PingInterval
	}
	if interval > 0 {
		s.startWSPingLoopWithInterval(ctx, tun, time.Duration(interval)*time.Second)
	}
}

// startWSPingLoopWithInterval 是单测可注入的短周期版本；生产仅由 startWSPingLoop 调用。
func (s *Session) startWSPingLoopWithInterval(ctx context.Context, tun cstp.Tunnel, interval time.Duration) {
	if tun == nil || tun.Kind() != "websocket" || interval <= 0 {
		return
	}
	pinger, ok := tun.(wsPinger)
	if !ok {
		return
	}
	// 同一 Session 若重复启动，先停掉旧协程，避免两个 ticker 并存。
	s.stopWSPingLoop()
	stop := make(chan struct{})
	done := make(chan struct{})
	s.wsPingMu.Lock()
	s.wsPingStop, s.wsPingDone = stop, done
	s.wsPingMu.Unlock()

	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-ticker.C:
				if err := pinger.Ping(); err != nil {
					logger.WithStage(logger.StageSession).Warnf("WS ping 失败，停止保活: %v", err)
					return
				}
			}
		}
	}()
	logger.WithStage(logger.StageSession).Debugf("WS ping 保活已启动: interval=%s", interval)
}

// stopWSPingLoop 停止保活协程；幂等，不等待 Ping 返回，避免阻塞 Close。
func (s *Session) stopWSPingLoop() {
	s.wsPingMu.Lock()
	stop := s.wsPingStop
	s.wsPingStop = nil
	s.wsPingDone = nil
	s.wsPingMu.Unlock()
	if stop != nil {
		close(stop)
	}
}

// wsPingLoopDone 返回当前保活协程的结束信号，供单测确认无泄漏。
func (s *Session) wsPingLoopDone() <-chan struct{} {
	s.wsPingMu.Lock()
	defer s.wsPingMu.Unlock()
	return s.wsPingDone
}

// Connect 执行完整连接流程并阻塞至断开。任何失败路径都经 defer Close 兜底清理。
func (s *Session) Connect(ctx context.Context) error {
	defer func() {
		if err := s.Close(); err != nil {
			logger.WithStage(logger.StageSession).Warnf("清理时发生错误: %v", err)
		}
	}()

	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel

	// ★新机制：尽早启动断开监听（Unix 空操作；Windows 命名管道）。
	// 早于权限预检/TLS/网络，彻底消除"state 已写但管道未监听"的竞态窗口；
	// 任何后续失败都会走 defer Close，同时 stop() 关闭监听器。
	// 该监听与 watchSignals() 并存，二者只共享 s.cancel()，不复制任何清理逻辑。
	stopDisc, err := s.startDisconnectMonitor()
	if err != nil {
		return err
	}
	defer stopDisc()

	// ★DNS 控制通道（Unix socket / Windows 命名管道）：与断开监听同纪律，
	// 尽早启动且早于 state 写入；任何失败都经 defer Close 清理，不留半开通道。
	if err := s.startDNSControl(); err != nil {
		return err
	}
	defer s.stopDNSControl()

	// 1) 权限预检。
	s.pf = platform.New()
	if err := s.pf.CheckPrivilege(); err != nil {
		return fmt.Errorf("session: 权限预检失败: %w", err)
	}
	logger.WithStage(logger.StageSession).Infof("平台 %s 权限检查通过", s.pf.Name())

	// 1.5) 启动自愈：上次异常退出（state 残留 + PID 不存在）时，先精确清理残留网络资源，
	// 再配置新 TUN/路由。定位在权限检查后、任何系统改动前；失败只告警不阻断新连接。
	s.cleanResidualOnStartup()

	// 2) 指纹 profile 与 TLS 配置。
	profile, err := tlsutil.ResolveProfile(s.cfg.Fingerprint)
	if err != nil {
		return fmt.Errorf("session: 解析指纹失败: %w", err)
	}
	s.profile = profile
	s.tlsCfg, err = tlsutil.BuildTLSConfig(s.cfg)
	if err != nil {
		return fmt.Errorf("session: 构造 TLS 配置失败: %w", err)
	}
	if s.cfg.Auth == "cert" {
		cert, cerr := tls.LoadX509KeyPair(s.cfg.CertFile, s.cfg.KeyFile)
		if cerr != nil {
			return fmt.Errorf("session: 加载客户端证书失败: %w", cerr)
		}
		s.tlsCfg.Certificates = []tls.Certificate{cert}
	}
	logger.WithStage(logger.StageSession).Debugf("配置 %s", s.cfg.Redacted())

	// 3) 认证（GET / + Basic/表单，TLS 走同一指纹）。
	serverName := s.cfg.ServerName()
	baseURL := "https://" + s.cfg.ServerAddr()
	authCli := auth.NewHTTPClient(profile, s.tlsCfg, serverName)
	s.authCli = authCli
	authenticator, err := auth.New(s.cfg)
	if err != nil {
		return fmt.Errorf("session: 构造认证器失败: %w", err)
	}
	result, err := authenticator.Authenticate(runCtx, authCli, baseURL, s.cfg, auth.NewResponder())
	if err != nil {
		return fmt.Errorf("session: %s 认证失败: %w", authenticator.Name(), err)
	}
	logger.WithStage(logger.StageSession).Infof("认证成功（%s），取得 %d 个 cookie", authenticator.Name(), len(result.Cookies))
	// 只打印 cookie 名字，绝不打印 cookie 值（webvpn 值等同会话令牌）。
	logger.WithStage(logger.StageSession).Debugf("认证 cookie 名字: %v，cookie 头长度: %d",
		result.CookieNames(), len(result.CookieHeader))
	authCli.CloseIdleConnections()

	// 4) 隧道升级：WebSocket=false 走原 CSTP CONNECT；true 时优先 WS，按降级矩阵回退。
	// cookieHeader 为认证阶段拼接好的完整 Cookie 头，避免同名 webvpn 分块丢失。
	tun, tc, err := s.dialTunnel(runCtx, baseURL, serverName, result.CookieHeader)
	if err != nil {
		return err
	}
	s.control = tun
	if tun.Kind() == "websocket" {
		logger.WithStage(logger.StageSession).Infof("WS 隧道建立成功: 本地 %s mtu=%d", tc.Info.Address, tc.Info.MTU)
		// 保活协程随 runCtx 取消或 Connect 退出停止；Close 亦兜底停止。
		s.startWSPingLoop(runCtx, tun)
		defer s.stopWSPingLoop()
	} else {
		logger.WithStage(logger.StageSession).Infof("CSTP 隧道建立成功: 本地 %s mtu=%d", tc.Info.Address, tc.Info.MTU)
	}

	mtu := tc.Info.MTU
	// 5) 可选 DTLS：失败 Warn 并回退 CSTP，连接不中断。
	s.data = tun
	if s.cfg.DTLS && tc.DTLS != nil {
		dt, derr := dtls.Negotiate(runCtx, s.cfg.ServerAddr(), tc.DTLS, s.tlsCfg,
			config.DTLSHandshakeTimeout*time.Second)
		if derr != nil {
			logger.WithStage(logger.StageSession).Warnf("DTLS 协商失败，回退 CSTP: %v", derr)
		} else {
			s.data = dt
			logger.WithStage(logger.StageSession).Infof("DTLS 数据通道已启用")
		}
	}

	// 6) TUN 与网络配置。
	s.tun, err = s.pf.CreateTUN(config.DefaultTUNName, mtu)
	if err != nil {
		return fmt.Errorf("session: 创建 TUN 失败: %w", err)
	}
	if err := s.pf.ConfigureAddress(s.tun, tc.Info.Address, tc.Info.Netmask); err != nil {
		return fmt.Errorf("session: 配置地址失败: %w", err)
	}
	if err := s.pf.SetMTU(s.tun, mtu); err != nil {
		return fmt.Errorf("session: 配置 MTU 失败: %w", err)
	}
	if err := s.pf.AddRoutes(s.tun, tc.Routes); err != nil {
		return fmt.Errorf("session: 配置路由失败: %w", err)
	}
	// DNS 决策：cfg.DNS 覆盖服务端下发值；非法项过滤/全非法回退均由 connectDNS 统一处理。
	// 第 1-6 步的其余连接顺序保持不变。
	if err := s.connectDNS(tc.DNS); err != nil {
		return err
	}
	logger.WithStage(logger.StageSession).Infof("TUN %s 已就绪，开始数据转发", s.tun.Name())

	// 6.5) 追加：策略路由上下文 + PolicyManager + 可选内置 Web（不改上面第 1–6 步顺序）。
	s.connServer = s.cfg.ServerAddr()
	s.connLocal = tc.Info.Address.String()
	s.connTunnel = s.data.Kind()
	s.connMTU = mtu
	s.connStart = time.Now()
	if err := s.attachPolicyAndWeb(runCtx, tc.Info.Address, tc.Routes, s.tun.Name(), tc.TunnelAll); err != nil {
		return err
	}

	// 7) 写状态文件。
	st := &state.ConnState{
		PID:       os.Getpid(),
		Server:    s.cfg.ServerAddr(),
		LocalIP:   tc.Info.Address.String(),
		Tunnel:    s.data.Kind(),
		StartedAt: s.connStart,
		MTU:       mtu,
		Web: state.WebInfo{
			Enabled: s.cfg.Web,
			Listen:  s.cfg.WebCfg().Listen,
			Port:    s.cfg.WebCfg().Port,
		},
		Mode:        s.cfg.RouteMode,
		ApplyStatus: string(s.policyView().ApplyStatus),
	}
	if err := state.Save(st); err != nil {
		return fmt.Errorf("session: 保存状态失败: %w", err)
	}
	s.stateOK = true
	// daemon 子进程连接已就绪：经私有 fd 回写 ready，父进程收到才报 -D 启动成功。
	// 非 daemon 子进程（前台）为 no-op；Once 保证自动重连多轮也只上报一次。
	daemon.SignalChildReady()

	// 8) 信号监听 + 转发循环（阻塞）。
	s.watchSignals()
	defer s.stopSignals()

	forwarder := tunnel.NewForwarder(s.tun, s.data, s.control, tc.DPDInterval)
	// 登记到 Session，使 Web 每次取快照都能读到实时累计字节数。
	s.forwarder.Store(forwarder)
	logger.WithStage(logger.StageSession).Infof("已连接（%s），数据通道 %s", st.Server, s.data.Kind())
	err = forwarder.Run(runCtx)
	// 托管模式下 Forwarder.Run 在 ctx 取消（用户 SIGINT/SIGTERM/IPC）时返回 nil，
	// 这正是"用户主动断开"的判据；Runner 会先检查 rootCtx，这里提供更早的信号。
	if s.managed && err == nil && (ctx.Err() != nil || runCtx.Err() != nil) {
		s.userDisconnect.Store(true)
	}
	if err != nil {
		return fmt.Errorf("session: 转发终止: %w", err)
	}
	logger.WithStage(logger.StageSession).Infof("连接已断开")
	return nil
}

// watchSignals 监听 SIGINT/SIGTERM，收到后触发 cancel 走统一清理流程。
func (s *Session) watchSignals() {
	// 托管模式：信号由 Runner 进程级接管，函数体降级为 no-op；
	// Connect 中的调用点与 defer s.stopSignals() 原文保留。
	if s.managed {
		return
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	s.sigMu.Lock()
	s.sigStop = make(chan struct{})
	stop := s.sigStop
	s.sigMu.Unlock()

	go func() {
		select {
		case sig := <-ch:
			logger.WithStage(logger.StageSession).Infof("收到信号 %s，正在断开", sig)
			if s.cancel != nil {
				s.cancel()
			}
		case <-stop:
		}
		signal.Stop(ch)
		close(ch)
	}()
}

// stopSignals 通知信号 goroutine 退出，避免泄漏。
// 置 nil 保证幂等：Connect 的 defer 与 Close 都可能调用，重复 close 会 panic。
func (s *Session) stopSignals() {
	if s.managed {
		return
	}
	s.sigMu.Lock()
	stop := s.sigStop
	s.sigStop = nil
	s.sigMu.Unlock()
	if stop != nil {
		close(stop)
	}
}

// Close 是唯一的资源清理入口，幂等；逆序清理状态/转发资源/网络配置/连接。
func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		// 断线归零：先清空 forwarder 指针，再发布 connected=false 快照。
		// 顺序很关键——Snapshot() 仅在 forwarder 非 nil 时才用实时 Stats()/
		// LatencyMS() 覆盖快照中的流量与延迟占位值：
		//   · 若「先 publish 再清空」，存在一个窗口：读者取到 connected=false 的
		//     新快照（rx/tx=0），却从尚未清空的 forwarder 读到上次会话的累计流量，
		//     页面断线后仍显示非 0（QA 观察项）。
		//   · 若「先清空再 publish」，一旦 Store(nil) 落地，后续任何 Snapshot()
		//     的 forwarder.Load() 必为 nil，不会再用实时值覆盖；而拿到非 nil
		//     forwarder 的读者必然读到的是旧的 connected=true 快照。由此保证
		//     「connected=false ⟹ 流量为 0」。最坏只是清空后、publish 前短暂出现
		//     connected=true 且流量为 0，稳态（Close 返回后）必然归零。
		s.forwarder.Store(nil)
		// 发布断开态快照，页面下一次轮询即可看到（不影响既有清理顺序）。
		s.publishSnapshot(false)
		if s.cancel != nil {
			s.cancel()
		}
		s.stopSignals()
		// DNS IPC 每轮 Session 独立启停；defer 已调用一次，这里兜底保证 Close 后无残留。
		s.stopDNSControl()
		// WS ping 保活必须在关闭隧道前停止，避免与 close(1000) 竞争写帧。
		s.stopWSPingLoop()

		// 托管模式保留 state 文件：Runner 会在断线后立即改写 reconnecting 状态，
		// 重连间隙 status/disconnect/rescue 依赖 PID 持续可查。
		if s.stateOK && !s.managed {
			if err := state.Clear(); err != nil {
				s.closeErr = fmt.Errorf("session: 清除状态失败: %w", err)
			}
		}
		if s.data != nil {
			if err := s.data.Close(); err != nil && s.closeErr == nil {
				s.closeErr = fmt.Errorf("session: 关闭数据通道失败: %w", err)
			}
		}
		if s.control != nil {
			if err := s.control.Close(); err != nil && s.closeErr == nil {
				s.closeErr = fmt.Errorf("session: 关闭 CSTP 失败: %w", err)
			}
		}
		if s.authCli != nil {
			s.authCli.CloseIdleConnections()
		}
		if s.pf != nil {
			if err := s.pf.Restore(); err != nil && s.closeErr == nil {
				// forwarder.Run 为唤醒阻塞的 tun.Read 会提前关一次 TUN；
				// 这里的 Restore 又关一次，部分平台（如 linux/water）返回
				// os.ErrClosed / "file already closed"。这是同一 fd 的重复关闭，
				// 归一为成功，避免误报「清理时发生错误」（根治靠 platform 幂等，后续任务）。
				if errors.Is(err, os.ErrClosed) || strings.Contains(err.Error(), "already closed") {
					logger.WithStage(logger.StageSession).Debugf("TUN 已由转发器关闭，忽略重复关闭")
				} else {
					s.closeErr = fmt.Errorf("session: 平台恢复失败: %w", err)
				}
			}
		}

		// ---- 以下为 v1.8 追加清理：逆序、幂等、单项失败不影响其它步骤 ----
		if s.webSrv != nil {
			if err := s.webSrv.Close(); err != nil && s.closeErr == nil {
				s.closeErr = fmt.Errorf("session: 关闭 Web 服务失败: %w", err)
			}
			s.webSrv = nil
		}
		if s.policyMgr != nil {
			if err := s.policyMgr.Clear(context.Background()); err != nil && s.closeErr == nil {
				s.closeErr = fmt.Errorf("session: 清理策略路由失败: %w", err)
			}
			s.policyMgr = nil
		}
		// 托管模式保留 daemon PID 文件，避免重连间隙被第二次 -D 启动抢占；
		// 最终退出时由 Runner.clearStateOnExit 统一补做。
		if !s.managed {
			if err := daemon.RemovePID(); err != nil && s.closeErr == nil {
				s.closeErr = fmt.Errorf("session: 清除 daemon PID 失败: %w", err)
			}
		}
	})
	return s.closeErr
}
