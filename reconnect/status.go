package reconnect

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/policy"
	"github.com/govpn/ocserv-go-client/web"
)

// DNS 能力用可选接口断言取得，不扩展 SessionLike：既有 fake 只需实现
// 自己关心的能力，新增 DNS 方法不会破坏 Runner 的零网络单测。
type dnsViewProvider interface {
	DNS() model.DNSViewDTO
}

type dnsController interface {
	SetDNSNow(ips []net.IP, search []string) model.DNSApplyResultDTO
	ResetDNSNow() model.DNSApplyResultDTO
}

// 编译期接口断言：Provider 跨轮稳定持有，同时满足 Web 的只读状态与变更控制器契约。
var (
	_ web.StateProvider = (*StatusProvider)(nil)
	_ web.Controller    = (*StatusProvider)(nil)
)

// StatusProvider 是跨轮稳定的状态提供器：Web 只绑定它一次，
// 每轮新 Session 通过 SetSession 注入；重连元数据由本 Provider 覆盖在 Session 快照之上。
//
// 并发模型：Session 单写其 atomic.Value，Provider 用 RWMutex 保护"当前 Session + 元数据"，
// Web handler 多读；所有快照都是值拷贝，返回后不受后续写入影响。
type StatusProvider struct {
	mu          sync.RWMutex
	sess        SessionLike
	archived    model.WebStatus
	meta        model.WebStatus
	nextRetryAt time.Time
	defaultMode string

	// onMarkReconnecting 是可选的单测观察钩子：在元数据更新后同步回调，
	// 用于断言 Runner 传入的"第 N/M 次重连"序号。生产路径永远为 nil。
	onMarkReconnecting func(attempt, max int, reason string, delaySec int)
}

// NewStatusProvider 构造 Provider；cfg 为 nil 时按空模式构造（仍可安全 Snapshot）。
func NewStatusProvider(cfg *config.Config) *StatusProvider {
	mode := ""
	if cfg != nil {
		mode = cfg.RouteMode
	}
	return &StatusProvider{defaultMode: mode}
}

// SetSession 切换当前轮次的 Session（Driver 每轮调用一次）。
// 不在这里自动归档：归档语义由 ArchiveAndClear 显式表达，避免锁内递归调用 Snapshot。
func (p *StatusProvider) SetSession(s SessionLike) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sess = s
}

// ArchiveAndClear 归档当前快照并解除 Session 引用。
// 归档后 Snapshot 仍返回最后一帧已知链路数据（叠加当前元数据），页面不会突然空白。
func (p *StatusProvider) ArchiveAndClear() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sess != nil {
		p.archived = p.sess.Snapshot()
		p.sess = nil
	}
}

// Snapshot 返回叠加重连元数据后的状态快照。
// Connected 一律由 Status==connected 派生，避免与 Session 自身的布尔值互相矛盾。
// NextRetryInSec 在读取时用绝对时刻现算，Runner 退避期间无需每秒写盘。
func (p *StatusProvider) Snapshot() model.WebStatus {
	p.mu.RLock()
	sess := p.sess
	archived := p.archived
	meta := p.meta
	retryAt := p.nextRetryAt
	p.mu.RUnlock()

	st := archived
	if sess != nil {
		st = sess.Snapshot()
	}
	st.Status = meta.Status
	st.ReconnectAttempt = meta.ReconnectAttempt
	st.ReconnectMaxAttempts = meta.ReconnectMaxAttempts
	st.LastError = meta.LastError
	st.NextRetryInSec = RemainingSeconds(retryAt.Format(time.RFC3339), time.Now())
	st.Connected = st.Status == model.LinkStatusConnected
	return st
}

// Policy 返回当前策略视图；无 Session 时返回配置里的初始模式与默认 LAN 例外。
func (p *StatusProvider) Policy() model.PolicyViewDTO {
	p.mu.RLock()
	sess := p.sess
	p.mu.RUnlock()
	if sess != nil {
		return sess.Policy()
	}
	return model.PolicyViewDTO{
		Mode:        p.defaultMode,
		ApplyStatus: string(policy.StatusApplied),
		LANExcludes: policy.DefaultLANExcludes(),
	}
}

// DNS 返回当前 DNS 视图；重连间隙（无当前 Session）返回 system 来源的空列表，
// 备份状态从 ledger 只读获取，页面可明确区分"当前没有可操作的连接"。
func (p *StatusProvider) DNS() model.DNSViewDTO {
	p.mu.RLock()
	sess := p.sess
	p.mu.RUnlock()
	if sess != nil {
		if provider, ok := sess.(dnsViewProvider); ok {
			return provider.DNS()
		}
	}

	// 重连中/未连接：仅有 ledger 备份信息可读，不推断任何生效 DNS。
	view := model.DNSViewDTO{
		Servers: []string{},
		Source:  model.DNSSourceSystem,
		Custom:  []string{},
		Server:  []string{},
	}
	if ledger, err := diagnostics.LoadDNSLedger(); err == nil && ledger != nil {
		view.BackupExists = true
		view.BackupSavedAt = ledger.SavedAt
	}
	return view
}

// SetDNS 委托当前 Session 即时改 DNS；servers 中非法项在此过滤。
// 无当前 Session（重连间隙/未连接）时明确拒绝，避免操作与下一轮建链竞态。
func (p *StatusProvider) SetDNS(_ context.Context, servers []string) model.DNSApplyResultDTO {
	p.mu.RLock()
	sess := p.sess
	p.mu.RUnlock()
	ctl, ok := sess.(dnsController)
	if !ok {
		return model.DNSApplyResultDTO{
			Status:  "failed",
			Message: "重连中/未连接，DNS 操作不可用",
		}
	}
	ips := make([]net.IP, 0, len(servers))
	for _, raw := range servers {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil || ip.To4() == nil {
			continue // 非 IPv4 由 Session 层的兜底/告警语义统一处理
		}
		ips = append(ips, ip.To4())
	}
	return ctl.SetDNSNow(ips, nil)
}

// ResetDNS 委托当前 Session 主动回退系统 DNS；无当前 Session 时明确拒绝。
func (p *StatusProvider) ResetDNS(_ context.Context) model.DNSApplyResultDTO {
	p.mu.RLock()
	sess := p.sess
	p.mu.RUnlock()
	ctl, ok := sess.(dnsController)
	if !ok {
		return model.DNSApplyResultDTO{
			Status:  "failed",
			Message: "重连中/未连接，DNS 操作不可用",
		}
	}
	return ctl.ResetDNSNow()
}

// MarkConnected 发布连接成功态：尝试次数归零、清空上次错误与退避倒计时。
func (p *StatusProvider) MarkConnected() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.meta.Status = model.LinkStatusConnected
	p.meta.ReconnectAttempt = 0
	p.meta.ReconnectMaxAttempts = 0
	p.meta.LastError = ""
	p.nextRetryAt = time.Time{}
}

// MarkReconnecting 发布重连中态：记录轮次、脱敏原因，并按 delaySec 计算绝对重试时刻。
func (p *StatusProvider) MarkReconnecting(attempt, max int, reason string, delaySec int) {
	p.mu.Lock()
	p.meta.Status = model.LinkStatusReconnecting
	p.meta.ReconnectAttempt = attempt
	p.meta.ReconnectMaxAttempts = max
	p.meta.LastError = SanitizeReason(reason)
	p.nextRetryAt = time.Now().Add(time.Duration(delaySec) * time.Second)
	hook := p.onMarkReconnecting
	p.mu.Unlock()
	if hook != nil {
		hook(attempt, max, reason, delaySec)
	}
}

// MarkFailed 发布失败终态（次数耗尽），保留最后一次尝试的轮次信息供排障。
func (p *StatusProvider) MarkFailed(reason string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.meta.Status = model.LinkStatusFailed
	p.meta.LastError = SanitizeReason(reason)
	p.nextRetryAt = time.Time{}
}

// MarkDisconnected 发布正常断开态：链路字段清空，Connected 随之派生为 false。
func (p *StatusProvider) MarkDisconnected() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.meta = model.WebStatus{}
	p.nextRetryAt = time.Time{}
}

// controllerLocked 返回当前 Session；重连中/失败态下拒绝策略变更。
// 原因：策略应用会操作真实路由，重连间隙网络资源正被 Close 逆序清理，
// 此时允许改策略会与下一轮建链竞态。
func (p *StatusProvider) controllerLocked() (web.Controller, model.ApplyResultDTO, bool) {
	p.mu.RLock()
	sess := p.sess
	status := p.meta.Status
	p.mu.RUnlock()
	switch status {
	case model.LinkStatusReconnecting:
		return nil, model.ApplyResultDTO{
			Status:  string(policy.StatusFailed),
			Message: "重连中，暂不允许修改策略或路由",
		}, false
	case model.LinkStatusFailed:
		return nil, model.ApplyResultDTO{
			Status:  string(policy.StatusFailed),
			Message: "连接已失败，暂不允许修改策略或路由",
		}, false
	}
	if sess == nil {
		return nil, model.ApplyResultDTO{
			Status:  string(policy.StatusFailed),
			Message: "连接尚未建立，无法修改策略或路由",
		}, false
	}
	// SessionLike 按设计只含连接生命周期方法；控制器能力用接口断言取得，
	// 便于 fake 只实现自己关心的接口，也让 StatusProvider 不依赖具体 Session 类型。
	ctl, ok := sess.(web.Controller)
	if !ok {
		return nil, model.ApplyResultDTO{
			Status:  string(policy.StatusFailed),
			Message: "当前连接不支持策略变更",
		}, false
	}
	return ctl, model.ApplyResultDTO{}, true
}

// ApplyPolicy 切换策略；重连中直接拒绝，其余委派当前 Session。
func (p *StatusProvider) ApplyPolicy(ctx context.Context, mode string, sshConfirmed bool) model.ApplyResultDTO {
	sess, rejected, ok := p.controllerLocked()
	if !ok {
		return rejected
	}
	return sess.ApplyPolicy(ctx, mode, sshConfirmed)
}

// AddRoute 新增路由；重连中直接拒绝。
func (p *StatusProvider) AddRoute(ctx context.Context, cidr string) model.ApplyResultDTO {
	sess, rejected, ok := p.controllerLocked()
	if !ok {
		return rejected
	}
	return sess.AddRoute(ctx, cidr)
}

// DelRoute 删除路由；重连中直接拒绝。
func (p *StatusProvider) DelRoute(ctx context.Context, cidr string) model.ApplyResultDTO {
	sess, rejected, ok := p.controllerLocked()
	if !ok {
		return rejected
	}
	return sess.DelRoute(ctx, cidr)
}

// AddLANExclude 新增 LAN 例外；重连中直接拒绝。
func (p *StatusProvider) AddLANExclude(ctx context.Context, cidr string) model.ApplyResultDTO {
	sess, rejected, ok := p.controllerLocked()
	if !ok {
		return rejected
	}
	return sess.AddLANExclude(ctx, cidr)
}

// DelLANExclude 删除 LAN 例外；重连中直接拒绝。
func (p *StatusProvider) DelLANExclude(ctx context.Context, cidr string) model.ApplyResultDTO {
	sess, rejected, ok := p.controllerLocked()
	if !ok {
		return rejected
	}
	return sess.DelLANExclude(ctx, cidr)
}
