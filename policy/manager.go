// Package policy —— 策略编排层（PolicyManager）。
//
// 职责：mutex 串行所有策略变更（CLI 与 Web 共用入口）、调用 platform.BuildPlan 决策、
// 经可选 PlatformExecutor 执行、维护 ApplyStatus 状态机。
// 依赖方向：policy → platform → model；本文件不 import web / session / cmd。
package policy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/platform"
)

// ConfigSnapshot 是连接建立时确定的配置快照，供后续策略切换复用，
// 避免每次 Apply 重新读系统状态（ARCHITECTURE_WEBUI §4.8）。
type ConfigSnapshot struct {
	ServerIP     net.IP        // VPN 服务端 IPv4（/32 钉住用）
	TunnelIP     net.IP        // TUN 分配地址
	PhysIP       net.IP        // 物理网卡源 IP
	PhysGW       net.IP        // 原物理默认网关
	ServerRoutes []model.Route // 服务端下发路由（基础内容）
	// TunnelAll 表示服务端未下发 split-include（全局路由语义）。
	// 此时客户端应自造 0.0.0.0/0 作为 global 策略基础规则，
	// 供页面规则表展示并表达“服务端要求默认路由走隧道”。
	TunnelAll  bool
	TunnelName string    // TUN 设备名
	RouteMode  RouteMode // 初始策略模式
}

// PolicyView 是策略当前视图（GetPolicy/Current 的返回值），深拷贝后交给调用方。
type PolicyView struct {
	Mode          RouteMode   `json:"mode"`
	ApplyStatus   ApplyStatus `json:"apply_status"`
	Rules         []RouteRule `json:"rules"`
	LANExcludes   []string    `json:"lan_excludes,omitempty"`
	Message       string      `json:"message,omitempty"`
	NeedReconnect bool        `json:"need_reconnect"`
}

// PolicyManager 串行化策略变更并维护状态机。
// exec 为 nil 时安全降级：仅记录策略草稿（StatusDirty），不阻断连接。
type PolicyManager struct {
	mu            sync.Mutex
	exec          platform.PlatformExecutor
	current       Policy
	status        ApplyStatus
	message       string
	needReconnect bool
	base          ConfigSnapshot
	lastPlan      *platform.RoutePlan
}

// tunnelAllDefaultCIDR 是 tunnelall 语义下由客户端构造的默认路由。
// 服务端未下发任何 split-include 时，按协议默认路由应指向隧道（见 cstp.TunnelConfig.TunnelAll）。
const tunnelAllDefaultCIDR = "0.0.0.0/0"

// addTunnelAllServerRule 在 tunnelall 语义下把默认路由作为“服务端基础规则”加入规则集，
// 让页面“路由规则”表显示 0.0.0.0/0 一条，且 global 策略有基础规则可供用户查看/删除。
//
// 关键安全说明：这条规则只用于展示与策略骨架。BuildPlan 的 mergeRoutes 会因 H1 红线
// 过滤掉具体网段集合中的 0.0.0.0/0；真正的默认路由仍只由 global 分支的
// DefaultRoute（Windows 降级）或 PolicyTableRoutes（Linux 策略路由）生成。
func addTunnelAllServerRule(rules []RouteRule) []RouteRule {
	for i := range rules {
		if rules[i].CIDR == tunnelAllDefaultCIDR {
			return rules
		}
	}
	out := make([]RouteRule, 0, len(rules)+1)
	out = append(out, RouteRule{CIDR: tunnelAllDefaultCIDR, Via: ViaTunnel, Origin: OriginServer})
	out = append(out, rules...)
	return out
}

// stripTunnelAllDefaultRule 在非 global 策略下剔除 tunnelall 带来的服务端默认路由展示规则，
// 避免 ValidatePolicy 以“非 global 禁止 0.0.0.0/0”为由拒绝整个策略切换。
// 只剔除 Origin==OriginServer 的默认路由；其它来源（如用户手工）仍由 ValidatePolicy 拒绝，
// 不削弱 H1 红线。
func stripTunnelAllDefaultRule(rules []RouteRule) []RouteRule {
	out := make([]RouteRule, 0, len(rules))
	for _, r := range rules {
		if r.CIDR == tunnelAllDefaultCIDR && r.Origin == OriginServer {
			continue
		}
		out = append(out, r)
	}
	return out
}

// NewManager 创建策略管理器。pf 未实现 PlatformExecutor 时通过类型断言安全降级。
func NewManager(pf any, base ConfigSnapshot) *PolicyManager {
	exec, _ := platform.AsExecutor(pf)
	mode, err := ParseMode(string(base.RouteMode))
	if err != nil {
		mode = ModeTunnelOnly
	}
	// 按 §4.5“策略=骨架、服务端下发=基础内容”叠加继承：
	// 当前规则集以服务端下发路由为起点，用户可删除（标 Deleted=true，下次连接不继承）。
	serverRules := make([]RouteRule, 0, len(base.ServerRoutes))
	for _, r := range base.ServerRoutes {
		serverRules = append(serverRules, RouteRule{
			CIDR:   r.Dest.String(),
			Via:    ViaTunnel,
			Origin: OriginServer,
		})
	}
	// tunnelall：服务端故意没下发 split 路由，按协议客户端自造默认路由作为基础规则，
	// 页面“路由规则”表因此不再空白；非 global 策略会在 applyLocked 中剔除它。
	if base.TunnelAll {
		serverRules = addTunnelAllServerRule(serverRules)
	}
	return &PolicyManager{
		exec:    exec,
		base:    base,
		current: Policy{Mode: mode, Rules: serverRules, LANExcludes: DefaultLANExcludes()},
		status:  StatusApplied,
		message: "初始策略已就绪",
	}
}

// Apply 原子切换策略：校验 → 决策 → 执行 → 更新状态；全程 mu 串行。
func (m *PolicyManager) Apply(ctx context.Context, p Policy) ApplyResult {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.applyLocked(ctx, p)
}

func (m *PolicyManager) applyLocked(ctx context.Context, p Policy) ApplyResult {
	if err := ctx.Err(); err != nil {
		return m.failLocked(fmt.Sprintf("应用策略取消: %v", err))
	}

	next := p
	// tunnelall 语义：global 类保留 0.0.0.0/0 作为基础规则（供展示与骨架），
	// 非 global 策略剔除它，避免 ValidatePolicy 因“非 global 禁止默认路由”拒绝切换。
	// 无论哪种，BuildPlan 都会过滤具体网段集合里的默认路由，H1 红线不被突破。
	if m.base.TunnelAll {
		if IsGlobalMode(next.Mode) {
			next.Rules = addTunnelAllServerRule(next.Rules)
		} else {
			next.Rules = stripTunnelAllDefaultRule(next.Rules)
		}
	}
	if err := ValidatePolicy(&next); err != nil {
		return m.failLocked(err.Error())
	}
	// 固定版 global_exclude_lan：三段 RFC1918 由系统固定，每次应用（含从自定义版
	// 切换回来）都强制重置为默认值，用户此前在自定义版删除的网段自动恢复。
	// 自定义版 global_exclude_custom：保留用户增删的 LANExcludes，仅空列表回填默认，
	// 避免一条例外都没有时内网/SSH 全部走隧道。
	if next.Mode == ModeGlobalExcludeLAN {
		next.LANExcludes = DefaultLANExcludes()
	} else if len(next.LANExcludes) == 0 {
		next.LANExcludes = DefaultLANExcludes()
	}

	capability := platform.PlatformCapability{}
	if m.exec != nil {
		capability = m.exec.Capability()
	}
	plan := platform.BuildPlan(string(next.Mode), m.base.ServerRoutes,
		rulesToRoutes(next.Rules), next.LANExcludes,
		m.base.TunnelIP, m.base.PhysIP, m.base.PhysGW, m.base.ServerIP, capability)

	// 红线断言：非 global 策略的任何计划字段都不得出现 0.0.0.0/0。
	if !IsGlobalMode(next.Mode) && platform.PlanHasDefaultV4(&plan) {
		return m.failLocked("非 global 策略产生了默认路由，已拒绝（SSH 红线）")
	}

	// 无执行器（旧 Platform mock / 降级平台）：只记录草稿，等待下次连接生效。
	if m.exec == nil {
		m.current = next
		m.status = StatusDirty
		m.message = "当前平台无策略执行能力，策略已记录，下次连接生效"
		m.needReconnect = true
		m.lastPlan = nil
		return ApplyResult{Status: StatusDirty, Message: m.message, NeedReconnect: true}
	}

	// 策略切换前后落盘诊断快照（核心价值：进程崩溃后仍能从磁盘读到此刻现场）。
	// 快照失败只告警，绝不影响 ApplyPlan 主流程；exec 未实现 NetworkDiagnostics
	// 时只写计划摘要，不采集系统状态（旧 mock / Windows 降级均零回退）。
	recordSnapshot := func(phase, outcome string) {
		rec := diagnostics.NewRecord(phase, string(next.Mode), outcome)
		// 真实上下文优先：ApplyPlan 内部 DiscoverContext 找到的 physIP 旧版未回填到
		// ConfigSnapshot，导致快照缺 rule 100。这里补齐，rescue 可直接精确重建规则。
		tunIP, physIP, physGW := m.base.TunnelIP, m.base.PhysIP, m.base.PhysGW
		if provider, ok := platform.AsPhysicalContextProvider(m.exec); ok {
			if resolved, ok := provider.ResolvedContext(); ok {
				if tunIP == nil {
					tunIP = resolved.TunIP
				}
				if physIP == nil {
					physIP = resolved.PhysIP
				}
				if physGW == nil {
					physGW = resolved.PhysGW
				}
			}
		}
		rec.Snapshot = platform.PlanSnapshotFromPlan(&plan, tunIP, physIP, physGW, m.base.ServerIP)
		// TUN 设备名用于 rescue 精确识别「本项目新建的 TUN 默认路由」出接口，
		// 与用户原有物理默认路由（带网关、不同出接口）严格区分。
		rec.Snapshot.TunName = m.base.TunnelName
		// rp_filter 前后值随快照落盘：崩溃后可从 diagnostics.log 直接看到改动。
		if rpm, ok := m.exec.(platform.RpFilterManager); ok {
			rec.Snapshot.RpFilter = rpm.Adjustment()
		}
		if collector, ok := platform.AsNetworkDiagnostics(m.exec); ok {
			rec.System = collector.CollectNetworkState()
		}
		if err := diagnostics.NewRecorder().Append(rec); err != nil && !errors.Is(err, diagnostics.ErrDisabled) {
			logger.WithStage(logger.StagePlatform).Warnf("诊断快照写入失败（不影响策略）: %v", err)
		}
	}
	recordSnapshot(diagnostics.PhaseBefore, "")
	applyErr := m.exec.ApplyPlan(&plan)
	if applyErr != nil {
		recordSnapshot(diagnostics.PhaseAfter, "failed:"+applyErr.Error())
		return m.failLocked(fmt.Sprintf("应用策略失败: %v", applyErr))
	}
	recordSnapshot(diagnostics.PhaseAfter, "ok")

	m.current = next
	m.status = StatusApplied
	m.message = "策略已应用"
	m.needReconnect = plan.NeedReconnect
	m.lastPlan = &plan

	// 执行器可在“核心路由已落地、个别保护性路由降级失败”时上报警告。
	// 此时如实标为 StatusPartial 并在 message 中给出具体原因：既不谎报 applied，
	// 也不因单点失败整体回滚置 failed（页面需表达“部分保护”而非完全失败/完全成功）。
	var warnings []string
	if warner, ok := m.exec.(platform.ApplyWarner); ok {
		warnings = warner.ApplyWarnings()
	}
	if len(warnings) > 0 {
		m.status = StatusPartial
		m.message = "策略已部分应用: " + strings.Join(warnings, "；")
		m.needReconnect = true
	} else if plan.NeedReconnect || (IsGlobalMode(next.Mode) && !capability.CanHotSwitchGlobal) {
		m.status = StatusPartial
		m.message = "策略已应用，但当前平台能力不足，需重连且 SSH 回包可能无法完全保护"
		m.needReconnect = true
	}
	return ApplyResult{Status: m.status, Message: m.message, NeedReconnect: m.needReconnect}
}

func (m *PolicyManager) failLocked(reason string) ApplyResult {
	m.status = StatusFailed
	m.message = reason
	return ApplyResult{Status: StatusFailed, Message: reason, NeedReconnect: m.needReconnect}
}

// AddRoute 增加用户自定义路由（校验 CIDR 并拒绝 0.0.0.0/0），随后立即热应用。
func (m *PolicyManager) AddRoute(ctx context.Context, cidr string) ApplyResult {
	m.mu.Lock()
	defer m.mu.Unlock()

	canonical, err := canonicalCIDR(cidr)
	if err != nil {
		return m.failLocked(fmt.Sprintf("增加路由失败: %v", err))
	}
	if IsDefaultV4(canonical) {
		return m.failLocked("增加路由失败: 禁止添加默认路由 0.0.0.0/0（SSH 红线）")
	}
	next := clonePolicy(m.current)
	for _, r := range next.Rules {
		if r.CIDR == canonical && !r.Deleted {
			return m.failLocked(fmt.Sprintf("增加路由失败: 路由 %s 已存在", canonical))
		}
	}
	found := false
	for i := range next.Rules {
		if next.Rules[i].CIDR == canonical {
			next.Rules[i].Deleted = false
			next.Rules[i].Origin = OriginUser
			found = true
			break
		}
	}
	if !found {
		next.Rules = append(next.Rules, RouteRule{CIDR: canonical, Via: ViaTunnel, Origin: OriginUser})
	}
	return m.applyLocked(ctx, next)
}

// DelRoute 删除路由：服务端下发的路由标记 Deleted（下次连接不再继承），用户路由直接移除。
func (m *PolicyManager) DelRoute(ctx context.Context, cidr string) ApplyResult {
	m.mu.Lock()
	defer m.mu.Unlock()

	canonical, err := canonicalCIDR(cidr)
	if err != nil {
		return m.failLocked(fmt.Sprintf("删除路由失败: %v", err))
	}
	if IsDefaultV4(canonical) {
		return m.failLocked("删除路由失败: 默认路由 0.0.0.0/0 不可通过此接口管理")
	}
	next := clonePolicy(m.current)
	for i, r := range next.Rules {
		if r.CIDR != canonical {
			continue
		}
		if r.Origin == OriginServer {
			next.Rules[i].Deleted = true
		} else {
			next.Rules = append(next.Rules[:i], next.Rules[i+1:]...)
		}
		return m.applyLocked(ctx, next)
	}
	return m.failLocked(fmt.Sprintf("删除路由失败: 路由 %s 不存在", canonical))
}

// AddLANExclude 增加一个走物理网关的 LAN 例外网段，随后立即热应用。
// 与 AddRoute（操作 Rules、Via=tun）不同，本方法操作 LANExcludes，
// 由 BuildPlan 转换成钉住物理网关的 ExcludeRoutes，不产生默认路由。
func (m *PolicyManager) AddLANExclude(ctx context.Context, cidr string) ApplyResult {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !IsLANEditableMode(m.current.Mode) {
		return m.failLocked("增加 LAN 例外失败: 仅「全局路由排除自定义」可编辑局域网例外（固定版三段 RFC1918 不可修改）")
	}
	canonical, err := canonicalCIDR(cidr)
	if err != nil {
		return m.failLocked(fmt.Sprintf("增加 LAN 例外失败: %v", err))
	}
	if IsDefaultV4(canonical) || isDefaultAny(canonical) {
		return m.failLocked("增加 LAN 例外失败: LAN 例外不得为默认路由（请使用全局策略）")
	}
	if !isIPv4NonDefault(canonical) {
		return m.failLocked("增加 LAN 例外失败: 局域网例外仅支持 IPv4 非默认网段")
	}
	next := clonePolicy(m.current)
	for _, existing := range next.LANExcludes {
		if existing == canonical {
			return m.failLocked(fmt.Sprintf("增加 LAN 例外失败: LAN 例外 %s 已存在", canonical))
		}
	}
	next.LANExcludes = append(next.LANExcludes, canonical)
	return m.applyLocked(ctx, next)
}

// DelLANExclude 删除一个 LAN 例外网段，随后立即热应用（撤销对应的物理网关钉住路由）。
func (m *PolicyManager) DelLANExclude(ctx context.Context, cidr string) ApplyResult {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !IsLANEditableMode(m.current.Mode) {
		return m.failLocked("删除 LAN 例外失败: 仅「全局路由排除自定义」可编辑局域网例外（固定版三段 RFC1918 不可修改）")
	}
	canonical, err := canonicalCIDR(cidr)
	if err != nil {
		return m.failLocked(fmt.Sprintf("删除 LAN 例外失败: %v", err))
	}
	if IsDefaultV4(canonical) || isDefaultAny(canonical) {
		return m.failLocked("删除 LAN 例外失败: LAN 例外不得为默认路由")
	}
	if !isIPv4NonDefault(canonical) {
		return m.failLocked("删除 LAN 例外失败: 局域网例外仅支持 IPv4 非默认网段")
	}
	next := clonePolicy(m.current)
	for i, existing := range next.LANExcludes {
		if existing != canonical {
			continue
		}
		next.LANExcludes = append(next.LANExcludes[:i], next.LANExcludes[i+1:]...)
		return m.applyLocked(ctx, next)
	}
	return m.failLocked(fmt.Sprintf("删除 LAN 例外失败: LAN 例外 %s 不存在", canonical))
}

// Current 返回当前策略视图（深拷贝，调用方修改不会污染内部状态）。
func (m *PolicyManager) Current() PolicyView {
	m.mu.Lock()
	defer m.mu.Unlock()
	return PolicyView{
		Mode:          m.current.Mode,
		ApplyStatus:   m.status,
		Rules:         append([]RouteRule(nil), m.current.Rules...),
		LANExcludes:   append([]string(nil), m.current.LANExcludes...),
		Message:       m.message,
		NeedReconnect: m.needReconnect,
	}
}

// Clear 断开时清理执行器落地的策略路由；幂等，可由 Close/Restore 重复调用。
func (m *PolicyManager) Clear(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.exec == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("清理策略路由取消: %w", err)
	}
	if err := m.exec.ClearPlan(); err != nil {
		return fmt.Errorf("清理策略路由失败: %w", err)
	}
	m.lastPlan = nil
	return nil
}

// canonicalCIDR 严格解析并规范化 CIDR 字符串。
func canonicalCIDR(cidr string) (string, error) {
	_, network, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil || network == nil {
		return "", fmt.Errorf("CIDR %q 非法", cidr)
	}
	return network.String(), nil
}

// clonePolicy 深拷贝策略，避免 AddRoute/DelRoute 直接改动 Current 返回的数据。
func clonePolicy(p Policy) Policy {
	out := p
	out.Rules = append([]RouteRule(nil), p.Rules...)
	out.LANExcludes = append([]string(nil), p.LANExcludes...)
	return out
}

// rulesToRoutes 把页面规则转成 BuildPlan 需要的 model.Route。
// RouteRule.Via 是业务语义（tun/physical），LAN 例外由 LANExcludes 参数单独传入，
// 这里只取 CIDR 并规范化，避免把 "physical" 误当作网关 IP。
func rulesToRoutes(rules []RouteRule) []model.Route {
	out := make([]model.Route, 0, len(rules))
	for _, r := range rules {
		if r.Deleted {
			continue
		}
		_, network, err := net.ParseCIDR(strings.TrimSpace(r.CIDR))
		if err != nil || network == nil {
			continue
		}
		out = append(out, model.Route{Dest: *network})
	}
	return out
}
