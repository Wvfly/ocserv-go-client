//go:build linux
// +build linux

// Package platform —— Linux 策略路由执行层（PlatformExecutor 的 Linux 实现）。
//
// 设计要点（ARCHITECTURE_WEBUI §4.3/§4.7/§4.8）：
//   - global 类用 ip rule 按源选路：physIP → table 100（原网关）、tunIP → table 101（隧道默认）；
//     主表默认路由永不改动，SSH 回包源 IP = 物理 IP，永远不进隧道。
//   - ApplyPlan 先加新 rule/table/routes，成功后再删旧计划（先加后删）；
//     每步成功压 undo 栈，任一步失败逆序回滚，绝不留半残状态。
//   - 所有 netlink 操作经 linkOperator / policyOps 注入，无 root 可 fake 单测。
//   - 平台纪律：本文件是 *_linux.go，不引入 runtime.GOOS 分支。
package platform

import (
	"errors"
	"fmt"
	"net"
	"syscall"

	"github.com/vishvananda/netlink"

	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/model"
)

// RouteContext 是策略路由执行所需的连接上下文，由上层（session/T05）在连接建立后注入。
// 零值字段会在 ApplyPlan 时 best-effort 自动发现；ServerIP 无法自动发现，
// 未注入时跳过服务端 /32 钉住并告警（SSH 保护仍由按源选路提供）。
type RouteContext struct {
	TunIP    net.IP // TUN 分配到的客户端 IPv4
	PhysIP   net.IP // 物理网卡源 IP（SSH 回包源）
	PhysGW   net.IP // 原物理默认网关
	ServerIP net.IP // VPN 服务端 IPv4（控制通道 /32 钉住）
}

// SetRouteContext 注入策略路由上下文；拷贝 IP 切片避免调用方后续修改造成竞态。
func (p *linuxPlatform) SetRouteContext(ctx RouteContext) {
	p.routeMu.Lock()
	defer p.routeMu.Unlock()
	p.routeCtx = RouteContext{
		TunIP:    cloneIP(ctx.TunIP),
		PhysIP:   cloneIP(ctx.PhysIP),
		PhysGW:   cloneIP(ctx.PhysGW),
		ServerIP: cloneIP(ctx.ServerIP),
	}
}

func cloneIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	out := make(net.IP, len(ip))
	copy(out, ip)
	return out
}

// policyOps 收敛策略路由额外需要的 netlink 能力：rule 增删与上下文自动发现。
// 与 linkOperator 分开定义，避免改动 T01 已定稿的 link_operator.go。
type policyOps interface {
	RuleAdd(rule *netlink.Rule) error
	RuleDel(rule *netlink.Rule) error
	DiscoverContext() (physIP, physGW net.IP, err error)
}

// netlinkPolicyOps 是生产实现：全部走 netlink 包级函数（只读发现 + rule 增删）。
type netlinkPolicyOps struct{}

func (netlinkPolicyOps) RuleAdd(rule *netlink.Rule) error { return netlink.RuleAdd(rule) }
func (netlinkPolicyOps) RuleDel(rule *netlink.Rule) error { return netlink.RuleDel(rule) }

// DiscoverContext 从主表默认路由读取原物理网关与源 IP。
// 不修改任何主表路由；RouteGet 仅查询内核选路结果，不需要写权限。
func (netlinkPolicyOps) DiscoverContext() (net.IP, net.IP, error) {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return nil, nil, fmt.Errorf("读取主表路由失败: %w", err)
	}
	for _, r := range routes {
		if r.Table != 0 && r.Table != 254 { // 0=unspecified, 254=main
			continue
		}
		if r.Dst == nil || r.Dst.String() != "0.0.0.0/0" || r.Gw == nil {
			continue
		}
		src := r.Src
		if src == nil {
			if resolved, e := netlink.RouteGet(r.Gw); e == nil && len(resolved) > 0 {
				src = resolved[0].Src
			}
		}
		return src, r.Gw, nil
	}
	return nil, nil, fmt.Errorf("未找到物理默认网关，无法确定策略路由上下文")
}

// policyOpsOrDefault 保证未注入时也能安全回退到真实实现。
func (p *linuxPlatform) policyOpsOrDefault() policyOps {
	if p.policyOps != nil {
		return p.policyOps
	}
	return netlinkPolicyOps{}
}

// routeExecutionState 记录一次 ApplyPlan 成功落地的资源，供 ClearPlan / 回滚逆序删除。
type routeExecutionState struct {
	rules  []*netlink.Rule
	routes []*netlink.Route
}

// routeUndo 是单步操作的撤销记录；区分 rule 与 route 两类资源。
type routeUndo struct {
	policy policyOps
	link   linkOperator
	rule   *netlink.Rule
	route  *netlink.Route
}

func (u routeUndo) apply() error {
	if u.rule != nil && u.policy != nil {
		return u.policy.RuleDel(u.rule)
	}
	if u.route != nil && u.link != nil {
		return u.link.RouteDel(u.route)
	}
	return nil
}

// rollback 逆序执行 undo 栈；单项失败仅告警并继续，保证尽量恢复到应用前状态。
func (p *linuxPlatform) rollback(undo []routeUndo) {
	for i := len(undo) - 1; i >= 0; i-- {
		if err := undo[i].apply(); err != nil && !errors.Is(err, syscall.ENOENT) {
			logger.WithStage(logger.StageTUN).Warnf("策略路由回滚失败: %v", err)
		}
	}
}

// addRuleWithUndo 添加 rule 并压入 undo；EEXIST 跳过且不记录（避免误删他人规则）。
func (p *linuxPlatform) addRuleWithUndo(pol policyOps, rule *netlink.Rule,
	state *routeExecutionState, undo *[]routeUndo) error {
	if err := pol.RuleAdd(rule); err != nil {
		if errors.Is(err, syscall.EEXIST) {
			logger.WithStage(logger.StageTUN).Debugf("策略规则 %s 已存在，跳过记录", rule.String())
			return nil
		}
		return fmt.Errorf("添加策略规则 %s 失败: %w", rule.String(), err)
	}
	state.rules = append(state.rules, rule)
	*undo = append(*undo, routeUndo{policy: pol, rule: rule})
	return nil
}

// addRouteWithUndo 添加路由并压入 undo；EEXIST 跳过且不记录（沿用 F2 修复语义）。
func (p *linuxPlatform) addRouteWithUndo(ops linkOperator, route *netlink.Route,
	state *routeExecutionState, undo *[]routeUndo) error {
	if err := ops.RouteAdd(route); err != nil {
		if errors.Is(err, syscall.EEXIST) {
			logger.WithStage(logger.StageTUN).Debugf("路由 %s(table=%d) 已存在，跳过记录", routeDst(route), route.Table)
			return nil
		}
		return fmt.Errorf("添加路由 %s(table=%d) 失败: %w", routeDst(route), route.Table, err)
	}
	state.routes = append(state.routes, route)
	*undo = append(*undo, routeUndo{link: ops, route: route})
	return nil
}

func routeDst(route *netlink.Route) string {
	if route == nil || route.Dst == nil {
		return "<nil>"
	}
	return route.Dst.String()
}

// policyRule 构造 "from <ip>/32 table <table> pref <priority>" 的 IPv4 源选路规则。
func policyRule(src net.IP, table, priority int) *netlink.Rule {
	rule := netlink.NewRule()
	rule.Family = netlink.FAMILY_V4
	rule.Src = &net.IPNet{IP: src.To4(), Mask: net.CIDRMask(32, 32)}
	rule.Table = table
	rule.Priority = priority
	return rule
}

// resolveRouteContext 合并显式注入与自动发现，得到完整的策略路由上下文。
func (p *linuxPlatform) resolveRouteContext(pol policyOps) (RouteContext, error) {
	ctx := p.routeCtx
	if ctx.TunIP == nil && p.addedAddr != nil && p.addedAddr.IPNet != nil {
		ctx.TunIP = p.addedAddr.IPNet.IP
	}
	if ctx.TunIP == nil {
		return ctx, fmt.Errorf("策略路由: 未获取到 TUN IP，请先调用 SetRouteContext 或完成 ConfigureAddress")
	}
	if ctx.PhysIP == nil || ctx.PhysGW == nil {
		discoveredIP, discoveredGW, err := pol.DiscoverContext()
		if err != nil {
			return ctx, fmt.Errorf("策略路由: 自动发现物理出接口失败: %w", err)
		}
		if ctx.PhysIP == nil {
			ctx.PhysIP = discoveredIP
		}
		if ctx.PhysGW == nil {
			ctx.PhysGW = discoveredGW
		}
	}
	if ctx.PhysIP == nil || ctx.PhysIP.To4() == nil || ctx.PhysGW == nil || ctx.PhysGW.To4() == nil {
		return ctx, fmt.Errorf("策略路由: 物理源 IP 或默认网关缺失，无法生成源选路规则")
	}
	return ctx, nil
}

// discoverPhysicalLinkIndex 从主表默认路由解析物理出接口 ifindex，供 LAN 例外路由设置 LinkIndex。
//
// 背景（真机 bug d65850c）：global_exclude_lan 下 10.0.0.0/8 等例外网段必须经「物理网卡 +
// 物理网关」出去；旧代码只设 Gw 未设 LinkIndex，多网卡环境内核无法确定出接口，RouteAdd
// 直接返回 "no such device"。物理默认路由对象本身携带 r.LinkIndex，这里复用已注入的
// linkOperator.RouteList 读取，不扩展 policyOps 接口契约（所有 fake 实现零改动）。
//
// 过滤条件与 netlinkPolicyOps.DiscoverContext 完全一致：table 0/254、Dst 0.0.0.0/0、Gw!=nil。
// wantGW 非空时优先返回网关一致的默认路由；无精确匹配但有合法候选时退回第一条并告警。
// 解析失败返回 0 且仅告警：调用方回退为不设 LinkIndex（单网卡内核可自动按 Gw 选路），
// 绝不猜测 index——设错出接口会把 LAN 例外钉到错误网卡，直接断网，比现状更糟。
func (p *linuxPlatform) discoverPhysicalLinkIndex(ops linkOperator, wantGW net.IP) int {
	routes, err := ops.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		logger.WithStage(logger.StageTUN).Warnf("解析物理出接口失败，LAN 例外路由将不指定出接口: %v", err)
		return 0
	}
	first := 0
	for _, r := range routes {
		if r.Table != 0 && r.Table != 254 { // 0=unspecified, 254=main
			continue
		}
		if r.Dst == nil || r.Dst.String() != "0.0.0.0/0" || r.Gw == nil || r.LinkIndex <= 0 {
			continue
		}
		if first == 0 {
			first = r.LinkIndex
		}
		if wantGW == nil || wantGW.To4() == nil || r.Gw.Equal(wantGW) {
			return r.LinkIndex
		}
	}
	if first != 0 {
		logger.WithStage(logger.StageTUN).Warnf(
			"物理默认网关 %v 未与主表默认路由匹配，回退使用出接口 index=%d", wantGW, first)
		return first
	}
	logger.WithStage(logger.StageTUN).Warnf("未找到带物理出接口的 IPv4 默认路由，LAN 例外路由将不指定出接口")
	return 0
}

// buildPlanResources 按“先加”语义创建新计划的全部资源，并返回逆序 undo 栈。
// 任一步失败时返回已积累的 undo，由 ApplyPlan 统一回滚。
func (p *linuxPlatform) buildPlanResources(plan *RoutePlan) (*routeExecutionState, []routeUndo, error) {
	state := &routeExecutionState{}
	var undo []routeUndo
	ops := p.linkOps()
	pol := p.policyOpsOrDefault()

	link, err := ops.LinkByName(p.devName)
	if err != nil {
		return state, undo, fmt.Errorf("%w: 策略路由查找 TUN %q 失败: %v", ErrTunnelSetup, p.devName, err)
	}
	tunIndex := link.Attrs().Index

	if plan.UsePolicyRouting {
		ctx, err := p.resolveRouteContext(pol)
		if err != nil {
			return state, undo, err
		}

		// 1) 先加 rule（优先级 100 物理表优先、101 隧道表次之）。
		if err := p.addRuleWithUndo(pol,
			policyRule(ctx.PhysIP, PhysicalRouteTableID, PhysicalRulePriority), state, &undo); err != nil {
			return state, undo, err
		}
		if err := p.addRuleWithUndo(pol,
			policyRule(ctx.TunIP, TunnelRouteTableID, TunnelRulePriority), state, &undo); err != nil {
			return state, undo, err
		}

		// 2) table 100：默认路由仍走原物理网关（SSH 回包出口）。
		defaultDst := defaultRouteV4()
		if err := p.addRouteWithUndo(ops, &netlink.Route{
			Dst: &defaultDst.Dest, Gw: ctx.PhysGW, Table: PhysicalRouteTableID,
		}, state, &undo); err != nil {
			return state, undo, err
		}

		// 3) 服务端 /32 钉住原网关：只保护 CSTP 控制通道，
		//    注意它**不保护 SSH 回包**（SSH 靠上面的按源选路）。
		if ctx.ServerIP != nil && ctx.ServerIP.To4() != nil {
			serverNet := net.IPNet{IP: ctx.ServerIP.To4(), Mask: net.CIDRMask(32, 32)}
			if err := p.addRouteWithUndo(ops, &netlink.Route{
				Dst: &serverNet, Gw: ctx.PhysGW,
			}, state, &undo); err != nil {
				return state, undo, err
			}
		}

		// 4) table 101：隧道默认路由 + 服务端下发网段（源 = tunIP 才命中）。
		for _, r := range plan.PolicyTableRoutes {
			dst := r.Dest
			rt := &netlink.Route{LinkIndex: tunIndex, Dst: &dst, Table: TunnelRouteTableID}
			if r.Via != nil && r.Via.To4() != nil {
				rt.Gw = r.Via
			}
			if err := p.addRouteWithUndo(ops, rt, state, &undo); err != nil {
				return state, undo, err
			}
		}
	}

	// 5) 主表具体例外（LAN 钉住 / SSH 来源），下一跳为物理网关。
	//    真机修复：多网卡环境必须显式带物理出接口 LinkIndex，否则内核报 "no such device"。
	//    解析失败时 physIndex=0（回退旧行为 + 告警），不臆造 index 以免把 LAN 钉错网卡。
	physIndex := 0
	if len(plan.ExcludeRoutes) > 0 {
		var wantGW net.IP
		for _, r := range plan.ExcludeRoutes {
			if r.Via != nil && r.Via.To4() != nil {
				wantGW = r.Via
				break
			}
		}
		physIndex = p.discoverPhysicalLinkIndex(ops, wantGW)
	}
	for _, r := range plan.ExcludeRoutes {
		dst := r.Dest
		rt := &netlink.Route{LinkIndex: physIndex, Dst: &dst}
		if r.Via != nil && r.Via.To4() != nil {
			rt.Gw = r.Via
		}
		if err := p.addRouteWithUndo(ops, rt, state, &undo); err != nil {
			return state, undo, err
		}
	}

	// 6) 主表隧道网段（tunnel_only/custom/Windows 降级 global）。
	//    再次用 IsDefaultRouteV4 过滤：任何情况下 0.0.0.0/0 都不进主表。
	for _, r := range plan.TunnelRoutes {
		dst := r.Dest
		if IsDefaultRouteV4(&model.Route{Dest: dst}) {
			logger.WithStage(logger.StageTUN).Warnf("拒绝将默认路由 %s 加入主表（策略路由执行层二次防护）", dst.String())
			continue
		}
		rt := &netlink.Route{LinkIndex: tunIndex, Dst: &dst}
		if r.Via != nil && r.Via.To4() != nil {
			rt.Gw = r.Via
		}
		if err := p.addRouteWithUndo(ops, rt, state, &undo); err != nil {
			return state, undo, err
		}
	}
	return state, undo, nil
}

// clearState 逆序删除一个计划的资源，收集所有错误但不中断清理。
func (p *linuxPlatform) clearState(st *routeExecutionState) error {
	if st == nil {
		return nil
	}
	var firstErr error
	keep := func(err error) {
		if err != nil && !errors.Is(err, syscall.ENOENT) && firstErr == nil {
			firstErr = err
		}
	}
	pol := p.policyOpsOrDefault()
	ops := p.linkOps()
	for i := len(st.routes) - 1; i >= 0; i-- {
		keep(ops.RouteDel(st.routes[i]))
	}
	for i := len(st.rules) - 1; i >= 0; i-- {
		keep(pol.RuleDel(st.rules[i]))
	}
	st.routes = nil
	st.rules = nil
	return firstErr
}

// ApplyPlan 原子应用路由计划：先加新资源，成功后删除旧计划；失败逆序回滚新资源。
// 旧计划清理失败时保留新旧并存并告警（不强行回滚已生效的新路径，避免断网）。
func (p *linuxPlatform) ApplyPlan(plan *RoutePlan) error {
	if plan == nil {
		return fmt.Errorf("策略路由: 计划为空")
	}
	if plan.UsePolicyRouting && plan.RequestedMode != ModeGlobal && plan.RequestedMode != ModeGlobalExcludeLAN {
		return fmt.Errorf("策略路由: 非 global 策略 %q 不得启用策略路由（SSH 红线）", plan.RequestedMode)
	}

	p.routeMu.Lock()
	defer p.routeMu.Unlock()

	state, undo, err := p.buildPlanResources(plan)
	if err != nil {
		p.rollback(undo)
		return err
	}
	old := p.routeState
	p.routeState = state
	if old != nil {
		if err := p.clearState(old); err != nil {
			p.orphaned = append(p.orphaned, old)
			logger.WithStage(logger.StageTUN).Warnf("旧策略路由清理失败，保留并存待下次清理: %v", err)
		}
	}
	logger.WithStage(logger.StageTUN).Infof("策略路由已应用 mode=%q sourceBased=%t rules=%d routes=%d",
		plan.RequestedMode, plan.UsePolicyRouting, len(state.rules), len(state.routes))
	return nil
}

// ClearPlan 幂等清理由 ApplyPlan 落地的全部资源（含清理失败暂存的旧计划）。
// 与 Restore 的解耦：Restore 只管 v1.7 AddRoutes 登记项，本方法只管策略路由资源。
func (p *linuxPlatform) ClearPlan() error {
	p.routeMu.Lock()
	defer p.routeMu.Unlock()

	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	keep(p.clearState(p.routeState))
	p.routeState = nil
	for _, st := range p.orphaned {
		keep(p.clearState(st))
	}
	p.orphaned = nil
	if firstErr == nil {
		logger.WithStage(logger.StageTUN).Debugf("策略路由已清理（幂等）")
	}
	return firstErr
}

// Capability 上报 Linux 能力：支持按源选路与 global 热切换。
func (p *linuxPlatform) Capability() PlatformCapability {
	return PlatformCapability{
		SourceBasedRouting: true,
		CanHotSwitchGlobal: true,
		Note:               "Linux ip rule + 独立 table 100/101：SSH 回包源=物理 IP，永不进隧道",
	}
}

// 编译期断言：linuxPlatform 额外满足可选 PlatformExecutor 接口。
var _ PlatformExecutor = (*linuxPlatform)(nil)
