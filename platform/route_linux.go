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

// ruleLister 是**可选**的只读能力：列举当前 IPv4 策略规则，供策略切换后自检孤儿。
// 单独定义而不扩展 policyOps，是为了保持既有 fake 实现零改动：未实现该接口的
// 注入对象只跳过规则自检（table 路由自检仍执行），生产 netlinkPolicyOps 实现之。
type ruleLister interface {
	RuleList(family int) ([]netlink.Rule, error)
}

// netlinkPolicyOps 是生产实现：全部走 netlink 包级函数（只读发现 + rule 增删）。
type netlinkPolicyOps struct{}

func (netlinkPolicyOps) RuleAdd(rule *netlink.Rule) error { return netlink.RuleAdd(rule) }
func (netlinkPolicyOps) RuleDel(rule *netlink.Rule) error { return netlink.RuleDel(rule) }

// RuleList 只读列举 IPv4 策略规则（自检用，绝不修改系统状态）。
func (netlinkPolicyOps) RuleList(family int) ([]netlink.Rule, error) {
	return netlink.RuleList(family)
}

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
	ctx    RouteContext // 本次计划解析出的上下文，供切换后孤儿自检精确识别本项目的 /32 源
	// defaultRouteLanded 标记本次计划是否确实确保了 TUN 默认路由落地（含认领/修正）。
	// 仅用于成功日志与诊断可观测性；真正的安全闸是 addTunnelDefaultRouteWithUndo 的成功返回。
	defaultRouteLanded bool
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

// ip4Equal 安全比较两个 IP 的 IPv4 形式；任一方无法转 IPv4 都返回 false。
func ip4Equal(a, b net.IP) bool {
	a4, b4 := a.To4(), b.To4()
	return a4 != nil && b4 != nil && a4.Equal(b4)
}

// isProjectRule 精确判定一条规则是否属于本项目**本次连接上下文**。
//
// 认领 EEXIST 规则的硬闸（绝不误删）：
//  1. table 必须恰为 100 或 101；
//  2. priority 必须与 table 成对匹配（100→100、101→101），拒绝错位组合；
//  3. src 必须是 IPv4 /32（掩码严格 32 位）；
//  4. src 必须精确等于 ctx.PhysIP（table 100）或 ctx.TunIP（table 101）。
//
// 任何一项不满足（包括他人配置的同 table 规则）都返回 false：保持跳过、只告警、
// 不认领、不删除。宁可留孤儿由自检/rescue 按快照处理，也绝不误删他人规则。
func isProjectRule(rule *netlink.Rule, ctx RouteContext) bool {
	if rule == nil || rule.Src == nil || rule.Src.IP == nil {
		return false
	}
	ones, bits := rule.Src.Mask.Size()
	if bits != 32 || ones != 32 || rule.Src.IP.To4() == nil {
		return false
	}
	switch {
	case rule.Table == PhysicalRouteTableID && rule.Priority == PhysicalRulePriority:
		return ip4Equal(rule.Src.IP, ctx.PhysIP)
	case rule.Table == TunnelRouteTableID && rule.Priority == TunnelRulePriority:
		return ip4Equal(rule.Src.IP, ctx.TunIP)
	default:
		return false
	}
}

// ruleIdentity 生成本项目规则的三元组身份键，供自检比对“已登记 vs 系统现存”。
// 源 IP 统一转成 4 字节文本，避免 netlink 返回的 16 字节 IPv4 表示与新规则
// 的 4 字节表示不同，被误判成孤儿而错删本次刚添加的规则。
func ruleIdentity(rule *netlink.Rule) string {
	return ruleLifecycleKey(rule)
}

// isProjectTableRoute 判断路由是否在**本项目专用**的 table 100/101 内且为合法 IPv4 目标。
// 主表（table 0/254）路由一律返回 false：同 CIDR 可能是用户自建，EEXIST 只跳过不认领。
func isProjectTableRoute(route *netlink.Route) bool {
	if route == nil || (route.Table != PhysicalRouteTableID && route.Table != TunnelRouteTableID) {
		return false
	}
	if route.Dst == nil || route.Dst.IP == nil || route.Dst.Mask == nil || route.Dst.IP.To4() == nil {
		return false
	}
	if route.Gw != nil && route.Gw.To4() == nil {
		return false
	}
	return true
}

// routeIdentity 生成路由身份键（table + CIDR + 网关）；不比 LinkIndex，避免重启后
// ifindex 变化导致同一条路由被误判为孤儿。
func routeIdentity(route *netlink.Route) string {
	return routeLifecycleKey(route)
}

// addRuleWithUndo 添加 rule 并压入 undo。
//
// 孤儿 rule 根因修复：EEXIST 时若规则三元组与本次 ctx 精确匹配（isProjectRule），
// 说明“上次崩溃/上次策略残留的本建项目规则”已存在。此时必须登记进 state 与 undo，
// 让本次 ClearPlan / 后续策略切换能正常删除它；否则它永久游离在 state 之外，
// 切换策略表被清空后成为孤儿（from physIP lookup 100 → 空表），真机表现为断网。
// 无法确认归属的 EEXIST 规则保持跳过 + 告警，绝不认领。
func (p *linuxPlatform) addRuleWithUndo(pol policyOps, rule *netlink.Rule, ctx RouteContext,
	state *routeExecutionState, undo *[]routeUndo) error {
	if err := pol.RuleAdd(rule); err != nil {
		if errors.Is(err, syscall.EEXIST) {
			if !isProjectRule(rule, ctx) {
				logger.WithStage(logger.StageTUN).Warnf(
					"策略规则 %s 已存在但三元组不匹配本次上下文，跳过且不认领（避免误删他人规则）", rule.String())
				return nil
			}
			logger.WithStage(logger.StageTUN).Warnf(
				"策略规则 %s 已存在且三元组精确匹配本项目，纳入本次状态管理（切换/断开时将删除）", rule.String())
			state.rules = append(state.rules, rule)
			*undo = append(*undo, routeUndo{policy: pol, rule: rule})
			return nil
		}
		return fmt.Errorf("添加策略规则 %s 失败: %w", rule.String(), err)
	}
	state.rules = append(state.rules, rule)
	*undo = append(*undo, routeUndo{policy: pol, rule: rule})
	return nil
}

// addRouteWithUndo 添加路由并压入 undo。
//
// EEXIST 分两类处理：
//   - table 100/101 内、目标为合法 IPv4 的路由：与 rule 同理认领进 state/undo，
//     否则残留路由同样会游离于切换清理之外；
//   - 主表路由（服务端 /32 钉住、LAN 例外、隧道网段）：EEXIST 仍保持跳过不认领，
//     因为无法区分“本项目残留”与“用户自建同 CIDR 路由”，误删代价高于残留，
//     由 rescue 按诊断快照精确清理。
func (p *linuxPlatform) addRouteWithUndo(ops linkOperator, route *netlink.Route,
	state *routeExecutionState, undo *[]routeUndo) error {
	if err := ops.RouteAdd(route); err != nil {
		if errors.Is(err, syscall.EEXIST) {
			if isProjectTableRoute(route) {
				logger.WithStage(logger.StageTUN).Warnf(
					"路由 %s(table=%d) 已存在且属于本项目专用表，纳入本次状态管理",
					routeDst(route), route.Table)
				state.routes = append(state.routes, route)
				*undo = append(*undo, routeUndo{link: ops, route: route})
				return nil
			}
			// 差集保护（重复 apply / 增删单条 LAN 例外的关键）：主表路由 EEXIST 时
			// 若与上一份本项目 state 中的登记项三元组完全一致，则精确认领进新 state/undo，
			// 让 ApplyPlan 的差集清理跳过它；否则仍跳过不认领，避免误删用户同 CIDR 路由。
			// 这里不触碰 TUN 默认路由的 isProjectTunnelDefault 四重硬闸。
			if previous := p.routeState; previous != nil && canClaimFromPrevious(route, previous.routes) {
				logger.WithStage(logger.StageTUN).Debugf(
					"主表路由 %s 已存在且与上一份本项目 state 精确匹配，纳入本次状态管理", routeDst(route))
				state.routes = append(state.routes, route)
				*undo = append(*undo, routeUndo{link: ops, route: route})
				return nil
			}
			logger.WithStage(logger.StageTUN).Debugf(
				"路由 %s(table=%d) 已存在，跳过记录（主表/非专用表路由不认领）", routeDst(route), route.Table)
			return nil
		}
		return fmt.Errorf("添加路由 %s(table=%d) 失败: %w", routeDst(route), route.Table, err)
	}
	state.routes = append(state.routes, route)
	*undo = append(*undo, routeUndo{link: ops, route: route})
	return nil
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

// addTunnelDefaultRouteWithUndo 确保主表存在 0.0.0.0/0 dev <当前TUN> metric <metric> 的 on-link 默认路由。
//
// 语义收紧（真机 5e13826 断网根因修复）：本函数返回 nil **必须**意味着正确的 TUN 默认路由
// 确实存在于系统主表中。任何无法确认落地的情况都返回显式错误，让上层 ApplyPlan 回滚并把
// 策略标记为 failed + 告警，绝不能像旧实现那样 EEXIST 不匹配就静默 return nil——那是用户
// 看到 applied/ok 却 100% 丢包的直接原因。
//
// 处理链：
//   - RouteAdd 成功 → 登记 state/undo，返回 nil；
//   - RouteAdd 非 EEXIST 失败 → 返回错误；
//   - RouteAdd EEXIST → 只读列举系统路由对账：
//     · 已有完全正确项（isProjectTunnelDefault && Priority==metric）→ 认领进 state/undo；
//     · 存在指向当前 TUN 但 metric 错误的 on-link /0 → 先删后加修正为正确形态；
//     · 只有带网关的用户物理默认路由 → 复核后仍无法确保则显式失败（绝不静默假装成功）；
//     全程只碰「无网关 + LinkIndex==当前 TUN」的路由，用户物理默认路由永不修改/删除。
//
// netlink.Route.Priority（RTA_PRIORITY）即 metric，buildMainTableOps 已显式设置，此处不改写。
func (p *linuxPlatform) addTunnelDefaultRouteWithUndo(ops linkOperator, route *netlink.Route,
	state *routeExecutionState, undo *[]routeUndo) error {
	// 对账主体在 route_main_table.go 的 ensureTunnelDefaultRoute（无 build tag），
	// 使整条 EEXIST 处理链可在任意 GOOS 上真实单测；此处只做 state/undo 适配。
	return ensureTunnelDefaultRoute(ops, route, route.LinkIndex, route.Priority, netlink.FAMILY_V4,
		func(r *netlink.Route) { registerTunnelDefault(ops, r, state, undo) })
}

// registerTunnelDefault 把一条已确认正确的 TUN 默认路由登记进 state/undo，供 ClearPlan 逆序删除。
// 同时置位 defaultRouteLanded，供 ApplyPlan 成功日志如实反映默认路由是否落地。
func registerTunnelDefault(ops linkOperator, route *netlink.Route,
	state *routeExecutionState, undo *[]routeUndo) {
	state.routes = append(state.routes, route)
	state.defaultRouteLanded = true
	*undo = append(*undo, routeUndo{link: ops, route: route})
}

// planNeedsLooseRpFilter 判断本次计划是否需要先把 rp_filter 切到 loose。
// 旧 PBR 方案与非对称的主表默认路由方案都需要；tunnel_only/custom 不触碰系统 sysctl。
func planNeedsLooseRpFilter(plan *RoutePlan) bool {
	if plan == nil {
		return false
	}
	if plan.UsePolicyRouting {
		return true
	}
	return plan.DefaultRoute != nil && IsDefaultRouteV4(plan.DefaultRoute)
}

// buildPlanResources 按“先加”语义创建新计划的全部资源，并返回逆序 undo 栈。
// 任一步失败时返回已积累的 undo，由 ApplyPlan 统一回滚。
//
// 顺序铁律（Linux global 主表方案，用户真机验证；rp_filter 由 ApplyPlan 在调用本函数前处理）：
//
//	① rp_filter → loose（先于一切路由写入）
//	② 服务端 /32 + LAN 例外 → 物理网关 + 物理出接口 LinkIndex
//	③ 服务端下发的具体网段 → TUN
//	④ 最后才加 0.0.0.0/0 dev TUN metric 50（防止中途控制通道/SSH 被劫持）
//
// state.routes 按上述顺序登记，clearState 逆序删除时默认路由最先被删。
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

	// ===== Linux global 主表默认路由方案（完全替换 PBR） =====
	// BuildPlan 在 cap.PreferMainTableDefault=true 时产出此形态；默认路由只在最后添加。
	if plan.DefaultRoute != nil && IsDefaultRouteV4(plan.DefaultRoute) {
		ctx, err := p.resolveRouteContext(pol)
		if err != nil {
			return state, undo, err
		}
		state.ctx = ctx

		// 物理网关以外层解析的 ctx.PhysGW 为准：BuildPlan 时的 physGW 快照可能为空
		// （session 注入 ConfigSnapshot 时还未做发现），执行层必须用真实发现的网关。
		physGW := ctx.PhysGW
		physIndex := p.discoverPhysicalLinkIndex(ops, physGW)

		// ② ③ ④ 严格顺序由纯函数 buildMainTableOps 保证（本机可单测）：
		// 服务端/32 + LAN 例外 → 隧道具体网段 → 最后才加 TUN 默认路由。
		mainOps := buildMainTableOps(plan, physGW, physIndex, tunIndex)
		for i := range mainOps {
			route := mainOps[i].Route // 拷贝：undo 需持有独立对象
			if mainOps[i].Kind == "default" {
				if err := p.addTunnelDefaultRouteWithUndo(ops, &route, state, &undo); err != nil {
					return state, undo, err
				}
				continue
			}
			if err := p.addRouteWithUndo(ops, &route, state, &undo); err != nil {
				return state, undo, err
			}
		}
		return state, undo, nil
	}

	if plan.UsePolicyRouting {
		ctx, err := p.resolveRouteContext(pol)
		if err != nil {
			return state, undo, err
		}
		// 保存解析后的上下文：切换自检需要用它精确识别 physIP/tunIP 的 /32 规则。
		state.ctx = ctx

		// 1) 先加 rule（优先级 100 物理表优先、101 隧道表次之）。
		if err := p.addRuleWithUndo(pol,
			policyRule(ctx.PhysIP, PhysicalRouteTableID, PhysicalRulePriority), ctx, state, &undo); err != nil {
			return state, undo, err
		}
		if err := p.addRuleWithUndo(pol,
			policyRule(ctx.TunIP, TunnelRouteTableID, TunnelRulePriority), ctx, state, &undo); err != nil {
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

// deleteProjectOrphanRules 是 auditResidual 与 rescue CleanResidual **共用**的孤儿 rule 清理器。
//
// 统一原因：上一轮只有切换后的自检会 RuleList 扫描孤儿，rescue 却只按快照删 rule；
// 当快照缺少 rule 100 的源 IP（physIP 未注入）时，自检能删、rescue 删不掉，现场断网。
// 本函数沿用 isProjectRule 四重硬闸（table/priority 成对、/32 源、src 精确等于
// ctx.PhysIP/TunIP），known 中的身份键一律跳过，绝不误删本次登记项或他人规则。
func deleteProjectOrphanRules(pol policyOps, ctx RouteContext, known map[string]bool) []string {
	lister, ok := pol.(ruleLister)
	if !ok {
		return []string{"注入的 policyOps 不支持只读 RuleList，跳过孤儿规则扫描"}
	}
	rules, err := lister.RuleList(netlink.FAMILY_V4)
	if err != nil {
		return []string{fmt.Sprintf("扫描孤儿 ip rule 失败: %v", err)}
	}
	var warnings []string
	for i := range rules {
		r := &rules[i]
		if !isProjectRule(r, ctx) || known[ruleIdentity(r)] {
			continue
		}
		if err := pol.RuleDel(r); err != nil && !errors.Is(err, syscall.ENOENT) {
			warnings = append(warnings, fmt.Sprintf("清理孤儿 ip rule 失败: %s: %v", r.String(), err))
			continue
		}
		logger.WithStage(logger.StageTUN).Warnf(
			"发现并清理本项目孤儿 ip rule: %s（table 路由已切换，残留规则会导致源 IP 命中空表）", r.String())
	}
	return warnings
}

// auditResidual 在策略切换完成后做一次**只读自检**：先 RuleList / RouteList 取系统现状，
// 再用严格三元组/身份键比对本次 state（以及清理失败暂存的 orphaned）登记的资源，
// 只删除能够确认为本项目、却未被任何 state 认领的孤儿 rule 与 table 100/101 路由。
//
// 安全约束：
//   - 只清理 table 100/101 内的孤儿路由；主表只清理「Dst=/0 + 无网关 + LinkIndex==当前 TUN」
//     的本项目默认路由，用户原有物理默认路由（带网关、不同出接口）永不触碰；
//   - 历史 PBR 的孤儿 rule 扫描保留为兼容安全网：新方案不再下发 rule，但它能顺手清理
//     老版本崩溃残留，且对零残留的新方案是无副作用的空操作；
//   - 清理失败暂存的 orphaned state 仍视为“已认领”，自检不会重复删除它们；
//   - 注入的 policyOps 未实现 ruleLister 时跳过规则自检（既有 fake 零改动），只做路由自检。
func (p *linuxPlatform) auditResidual(state *routeExecutionState) {
	pol := p.policyOpsOrDefault()
	ops := p.linkOps()

	ctx := state.ctx
	_, ok := pol.(ruleLister)
	if ctx.PhysIP == nil || ctx.TunIP == nil {
		// tunnel_only/custom 计划本身不解析上下文；仅在本项目真实实现（或实现了只读列举
		// 能力的测试 fake）下补做一次只读发现，既有 fakePolicyOps 不会触发额外调用。
		if ok {
			if resolved, err := p.resolveRouteContext(pol); err == nil {
				ctx = resolved
			} else {
				logger.WithStage(logger.StageTUN).Warnf("孤儿规则自检无法解析上下文，规则部分跳过: %v", err)
			}
		}
	}

	// 1) 孤儿 rule：系统现存 - （本次 state + 暂存 orphaned）。
	//    与 rescue 的 CleanResidual 共用 deleteProjectOrphanRules，确保两处清理行为一致
	//    （上一轮只在自检里扫描孤儿 rule，rescue 只按快照删，导致 rule 100 漏删）。
	if !ok {
		logger.WithStage(logger.StageTUN).Debugf("注入的 policyOps 不支持只读 RuleList，跳过孤儿规则自检")
	} else if ctx.PhysIP != nil || ctx.TunIP != nil {
		known := make(map[string]bool)
		for _, st := range append([]*routeExecutionState{state}, p.orphaned...) {
			if st == nil {
				continue
			}
			for _, r := range st.rules {
				known[ruleIdentity(r)] = true
			}
		}
		for _, w := range deleteProjectOrphanRules(pol, ctx, known) {
			logger.WithStage(logger.StageTUN).Warnf("孤儿规则自检: %s", w)
		}
	}

	// 2) 孤儿 table 路由：只扫专用表 100/101，主表一律不读删。
	routes, err := ops.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		logger.WithStage(logger.StageTUN).Warnf("孤儿路由自检读取系统路由失败: %v", err)
		return
	}
	knownRoutes := make(map[string]bool)
	for _, st := range append([]*routeExecutionState{state}, p.orphaned...) {
		if st == nil {
			continue
		}
		for _, r := range st.routes {
			knownRoutes[routeIdentity(r)] = true
		}
	}
	for i := range routes {
		r := &routes[i]
		if !isProjectTableRoute(r) || knownRoutes[routeIdentity(r)] {
			continue
		}
		if err := ops.RouteDel(r); err != nil && !errors.Is(err, syscall.ENOENT) {
			logger.WithStage(logger.StageTUN).Warnf(
				"自检清理孤儿路由失败: %s(table=%d): %v", routeDst(r), r.Table, err)
			continue
		}
		logger.WithStage(logger.StageTUN).Warnf(
			"自检发现并清理本项目孤儿路由: %s(table=%d)", routeDst(r), r.Table)
	}

	// 3) 主表残留的 TUN 默认路由：只认 isProjectTunnelDefault 四重硬闸
	//    （main 表 + 0.0.0.0/0 + 无网关 + LinkIndex==当前 TUN）。
	//    用户原有物理默认路由带网关且出口不同，绝不会被误删。
	//
	// 【真机 5e13826 断网根因修复】旧代码在此用 knownRoutes[routeIdentity(r)] 判已认领，
	// 但 state 里刚登记的路由 Table=0（buildMainTableOps 未设表号），而 RouteList 读回的
	// 主表路由 Table=254（RT_TABLE_MAIN），routeIdentity 的 table 段不一致，导致本次刚加的
	// 正确默认路由被误判为孤儿并当场删除——服务端 /32、LAN 例外、隧道网段都不在主表自检
	// 范围内（第 2 步只扫 table 100/101），所以唯独默认路由消失，完美吻合用户现场。
	// 改为语义判据 isKnownTunnelDefault：同为当前 TUN 的 on-link /0 即视为已认领，
	// 彻底消除 Table 0/254 归一化差异造成的误删。
	if link, linkErr := ops.LinkByName(p.devName); linkErr == nil {
		tunIndex := link.Attrs().Index
		knownDefaults := collectKnownTunnelDefaults(
			append([]*routeExecutionState{state}, p.orphaned...), tunIndex)
		for i := range routes {
			r := &routes[i]
			if !isProjectTunnelDefault(r, tunIndex) || isKnownTunnelDefault(knownDefaults, r, tunIndex) {
				continue
			}
			if err := ops.RouteDel(r); err != nil && !errors.Is(err, syscall.ENOENT) {
				logger.WithStage(logger.StageTUN).Warnf("自检清理残留 TUN 默认路由失败: %v", err)
				continue
			}
			logger.WithStage(logger.StageTUN).Warnf("自检发现并清理本项目残留的 TUN 默认路由（metric=%d）", r.Priority)
		}
	}
}

// collectKnownTunnelDefaults 从本次 state 与暂存的 orphaned 中收集所有已被认领的
// TUN 默认路由（语义为当前 TUN 的 on-link /0，Table 0/254 均可），供 auditResidual
// 第 3 步用 isKnownTunnelDefault 做语义匹配，避免 Table 归一化差异导致误删。
func collectKnownTunnelDefaults(states []*routeExecutionState, tunIndex int) []*netlink.Route {
	var known []*netlink.Route
	for _, st := range states {
		if st == nil {
			continue
		}
		for _, r := range st.routes {
			if isProjectTunnelDefault(r, tunIndex) {
				cp := *r
				known = append(known, &cp)
			}
		}
	}
	return known
}

// ApplyPlan 原子应用路由计划：先加新资源，成功后删除旧计划；失败逆序回滚新资源。
// 旧计划清理失败时保留新旧并存并告警（不强行回滚已生效的新路径，避免断网）。
func (p *linuxPlatform) ApplyPlan(plan *RoutePlan) error {
	if plan == nil {
		return fmt.Errorf("策略路由: 计划为空")
	}
	if plan.UsePolicyRouting && plan.RequestedMode != ModeGlobal && !isExcludeGlobalMode(plan.RequestedMode) {
		return fmt.Errorf("策略路由: 非 global 策略 %q 不得启用策略路由（SSH 红线）", plan.RequestedMode)
	}

	p.routeMu.Lock()
	defer p.routeMu.Unlock()

	// 【顺序铁律 ①】rp_filter 必须在任何路由写入之前切到 loose。
	// 主表 TUN 默认路由与非对称的旧 PBR 一样会因 strict(1) 丢弃回包导致真机断网。
	// best-effort：读/写 sysctl 失败只告警，不阻断连接；非 global 计划恢复原值。
	loose := planNeedsLooseRpFilter(plan)
	if loose {
		ctx, _ := p.resolveRouteContext(p.policyOpsOrDefault())
		p.ensureRpFilterLoose(ctx, plan.RequestedMode)
	} else {
		p.restoreRpFilter()
	}

	state, undo, err := p.buildPlanResources(plan)
	if err != nil {
		p.rollback(undo)
		// 没有旧计划依赖 loose 时回滚 rp_filter，避免失败路径留下无主改动。
		if loose && p.routeState == nil {
			p.restoreRpFilter()
		}
		return err
	}
	old := p.routeState
	p.routeState = state
	if old != nil {
		// 先加后删的差集保护（与 Windows route_windows.go 同语义）：
		// 未变化的 LAN 例外/服务端 /32/隧道网段若因 EEXIST 从上份 state 精确认领，
		// 必须跳过删除；否则重复 apply 或只增删一条例外会误删其余仍在使用的路由。
		// 建连期保底路由保护：差集中若含 AddRoutes 成功登记、且当前计划仍需的
		// 隧道网段，必须豁免删除（用户红线：保底路由切到任何策略都不能删）。
		// 判据是完整身份 + 当前仍需，用户自建同 CIDR / 已删网段均不豁免。
		stale := &routeExecutionState{
			routes: filterProtectedNetlinkRoutes(
				stateRouteDifference(old.routes, state.routes), p.addedRoute, planNeededCIDRs(plan)),
			rules: stateRuleDifference(old.rules, state.rules),
			ctx:   old.ctx,
		}
		if len(stale.routes) > 0 || len(stale.rules) > 0 {
			if err := p.clearState(stale); err != nil {
				// 只把差集中删除失败的项暂存；仍在使用的路由不进 orphaned，
				// 否则后续 ClearPlan 会连带删除新计划仍在用的路由。
				p.orphaned = append(p.orphaned, stale)
				logger.WithStage(logger.StageTUN).Warnf("旧策略路由清理失败，保留并存待下次清理: %v", err)
			}
		}
	}
	logger.WithStage(logger.StageTUN).Infof(
		"策略路由已应用 mode=%q sourceBased=%t rules=%d routes=%d defaultRouteLanded=%t",
		plan.RequestedMode, plan.UsePolicyRouting, len(state.rules), len(state.routes), state.defaultRouteLanded)

	// rp_filter 已在路由写入前处理完毕，此处不重复调用（避免顺序颠倒）。
	// 切换完成自检：只读列举并精确清理可能从上次崩溃/EEXIST 漏登记遗留的孤儿资源。
	p.auditResidual(state)
	return nil
}

// ClearPlan 幂等清理由 ApplyPlan 落地的全部资源（含清理失败暂存的旧计划）。
// 与 Restore 的解耦：Restore 只管 v1.7 AddRoutes 登记项，本方法只管策略路由资源。
func (p *linuxPlatform) ClearPlan() error {
	p.routeMu.Lock()
	defer p.routeMu.Unlock()

	var firstErr error
	keep := func(err error) {
		// ENOENT 表示资源已被他人/自检/内核清理，幂等语义下不算失败。
		if err != nil && !errors.Is(err, syscall.ENOENT) && firstErr == nil {
			firstErr = err
		}
	}
	keep(p.clearState(p.routeState))
	p.routeState = nil
	for _, st := range p.orphaned {
		keep(p.clearState(st))
	}
	p.orphaned = nil
	// 断开/切换清理策略路由后恢复 rp_filter 原值（幂等，失败不影响清理结果）。
	p.restoreRpFilter()
	if firstErr == nil {
		logger.WithStage(logger.StageTUN).Debugf("策略路由已清理（幂等）")
	}
	return firstErr
}

// Capability 上报 Linux 能力：global 类走主表默认路由方案（完全替换 PBR），可热切换。
// SourceBasedRouting 保留 true 仅供历史判断/兼容测试；真正的选择位是 PreferMainTableDefault。
func (p *linuxPlatform) Capability() PlatformCapability {
	return PlatformCapability{
		SourceBasedRouting:     true,
		CanHotSwitchGlobal:     true,
		PreferMainTableDefault: true,
		Note: "Linux global：主表 TUN 默认路由 metric=50 + 服务端/LAN 钉物理网关；" +
			"rp_filter loose 自动调整并在断开时恢复",
	}
}

// 编译期断言：linuxPlatform 额外满足可选 PlatformExecutor 接口。
var _ PlatformExecutor = (*linuxPlatform)(nil)
