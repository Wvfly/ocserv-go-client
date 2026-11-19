// Package platform —— 主表默认路由方案的「纯决策」层（无 build tag，任意 GOOS 可编译、可单测）。
//
// 为什么单独抽出：下发顺序（rp_filter → 服务端/32 + LAN 例外 → 隧道网段 → 最后默认路由）
// 与默认路由的 LinkIndex / metric 是本方案最容易出错、且出错即断网的关键点。
// 把这些决策放进纯函数后，本机（无 Linux 运行时）也能用 go test 真实执行验证，
// Linux 执行层只负责把 op 原样翻译成 netlink 系统调用。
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

// mainTableRouteOp 描述主表方案的一步路由操作。
// Kind 只用于测试与日志断言；Route 已是执行层可直接 RouteAdd 的完整对象。
type mainTableRouteOp struct {
	Kind  string // "exclude"（服务端/32 或 LAN 例外）| "tunnel"（隧道具体网段）| "default"（TUN 默认路由）
	Route netlink.Route
}

// buildMainTableOps 由计划与执行层解析出的上下文生成严格有序的路由操作列表：
//
//	① ExcludeRoutes：服务端 /32 + LAN 例外，走物理网关 + 物理出接口 LinkIndex；
//	② TunnelRoutes ：服务端下发的具体网段，走 TUN（H1 二次过滤默认路由）；
//	③ DefaultRoute ：最后才加 0.0.0.0/0 dev TUN，显式 metric（默认 MainTableDefaultMetric）。
//
// 参数：
//   - plan      ：BuildPlan 产出的主表默认路由计划（无 DefaultRoute 时返回 nil）；
//   - physGW    ：执行层 DiscoverContext 发现的真实物理网关（计划里的 Via 只是快照，可能为空）；
//   - physIndex ：物理出接口 ifindex，由 discoverPhysicalLinkIndex 解析；
//   - tunIndex  ：TUN ifindex，默认路由必须显式带它，否则多网卡报 no such device。
//
// 安全约束：任何 0.0.0.0/0 都不会进入 ①/②；用户原有物理默认路由（带网关）不在本列表内，
// 执行层只按这里生成的精确对象做 RouteAdd/RouteDel，绝不会误删用户路由。
func buildMainTableOps(plan *RoutePlan, physGW net.IP, physIndex, tunIndex int) []mainTableRouteOp {
	if plan == nil || plan.DefaultRoute == nil || !IsDefaultRouteV4(plan.DefaultRoute) {
		return nil
	}
	ops := make([]mainTableRouteOp, 0, len(plan.ExcludeRoutes)+len(plan.TunnelRoutes)+1)

	// ① 服务端 /32 + LAN 例外：钉物理网关 + 显式物理出接口。
	for _, r := range plan.ExcludeRoutes {
		dst := r.Dest
		rt := netlink.Route{LinkIndex: physIndex, Dst: &dst}
		via := r.Via
		if via == nil || via.To4() == nil {
			via = physGW
		}
		if via != nil && via.To4() != nil {
			rt.Gw = via
		}
		ops = append(ops, mainTableRouteOp{Kind: "exclude", Route: rt})
	}

	// ② 隧道具体网段：默认路由绝不混入（H1 执行层二次防线）。
	for _, r := range plan.TunnelRoutes {
		dst := r.Dest
		if IsDefaultRouteV4(&model.Route{Dest: dst}) {
			continue
		}
		rt := netlink.Route{LinkIndex: tunIndex, Dst: &dst}
		if r.Via != nil && r.Via.To4() != nil {
			rt.Gw = r.Via
		}
		ops = append(ops, mainTableRouteOp{Kind: "tunnel", Route: rt})
	}

	// ③ 最后才加默认路由：必须显式带 tunIndex 与 metric（netlink 字段名为 Priority/RTA_PRIORITY）。
	defaultDst := plan.DefaultRoute.Dest
	metric := plan.DefaultRouteMetric
	if metric <= 0 {
		metric = MainTableDefaultMetric
	}
	rt := netlink.Route{LinkIndex: tunIndex, Dst: &defaultDst, Priority: metric}
	ops = append(ops, mainTableRouteOp{Kind: "default", Route: rt})
	return ops
}

// routeDst 返回路由目标的规范 CIDR 文本；nil 目标返回 "<nil>"（与既有 Linux 执行层共用）。
func routeDst(route *netlink.Route) string {
	if route == nil || route.Dst == nil {
		return "<nil>"
	}
	return route.Dst.String()
}

// isProjectTunnelDefault 精确判定一条主表路由是否为本项目新建的 TUN 默认路由。
//
// 硬闸（缺一不可）：表为 main（0/254）、目标 0.0.0.0/0、无网关（on-link dev TUN）、
// LinkIndex 等于当前 TUN 的 ifindex。用户原有物理默认路由带网关且出接口不同，
// 因此绝不会被误判、误删——这是「绝不碰用户默认路由」铁律在执行/自检/救援三侧的判据。
func isProjectTunnelDefault(route *netlink.Route, tunIndex int) bool {
	if route == nil || route.Dst == nil || route.Dst.IP == nil || route.Dst.Mask == nil {
		return false
	}
	if route.Table != 0 && route.Table != 254 {
		return false
	}
	if routeDst(route) != "0.0.0.0/0" || route.Gw != nil {
		return false
	}
	return tunIndex > 0 && route.LinkIndex == tunIndex
}

// findCorrectTunnelDefault 在一组系统路由中查找「完全正确」的本项目 TUN 默认路由：
// on-link（无网关）+ dev 当前 TUN + 目标 0.0.0.0/0 + metric 精确等于期望值。
// 返回副本，避免调用方修改切片元素造成状态污染；找不到返回 nil。
//
// 该函数是「确保默认路由落地」语义的最终判据：调用方仅在拿到非 nil 结果时才可宣称成功。
func findCorrectTunnelDefault(routes []netlink.Route, tunIndex, metric int) *netlink.Route {
	for i := range routes {
		r := &routes[i]
		if isProjectTunnelDefault(r, tunIndex) && r.Priority == metric {
			cp := *r
			return &cp
		}
	}
	return nil
}

// isKnownTunnelDefault 判断一条系统读回的 TUN 默认路由是否已被本次 state（含暂存的
// orphaned）认领，用于 auditResidual 自检时避免误删刚添加的路由。
//
// 关键背景（真机 5e13826 断网根因）：RouteAdd 时构造的路由 Table=0（unspecified），
// 而 netlink.RouteList 读回的主表路由 Table=254（RT_TABLE_MAIN），routeIdentity 的
// table 段因此不同（"0|0.0.0.0/0|<nil>" vs "254|0.0.0.0/0|<nil>"）。仅靠身份键比对会把
// 本次刚加的默认路由误判成孤儿删除——用户 route -n 唯独缺默认路由即由此而来。
//
// 因此这里改用语义判据：两边均为「当前 TUN 的 on-link /0」即视为已认领。
// 刻意**不比 metric**：宁可放过一条 metric 异常的重复项（仍走 TUN，不破坏连通性），
// 也绝不误删一条正在工作的默认路由。带网关的物理默认路由会被 isProjectTunnelDefault
// 直接判 false，永远不会被认领或删除。
func isKnownTunnelDefault(known []*netlink.Route, sysRoute *netlink.Route, tunIndex int) bool {
	if !isProjectTunnelDefault(sysRoute, tunIndex) {
		return false
	}
	for _, k := range known {
		if k != nil && isProjectTunnelDefault(k, tunIndex) {
			return true
		}
	}
	return false
}

// defaultRouteOps 是「确保默认路由落地」所需的最小 netlink 写入/列举面。
// Linux 的 linkOperator 原生满足；测试可用纯 fake 实现，因此整条 EEXIST 对账逻辑
// 可以在任意 GOOS 上真实执行（而非只靠交叉编译 + 源码审查）。
type defaultRouteOps interface {
	RouteAdd(route *netlink.Route) error
	RouteDel(route *netlink.Route) error
	RouteList(link netlink.Link, family int) ([]netlink.Route, error)
}

// ensureTunnelDefaultRoute 确保系统主表存在 0.0.0.0/0 dev <tunIndex> metric <metric> 的
// on-link 默认路由。**返回 nil 必须意味着正确的默认路由确实存在于系统中**；任何无法
// 确认落地的情况都返回显式错误，由上层 ApplyPlan 回滚并把策略标记 failed + 告警。
//
// 处理链：
//   - RouteAdd 成功 → 回调认领（登记 state/undo），返回 nil；
//   - RouteAdd 非 EEXIST 失败 → 返回错误；
//   - RouteAdd EEXIST → 只读列举系统路由对账：
//     · 已有完全正确项 → 认领它（登记系统实际对象），并清理同 TUN 的 metric 错误重复项；
//     · 仅有指向当前 TUN 但 metric 错误的项 → 先删后加修正为正确形态，最终读回核验；
//     · 只有带网关的用户物理默认路由 → 复核后仍无法确保则显式失败，绝不静默跳过。
//
// 全程只碰「无网关 + LinkIndex==当前 TUN」的路由，用户物理默认路由永不修改/删除。
//
// 参数：tunIndex 为当前 TUN ifindex；metric 为期望 metric（RTA_PRIORITY）；
// family 为 RouteList 使用的地址族（Linux 调用方传 netlink.FAMILY_V4，纯函数层以参数注入
// 以保持无 build tag）；onClaimed 在确认某条路由正确且需纳入生命周期管理时回调，不得为 nil。
func ensureTunnelDefaultRoute(ops defaultRouteOps, route *netlink.Route,
	tunIndex, metric, family int, onClaimed func(*netlink.Route)) error {
	addErr := ops.RouteAdd(route)
	if addErr == nil {
		onClaimed(route)
		return nil
	}
	if !errors.Is(addErr, syscall.EEXIST) {
		return fmt.Errorf("添加主表默认路由 %s dev tun(index=%d) metric=%d 失败: %w",
			routeDst(route), tunIndex, metric, addErr)
	}

	// EEXIST：只读列举系统路由，区分「本项目残留」与「用户物理默认路由」后精确处理。
	routes, listErr := ops.RouteList(nil, family)
	if listErr != nil {
		return fmt.Errorf("主表默认路由 EEXIST 后无法列举系统路由核验: %w", listErr)
	}

	var correct *netlink.Route
	var wrongMetric []*netlink.Route
	for i := range routes {
		r := &routes[i]
		// isProjectTunnelDefault 已排除带 gw 的物理默认路由与其它出口。
		if !isProjectTunnelDefault(r, tunIndex) {
			continue
		}
		cp := *r
		if r.Priority == metric {
			correct = &cp
		} else {
			wrongMetric = append(wrongMetric, &cp)
		}
	}

	if correct != nil {
		// 已存在完全正确的默认路由（上次崩溃残留 / 并发已加）：认领系统实际对象，
		// 生命周期结束时才能精确删除；同时剔除指向当前 TUN 但 metric 错误的重复项。
		onClaimed(correct)
		for _, wrong := range wrongMetric {
			if err := ops.RouteDel(wrong); err != nil && !errors.Is(err, syscall.ENOENT) {
				logger.WithStage(logger.StageTUN).Warnf(
					"清理 metric 错误的 TUN 默认路由(metric=%d)失败（不影响已认领的正确路由）: %v",
					wrong.Priority, err)
			}
		}
		logger.WithStage(logger.StageTUN).Warnf(
			"默认路由 %s dev tun(index=%d) metric=%d 已存在且正确，纳入本次状态管理",
			routeDst(route), tunIndex, metric)
		return nil
	}

	// 没有正确项：先删掉所有指向当前 TUN 但 metric 错误的残留，再按正确形态补加。
	for _, wrong := range wrongMetric {
		if err := ops.RouteDel(wrong); err != nil && !errors.Is(err, syscall.ENOENT) {
			return fmt.Errorf("删除 metric 错误的 TUN 默认路由(metric=%d)失败: %w", wrong.Priority, err)
		}
	}
	if err := ops.RouteAdd(route); err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("按正确形态补加 TUN 默认路由 %s 失败: %w", routeDst(route), err)
	}

	// 最终核验：必须从系统读回完全正确的默认路由才算成功。
	verify, listErr := ops.RouteList(nil, family)
	if listErr != nil {
		return fmt.Errorf("补加后无法列举系统路由核验默认路由: %w", listErr)
	}
	final := findCorrectTunnelDefault(verify, tunIndex, metric)
	if final == nil {
		warn := fmt.Sprintf("关键告警：无法确保主表存在 %s dev tun(index=%d) metric=%d；"+
			"系统仅有物理默认路由或其它冲突路由，外网将不通（不再静默跳过）",
			routeDst(route), tunIndex, metric)
		logger.WithStage(logger.StageTUN).Warnf("%s", warn)
		return fmt.Errorf("%s", warn)
	}
	onClaimed(final)
	logger.WithStage(logger.StageTUN).Warnf(
		"默认路由 EEXIST 已自动修正为正确形态: %s dev tun(index=%d) metric=%d",
		routeDst(route), tunIndex, metric)
	return nil
}
