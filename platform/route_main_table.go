// Package platform —— 主表默认路由方案的「纯决策」层（无 build tag，任意 GOOS 可编译、可单测）。
//
// 为什么单独抽出：下发顺序（rp_filter → 服务端/32 + LAN 例外 → 隧道网段 → 最后默认路由）
// 与默认路由的 LinkIndex / metric 是本方案最容易出错、且出错即断网的关键点。
// 把这些决策放进纯函数后，本机（无 Linux 运行时）也能用 go test 真实执行验证，
// Linux 执行层只负责把 op 原样翻译成 netlink 系统调用。
package platform

import (
	"net"

	"github.com/vishvananda/netlink"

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
