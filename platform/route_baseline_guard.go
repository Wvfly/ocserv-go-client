// Package platform —— 建连期保底路由的纯判据（无 build tag，任意平台可单测）。
//
// 背景：策略切换清理旧 state 时，若旧 state 中登记了「建连期 AddRoutes 成功登记」
// 的隧道网段（Windows addPlanRouteIdempotent 对“对象已存在”无条件认领；Linux 在
// 某些 EEXIST 认领路径下也可能登记），差集删除会把它当成旧策略路由删掉，破坏
// 隧道连通性。用户红线：仅隧道路由策略的那条保底路由，切到任何策略都不能删。
//
// 严格边界（缺一不可，宁可漏保护也绝不放宽）：
//  1. 待保护路由必须与建连期登记项【完整身份】一致：目标 CIDR + 网关 + 出接口
//     三者全同。仅“同 CIDR”绝不保护——用户自建同 CIDR 路由不会被误豁免；
//  2. 该 CIDR 必须仍被当前连接需要（出现在当前 plan 的 TunnelRoutes /
//     PolicyTableRoutes 中）。用户显式 DelRoute 删除的网段不被保护，仍可删除。
//
// 默认路由 0.0.0.0/0 永不进入本判据：它由 isProjectTunnelDefault 四重硬闸与
// H1 红线单独管理，本文件绝不触碰。
package platform

import (
	"fmt"
	"net"

	"github.com/vishvananda/netlink"

	"github.com/govpn/ocserv-go-client/model"
)

// baselineRouteID 是建连期路由的严格身份：目标 CIDR + 网关 + 出接口标识。
// Iface 在 Linux 用 TUN ifindex 文本，在 Windows 用接口名；两者都只比较
// “建连期登记的那个出口”，因此用户手工添加的路由不会偶然匹配。
type baselineRouteID struct {
	CIDR  string
	GW    string
	Iface string
	Table string // Linux 主表统一为 "t0"（254 归一化）；Windows 无表概念恒为 "t0"
}

// canonicalRouteTable 归一化主表表示：RouteAdd 构造用 0(unspecified)，
// 内核 RouteList 读回为 254(RT_TABLE_MAIN)，两者等价，不能因此误判身份不同。
func canonicalRouteTable(table int) int {
	if table == 254 {
		return 0
	}
	return table
}

// valid 判断身份是否可用于精确比对（目标 CIDR 必须存在）。
func (id baselineRouteID) valid() bool {
	return id.CIDR != "" && id.CIDR != "<nil>"
}

// canonicalGW 把网关统一成可比较文本：nil 用哨兵，IPv4 统一为 4 字节文本，
// 避免 4/16 字节表示差异（net.IP.Equal 语义）造成同一网关被判成不同身份。
func canonicalGW(gw net.IP) string {
	if gw == nil {
		return "<nil>"
	}
	if v4 := gw.To4(); v4 != nil {
		return net.IP(v4).String()
	}
	return gw.String()
}

// netlinkRouteBaselineID 从 netlink.Route 提取严格身份。
// 出接口用 ifindex 文本；Dst 为空返回零值（调用方据 valid 过滤）。
func netlinkRouteBaselineID(route *netlink.Route) baselineRouteID {
	if route == nil || route.Dst == nil || route.Dst.IP == nil || route.Dst.Mask == nil {
		return baselineRouteID{}
	}
	return baselineRouteID{
		CIDR:  route.Dst.String(),
		GW:    canonicalGW(route.Gw),
		Iface: fmt.Sprintf("if%d", route.LinkIndex),
		Table: fmt.Sprintf("t%d", canonicalRouteTable(route.Table)),
	}
}

// isDefaultBaselineID 判断身份是否为 IPv4 默认路由；默认路由不走本判据。
func isDefaultBaselineID(id baselineRouteID) bool {
	return id.CIDR == "0.0.0.0/0"
}

// isProtectedBaseline 判断一条路由是否同时满足“建连期登记 + 当前仍需”两条保护条件。
// 身份三元组任一不同（包括用户自建同 CIDR 但不同出接口/网关），返回 false。
func isProtectedBaseline(id baselineRouteID, baseline []baselineRouteID, needed map[string]bool) bool {
	if !id.valid() || isDefaultBaselineID(id) {
		return false
	}
	if !needed[id.CIDR] {
		return false
	}
	for _, owned := range baseline {
		if owned == id {
			return true
		}
	}
	return false
}

// filterProtectedNetlinkRoutes 从差集删除列表中剔除受保护的建连期保底路由。
// baseline 来自建连期 AddRoutes 成功登记项；needed 为当前计划仍需的 CIDR 集合。
func filterProtectedNetlinkRoutes(stale []*netlink.Route, baseline []*netlink.Route,
	needed map[string]bool) []*netlink.Route {
	owned := make([]baselineRouteID, 0, len(baseline))
	for _, r := range baseline {
		if id := netlinkRouteBaselineID(r); id.valid() {
			owned = append(owned, id)
		}
	}
	out := make([]*netlink.Route, 0, len(stale))
	for _, r := range stale {
		if isProtectedBaseline(netlinkRouteBaselineID(r), owned, needed) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// planNeededCIDRs 收集当前计划仍需走隧道的具体网段 CIDR（不含默认路由）。
// 同时覆盖 Linux 主表/隧道表与 Windows 降级计划，是“仍为当前连接所需”的唯一判据。
func planNeededCIDRs(plan *RoutePlan) map[string]bool {
	needed := make(map[string]bool)
	if plan == nil {
		return needed
	}
	add := func(routes []model.Route) {
		for _, r := range routes {
			if r.Dest.IP == nil || r.Dest.Mask == nil {
				continue
			}
			if IsDefaultRouteV4(&r) {
				continue
			}
			needed[r.Dest.String()] = true
		}
	}
	add(plan.TunnelRoutes)
	add(plan.PolicyTableRoutes)
	return needed
}
