// Package platform —— 路由生命周期的纯判据（无 build tag，任意平台可单测）。
//
// 背景：Linux 主表路由（服务端 /32、LAN 例外、隧道网段）RouteAdd 命中 EEXIST 时
// 保持"跳过不认领"，以免误删用户自建同 CIDR 路由；但 ApplyPlan 结尾若把旧 state
// 无差别清空，重复应用同一计划或只增删一条 LAN 例外时，未变化的例外会从新 state
// 中缺席却被旧 state 清理掉，导致内网不通。
//
// 这里提供两个纯判据，把 Windows 已有的"先加后删差集"方案平移到 Linux：
//   - canClaimFromPrevious：EEXIST 路由只有与上一次本项目 state 中的登记项
//     三元组（table + CIDR + 网关）完全一致才认领，绝不认领陌生路由；
//   - stateRouteDifference / stateRuleDifference：只返回新 state 不再使用的差集。
//
// 本文件不触碰 isProjectTunnelDefault 的四重硬闸、用户物理默认路由保护与 rp_filter。
package platform

import (
	"fmt"

	"github.com/vishvananda/netlink"
)

// routeLifecycleKey 生成路由身份键（table + CIDR + 网关）；不比较 LinkIndex，
// 避免重启后 ifindex 变化导致同一条路由被误判为新资源。
func routeLifecycleKey(route *netlink.Route) string {
	if route == nil {
		return ""
	}
	dst := "<nil>"
	if route.Dst != nil {
		dst = route.Dst.String()
	}
	gw := "<nil>"
	if route.Gw != nil {
		gw = route.Gw.String()
	}
	table := route.Table
	// 主表两种表示等价：buildMainTableOps 登记 Table=0，内核 RouteList 读回
	// Table=254(RT_TABLE_MAIN)。不归一化会让重复 apply 时默认路由/例外被误判为差集。
	if table == 254 {
		table = 0
	}
	return fmt.Sprintf("%d|%s|%s", table, dst, gw)
}

// ruleLifecycleKey 生成规则身份键（源 / 表 / 优先级），与 netlink.Rule 的
// IPv4 4/16 字节表示无关。
func ruleLifecycleKey(rule *netlink.Rule) string {
	if rule == nil {
		return ""
	}
	src := "<nil>"
	if rule.Src != nil && rule.Src.IP != nil {
		if v4 := rule.Src.IP.To4(); v4 != nil {
			ones, _ := rule.Src.Mask.Size()
			src = fmt.Sprintf("%s/%d", v4.String(), ones)
		} else {
			src = rule.Src.String()
		}
	}
	return fmt.Sprintf("%s|%d|%d", src, rule.Table, rule.Priority)
}

// canClaimFromPrevious 判断一条 EEXIST 的主表路由能否从上一份本项目 state 认领。
// 只有身份键与之前已登记项完全一致才返回 true；陌生同 CIDR 路由一律不认领，
// 沿用"跳过 + 由 rescue 按快照处理"的保守策略。
func canClaimFromPrevious(route *netlink.Route, previous []*netlink.Route) bool {
	key := routeLifecycleKey(route)
	if key == "" || route.Dst == nil || route.Dst.IP == nil || route.Dst.Mask == nil {
		return false
	}
	for _, owned := range previous {
		if routeLifecycleKey(owned) == key {
			return true
		}
	}
	return false
}

// stateRouteDifference 返回 old 中不再被 next 使用的路由差集（差集保护）。
// 重复应用同一计划时未变化的 LAN 例外已被认领进 next，差集为空 → 一条都不删。
func stateRouteDifference(oldRoutes, nextRoutes []*netlink.Route) []*netlink.Route {
	kept := make(map[string]bool, len(nextRoutes))
	for _, r := range nextRoutes {
		if key := routeLifecycleKey(r); key != "" {
			kept[key] = true
		}
	}
	var diff []*netlink.Route
	for _, r := range oldRoutes {
		if kept[routeLifecycleKey(r)] {
			continue
		}
		diff = append(diff, r)
	}
	return diff
}

// stateRuleDifference 返回 old 中不再被 next 使用的规则差集。
// 历史 PBR 分支的 EEXIST rule 由 isProjectRule 精确认领，切换时同样只删差集。
func stateRuleDifference(oldRules, nextRules []*netlink.Rule) []*netlink.Rule {
	kept := make(map[string]bool, len(nextRules))
	for _, r := range nextRules {
		if key := ruleLifecycleKey(r); key != "" {
			kept[key] = true
		}
	}
	var diff []*netlink.Rule
	for _, r := range oldRules {
		if kept[ruleLifecycleKey(r)] {
			continue
		}
		diff = append(diff, r)
	}
	return diff
}
