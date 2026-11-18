//go:build linux
// +build linux

// Package platform —— Linux 只读路由反查实现：netlink 路由表 dump。
package platform

import "github.com/vishvananda/netlink"

// ActiveRouteCIDRs 通过 netlink dump 全部 IPv4 路由并提取目标 CIDR 集合。
//
// 为什么选 netlink 而不是 /proc/net/route：后者只反映 main 表（254），
// 而本项目的 Linux global 策略把 0.0.0.0/0 放在独立 table 101（ip rule 按源选路），
// 只读 /proc/net/route 会把真实生效的默认路由误判成「未生效」——正是本轮要修的
// 同类误报。netlink.RouteList(nil, FAMILY_V4) 可一次拿到所有表的路由，
// 且复用 linuxPlatform 已有的可注入 linkOps，无需新增注入点或解析本地化文本。
// 与 /proc/net/route 的十六进制小端地址换算相比，netlink 直接给出 *net.IPNet，
// 也不易在字节序上出错。
//
// 只读红线：RouteList 是 dump 查询，绝不调用 RouteAdd/RouteDel/RuleAdd/RuleDel。
// 查询失败返回 nil，供上层降级为乐观展示。
func (p *linuxPlatform) ActiveRouteCIDRs() map[string]bool {
	routes, err := p.linkOps().RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return nil
	}
	out := make(map[string]bool, len(routes))
	for _, r := range routes {
		if r.Dst == nil {
			continue
		}
		if cidr, ok := canonicalCIDR(r.Dst.String()); ok {
			out[cidr] = true
		}
	}
	return out
}

// 编译期断言：Linux 平台实现只读反查可选接口。
var _ RouteInspector = (*linuxPlatform)(nil)
