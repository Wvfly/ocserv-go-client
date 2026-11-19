//go:build linux
// +build linux

// Package platform —— Linux 残留清理真实实现（精确匹配、幂等、绝不误删）。
//
// 清理对象严格限定为本项目资源：
//  1. ip rule：仅快照记录的三元组（src/32 + table 100/101 + priority 100/101）；
//  2. table 100/101：按专用 table 号先 RouteList 再逐条 RouteDel（等价 flush）；
//  3. 主表例外：仅快照记录且 CIDR+网关精确匹配的条目；默认路由硬过滤。
//
// 无快照时 rule 部分只告警不猜测，主表部分也不盲删——宁可漏删，不可误断网。
package platform

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"

	"github.com/vishvananda/netlink"

	"github.com/govpn/ocserv-go-client/diagnostics"
)

// CleanResidual 精确清理上次异常退出残留的本项目的网络资源。
// 全程只读优先（先 RouteList/show，再按精确特征 RouteDel/RuleDel），重复执行安全。
func (p *linuxPlatform) CleanResidual(snap *diagnostics.PlanSnapshot) diagnostics.CleanReport {
	report := diagnostics.CleanReport{}
	pol := p.policyOpsOrDefault()
	ops := p.linkOps()

	// 1) 精确删除 ip rule：只认快照三元组，绝不按 table/priority 模糊删。
	if snap == nil || len(snap.Rules) == 0 {
		report.Warnings = append(report.Warnings,
			"无 ip rule 快照记录：无法精确识别源 IP，已跳过 rule 删除（避免误删他人规则）")
	} else {
		for _, spec := range snap.Rules {
			rule, ok := ruleFromSpec(spec)
			if !ok {
				report.Warnings = append(report.Warnings,
					fmt.Sprintf("跳过非法 rule 记录: from %s lookup %d priority %d",
						spec.SrcCIDR, spec.Table, spec.Priority))
				continue
			}
			if err := pol.RuleDel(rule); err != nil {
				if !errors.Is(err, syscall.ENOENT) {
					report.Warnings = append(report.Warnings,
						fmt.Sprintf("删除 ip rule 失败: from %s lookup %d priority %d: %v",
							spec.SrcCIDR, spec.Table, spec.Priority, err))
				}
				continue
			}
			report.Removed = append(report.Removed,
				fmt.Sprintf("已删除 ip rule: from %s lookup %d priority %d",
					spec.SrcCIDR, spec.Table, spec.Priority))
		}
	}

	// 2) 一次性 dump 所有表路由，供 table flush 与主表精确匹配复用（只读）。
	routes, listErr := ops.RouteList(nil, netlink.FAMILY_V4)
	if listErr != nil {
		report.Warnings = append(report.Warnings, fmt.Sprintf("读取系统路由表失败，table/主表清理已跳过: %v", listErr))
		return report
	}

	// 3) 清理本项目专用 table 100/101（先 show 再删，绝不触碰 main 254）。
	for i := range routes {
		r := &routes[i]
		if r.Table != PhysicalRouteTableID && r.Table != TunnelRouteTableID {
			continue
		}
		desc := fmt.Sprintf("table %d %s", r.Table, routeDst(r))
		if r.Gw != nil {
			desc += " via " + r.Gw.String()
		}
		if err := ops.RouteDel(r); err != nil && !errors.Is(err, syscall.ENOENT) {
			report.Warnings = append(report.Warnings, fmt.Sprintf("删除 %s 失败: %v", desc, err))
			continue
		}
		report.Removed = append(report.Removed, "已删除 "+desc)
	}

	// 4) 主表残留例外：只删快照里有记录、且 CIDR+网关同时匹配的条目。
	if snap != nil {
		for _, spec := range snap.MainRoutes {
			if isDefaultCIDR(spec.DestCIDR) {
				report.Warnings = append(report.Warnings,
					fmt.Sprintf("拒绝删除主表默认路由 %s（网络命脉，永不清理）", spec.DestCIDR))
				continue
			}
			wantCIDR, ok := normalizeCIDR(spec.DestCIDR)
			if !ok {
				report.Warnings = append(report.Warnings, fmt.Sprintf("跳过非法主表记录: %q", spec.DestCIDR))
				continue
			}
			var wantGW net.IP
			if spec.Via != "" {
				wantGW = net.ParseIP(spec.Via)
				if wantGW == nil {
					report.Warnings = append(report.Warnings, fmt.Sprintf("跳过网关非法的主表记录: %s", spec.DestCIDR))
					continue
				}
			}
			deleted := false
			for i := range routes {
				r := &routes[i]
				if r.Table != 0 && r.Table != 254 { // 0=unspecified, 254=main
					continue
				}
				if r.Dst == nil {
					continue
				}
				gotCIDR, ok := normalizeCIDR(r.Dst.String())
				if !ok || gotCIDR != wantCIDR {
					continue
				}
				// 快照未记录网关时只按 CIDR 匹配（如 on-link 残留）；有网关必须一致，
				// 避免误删用户自己配置的同网段不同出口路由。
				if wantGW != nil && (r.Gw == nil || !r.Gw.Equal(wantGW)) {
					continue
				}
				// 不按 LinkIndex 匹配：重启后 ifindex 可能变化，按 index 匹配会删不掉。
				desc := fmt.Sprintf("主表残留路由 %s", wantCIDR)
				if spec.Via != "" {
					desc += " via " + spec.Via
				}
				if err := ops.RouteDel(r); err != nil && !errors.Is(err, syscall.ENOENT) {
					report.Warnings = append(report.Warnings, fmt.Sprintf("删除 %s 失败: %v", desc, err))
					continue
				}
				deleted = true
				report.Removed = append(report.Removed, "已删除 "+desc)
			}
			if !deleted {
				report.Warnings = append(report.Warnings,
					fmt.Sprintf("主表残留路由 %s 未找到或已清理（无需处理）", wantCIDR))
			}
		}
	}
	return report
}

// ruleFromSpec 把快照记录转成精确匹配的 netlink.Rule。
// 只接受本项目约定的 table/priority 与 IPv4 /32 源，任何越界输入都拒绝（返回 false）。
func ruleFromSpec(spec diagnostics.RuleSpec) (*netlink.Rule, bool) {
	if spec.Table != PhysicalRouteTableID && spec.Table != TunnelRouteTableID {
		return nil, false
	}
	if spec.Priority != PhysicalRulePriority && spec.Priority != TunnelRulePriority {
		return nil, false
	}
	var ip net.IP
	if strings.Contains(spec.SrcCIDR, "/") {
		addr, network, err := net.ParseCIDR(spec.SrcCIDR)
		if err != nil || addr == nil || network == nil {
			return nil, false
		}
		ones, bits := network.Mask.Size()
		if bits != 32 || ones != 32 {
			return nil, false
		}
		ip = addr.To4()
	} else {
		ip = net.ParseIP(spec.SrcCIDR).To4()
	}
	if ip == nil {
		return nil, false
	}
	rule := netlink.NewRule()
	rule.Family = netlink.FAMILY_V4
	rule.Src = &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)}
	rule.Table = spec.Table
	rule.Priority = spec.Priority
	return rule, true
}

// normalizeCIDR 把 CIDR 文本规范化为网络地址形式，非法返回 ("", false)。
func normalizeCIDR(s string) (string, bool) {
	_, network, err := net.ParseCIDR(strings.TrimSpace(s))
	if err != nil || network == nil || network.IP.To4() == nil {
		return "", false
	}
	return network.String(), true
}

// isDefaultCIDR 判断 CIDR 文本是否为 IPv4 默认路由 0.0.0.0/0。
// 这是"主表默认路由永不删除"铁律在清理侧的独立硬闸，不依赖快照可信度。
func isDefaultCIDR(s string) bool {
	cidr, ok := normalizeCIDR(s)
	return ok && cidr == "0.0.0.0/0"
}

// 编译期断言：Linux 平台实现残留清理可选接口。
var _ ResidualCleaner = (*linuxPlatform)(nil)
