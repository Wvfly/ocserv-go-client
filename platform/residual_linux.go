//go:build linux
// +build linux

// Package platform —— Linux 残留清理真实实现（精确匹配、幂等、绝不误删）。
//
// 清理对象严格限定为本项目资源：
//  1. ip rule：仅快照记录的三元组（src/32 + table 100/101 + priority 100/101）；
//  2. table 100/101：按专用 table 号先 RouteList 再逐条 RouteDel（等价 flush）；
//  3. 主表例外：仅快照记录且 CIDR+网关精确匹配的条目；默认路由硬过滤，
//     唯一例外是快照明确标记 TunnelDefaultRoute 且 TunName 解析出的出接口精确匹配；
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
	"github.com/govpn/ocserv-go-client/logger"
)

// CleanResidual 精确清理上次异常退出残留的本项目的网络资源。
// 全程只读优先（先 RouteList/show，再按精确特征 RouteDel/RuleDel），重复执行安全。
func (p *linuxPlatform) CleanResidual(snap *diagnostics.PlanSnapshot) diagnostics.CleanReport {
	report := diagnostics.CleanReport{}
	pol := p.policyOpsOrDefault()
	ops := p.linkOps()

	// 1) 精确删除 ip rule：先按快照三元组删（绝不模糊删），再用与 auditResidual
	//    相同的四重硬闸扫描系统现存规则，补删快照漏记的孤儿 rule 100/101。
	//
	// 真机根因（12:48:10 现场）：快照只记了 rule 101（from 172.25.7.186/32），
	// 没有 rule 100（from 192.168.146.129/32）——因为 physIP 当时未注入 ConfigSnapshot，
	// 但 ApplyPlan 运行时 DiscoverContext 发现并真的下发了 rule 100。旧 rescue 只删
	// 快照里的规则，于是 rule 100 永久残留，资源回收后 SSH 又断。
	known := make(map[string]bool)
	if snap == nil || len(snap.Rules) == 0 {
		report.Warnings = append(report.Warnings,
			"无 ip rule 快照记录：将尝试按主表默认路由重新发现物理 IP；无法确定时跳过 rule 删除（避免误删他人规则）")
	} else {
		for _, spec := range snap.Rules {
			rule, ok := ruleFromSpec(spec)
			if !ok {
				report.Warnings = append(report.Warnings,
					fmt.Sprintf("跳过非法 rule 记录: from %s lookup %d priority %d",
						spec.SrcCIDR, spec.Table, spec.Priority))
				continue
			}
			known[ruleIdentity(rule)] = true // 已处理的不再进入扫描路径，避免重复删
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
	// 扫描补删：物理 IP 来源优先级 = 快照 PhysIP > 快照 rule100 src > 主表默认路由重新发现；
	// TUN IP 来源 = 快照 TunIP > 快照 rule101 src。全拿不到时只告警、一条都不猜删。
	ctx := cleanupContextFromSnapshot(pol, snap)
	if ctx.PhysIP == nil && ctx.TunIP == nil {
		report.Warnings = append(report.Warnings,
			"无法确定本项目规则源 IP（快照无记录且主表默认路由不可读），已跳过孤儿 rule 扫描（避免误删）")
	} else {
		for _, w := range deleteProjectOrphanRules(pol, ctx, known) {
			report.Warnings = append(report.Warnings, w)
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

	// 4) 主表残留例外：只删快照里有记录、且 CIDR+网关精确匹配的条目。
	//    TUN 默认路由是唯一放行的 /0：必须快照明确标记 + 能解析出 TUN ifindex +
	//    实际路由无网关且 LinkIndex 精确相等，三重硬闸缺一不可（用户物理默认路由带网关）。
	if snap != nil {
		tunIndex := 0
		if snap.TunnelDefaultRoute && snap.TunName != "" {
			if link, e := ops.LinkByName(snap.TunName); e == nil {
				tunIndex = link.Attrs().Index
			} else {
				report.Warnings = append(report.Warnings,
					fmt.Sprintf("解析 TUN %s 出接口失败，跳过主表默认路由清理: %v", snap.TunName, e))
			}
		}
		for _, spec := range snap.MainRoutes {
			isDefault := isDefaultCIDR(spec.DestCIDR)
			isTunDefault := isDefault && spec.Origin == "tunnel-default" &&
				snap.TunnelDefaultRoute && tunIndex > 0
			if isDefault && !isTunDefault {
				report.Warnings = append(report.Warnings,
					fmt.Sprintf("拒绝删除主表默认路由 %s（非本项目 TUN 默认路由，网络命脉永不清理）", spec.DestCIDR))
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
				if isTunDefault {
					// 硬闸：默认路由必须 on-link（无网关）且精确指向本次 TUN 出接口。
					// 用户物理默认路由有网关、出接口不同，三个条件不可能同时满足。
					if r.Gw != nil || r.LinkIndex != tunIndex {
						continue
					}
				} else if wantGW != nil && (r.Gw == nil || !r.Gw.Equal(wantGW)) {
					// 快照未记录网关时只按 CIDR 匹配（如 on-link 残留）；有网关必须一致，
					// 避免误删用户自己配置的同网段不同出口路由。
					continue
				}
				// 普通例外不按 LinkIndex 匹配：重启后 ifindex 可能变化，按 index 匹配会删不掉。
				desc := fmt.Sprintf("主表残留路由 %s", wantCIDR)
				if spec.Via != "" {
					desc += " via " + spec.Via
				}
				if isTunDefault {
					desc = fmt.Sprintf("主表残留 TUN 默认路由 dev %s(index=%d)", snap.TunName, tunIndex)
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

	// 5) 崩溃遗留的 rp_filter：按落盘原值恢复；无记账时只告警不猜（best-effort）。
	if adj := p.restoreRpFilter(); adj != nil && adj.Warning != "" {
		report.Warnings = append(report.Warnings, adj.Warning)
	}
	return report
}

// cleanupContextFromSnapshot 重建"本项目规则源 IP"识别上下文，用于 rescue 扫描孤儿 rule。
//
// 来源优先级：快照字段（新快照完整）> 快照 rule 三元组（旧快照也有 101）>
// 主表默认路由 DiscoverContext（物理 IP 兜底，只读）。任何一步失败都只降级，
// 绝不臆造 IP —— isProjectRule 的四重硬闸会挡住所有无法确认归属的规则。
func cleanupContextFromSnapshot(pol policyOps, snap *diagnostics.PlanSnapshot) RouteContext {
	ctx := RouteContext{}
	if snap != nil {
		ctx.PhysIP = ipv4OrNil(net.ParseIP(snap.PhysIP))
		ctx.TunIP = ipv4OrNil(net.ParseIP(snap.TunIP))
		ctx.PhysGW = ipv4OrNil(net.ParseIP(snap.PhysGW))
		for _, spec := range snap.Rules {
			rule, ok := ruleFromSpec(spec)
			if !ok || rule.Src == nil {
				continue
			}
			if rule.Table == PhysicalRouteTableID && rule.Priority == PhysicalRulePriority && ctx.PhysIP == nil {
				ctx.PhysIP = cloneIP(ipv4OrNil(rule.Src.IP))
			}
			if rule.Table == TunnelRouteTableID && rule.Priority == TunnelRulePriority && ctx.TunIP == nil {
				ctx.TunIP = cloneIP(ipv4OrNil(rule.Src.IP))
			}
		}
	}
	// 主表默认路由发现：即使快照完全没有物理 IP，也能可靠识别 rule 100。
	if ctx.PhysIP == nil || ctx.PhysGW == nil {
		discoveredIP, discoveredGW, err := pol.DiscoverContext()
		if err != nil {
			if ctx.PhysIP == nil {
				logger.WithStage(logger.StageTUN).Warnf("rescue 无法重新发现物理源 IP，rule 100 将跳过: %v", err)
			}
		} else {
			if ctx.PhysIP == nil {
				ctx.PhysIP = cloneIP(ipv4OrNil(discoveredIP))
			}
			if ctx.PhysGW == nil {
				ctx.PhysGW = cloneIP(ipv4OrNil(discoveredGW))
			}
		}
	}
	return ctx
}

// ipv4OrNil 只接受 IPv4；nil/非法/IPv6 一律返回 nil。
func ipv4OrNil(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	return ip.To4()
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
