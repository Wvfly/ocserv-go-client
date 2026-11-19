// Package platform —— 诊断采集与计划摘要的公共定义（无 build tag，任意 GOOS 可编译）。
//
// 本文件只提供：可选接口 NetworkDiagnostics（平台侧只读命令采集）与纯函数
// PlanSnapshotFromPlan（把 RoutePlan 转成可落盘、可供 rescue 精确清理的资源摘要）。
// 平台命令实现位于 diagnostics_linux.go / diagnostics_windows.go，公共代码无 GOOS 分支。
package platform

import (
	"net"

	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/model"
)

// diagCommand 描述一条只读诊断命令；key 作为快照 system map 的键。
// 公共类型供各平台 build tag 文件声明各自的命令列表。
type diagCommand struct {
	key  string
	bin  string
	args []string
}

// NetworkDiagnostics 是可选能力：采集当前系统网络状态（只读命令，绝不修改路由）。
// 未实现时 policy 层只写计划摘要，不写系统状态，零回退。
type NetworkDiagnostics interface {
	CollectNetworkState() map[string]string
}

// AsNetworkDiagnostics 从主 Platform 值上安全获取诊断采集能力。
func AsNetworkDiagnostics(pf any) (NetworkDiagnostics, bool) {
	if pf == nil {
		return nil, false
	}
	d, ok := pf.(NetworkDiagnostics)
	return d, ok
}

// PlanSnapshotFromPlan 把一次策略计划转成资源摘要（纯函数，无副作用）。
//
// 摘要严格对应 route_linux.go buildPlanResources 实际下发的资源：
//   - Rules      : 历史 PBR 的 physIP/32 → table 100、tunIP/32 → table 101
//   - TableRoutes: 历史 PBR 的 table 100/101 路由
//   - MainRoutes : 服务端 /32 钉住、LAN 例外；Linux 主表方案的可清理 TUN 默认路由
//     （Origin="tunnel-default"，rescue 需同时校验 TunName 对应的出接口）
//   - OtherRoutes: 仅诊断不清理的项（TUN 具体网段、Windows 降级的默认路由）
//
// 安全红线：Windows 降级 DefaultRoute 只记入 OtherRoutes（禁止清理）；
// 只有 plan.CleanableDefault=true（Linux 新建的 TUN 默认路由）才进入可清理集合。
func PlanSnapshotFromPlan(plan *RoutePlan, tunIP, physIP, physGW, serverIP net.IP) *diagnostics.PlanSnapshot {
	if plan == nil {
		return nil
	}
	snap := &diagnostics.PlanSnapshot{
		Mode:             plan.RequestedMode,
		UsePolicyRouting: plan.UsePolicyRouting,
		Reason:           plan.Reason,
		// 记录真实上下文：rescue 优先用它们精确重建 rule 100/101，
		// 旧快照缺字段时仍可回退到 rule src 或主表默认路由重新发现。
		PhysIP: ipText(physIP),
		TunIP:  ipText(tunIP),
		PhysGW: ipText(physGW),
		// Linux 主表方案的可清理默认路由标记；Windows 恒 false。
		TunnelDefaultRoute: plan.CleanableDefault,
	}
	if plan.UsePolicyRouting {
		if cidr := hostCIDR(physIP); cidr != "" {
			snap.Rules = append(snap.Rules, diagnostics.RuleSpec{
				SrcCIDR: cidr, Table: PhysicalRouteTableID, Priority: PhysicalRulePriority,
			})
		}
		if cidr := hostCIDR(tunIP); cidr != "" {
			snap.Rules = append(snap.Rules, diagnostics.RuleSpec{
				SrcCIDR: cidr, Table: TunnelRouteTableID, Priority: TunnelRulePriority,
			})
		}
		// table 100 默认路由：原物理网关，SSH 回包出口；清理时按 table 精确 flush。
		snap.TableRoutes = append(snap.TableRoutes, diagnostics.TableRouteSpec{
			Table: PhysicalRouteTableID, DestCIDR: "0.0.0.0/0", Via: ipText(physGW),
		})
	}
	for _, r := range plan.PolicyTableRoutes {
		snap.TableRoutes = append(snap.TableRoutes, diagnostics.TableRouteSpec{
			Table: TunnelRouteTableID, DestCIDR: routeDestCIDR(r), Via: ipText(r.Via),
		})
	}
	hasServerPin := false
	for _, r := range plan.ExcludeRoutes {
		if IsDefaultRouteV4(&r) {
			continue // 红线兜底：默认路由绝不作为普通例外记录（单独按 CleanableDefault 处理）
		}
		origin := "lan-exclude"
		if isServerPinRoute(r, serverIP) {
			origin = "server-pin"
			hasServerPin = true
		}
		// Via 以执行层实际使用的网关为准：主表方案里 BuildPlan 时的 physGW 快照可能为空，
		// 真实网关由 DiscoverContext 解析后回填到本参数；不记网关会让 rescue 只能按 CIDR 模糊匹配。
		via := r.Via
		if via == nil || via.To4() == nil {
			via = physGW
		}
		snap.MainRoutes = append(snap.MainRoutes, diagnostics.MainRouteSpec{
			DestCIDR: routeDestCIDR(r), Via: ipText(via), Origin: origin,
		})
	}
	// 历史 PBR 分支的服务端 /32 由执行层按 ctx.ServerIP 单独下发，未进 ExcludeRoutes：
	// 这里补记一条，确保崩溃后 rescue 仍能精确清理（主表方案已在上面包含，不重复记）。
	// 仅 PBR 分支补记，避免给 tunnel_only/custom 计划记一条从未下发的假路由。
	if !hasServerPin && plan.UsePolicyRouting {
		if cidr := hostCIDR(serverIP); cidr != "" {
			snap.MainRoutes = append(snap.MainRoutes, diagnostics.MainRouteSpec{
				DestCIDR: cidr, Via: ipText(physGW), Origin: "server-pin",
			})
		}
	}
	// TUN 具体网段没有下一跳，无法与用户的同 CIDR 路由区分 → 只记录不清理（宁可漏删）。
	for _, r := range plan.TunnelRoutes {
		if IsDefaultRouteV4(&r) {
			continue
		}
		snap.OtherRoutes = append(snap.OtherRoutes, routeDestCIDR(r))
	}
	// 主表默认路由分流：
	//   - Linux 新建的 TUN 默认路由（CleanableDefault=true）：进入 MainRoutes 可精确清理，
	//     Via 留空（on-link dev TUN），rescue 额外用 TunName + LinkIndex 硬闸校验；
	//   - Windows 降级默认路由：网络命脉，只记 OtherRoutes，rescue 绝不删除。
	if plan.DefaultRoute != nil {
		if plan.CleanableDefault && IsDefaultRouteV4(plan.DefaultRoute) {
			snap.MainRoutes = append(snap.MainRoutes, diagnostics.MainRouteSpec{
				DestCIDR: routeDestCIDR(*plan.DefaultRoute), Origin: "tunnel-default",
			})
		} else {
			snap.OtherRoutes = append(snap.OtherRoutes,
				"主表默认路由(禁止清理):"+routeDestCIDR(*plan.DefaultRoute))
		}
	}
	return snap
}

// isServerPinRoute 判断一条例外是否为服务端 /32 钉住路由。
// 只认掩码严格 /32 且 IP 精确等于 serverIP 的条目，避免把同段的 LAN 例外误标成服务端钉住。
func isServerPinRoute(r model.Route, serverIP net.IP) bool {
	if serverIP == nil || serverIP.To4() == nil || r.Dest.IP == nil || r.Dest.Mask == nil {
		return false
	}
	ones, bits := r.Dest.Mask.Size()
	return bits == 32 && ones == 32 && sameIPv4(r.Dest.IP, serverIP)
}

// sameIPv4 比较两个 IP 的 IPv4 形式（兼容 4/16 字节表示）；任一方非 IPv4 返回 false。
// 本文件无 build tag，不能复用 route_linux.go 的 ip4Equal，故提供跨平台同名语义的本地判据。
func sameIPv4(a, b net.IP) bool {
	a4, b4 := a.To4(), b.To4()
	return a4 != nil && b4 != nil && a4.Equal(b4)
}

// hostCIDR 把单个 IPv4 转成 /32 CIDR 文本；非法/空 IP 返回空串。
func hostCIDR(ip net.IP) string {
	if ip == nil || ip.To4() == nil {
		return ""
	}
	return ip.To4().String() + "/32"
}

// ipText 返回 IP 文本；nil 返回空串（表示 on-link）。
func ipText(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

// routeDestCIDR 返回路由目标网段的规范文本；空目标返回 "<nil>" 仅作诊断展示。
func routeDestCIDR(r model.Route) string {
	if r.Dest.IP == nil || r.Dest.Mask == nil {
		return "<nil>"
	}
	return r.Dest.String()
}
