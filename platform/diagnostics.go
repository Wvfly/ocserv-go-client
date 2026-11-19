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
//   - Rules      : physIP/32 → table 100 priority 100；tunIP/32 → table 101 priority 101
//   - TableRoutes: table 100 的默认路由（via 原网关）、table 101 的隧道默认+下发网段
//   - MainRoutes : 服务端 /32 钉住（via 原网关）、LAN 例外（via 原网关）
//   - OtherRoutes: 仅诊断不清理的项（TUN 具体网段、Windows 降级的主表默认路由）
//
// 安全红线：0.0.0.0/0 默认路由永不进入 MainRoutes；Windows 降级的 DefaultRoute
// 只记入 OtherRoutes，rescue 绝不删除主表默认路由。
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
	// 服务端 /32 钉住：buildPlanResources 把它加在主表（未设 Table），需单独记录以便精确清理。
	if plan.UsePolicyRouting {
		if cidr := hostCIDR(serverIP); cidr != "" {
			snap.MainRoutes = append(snap.MainRoutes, diagnostics.MainRouteSpec{
				DestCIDR: cidr, Via: ipText(physGW), Origin: "server-pin",
			})
		}
	}
	for _, r := range plan.ExcludeRoutes {
		if IsDefaultRouteV4(&r) {
			continue // 红线兜底：默认路由绝不作为可清理的例外记录
		}
		snap.MainRoutes = append(snap.MainRoutes, diagnostics.MainRouteSpec{
			DestCIDR: routeDestCIDR(r), Via: ipText(r.Via), Origin: "lan-exclude",
		})
	}
	// TUN 具体网段没有下一跳，无法与用户的同 CIDR 路由区分 → 只记录不清理（宁可漏删）。
	for _, r := range plan.TunnelRoutes {
		if IsDefaultRouteV4(&r) {
			continue
		}
		snap.OtherRoutes = append(snap.OtherRoutes, routeDestCIDR(r))
	}
	// Windows 无源选路降级时 DefaultRoute 落在主表：这是网络命脉，绝不列入清理目标。
	if plan.DefaultRoute != nil {
		snap.OtherRoutes = append(snap.OtherRoutes, "主表默认路由(禁止清理):"+routeDestCIDR(*plan.DefaultRoute))
	}
	return snap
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
