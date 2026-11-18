// Package platform —— 路由决策纯函数。
//
// 本文件无 build tag，仅依赖标准库 net 与 model，跨平台可编译、可单测。
// 本期（TUN 未 UP 修复）安全红线：只做 LinkSetUp + 诊断，恒不产生默认路由，
// 不读取/修改系统默认路由。DefaultRoute / ExceptionRoutes 字段仅为未来全局代理
// 扩展保留，本期 PlanFullTunnel 恒返回空计划。
package platform

import (
	"net"

	"github.com/govpn/ocserv-go-client/model"
)

// RoutePlan 表示一次连接最终应落地的路由决策结果。
type RoutePlan struct {
	// DefaultRoute 默认路由（0.0.0.0/0）；本期恒为 nil。
	DefaultRoute *model.Route
	// ExceptionRoutes 走原物理网关的例外路由；本期恒为空。
	ExceptionRoutes []model.Route
	// Reason 决策理由，供日志/诊断展示。
	Reason string
}

// PlanFullTunnel 根据连接输入生成路由计划。
//
// 它是纯函数：无副作用、无 netlink 依赖、无 build tag。
//
// 安全红线（本期硬约束）：无论 full、serverRoutes、serverIP、origGW 取何值，
// DefaultRoute 恒为 nil、ExceptionRoutes 恒为空——绝不产生 0.0.0.0/0 默认路由，
// 也不读取/修改系统默认路由。隧道直连网段（如 172.25.0.0/16）由内核在
// “地址已配置 + 接口 UP”后自动生成，不经过本函数，也不经由 AddRoutes。
//
// 参数仅为未来全局代理扩展保留，本期不参与决策：
//   - full：服务端是否要求 full tunnel（注意：当前 cstp.Info.Full 恒为 true，不可信）
//   - serverRoutes：服务端下发的路由
//   - serverIP：VPN 服务端 IPv4
//   - origGW：当前系统默认网关
func PlanFullTunnel(full bool, serverRoutes []model.Route, serverIP net.IP, origGW net.IP) RoutePlan {
	return RoutePlan{
		DefaultRoute:    nil,
		ExceptionRoutes: nil,
		Reason: "本期仅启用 TUN 接口；隧道直连路由由内核在地址+UP 后自动生成，" +
			"不添加 0.0.0.0/0 默认路由或任何例外路由，以保护系统默认路由与远程 SSH",
	}
}

// IsDefaultRouteV4 判断一条路由是否为 IPv4 默认路由 0.0.0.0/0。
// 供单测守护“任何输入都不产生默认路由”红线，并供未来全局代理扩展复用。
func IsDefaultRouteV4(route *model.Route) bool {
	if route == nil {
		return false
	}
	dst := route.Dest
	if dst.IP == nil || dst.Mask == nil {
		return false
	}
	ones, bits := dst.Mask.Size()
	if bits != 32 || ones != 0 {
		return false
	}
	v4 := dst.IP.To4()
	if v4 == nil || len(v4) != 4 {
		return false
	}
	return v4[0] == 0 && v4[1] == 0 && v4[2] == 0 && v4[3] == 0
}
