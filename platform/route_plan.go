// Package platform —— 路由决策纯函数。
//
// 本文件无 build tag，仅依赖标准库 net 与 model，跨平台可编译、可单测。
//
// 安全红线（H1 / v1.6 SSH 修复）：非 global 策略绝不产生 0.0.0.0/0 默认路由；
// global 类的默认路由只出现在策略表（PolicyTableRoutes）或明确降级的 Windows 主表，
// 永不进入 TunnelRoutes / ExcludeRoutes 等主表下发路径。
// IsDefaultRouteV4 是该红线的唯一判据，任何策略分支都必须经它过滤。
//
// PlanFullTunnel 是 v1.7 遗留入口，保持原语义（恒返回空计划）不变；
// 新代码（策略热管理）请使用 BuildPlan。
package platform

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/govpn/ocserv-go-client/model"
)

// 策略模式字符串常量。platform 不能 import policy（会成环），
// 这里的取值与 policy.RouteMode 的常量严格一致；policy 侧传入 string(p.Mode) 即可。
const (
	ModeGlobal           = "global"
	ModeGlobalExcludeLAN = "global_exclude_lan"
	ModeTunnelOnly       = "tunnel_only"
	ModeCustom           = "custom"
)

// 策略路由 table / rule 优先级约定（ARCHITECTURE_WEBUI §4.3）。
// 供 T02 执行层使用；本文件只声明常量，不触碰内核。
const (
	// PhysicalRouteTableID 是原物理出接口路由表（源 IP = 物理网卡 IP 时命中）。
	PhysicalRouteTableID = 100
	// TunnelRouteTableID 是隧道路由表（源 IP = TUN IP 时命中，内含默认路由）。
	TunnelRouteTableID = 101
	// PhysicalRulePriority 是物理表 ip rule 优先级（越小越优先）。
	PhysicalRulePriority = 100
	// TunnelRulePriority 是隧道表 ip rule 优先级。
	TunnelRulePriority = 101
)

// RoutePlan 表示一次连接最终应落地的路由决策结果。
type RoutePlan struct {
	// UsePolicyRouting 表示需要按源选路的策略路由（Linux global 类 = true）。
	// 仅当平台能力 cap.SourceBasedRouting=true 时才为 true；Windows 降级为 false。
	UsePolicyRouting bool
	// RequestedMode 是原始请求策略（规范化后），即使能力不足降级也保留意图供上层展示。
	RequestedMode string
	// DefaultRoute 是主表默认路由；仅 Windows global 降级时非空。
	// Linux 恒为 nil（默认路由只放在独立 table 101，不碰主表）。
	DefaultRoute *model.Route
	// TunnelRoutes 是走 TUN 设备的具体网段（tunnel_only/custom/Windows 降级 global）。
	// 任何模式下都不含 0.0.0.0/0（默认路由由 DefaultRoute 或 PolicyTableRoutes 承载）。
	TunnelRoutes []model.Route
	// ExcludeRoutes 是钉住原物理网卡的具体网段（LAN 例外等），下一跳为物理网关。
	ExcludeRoutes []model.Route
	// ExceptionRoutes 是兼容字段：与 ExcludeRoutes 内容一致，保留旧调用方/测试的字段名。
	ExceptionRoutes []model.Route
	// PolicyTableRoutes 是隧道表（table 101）内的路由，含默认路由与服务端下发网段。
	// 命中它需要先有 "ip rule from <tunIP> table 101"，故不会劫持 SSH 回包。
	PolicyTableRoutes []model.Route
	// NeedReconnect 表示当前计划无法热应用、需重连才完整生效（Windows global 降级等）。
	NeedReconnect bool
	// Reason 是决策理由，供日志/诊断/页面展示。
	Reason string
}

// PlanFullTunnel 根据连接输入生成路由计划（v1.7 遗留入口）。
//
// 它是纯函数：无副作用、无 netlink 依赖、无 build tag。
//
// 安全红线（v1.6 TUN UP 修复）：无论 full、serverRoutes、serverIP、origGW 取何值，
// DefaultRoute 恒为 nil、ExceptionRoutes 恒为空——绝不产生 0.0.0.0/0 默认路由，
// 也不读取/修改系统默认路由。隧道直连网段（如 172.25.0.0/16）由内核在
// “地址已配置 + 接口 UP”后自动生成，不经过本函数，也不经由 AddRoutes。
//
// 参数仅为历史兼容保留，本期不参与决策。
func PlanFullTunnel(full bool, serverRoutes []model.Route, serverIP net.IP, origGW net.IP) RoutePlan {
	return RoutePlan{
		DefaultRoute:    nil,
		ExceptionRoutes: nil,
		Reason: "本期仅启用 TUN 接口；隧道直连路由由内核在地址+UP 后自动生成，" +
			"不添加 0.0.0.0/0 默认路由或任何例外路由，以保护系统默认路由与远程 SSH",
	}
}

// BuildPlan 是策略热管理的核心纯函数：由策略 + 服务端下发 + 用户增删 +
// 连接上下文 + 平台能力，生成确定性的路由计划。无副作用、可高覆盖单测。
//
// 四种策略（ARCHITECTURE_WEBUI §4.3）：
//   - tunnel_only / custom：TunnelRoutes = 合并后的具体网段；无默认路由；可热应用。
//   - global / global_exclude_lan：UsePolicyRouting=true（有源选路能力时），
//     默认路由放隧道表 101，主表不动；SSH 回包源 IP = 物理 IP，永不进隧道。
//     global_exclude_lan 额外把 LAN 段以物理网关钉在主表。
//
// 能力降级：cap.SourceBasedRouting=false（Windows）时 global 类降级为主表默认路由
// + 具体例外，NeedReconnect=true 并在 Reason 中标注 SSH 回包无法完全保护。
//
// 红线保证：mode 非 global 类时，返回的计划任何字段都不含 0.0.0.0/0
// （PlanHasDefaultV4 返回 false），非法/未知 mode 一律安全降级为 tunnel_only。
//
// 注意：serverIP 未在本函数参数中，服务端 /32 钉住与 "from physIP table 100"
// 规则由执行层（T02）结合连接快照补齐；本函数只产出可安全下发的路由集合。
func BuildPlan(mode string, serverRoutes, userRoutes []model.Route,
	lanExcludes []string, tunIP, physIP, physGW net.IP, cap PlatformCapability) RoutePlan {
	requested := strings.ToLower(strings.TrimSpace(mode))
	if requested == "" {
		requested = ModeTunnelOnly
	}
	effective := requested
	unknownMode := false
	switch effective {
	case ModeGlobal, ModeGlobalExcludeLAN, ModeTunnelOnly, ModeCustom:
	default:
		// 未知策略视为高危输入：安全降级，绝不放行任何默认路由。
		effective = ModeTunnelOnly
		unknownMode = true
	}

	plan := RoutePlan{RequestedMode: requested}
	globalish := effective == ModeGlobal || effective == ModeGlobalExcludeLAN

	// 合并路由：用户优先、按 CIDR 去重、过滤非法与默认路由。
	// 这一步是所有分支的共同防线——0.0.0.0/0 永不进入具体网段集合。
	merged := mergeRoutes(serverRoutes, userRoutes)

	if unknownMode {
		plan.TunnelRoutes = merged
		plan.Reason = fmt.Sprintf("未知策略模式 %q，安全降级为 %s：仅下发服务端/用户的具体网段，不产生默认路由", requested, ModeTunnelOnly)
		return plan
	}

	if !globalish {
		// ===== tunnel_only / custom：等价 v1.7 split-route 行为 =====
		plan.TunnelRoutes = merged
		if effective == ModeCustom {
			plan.Reason = "custom：以服务端下发网段为起点叠加用户增删，仅具体网段走 TUN，无默认路由，可热应用"
		} else {
			plan.Reason = "tunnel_only：仅服务端下发网段走 TUN（等价 v1.7 行为），无默认路由，可热应用"
		}
		return plan
	}

	// ===== global / global_exclude_lan =====
	if cap.SourceBasedRouting {
		plan.UsePolicyRouting = true
		// 默认路由只放独立隧道表，主表默认路由保持不动 → SSH 回包不受影响。
		def := defaultRouteV4()
		plan.PolicyTableRoutes = append([]model.Route{def}, merged...)
		if effective == ModeGlobalExcludeLAN {
			excludes := buildLANExcludeRoutes(lanExcludes, physGW)
			plan.ExcludeRoutes = excludes
			plan.ExceptionRoutes = append([]model.Route(nil), excludes...)
		}
		if effective == ModeGlobalExcludeLAN {
			plan.Reason = "global_exclude_lan：按源选路（tunIP→table 101 含默认路由，physIP→table 100 走原网关），" +
				"LAN 段主表钉住；SSH 回包源=物理 IP 永不进隧道，可热切换"
		} else {
			plan.Reason = "global：按源选路（tunIP→table 101 含默认路由，physIP→table 100 走原网关），" +
				"主表默认路由不动；SSH 回包源=物理 IP 永不进隧道，可热切换"
		}
		return plan
	}

	// Windows 等无源选路能力：降级为主表默认路由 + 具体例外（需重连）。
	plan.DefaultRoute = defaultRouteV4Ptr()
	plan.TunnelRoutes = merged
	plan.NeedReconnect = true
	if effective == ModeGlobalExcludeLAN {
		excludes := buildLANExcludeRoutes(lanExcludes, physGW)
		plan.ExcludeRoutes = excludes
		plan.ExceptionRoutes = append([]model.Route(nil), excludes...)
	}
	plan.Reason = fmt.Sprintf("%s：当前平台无 source-based routing 能力，降级为主表默认路由 + 具体例外，"+
		"需重连且无法完全保护 SSH 回包（建议物理控制台操作）；%s", effective, cap.Note)
	return plan
}

// mergeRoutes 合并服务端下发与用户路由：用户覆盖同 CIDR 的服务端路由，
// 按 CIDR 字符串排序保证确定性；非法路由、默认路由（含 IPv6 默认）一律丢弃。
func mergeRoutes(serverRoutes, userRoutes []model.Route) []model.Route {
	byCIDR := make(map[string]model.Route, len(serverRoutes)+len(userRoutes))
	for _, r := range serverRoutes {
		if key, ok, canonical := canonicalRoute(r); ok {
			byCIDR[key] = canonical
		}
	}
	for _, r := range userRoutes {
		if key, ok, canonical := canonicalRoute(r); ok {
			byCIDR[key] = canonical // 用户优先覆盖
		}
	}
	keys := make([]string, 0, len(byCIDR))
	for k := range byCIDR {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]model.Route, 0, len(keys))
	for _, k := range keys {
		out = append(out, byCIDR[k])
	}
	return out
}

// canonicalRoute 校验并规范化一条路由；返回去重 key（IPNet.String()）。
// 默认路由在此被拒绝进入具体网段集合——这是红线在纯函数层的统一入口。
func canonicalRoute(r model.Route) (key string, ok bool, canonical model.Route) {
	if r.Dest.IP == nil || r.Dest.Mask == nil {
		return "", false, model.Route{}
	}
	if IsDefaultRouteV4(&r) {
		return "", false, model.Route{}
	}
	// IPv6 默认路由同样不允许混入具体网段（本期仅 IPv4，避免误伤 ::/0）。
	ones, bits := r.Dest.Mask.Size()
	if ones == 0 && bits == 128 {
		return "", false, model.Route{}
	}
	if bits != 32 && bits != 128 {
		return "", false, model.Route{}
	}
	key = r.Dest.String()
	if key == "<nil>" {
		return "", false, model.Route{}
	}
	return key, true, r
}

// buildLANExcludeRoutes 把 LAN 例外 CIDR 列表转成物理网关钉住路由。
// 跳过非法 CIDR、默认路由与重复项，保证 global_exclude_lan 不会把 0.0.0.0/0
// 当成 LAN 例外写进主表。
func buildLANExcludeRoutes(lanExcludes []string, physGW net.IP) []model.Route {
	out := make([]model.Route, 0, len(lanExcludes))
	seen := make(map[string]bool, len(lanExcludes))
	for _, cidr := range lanExcludes {
		_, network, err := net.ParseCIDR(strings.TrimSpace(cidr))
		if err != nil || network == nil {
			continue
		}
		if IsDefaultRouteV4(&model.Route{Dest: *network}) {
			continue
		}
		ones, bits := network.Mask.Size()
		if ones == 0 && (bits == 32 || bits == 128) {
			continue
		}
		key := network.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, model.Route{Dest: *network, Via: physGW})
	}
	return out
}

// defaultRouteV4 返回规范化的 IPv4 默认路由 0.0.0.0/0（值形式）。
func defaultRouteV4() model.Route {
	return model.Route{Dest: net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}}
}

// defaultRouteV4Ptr 返回默认路由的指针形式（用于 RoutePlan.DefaultRoute）。
func defaultRouteV4Ptr() *model.Route {
	r := defaultRouteV4()
	return &r
}

// PlanHasDefaultV4 检查计划中任意位置是否含 IPv4 默认路由 0.0.0.0/0。
// 红线断言：非 global 策略的计划必须返回 false；global 的 PolicyTableRoutes
// 命中属预期（独立 table，不劫持 SSH 回包），Windows 降级的 DefaultRoute 命中亦属预期。
func PlanHasDefaultV4(plan *RoutePlan) bool {
	if plan == nil {
		return false
	}
	if IsDefaultRouteV4(plan.DefaultRoute) {
		return true
	}
	for i := range plan.TunnelRoutes {
		if IsDefaultRouteV4(&plan.TunnelRoutes[i]) {
			return true
		}
	}
	for i := range plan.ExcludeRoutes {
		if IsDefaultRouteV4(&plan.ExcludeRoutes[i]) {
			return true
		}
	}
	for i := range plan.ExceptionRoutes {
		if IsDefaultRouteV4(&plan.ExceptionRoutes[i]) {
			return true
		}
	}
	for i := range plan.PolicyTableRoutes {
		if IsDefaultRouteV4(&plan.PolicyTableRoutes[i]) {
			return true
		}
	}
	return false
}

// IsDefaultRouteV4 判断一条路由是否为 IPv4 默认路由 0.0.0.0/0。
// 供单测守护“任何输入都不产生默认路由”红线，并供所有策略分支统一过滤。
// 该判据是 H1 防护与 v1.6 SSH 红线的核心，禁止削弱。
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
