// Package platform —— 路由决策纯函数。
//
// 本文件无 build tag，仅依赖标准库 net 与 model，跨平台可编译、可单测。
//
// 安全红线（H1 / v1.6 SSH 修复）：非 global 策略绝不产生 0.0.0.0/0 默认路由；
// global 类的默认路由只出现在「Linux 主表 TUN 默认路由（metric 50）」或 Windows 主表降级，
// 且必定伴随服务端 /32 + LAN 例外钉物理网关，SSH 回包不进隧道。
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
	ModeGlobal              = "global"
	ModeGlobalExcludeLAN    = "global_exclude_lan"
	ModeGlobalExcludeCustom = "global_exclude_custom"
	ModeTunnelOnly          = "tunnel_only"
	ModeCustom              = "custom"
)

// isExcludeGlobalMode 判断是否为「全局 + LAN 例外」语义的 global 类策略。
// 固定版（global_exclude_lan）与自定义版（global_exclude_custom）下游下发语义
// 完全一致（LAN 例外钉物理网关），区别只在后端 policy 层是否允许编辑 LANExcludes。
func isExcludeGlobalMode(mode string) bool {
	return mode == ModeGlobalExcludeLAN || mode == ModeGlobalExcludeCustom
}

// 策略路由 table / rule 优先级约定（ARCHITECTURE_WEBUI §4.3）。
// 仅供历史 PBR 分支与崩溃残留清理使用；Linux global 类新版方案不再下发这些规则。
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

// MainTableDefaultMetric 是 Linux global 类主表 TUN 默认路由的显式 metric。
// 必须小于用户原有物理默认路由的 metric（通常 100），同时最长前缀例外
// （服务端 /32、LAN 段）优先于任何 /0，从而在不劫持 SSH/CSTP 回包的前提下接管全局流量。
const MainTableDefaultMetric = 50

// RoutePlan 表示一次连接最终应落地的路由决策结果。
type RoutePlan struct {
	// UsePolicyRouting 表示需要按源选路的旧 PBR 方案。
	// Linux global 类新版主表方案恒为 false；仅历史兼容分支可能为 true。
	UsePolicyRouting bool
	// RequestedMode 是原始请求策略（规范化后），即使能力不足降级也保留意图供上层展示。
	RequestedMode string
	// DefaultRoute 是主表默认路由（0.0.0.0/0 指向 TUN）。
	// Linux global 类（cap.PreferMainTableDefault=true）与 Windows 降级 global 时非空。
	DefaultRoute *model.Route
	// DefaultRouteMetric 是 DefaultRoute 的显式 metric；Linux 主表方案固定 MainTableDefaultMetric。
	// Windows 降级路径保持 0，由 Windows 执行层用自己的 defaultRouteMetric 常量处理（零回退）。
	DefaultRouteMetric int
	// CleanableDefault 表示 DefaultRoute 是本项目新加的 TUN 默认路由，可在断开/rescue 时精确清理。
	// Windows 降级的默认路由是网络命脉，恒为 false，rescue 绝不删除。
	CleanableDefault bool
	// TunnelRoutes 是走 TUN 设备的具体网段（tunnel_only/custom/主表降级 global）。
	// 任何模式下都不含 0.0.0.0/0（默认路由由 DefaultRoute 或 PolicyTableRoutes 承载）。
	TunnelRoutes []model.Route
	// ExcludeRoutes 是钉住原物理网卡的具体网段（LAN 例外 + 服务端 /32），下一跳为物理网关。
	// Linux 主表方案里它排在默认路由之前下发，先钉住控制通道与 LAN 再放默认路由。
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
//   - global / global_exclude_lan（Linux，cap.PreferMainTableDefault=true）：
//     DefaultRoute = 0.0.0.0/0 dev TUN + metric 50；ExcludeRoutes = 服务端 /32 + LAN 例外
//     钉物理网关；TunnelRoutes = 服务端下发网段；UsePolicyRouting=false，可热应用。
//     下发顺序由执行层保证：rp_filter loose → 服务端/32 与 LAN 例外 → 最后默认路由。
//   - global / global_exclude_lan（历史 PBR 分支，cap.SourceBasedRouting=true 且非主表方案）：
//     默认路由放隧道表 101，主表不动；保留兼容旧调用方与崩溃残留清理。
//
// 能力降级：cap.SourceBasedRouting=false（Windows）时 global 类降级为主表默认路由
// + 具体例外，NeedReconnect=true 并在 Reason 中标注 SSH 回包无法完全保护。
//
// 红线保证：mode 非 global 类时，返回的计划任何字段都不含 0.0.0.0/0
// （PlanHasDefaultV4 返回 false），非法/未知 mode 一律安全降级为 tunnel_only。
//
// serverIP 作为显式参数传入：Linux 主表方案必须把它作为 /32 例外钉在物理网关上，
// 否则默认路由一旦生效，CSTP 控制通道会被劫持导致掉线。Windows 降级分支（cap 全零）
// 同样把服务端 /32 放在例外最前，与 Linux 对齐；仅 serverIP 缺失/非法时零回退、不伪造 /32。
func BuildPlan(mode string, serverRoutes, userRoutes []model.Route,
	lanExcludes []string, tunIP, physIP, physGW, serverIP net.IP, cap PlatformCapability) RoutePlan {
	requested := strings.ToLower(strings.TrimSpace(mode))
	if requested == "" {
		requested = ModeTunnelOnly
	}
	effective := requested
	unknownMode := false
	switch effective {
	case ModeGlobal, ModeGlobalExcludeLAN, ModeGlobalExcludeCustom, ModeTunnelOnly, ModeCustom:
	default:
		// 未知策略视为高危输入：安全降级，绝不放行任何默认路由。
		effective = ModeTunnelOnly
		unknownMode = true
	}

	plan := RoutePlan{RequestedMode: requested}
	globalish := effective == ModeGlobal || isExcludeGlobalMode(effective)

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
	// Linux 新版主表默认路由方案（用户在真机手工验证的稳定组合）：
	// 服务端 /32 + LAN 例外走物理网关，最后才放 TUN 默认路由（metric 50）。
	// 完全替换旧 PBR：不再下发 ip rule / table 100/101。
	if cap.PreferMainTableDefault {
		plan.DefaultRoute = defaultRouteV4Ptr()
		plan.DefaultRouteMetric = MainTableDefaultMetric
		plan.CleanableDefault = true // 本项目新建，断开/rescue 可精确清理
		plan.TunnelRoutes = merged
		// 服务端 /32 必须排在最前：执行层按切片顺序下发，保证控制通道先于默认路由钉住。
		excludes := make([]model.Route, 0, len(lanExcludes)+1)
		if pin := buildServerPinRoute(serverIP, physGW); pin != nil {
			excludes = append(excludes, *pin)
		}
		excludes = append(excludes, buildLANExcludeRoutes(lanExcludes, physGW)...)
		plan.ExcludeRoutes = excludes
		plan.ExceptionRoutes = append([]model.Route(nil), excludes...)
		plan.Reason = fmt.Sprintf("%s：主表默认路由 dev TUN metric=%d + 服务端/32 与 LAN 例外钉物理网关；"+
			"SSH/CSTP 回包靠最长前缀例外与 rp_filter loose 保护，可热切换", effective, MainTableDefaultMetric)
		return plan
	}

	// 历史 PBR 兼容分支（cap.SourceBasedRouting=true 但未启用主表方案）：
	// 默认路由只放独立隧道表，主表默认路由保持不动 → SSH 回包不受影响。
	if cap.SourceBasedRouting {
		plan.UsePolicyRouting = true
		// 默认路由只放独立隧道表，主表默认路由保持不动 → SSH 回包不受影响。
		def := defaultRouteV4()
		plan.PolicyTableRoutes = append([]model.Route{def}, merged...)
		if isExcludeGlobalMode(effective) {
			excludes := buildLANExcludeRoutes(lanExcludes, physGW)
			plan.ExcludeRoutes = excludes
			plan.ExceptionRoutes = append([]model.Route(nil), excludes...)
		}
		if isExcludeGlobalMode(effective) {
			plan.Reason = effective + "：按源选路（tunIP→table 101 含默认路由，physIP→table 100 走原网关），" +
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
	// 与 Linux 主表方案对齐：服务端 /32 必须排在最前，控制通道先于默认路由钉物理网关。
	// serverIP 缺失/非法时零回退（不伪造 /32）；LAN 例外仅在 exclude 类策略追加。
	excludes := make([]model.Route, 0, len(lanExcludes)+1)
	if pin := buildServerPinRoute(serverIP, physGW); pin != nil {
		excludes = append(excludes, *pin)
	}
	if isExcludeGlobalMode(effective) {
		excludes = append(excludes, buildLANExcludeRoutes(lanExcludes, physGW)...)
	}
	if len(excludes) > 0 {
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

// buildServerPinRoute 生成「服务端 IPv4 /32 钉物理网关」例外路由。
// 这是主表默认路由方案里保护 CSTP 控制通道的关键：默认路由生效后，去服务端的流量
// 必须仍走物理网卡，否则 TLS/UDP 控制通道被劫持进 TUN，会话立刻中断。
// 服务端 IP 缺失/非法/ unspecified 时返回 nil（由执行层告警，不伪造 /32 误伤流量）。
func buildServerPinRoute(serverIP, physGW net.IP) *model.Route {
	if serverIP == nil || serverIP.To4() == nil || serverIP.IsUnspecified() {
		return nil
	}
	return &model.Route{
		Dest: net.IPNet{IP: serverIP.To4(), Mask: net.CIDRMask(32, 32)},
		Via:  physGW,
	}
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
		// 最终防线：本期 LAN 例外只接受 IPv4 非默认网段。IPv6 例外会生成
		// Via=IPv4 物理网关的路由，执行层（netlink/netsh）会拒绝并让整次 apply
		// 失败；即使绕过 web/policy 校验也必须在此静默丢弃。
		if bits != 32 || ones == 0 {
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
