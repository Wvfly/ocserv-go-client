//go:build windows
// +build windows

// Package platform —— Windows 策略路由执行层（PlatformExecutor 的降级实现）。
//
// Windows 无 source-based routing 等价能力，global 类只能降级为：
//
//	主表默认路由（走 TUN） + LAN 例外（含服务端 /32 钉住 + 3 条私网段）。
//
// 软件自动添加的路由与用户手工方案完全对齐：服务端/32 + 10/8 + 172.16/12 +
// 192.168/16 + 默认路由（dev govpn0）。不再扫 netstat 加 SSH 对端 /32、也不加
// 物理网关 /32：这两类更精确的 /32 会压过 LAN 例外 /16，导致内网主机不通。
// 页面需明确标注“无法完全保护 SSH 回包，建议物理控制台操作”（Capability.Note）。
//
// 所有 netsh 命令沿用 windows_netsh.go 的 build*Args / netshRunner / commandRunner
// 注入与接口名白名单防注入，不重写执行层；平台代码严格限定在 *_windows.go。
package platform

import (
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/govpn/ocserv-go-client/logger"
)

// windowsPlanRoutes 按平台实例记录 ApplyPlan 添加的路由。
// 不修改 windows.go 中已有的 addedRoutes（那是 Restore 的 v1.7 登记项），
// 使 ClearPlan 与 Restore 职责分离、各自幂等。
var windowsPlanRoutes sync.Map // map[*windowsPlatform][]routeSpec

func (p *windowsPlatform) planRoutes() []routeSpec {
	if v, ok := windowsPlanRoutes.Load(p); ok {
		return v.([]routeSpec)
	}
	return nil
}

func (p *windowsPlatform) setPlanRoutes(routes []routeSpec) {
	if len(routes) == 0 {
		windowsPlanRoutes.Delete(p)
		return
	}
	windowsPlanRoutes.Store(p, routes)
}

// deleteRouteSpec 逆序删除单条 netsh 路由；构造失败视为无需清理。
func (p *windowsPlatform) deleteRouteSpec(rs routeSpec) error {
	via := ""
	if rs.Via != nil && rs.Via.To4() != nil {
		via = rs.Via.To4().String()
	}
	args := buildRouteArgs("delete", rs.Dest.String(), rs.OnInterface, via)
	if args == nil {
		return nil
	}
	return p.runNetsh(p.netshRunnerOrDefault(), args...)
}

// addPlanRoute 添加一条策略路由并压入 undo 闭包；仅成功项进入 added。
func (p *windowsPlatform) addPlanRoute(dest net.IPNet, iface, via string,
	added *[]routeSpec, undo *[]func() error) error {
	args := buildRouteArgs("add", dest.String(), iface, via)
	if args == nil {
		return fmt.Errorf("%w: 构造策略路由命令失败（dest=%s iface=%q）", ErrTunnelSetup, dest.String(), iface)
	}
	if err := p.runNetsh(p.netshRunnerOrDefault(), args...); err != nil {
		return err
	}
	rs := routeSpec{Dest: dest, Via: net.ParseIP(via), OnInterface: iface}
	*added = append(*added, rs)
	*undo = append(*undo, func() error { return p.deleteRouteSpec(rs) })
	return nil
}

// addPlanRouteIdempotent 添加一条路由；当 netsh 报告“对象已存在”时视为幂等成功。
//
// 与 addPlanRoute 的区别：
//   - 直接调用注入的 netshRunner 以拿到原始输出字节，用 isAlreadyExistsNetshOutput
//     判定（比只依赖已格式化的 error 文本更可靠，且复用 decodeConsoleOutput 解码 GBK）；
//   - 幂等命中时把路由登记到 added 供 ClearPlan 在断开时统一清理，但不压入 undo：
//     它不是本次新建的路由，回滚不应删除它（可能是建连 AddRoutes 或上次策略残留）。
//
// 其余语义（参数校验、错误包裹、成功登记）与 addPlanRoute 一致。
// metric=0 表示不附加显式 metric（普通路由的默认行为）；默认路由走
// addPlanRouteIdempotentWithMetric 传 defaultRouteMetric。
func (p *windowsPlatform) addPlanRouteIdempotent(dest net.IPNet, iface, via string,
	added *[]routeSpec, undo *[]func() error) error {
	return p.addPlanRouteIdempotentWithMetric(dest, iface, via, 0, added, undo)
}

// addPlanRouteIdempotentWithMetric 与 addPlanRouteIdempotent 语义完全一致，
// 仅为 add 命令附加显式 metric（当前仅默认路由 0.0.0.0/0 使用）。
// routeSpec 三元组不含 metric：metric 不是路由身份，delete 仍按 prefix+iface+nexthop 匹配，
// 因此幂等识别与 ClearPlan/Restore 的清理逻辑完全不受影响。
func (p *windowsPlatform) addPlanRouteIdempotentWithMetric(dest net.IPNet, iface, via string, metric int,
	added *[]routeSpec, undo *[]func() error) error {
	args := buildRouteArgsWithMetric("add", dest.String(), iface, via, metric)
	if args == nil {
		return fmt.Errorf("%w: 构造策略路由命令失败（dest=%s iface=%q）", ErrTunnelSetup, dest.String(), iface)
	}
	out, err := p.netshRunnerOrDefault()(args...)
	rs := routeSpec{Dest: dest, Via: net.ParseIP(via), OnInterface: iface}
	if err != nil {
		if !isAlreadyExistsNetshOutput(out) {
			return fmt.Errorf("%w: netsh %s 失败: %v, output=%s", ErrTunnelSetup,
				strings.Join(args, " "), err, decodeConsoleOutput(out))
		}
		// 路由本就在，正是全局路由期望状态：视为成功，不回滚、不告警。
		logger.WithStage(logger.StageTUN).Infof("路由 %s 已存在，视为幂等成功", dest.String())
		*added = append(*added, rs)
		return nil
	}
	*added = append(*added, rs)
	*undo = append(*undo, func() error { return p.deleteRouteSpec(rs) })
	return nil
}

// readSystemRouteEntries 只读查询系统 IPv4 路由表条目（netsh interface ipv4 show route）。
// 复用 netshRunnerOrDefault 注入点以便离线单测；查询失败或空表返回 nil，
// 调用方据此降级为原有幂等语义（零回退、绝不误删）。本函数只做 show 查询，绝不 add/delete。
func (p *windowsPlatform) readSystemRouteEntries() []netshRouteEntry {
	out, err := p.netshRunnerOrDefault()("interface", "ipv4", "show", "route")
	if err != nil {
		return nil
	}
	return parseNetshRouteEntries(decodeConsoleOutput(out))
}

// addLANExcludeRouteReconciled 添加一条 LAN 例外路由，并对 netsh「对象已存在」做精确核对：
//   - 系统里已有完全相同的 CIDR（含用户手工添加）→ 幂等跳过，不删不压 undo；
//   - 无精确 CIDR 但存在「更宽掩码 + 同网关 + 覆盖期望网段」的可疑残留 → 先删残留再重试 add；
//   - 只读查询不可用 / 无匹配残留 / 删除失败 / 重试后仍无法确认 → 只告警并跳过，不强行 add、
//     不破坏用户网络，也不让整个 ApplyPlan 失败（以 partial 如实表达）；
//   - 非「对象已存在」的真失败仍按原语义返回错误，由调用方 fail 全量回滚。
//
// 删除一律复用 buildRouteArgs("delete", 原始 CIDR, 本次接口, 本次网关)：netsh 只删
// prefix/interface/nexthop 完全匹配的项，与 findStaleWiderLANRoutes 的严格判据共同
// 构成「绝不误删用户合法路由」双保险。服务端 /32 与 LAN 例外走本函数：服务端公网地址
// 受 findStaleWiderLANRoutes 内 isIPv4PrivateNet 硬闸保护，遇「对象已存在」只做精确核对
// 或保守跳过，不会被误清理；SSH 对端 /32 与物理网关 /32 已移除不再添加，默认路由仍由
// addPlanRouteIdempotentWithMetric 单独处理。
func (p *windowsPlatform) addLANExcludeRouteReconciled(dest net.IPNet, iface, via string,
	added *[]routeSpec, undo *[]func() error) error {
	args := buildRouteArgs("add", dest.String(), iface, via)
	if args == nil {
		return fmt.Errorf("%w: 构造策略路由命令失败（dest=%s iface=%q）", ErrTunnelSetup, dest.String(), iface)
	}
	rs := routeSpec{Dest: dest, Via: net.ParseIP(via), OnInterface: iface}
	out, err := p.netshRunnerOrDefault()(args...)
	if err == nil {
		*added = append(*added, rs)
		*undo = append(*undo, func() error { return p.deleteRouteSpec(rs) })
		return nil
	}
	if !isAlreadyExistsNetshOutput(out) {
		return fmt.Errorf("%w: netsh %s 失败: %v, output=%s", ErrTunnelSetup,
			strings.Join(args, " "), err, decodeConsoleOutput(out))
	}

	// === “对象已存在”：不再无条件跳过，先只读核对系统路由表 ===
	entries := p.readSystemRouteEntries()
	if len(entries) == 0 {
		// 查询失败或空表无法可靠判断，降级为原幂等语义（既有测试与干净系统零回退）。
		logger.WithStage(logger.StageTUN).Infof("路由 %s 已存在（只读核对不可用，按幂等成功处理）", dest.String())
		*added = append(*added, rs)
		return nil
	}
	if hasExactRouteCIDR(entries, dest.String()) {
		// 精确 CIDR 已存在（可能是用户手工添加），幂等成功：不删、不压 undo。
		*added = append(*added, rs)
		return nil
	}

	stale := findStaleWiderLANRoutes(entries, dest, via)
	if len(stale) == 0 {
		// 掩码冲突但找不到可确认归属的残留：保守跳过，绝不强行 add 或删除他人路由。
		p.recordWarnfAndLog("路由 %s 报“对象已存在”但系统无精确 CIDR、也无同接口同网关的更宽残留；"+
			"为避免误删用户路由已跳过该例外（可手工核对 netsh interface ipv4 show route）", dest.String())
		return nil
	}
	for _, s := range stale {
		delArgs := buildRouteArgs("delete", s.RawCIDR, iface, via)
		if delArgs == nil {
			continue
		}
		if delErr := p.runNetsh(p.netshRunnerOrDefault(), delArgs...); delErr != nil {
			p.recordWarnfAndLog("清理掩码残留路由 %s 失败（接口 %s 网关 %s），为避免误伤已跳过例外路由 %s: %v",
				s.RawCIDR, iface, via, dest.String(), delErr)
			return nil
		}
		logger.WithStage(logger.StageTUN).Infof("已清理掩码残留路由 %s（接口 %s 网关 %s），准备落地精确 CIDR %s",
			s.RawCIDR, iface, via, dest.String())
	}

	// 删除残留后重试 add 期望 CIDR。
	out2, err2 := p.netshRunnerOrDefault()(args...)
	if err2 != nil {
		if isAlreadyExistsNetshOutput(out2) {
			entries2 := p.readSystemRouteEntries()
			if len(entries2) > 0 && hasExactRouteCIDR(entries2, dest.String()) {
				*added = append(*added, rs)
				return nil
			}
			p.recordWarnfAndLog("清理残留后重试添加 %s 仍报“对象已存在”且无法确认精确 CIDR，已跳过: %s",
				dest.String(), decodeConsoleOutput(out2))
			return nil
		}
		return fmt.Errorf("%w: netsh %s 失败: %v, output=%s", ErrTunnelSetup,
			strings.Join(args, " "), err2, decodeConsoleOutput(out2))
	}
	*added = append(*added, rs)
	*undo = append(*undo, func() error { return p.deleteRouteSpec(rs) })
	return nil
}

// windowsBaselineID 从 routeSpec 提取严格身份，与无 build tag 的 baselineRouteID
// 判据完全对齐：目标 CIDR + 网关 + 接口名三者全同才认作建连期保底路由。
func windowsBaselineID(rs routeSpec) baselineRouteID {
	if rs.Dest.IP == nil {
		return baselineRouteID{}
	}
	return baselineRouteID{
		CIDR:  rs.Dest.String(),
		GW:    canonicalGW(rs.Via),
		Iface: rs.OnInterface,
		Table: "t0", // Windows routeSpec 无 table 字段，统一视作主表
	}
}

// recordWarnfAndLog 同时写入策略降级警告（供页面 partial 展示）与日志，避免两处遗漏。
func (p *windowsPlatform) recordWarnfAndLog(format string, args ...any) {
	p.recordWarning("%s", fmt.Sprintf(format, args...))
	logger.WithStage(logger.StageTUN).Warnf(format, args...)
}

// rollbackPlanRoutes 逆序撤销新计划，单项失败仅告警并继续。
func (p *windowsPlatform) rollbackPlanRoutes(undo []func() error) {
	for i := len(undo) - 1; i >= 0; i-- {
		if err := undo[i](); err != nil {
			logger.WithStage(logger.StageTUN).Warnf("Windows 策略路由回滚失败: %v", err)
		}
	}
}

// ApplyPlan 降级应用计划：先加新路由，成功后删除旧计划（先加后删）；失败逆序回滚。
func (p *windowsPlatform) ApplyPlan(plan *RoutePlan) error {
	if plan == nil {
		return fmt.Errorf("策略路由: 计划为空")
	}
	if err := validateInterfaceName(p.devName); err != nil {
		return fmt.Errorf("策略路由: TUN 未就绪: %w", err)
	}
	// 每轮应用先清空降级警告，避免上一轮的 partial 原因残留到本轮。
	p.clearWarnings()

	var added []routeSpec
	var undo []func() error
	fail := func(err error) error {
		p.rollbackPlanRoutes(undo)
		return err
	}

	// 物理网关与原接口优先用 ConfigureAddress 缓存，否则重新只读发现。
	gw, iface := p.excludedGW, p.excludedIface
	if plan.DefaultRoute != nil && (gw == nil || iface == "") {
		if foundGW, foundIface, e := findPhysicalGateway(p.netshRunnerOrDefault()); e == nil {
			if gw == nil {
				gw = foundGW
			}
			if iface == "" {
				iface = foundIface
			}
		} else {
			logger.WithStage(logger.StageTUN).Warnf("未找到物理网关，global 降级可能无法保护 DTLS/SSH: %v", e)
		}
	}

	// 1) 主表默认路由（仅 Windows global 降级计划非空）。
	// 不再添加物理网关 /32 与 SSH 对端 /32 钉住：这类更精确的 /32 会压过
	// 10/8、172.16/12、192.168/16 例外路由，导致发往该内网主机的流量被
	// 错误送进隧道（真机 192.168.146.129/32 压过 192.168.0.0/16 即为此因）。
	if plan.DefaultRoute != nil && isDefaultIPv4Route(plan.DefaultRoute.Dest) {
		// 默认路由幂等容错：netsh 报“对象已存在”说明路由本就在（建连 AddRoutes
		// 或上次策略残留），正是全局路由期望状态，不能当作致命失败全量回滚并置 failed。
		// SSH 红线不变：0.0.0.0/0 仍只由 DefaultRoute 承载，下方 TunnelRoutes 的
		// H1 二次拦截照旧拒绝任何混入的默认路由。
		// 这里显式传 defaultRouteMetric：与 set interface metric=1（接口 metric）不同，
		// 路由 metric 必须写在 add route 上，否则系统自动算出 257 被物理网卡默认路由压过。
		if err := p.addPlanRouteIdempotentWithMetric(plan.DefaultRoute.Dest, p.devName, "", defaultRouteMetric, &added, &undo); err != nil {
			return fail(fmt.Errorf("添加默认路由失败: %w", err))
		}
	}

	// 2) LAN / 其它例外走原物理网关。
	for _, r := range plan.ExcludeRoutes {
		via := ""
		if r.Via != nil && r.Via.To4() != nil {
			via = r.Via.To4().String()
		} else if gw != nil && gw.To4() != nil {
			via = gw.To4().String()
		}
		targetIface := p.devName
		if via != "" && iface != "" {
			targetIface = iface
		}
		// 例外路由：add 报“对象已存在”时先只读核对精确 CIDR——精确存在才幂等跳过，
		// 否则仅清理「更宽掩码 + 同网关」的残留后重试（真机 192.168.0.0/8 残留 bug）。
		// 无法确认归属时只告警跳过、绝不误删；非“对象已存在”的真失败仍全量回滚。
		if err := p.addLANExcludeRouteReconciled(r.Dest, targetIface, via, &added, &undo); err != nil {
			return fail(fmt.Errorf("添加例外路由 %s 失败: %w", r.Dest.String(), err))
		}
	}

	// 3) 具体网段走 TUN；默认路由二次拦截（H1 红线）。
	for _, r := range plan.TunnelRoutes {
		if isDefaultIPv4Route(r.Dest) {
			logger.WithStage(logger.StageTUN).Warnf("拒绝将默认路由 %s 加入主表（策略路由执行层二次防护）", r.Dest.String())
			continue
		}
		via := ""
		if r.Via != nil && r.Via.To4() != nil {
			via = r.Via.To4().String()
		}
		// 幂等容错：隧道路由已存在视为成功；真失败仍 return fail 全量回滚。
		if err := p.addPlanRouteIdempotent(r.Dest, p.devName, via, &added, &undo); err != nil {
			return fail(fmt.Errorf("添加隧道路由 %s 失败: %w", r.Dest.String(), err))
		}
	}

	// 4) 先加后删：新计划已生效，再删除旧计划中“新计划不再需要”的差集路由；
	//    清理失败保留旧项供 ClearPlan 重试。
	//    回归修复：add 改为幂等后，重复应用同一计划时 old 与 added 是同一批路由
	//    （“对象已存在”命中也会登记到 added），若无差别删除 old 会误删新计划
	//    仍在使用的全部路由，导致 route print 看不到任何路由。这里只删差集：
	//    old 中凡是 added 已包含的三元组一律跳过，不删。
	old := p.planRoutes()
	// 建连期保底路由保护：按完整身份（CIDR+网关+接口）从 p.addedRoutes 精确匹配，
	// 且仅当该 CIDR 仍被当前计划需要时豁免删除。用户自建同 CIDR 不同出口、
	// 或用户已 DelRoute 删除的网段，身份/needed 任一不符仍照常删除。
	baseline := make([]baselineRouteID, 0, len(p.addedRoutes))
	for _, rs := range p.addedRoutes {
		if id := windowsBaselineID(rs); id.valid() {
			baseline = append(baseline, id)
		}
	}
	needed := planNeededCIDRs(plan)
	// 合并去重：避免同一条路由登记两份（副本会让 removeRouteSpec 连带删除）。
	// 先显式复制 old，防止 append 复用其底层数组造成别名污染。
	merged := append(append([]routeSpec(nil), old...), added...)
	p.setPlanRoutes(dedupRouteSpecs(merged))
	for _, rs := range old {
		// 差集保护：本次 added 仍在使用的路由绝不删除。
		if containsRouteSpec(added, rs) {
			continue
		}
		// 建连期保底路由：任何策略切换都不得删除。
		if isProtectedBaseline(windowsBaselineID(rs), baseline, needed) {
			continue
		}
		if err := p.deleteRouteSpec(rs); err != nil {
			logger.WithStage(logger.StageTUN).Warnf("旧策略路由清理失败，保留并存待下次清理: %v", err)
		} else {
			p.setPlanRoutes(removeRouteSpec(p.planRoutes(), rs))
		}
	}
	logger.WithStage(logger.StageTUN).Infof("Windows 策略路由已应用（降级模式）mode=%q routes=%d", plan.RequestedMode, len(added))
	return nil
}

// sameRouteSpec 判断两条路由是否为同一条 netsh 路由（Dest + OnInterface + Via 三元组）。
// Via 用 net.IP.Equal 比较，兼容 4/16 字节表示差异；Dest 用规范化 CIDR 字符串比较。
func sameRouteSpec(a, b routeSpec) bool {
	return a.Dest.String() == b.Dest.String() &&
		a.OnInterface == b.OnInterface &&
		a.Via.Equal(b.Via)
}

// containsRouteSpec 判断 routes 中是否已含与 target 相同的路由（三元组匹配）。
func containsRouteSpec(routes []routeSpec, target routeSpec) bool {
	for _, rs := range routes {
		if sameRouteSpec(rs, target) {
			return true
		}
	}
	return false
}

// dedupRouteSpecs 按三元组去重，保留首次出现的顺序。
func dedupRouteSpecs(routes []routeSpec) []routeSpec {
	out := make([]routeSpec, 0, len(routes))
	for _, rs := range routes {
		if !containsRouteSpec(out, rs) {
			out = append(out, rs)
		}
	}
	return out
}

// removeRouteSpec 按 Dest+Iface+Via 移除一条记录，避免误删同目标的其它路由。
func removeRouteSpec(routes []routeSpec, target routeSpec) []routeSpec {
	out := make([]routeSpec, 0, len(routes))
	for _, rs := range routes {
		if sameRouteSpec(rs, target) {
			continue
		}
		out = append(out, rs)
	}
	return out
}

// ClearPlan 幂等清理 Windows 降级策略路由；与 Restore 互不干扰。
func (p *windowsPlatform) ClearPlan() error {
	routes := p.planRoutes()
	var firstErr error
	for i := len(routes) - 1; i >= 0; i-- {
		if err := p.deleteRouteSpec(routes[i]); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	p.setPlanRoutes(nil)
	return firstErr
}

// Capability 明确上报 Windows 无源选路、无法热切换 global。
func (p *windowsPlatform) Capability() PlatformCapability {
	return PlatformCapability{
		SourceBasedRouting: false,
		CanHotSwitchGlobal: false,
		Note: "Windows 无 source-based routing：global 降级为主表默认路由 + LAN 例外" +
			"（服务端/32 + 3 条私网段）；不添加网关/SSH 对端 /32 钉住（会压过 LAN 例外 " +
			"导致内网不通），无法完全保护 SSH 回包，建议物理控制台操作",
	}
}

// 编译期断言：windowsPlatform 额外满足可选 PlatformExecutor 接口。
var _ PlatformExecutor = (*windowsPlatform)(nil)
