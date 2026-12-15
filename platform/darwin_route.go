//go:build darwin
// +build darwin

// Package platform —— macOS(darwin) 路由层（T02）。
//
// 本文件实现 /sbin/route 落地：建连期 AddRoutes、降级计划 ApplyPlan、
// 计划清理 ClearPlan，以及一组纯函数（命令构造/输出解析/差集）。
// 所有写命令经 p.runnerOrDefault()（可注入 fake，零系统副作用）；
// 纯函数不访问系统，便于 macOS runner 上离线单测。
//
// 红线（H1）：任何 0.0.0.0/0 默认路由都不走 AddRoutes / TunnelRoutes；
// global 类的默认路由只在 ApplyPlan 最后一步、且服务端 /32 + LAN 例外先钉
// 物理网关之后才下发（见 realApplyPlan）。
package platform

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/model"
)

// darwinRoute 是 /sbin/route 落地使用的一条规范化路由。
type darwinRoute struct {
	dest   net.IPNet // 目的网段
	via    net.IP    // nil = on-link（-interface）
	iface  string    // utunX 或物理接口（en0/en1…）
	metric int       // 0 = 不指定
}

// routeSpec 是 darwinRoute 的记账别名。
// darwinPlatform.addedRoutes / planRoutes 与命令构造函数共用同一身份表示
// （CIDR + iface + via），避免两套类型之间反复转换导致 undo 身份漂移。
type routeSpec = darwinRoute

// routeTailArgs 返回 add/delete 共用的身份参数尾段，保证两者严格对称：
//
//	on-link（via==nil）：   -interface <iface>
//	经网关（via!=nil）：    <via.String()>          （iface 省略，由网关决定出口）
//
// metric>0 时统一在末尾追加 "metric <n>"（macOS 无精确等价语义时 0 值不追加）。
// 纯函数，无 I/O。
func routeTailArgs(r darwinRoute) []string {
	args := make([]string, 0, 4)
	if r.via != nil && r.via.To4() != nil {
		// 经网关：macOS `route -n add <cidr> <gw>`，出口由网关所在网段决定。
		args = append(args, r.via.To4().String())
	} else {
		// on-link：显式 -interface，走 utun 或物理口。
		args = append(args, "-interface", r.iface)
	}
	if r.metric > 0 {
		args = append(args, "metric", strconv.Itoa(r.metric))
	}
	return args
}

// buildRouteAddCmd 构造：route -n add <cidr> <tail...>。
// on-link → `route -n add <cidr> -interface <iface>`；
// 经网关 → `route -n add <cidr> <gw>`。纯函数，确定性，无 I/O。
func buildRouteAddCmd(r darwinRoute) (string, []string) {
	args := make([]string, 0, 2+4)
	args = append(args, "-n", "add", r.dest.String())
	args = append(args, routeTailArgs(r)...)
	return "route", args
}

// buildRouteDeleteCmd 构造：route -n delete <cidr> <tail...>（与 add 身份对称）。
// 纯函数，确定性，无 I/O。
func buildRouteDeleteCmd(r darwinRoute) (string, []string) {
	args := make([]string, 0, 2+4)
	args = append(args, "-n", "delete", r.dest.String())
	args = append(args, routeTailArgs(r)...)
	return "route", args
}

// darwinSplitDefaultRoutes 把跨平台统一的 0.0.0.0/0 拆成两条 /1 on-link 路由。
//
// 根因：macOS 的 configd 管理着物理默认路由（如 default → en0），
// `route -n add 0.0.0.0/0 -interface utunX` 会与现有默认路由冲突被内核拒绝
// （报 "File exists"），而 darwinRouteExists 又把这个错误当幂等成功吞掉 →
// 隧道默认路由从未真正生效，外网继续走物理网卡。
//
// 业界标准解法（wireguard-go、EasyTier 等 macOS 客户端）：安装 0.0.0.0/1 与
// 128.0.0.0/1 两条 on-link 路由。二者并集 == 0.0.0.0/0，但 /1 前缀比 /0 更长，
// 按最长前缀匹配自动优先于物理默认路由；物理默认路由原样保留作兜底，
// 断开时只删这两条 /1，无需恢复默认路由。
//
// 纯函数，无 I/O。
func darwinSplitDefaultRoutes(iface string) []darwinRoute {
	return []darwinRoute{
		{dest: net.IPNet{IP: net.IPv4(0, 0, 0, 0), Mask: net.CIDRMask(1, 32)}, iface: iface},
		{dest: net.IPNet{IP: net.IPv4(128, 0, 0, 0), Mask: net.CIDRMask(1, 32)}, iface: iface},
	}
}

// parseRouteGetDefault 解析 `route -n get default` 文本，抓 gateway/interface 两行。
// 容忍前导空格与 CRLF；gateway 缺失或非法、iface 为空均返回 error。
//
// 真实输出形如：
//
//	   route to: default
//	destination: default
//	       mask: default
//	    gateway: 192.168.1.1
//	  interface: en0
//	      flags: <UP,GATEWAY,DONE,STATIC>
func parseRouteGetDefault(output []byte) (gw net.IP, iface string, err error) {
	var gatewaySeen, ifaceSeen bool
	for _, raw := range strings.Split(string(output), "\n") {
		line := strings.TrimSpace(raw) // 去掉前导空格、行尾 \r（CRLF）
		switch {
		case strings.HasPrefix(line, "gateway:"):
			val := strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
			ip := net.ParseIP(val)
			if ip == nil {
				return nil, "", fmt.Errorf("解析物理网关失败：非法 gateway 值 %q", val)
			}
			if v4 := ip.To4(); v4 != nil {
				ip = v4 // 统一归一化为 4 字节，供身份判等使用
			}
			gw, gatewaySeen = ip, true
		case strings.HasPrefix(line, "interface:"):
			iface, ifaceSeen = strings.TrimSpace(strings.TrimPrefix(line, "interface:")), true
		}
	}
	if !gatewaySeen || gw == nil {
		return nil, "", fmt.Errorf("解析物理网关失败：未找到 gateway 行")
	}
	if !ifaceSeen || iface == "" {
		return nil, "", fmt.Errorf("解析物理网关失败：未找到非空 interface 行")
	}
	return gw, iface, nil
}

// darwinRouteKey 返回一条路由的身份：CIDR(dest.String()) + iface + via 归一化。
// via 用 To4().String() 归一化，nil 用空串；与 diffRoutes 的判等口径一致。
func darwinRouteKey(r darwinRoute) string {
	via := ""
	if r.via != nil {
		if v4 := r.via.To4(); v4 != nil {
			via = v4.String()
		} else {
			via = r.via.String()
		}
	}
	return r.dest.String() + "|" + r.iface + "|" + via
}

// diffRoutes 计算先加后删差集（身份 = CIDR + iface + via）：
// 返回 old 中身份不在 added 的路由（需删除），保持 old 顺序。纯函数。
func diffRoutes(old, added []darwinRoute) []darwinRoute {
	inAdded := make(map[string]struct{}, len(added))
	for _, r := range added {
		inAdded[darwinRouteKey(r)] = struct{}{}
	}
	var out []darwinRoute
	for _, r := range old {
		if _, ok := inAdded[darwinRouteKey(r)]; !ok {
			out = append(out, r)
		}
	}
	return out
}

// dedupDarwinRoutes 按身份去重，保留首次出现顺序（防止 planRoutes 记两份副本）。
func dedupDarwinRoutes(routes []darwinRoute) []darwinRoute {
	out := make([]darwinRoute, 0, len(routes))
	seen := make(map[string]struct{}, len(routes))
	for _, r := range routes {
		k := darwinRouteKey(r)
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, r)
	}
	return out
}

// darwinRouteExists 判定 runner 的输出/错误是否表示“路由已存在”（幂等命中）。
// macOS route 在重复添加时向 stderr 写 "File exists" / "already in table"。
func darwinRouteExists(out []byte, err error) bool {
	blob := strings.ToLower(string(out))
	if err != nil {
		blob += " " + strings.ToLower(err.Error())
	}
	return strings.Contains(blob, "file exists") ||
		strings.Contains(blob, "already in table") ||
		strings.Contains(blob, "eexist") ||
		strings.Contains(blob, "entry exists")
}

// warnAndRecord 同时写日志与 p.warnings（ApplyWarner 降级原因）。
// 调用方须已持有 p.routeMu（ApplyPlan/回滚路径均在锁内调用）。
func (p *darwinPlatform) warnAndRecord(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	p.warnings = append(p.warnings, msg)
	logger.WithStage(logger.StageTUN).Warn(msg)
}

// addRoutesIface 解析建连期路由的出口接口名：优先 p.devName（water 取回的真实名），
// 未设置时回退 dev.Name()。不做 utun 名校验（TUN 创建时已在 realCreateTUN 校验）。
func (p *darwinPlatform) addRoutesIface(dev TUNDevice) string {
	if p != nil && p.devName != "" {
		return p.devName
	}
	if dev != nil {
		return dev.Name()
	}
	return ""
}

// realAddRoutes 逐条下发 model.Route（H1：拒绝 0.0.0.0/0），并登记 p.addedRoutes。
// 持 p.routeMu；EEXIST 已存在则跳过且不记账（Restore 不误删他人/内核路由）。
func (p *darwinPlatform) realAddRoutes(dev TUNDevice, routes []model.Route) error {
	p.routeMu.Lock()
	defer p.routeMu.Unlock()

	iface := p.addRoutesIface(dev)
	added := 0
	for _, r := range routes {
		// H1 红线：服务端误下发的裸 0.0.0.0/0 绝不进主表。
		// Warn + 跳过，不执行、不记账、不返回错误（兼容旧调用方）。
		if IsDefaultRouteV4(&model.Route{Dest: r.Dest}) {
			logger.WithStage(logger.StageTUN).Warnf(
				"拒绝将默认路由 %s 加入主表（保护 SSH）；如全局代理请用 --route-mode global 策略路由", r.Dest.String())
			continue
		}

		dr := darwinRoute{dest: r.Dest, iface: iface}
		if r.Via != nil {
			if v4 := r.Via.To4(); v4 != nil {
				dr.via = v4 // 仅 IPv4 网关合法
			}
		}
		name, args := buildRouteAddCmd(dr)
		out, err := p.runnerOrDefault()(name, args...)
		if err != nil {
			if darwinRouteExists(out, err) {
				logger.WithStage(logger.StageTUN).Debugf("路由 %s 已存在，跳过记录（Restore 不会删除）", r.Dest.String())
				continue
			}
			return fmt.Errorf("%w: 添加路由 %s 失败: %v（%s）", ErrTunnelSetup, r.Dest.String(), err, strings.TrimSpace(string(out)))
		}
		p.addedRoutes = append(p.addedRoutes, dr)
		added++
	}
	logger.WithStage(logger.StageTUN).Infof("已添加 %d 条路由（darwin）", added)
	return nil
}

// undoDarwinRoutes 逆序删除本轮已成功下发的路由；单项失败仅告警并继续。
func (p *darwinPlatform) undoDarwinRoutes(undo []darwinRoute) {
	for i := len(undo) - 1; i >= 0; i-- {
		name, args := buildRouteDeleteCmd(undo[i])
		out, err := p.runnerOrDefault()(name, args...)
		if err != nil {
			logger.WithStage(logger.StageTUN).Warnf("路由回滚删除 %s 失败: %v（%s）",
				undo[i].dest.String(), err, strings.TrimSpace(string(out)))
		}
	}
}

// realApplyPlan 原子应用 cap 零值降级计划（route_plan.go:215-234 产出）。
// 持 p.routeMu（不嵌套调用 realClearPlan）；严格有序：
//
//	(a) 解析物理网关 route -n get default → 缓存 excludedGW/excludedIface（失败只 Warn 不阻断）
//	(b) 先钉 ExcludeRoutes（服务端 /32 因切片顺序最先落地，经物理网关）
//	(c) 隧道路由 TunnelRoutes（二次 H1 拦截 0.0.0.0/0，走 utun）
//	(d) 默认路由最后加（仅 plan.DefaultRoute != nil）
//	(e) 全部 add 成功后删差集，合并去重回写 planRoutes
//	(f) 任一步 add 失败逆序 undo，不修改 planRoutes
func (p *darwinPlatform) realApplyPlan(plan *RoutePlan) error {
	if plan == nil {
		return fmt.Errorf("策略路由: 计划为空")
	}
	p.routeMu.Lock()
	defer p.routeMu.Unlock()

	// 每轮开头清空上一轮降级警告，避免 partial 原因跨轮残留。
	p.warnings = nil
	if p.devName == "" {
		return fmt.Errorf("%w: 策略路由 TUN 未就绪（devName 为空）", ErrTunnelSetup)
	}

	var added []darwinRoute // 本轮所有成功落地（含 EEXIST 命中）的路由 → 新 planRoutes
	var undo []darwinRoute  // 本轮真正由我们新建的路由 → 失败回滚逆序删除

	// addOne 统一执行 add：EEXIST 命中登记到 added（差集不误删）但不进 undo（不删他人路由）。
	addOne := func(r darwinRoute) error {
		name, args := buildRouteAddCmd(r)
		out, err := p.runnerOrDefault()(name, args...)
		if err != nil {
			if darwinRouteExists(out, err) {
				p.warnAndRecord("路由 %s 已存在，按幂等跳过（本次不代为清理）", r.dest.String())
				added = append(added, r)
				return nil
			}
			return fmt.Errorf("%w: 添加路由 %s 失败: %v（%s）", ErrTunnelSetup, r.dest.String(), err, strings.TrimSpace(string(out)))
		}
		added = append(added, r)
		undo = append(undo, r)
		return nil
	}
	fail := func(err error) error {
		p.undoDarwinRoutes(undo) // (f) 逆序回滚，不修改 p.planRoutes
		return err
	}

	// (a) 解析物理网关：失败只 Warn 入 warnings，不阻断（tunnel_only 可接受）。
	gwOut, gwErr := p.runnerOrDefault()("route", "-n", "get", "default")
	if gwErr != nil {
		p.warnAndRecord("未找到物理网关，global 降级可能无法完整保护 SSH/DTLS: %v", gwErr)
	} else if gw, iface, perr := parseRouteGetDefault(gwOut); perr != nil {
		p.warnAndRecord("解析物理网关失败，global 降级可能无法完整保护 SSH/DTLS: %v", perr)
	} else {
		p.excludedGW, p.excludedIface = gw, iface
	}

	// (b) 先钉例外（服务端 /32 + LAN），经物理网关 / 物理口。
	for _, r := range plan.ExcludeRoutes {
		dr := darwinRoute{dest: r.Dest, iface: p.excludedIface}
		if r.Via != nil && r.Via.To4() != nil {
			dr.via = r.Via.To4()
		} else if p.excludedGW != nil {
			dr.via = p.excludedGW // 服务端 /32 与 LAN 例外走物理网关
		} else if p.excludedIface == "" {
			// 无网关也无物理口：无法钉住物理出口，跳过并上报 partial（不回滚已有路由）。
			p.warnAndRecord("例外路由 %s 缺少物理网关与接口，跳过（SSH 保护不完整）", r.Dest.String())
			continue
		}
		if err := addOne(dr); err != nil {
			return fail(fmt.Errorf("添加例外路由 %s 失败: %w", r.Dest.String(), err))
		}
	}

	// (c) 隧道路由：二次 H1 拦截 0.0.0.0/0（Warn + skip），走 utun。
	for _, r := range plan.TunnelRoutes {
		if IsDefaultRouteV4(&model.Route{Dest: r.Dest}) {
			logger.WithStage(logger.StageTUN).Warnf("拒绝将默认路由 %s 加入主表（策略路由执行层二次防护）", r.Dest.String())
			continue
		}
		dr := darwinRoute{dest: r.Dest, iface: p.devName}
		if r.Via != nil && r.Via.To4() != nil {
			dr.via = r.Via.To4()
		}
		if err := addOne(dr); err != nil {
			return fail(fmt.Errorf("添加隧道路由 %s 失败: %w", r.Dest.String(), err))
		}
	}

	// (d) 默认路由最后加（H1 顺序红线）：
	// macOS configd 会拒绝与现有默认路由冲突的 0.0.0.0/0 添加（File exists 且不生效），
	// 因此执行层用 darwinSplitDefaultRoutes 把 /0 拆成 0.0.0.0/1 + 128.0.0.0/1 两条
	// 更精确的 on-link 路由（并集覆盖整个 IPv4，按最长前缀优先于物理默认路由，且保留
	// 物理默认路由作兜底，无需删除）。plan.DefaultRoute 仍保持 /0（跨平台契约不变），
	// 由本执行层负责拆分；差集/undo 自动基于两条 /1 的身份工作。
	// macOS route 无精确 metric 语义，DefaultRouteMetric 忽略。
	if plan.DefaultRoute != nil {
		for _, dr := range darwinSplitDefaultRoutes(p.devName) {
			if err := addOne(dr); err != nil {
				return fail(fmt.Errorf("添加默认路由(split /1)失败: %w", err))
			}
		}
	}

	// (e) 先加后删差集：新计划已全量落地，再删除旧计划中不再需要的差集；
	// 删除失败只 Warn 入 warnings（保留待 ClearPlan 重试），不把整轮置 failed。
	for _, rs := range diffRoutes(p.planRoutes, added) {
		name, args := buildRouteDeleteCmd(rs)
		if out, err := p.runnerOrDefault()(name, args...); err != nil {
			p.warnAndRecord("旧策略路由清理失败，保留待下次清理: %v（%s）", err, strings.TrimSpace(string(out)))
		}
	}
	// 合并去重回写：新计划路由 = added（EEXIST 命中的也在内，避免下次误删）。
	// 先复制，避免 append 复用底层数组造成别名污染。
	p.planRoutes = dedupDarwinRoutes(added)

	logger.WithStage(logger.StageTUN).Infof("macOS 策略路由已应用 mode=%q routes=%d", plan.RequestedMode, len(p.planRoutes))
	return nil
}

// realClearPlan 持 p.routeMu 逆序删除 p.planRoutes 并清空，幂等；
// 删除失败 best-effort 收集首个错误返回（其余继续，避免残留）。
func (p *darwinPlatform) realClearPlan() error {
	p.routeMu.Lock()
	defer p.routeMu.Unlock()

	var firstErr error
	for i := len(p.planRoutes) - 1; i >= 0; i-- {
		name, args := buildRouteDeleteCmd(p.planRoutes[i])
		out, err := p.runnerOrDefault()(name, args...)
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("%w: 删除策略路由 %s 失败: %v（%s）",
				ErrTunnelSetup, p.planRoutes[i].dest.String(), err, strings.TrimSpace(string(out)))
		}
	}
	p.planRoutes = nil
	return firstErr
}
