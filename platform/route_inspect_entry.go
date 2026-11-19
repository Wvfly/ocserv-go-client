// Package platform —— Windows 路由残留识别的纯函数（无 build tag，跨平台可单测）。
//
// 背景（真机 bug）：切 global_exclude_lan 后系统残留 192.168.0.0/8（掩码 255.0.0.0），
// 期望的 192.168.0.0/16 因 netsh 报“对象已存在”被旧幂等逻辑无条件跳过。
// 微软 netsh 判重依据是「相同 destination+mask+gateway」，因此掩码不同的更宽残留
// 会与期望 CIDR 冲突。本文件提供：
//   - parseNetshRouteEntries：解析 `netsh interface ipv4 show route` 输出，保留每条
//     路由的原始 CIDR 文本（用于精确 delete）与下一跳网关；
//   - hasExactRouteCIDR：判断系统是否已有「完全相同 CIDR」的路由（幂等命中）；
//   - findStaleWiderLANRoutes：严格筛出「掩码更宽 + 同网关 + 覆盖期望网段」的疑似残留。
//
// 设计红线：判定宁可保守（漏删、告警跳过）也绝不误删用户手工添加的合法路由，
// 默认路由 0.0.0.0/0 在任何情况下都不会被识别为残留。
package platform

import (
	"net"
	"strings"
)

// netshRouteEntry 是从 `netsh interface ipv4 show route` 解析出的一条 IPv4 路由。
type netshRouteEntry struct {
	RawCIDR string     // show route 中的原始 CIDR token（如 192.168.0.0/8），delete 需按原文匹配
	CIDR    string     // 规范化后的 net.IPNet.String()（如 192.0.0.0/8），用于精确比对
	Net     *net.IPNet // 规范化后的网络对象
	NextHop string     // 下一跳网关 IPv4；on-link 记为 "on-link"，无法解析为空
}

// parseNetshRouteEntries 解析 netsh show route 文本，逐行提取首条合法 IPv4 CIDR 及其
// 下一跳。典型输出（英文/中文系统均覆盖）：
//
//	Publish  Type      Destination      Metric  NextHop
//	Yes      Manual    0.0.0.0/0         1       On-link
//	Yes      Manual    192.168.0.0/8     256     10.88.36.1
//	是       手动       192.168.0.0/8    256     在链路上
//
// 只取每行第一个 CIDR token 作为 Destination；其后字段里第一个裸 IPv4 作为 NextHop，
// "On-link"/"在链路上" 统一记作 "on-link"。Metric 数字与 CIDR token 不会被误认成网关。
func parseNetshRouteEntries(output string) []netshRouteEntry {
	var out []netshRouteEntry
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		found := false
		for i, f := range fields {
			normalized, ok := canonicalCIDR(f)
			if !ok {
				continue
			}
			_, network, err := net.ParseCIDR(strings.TrimSpace(f))
			if err != nil || network == nil || network.IP.To4() == nil {
				continue
			}
			out = append(out, netshRouteEntry{
				RawCIDR: strings.TrimSpace(f),
				CIDR:    normalized,
				Net:     network,
				NextHop: parseNetshNextHop(fields[i+1:]),
			})
			found = true
			break // 每行只取第一个 CIDR 作为目标网段
		}
		if found {
			continue
		}
		// 兼容“网络地址 + 网络掩码”两列写法（route print 风格）：
		// 前两个字段是合法 IPv4 且第二个是连续掩码时，合成 CIDR，网关取第三列起。
		if len(fields) < 2 {
			continue
		}
		dest := net.ParseIP(fields[0])
		maskIP := net.ParseIP(fields[1])
		if dest == nil || dest.To4() == nil || maskIP == nil || maskIP.To4() == nil {
			continue
		}
		mask := net.IPMask(maskIP.To4())
		ones, bits := mask.Size()
		if bits != 32 || ones < 0 {
			continue
		}
		network := &net.IPNet{IP: dest.To4().Mask(mask), Mask: mask}
		out = append(out, netshRouteEntry{
			RawCIDR: network.String(),
			CIDR:    network.String(),
			Net:     network,
			NextHop: parseNetshNextHop(fields[2:]),
		})
	}
	return out
}

// parseNetshNextHop 从 CIDR token 之后的字段里提取下一跳网关。
func parseNetshNextHop(fields []string) string {
	for _, f := range fields {
		lower := strings.ToLower(strings.TrimSpace(f))
		if lower == "on-link" || strings.Contains(f, "在链路上") {
			return "on-link"
		}
		if strings.Contains(f, "/") { // 跳过其它 CIDR token
			continue
		}
		if ip := net.ParseIP(f); ip != nil && ip.To4() != nil {
			return ip.To4().String()
		}
	}
	return ""
}

// hasExactRouteCIDR 判断系统路由条目里是否已有「完全相同 CIDR」的路由。
// 比较用规范化 CIDR（net.IPNet.String()），与 addPlanRouteIdempotent 使用的 dest.String()
// 口径一致；用户手工添加的同 CIDR 路由也在此命中，从而被幂等跳过、不被删除。
func hasExactRouteCIDR(entries []netshRouteEntry, cidr string) bool {
	for _, e := range entries {
		if e.CIDR == cidr {
			return true
		}
	}
	return false
}

// findStaleWiderLANRoutes 从系统条目中筛出「疑似本项目旧掩码残留」，判据全部满足：
//  1. 期望网段本身是 IPv4 非默认、且属于 RFC1918 私网（LAN 例外天然满足）；
//  2. 候选是 IPv4 非默认、且掩码比期望更宽（ones 更小）——只清更宽的旧路由，
//     更窄的 /24 等是用户可能故意添加的精确路由，绝不触碰；
//  3. 候选网段覆盖期望网段的网络地址（如 192.0.0.0/8 ⊃ 192.168.0.0/16）；
//  4. 候选下一跳网关与本次 via 完全一致（不同网关的一律不删，避免误删他人）。
//
// 默认路由 0.0.0.0/0（ones==0）在任何情况下都会被第 2 条排除，绝不作为残留。
// via 为空或非法时返回 nil（无法确认归属，保守不删）。
func findStaleWiderLANRoutes(entries []netshRouteEntry, want net.IPNet, via string) []netshRouteEntry {
	viaIP := net.ParseIP(via)
	if viaIP == nil || viaIP.To4() == nil {
		return nil
	}
	wantIP := want.IP.To4()
	wantOnes, wantBits := want.Mask.Size()
	if wantIP == nil || wantBits != 32 || wantOnes <= 0 || !isIPv4PrivateNet(&want) {
		return nil
	}
	wantCIDR := want.String()
	var out []netshRouteEntry
	for _, e := range entries {
		if e.Net == nil || e.CIDR == wantCIDR {
			continue
		}
		ones, bits := e.Net.Mask.Size()
		// 候选必须是非默认 IPv4，且掩码严格更宽（更窄的路由一律保留）。
		if bits != 32 || ones <= 0 || ones >= wantOnes {
			continue
		}
		if !e.Net.Contains(wantIP) {
			continue
		}
		hop := net.ParseIP(e.NextHop)
		if hop == nil || !hop.Equal(viaIP) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// isIPv4PrivateNet 判断网段是否完整落在 RFC1918 私网块（10/8、172.16/12、192.168/16）内。
// 要求自身前缀不短于私网块且网络地址落在块内，避免把包含私网的更宽公网段误判为私网。
func isIPv4PrivateNet(n *net.IPNet) bool {
	if n == nil || n.IP == nil || n.IP.To4() == nil || n.Mask == nil {
		return false
	}
	ones, bits := n.Mask.Size()
	if bits != 32 || ones <= 0 {
		return false
	}
	for _, block := range [...]string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		_, private, err := net.ParseCIDR(block)
		if err != nil {
			continue
		}
		blockOnes, _ := private.Mask.Size()
		if ones >= blockOnes && private.Contains(n.IP) {
			return true
		}
	}
	return false
}
