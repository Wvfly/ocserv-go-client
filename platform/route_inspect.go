// Package platform —— 只读路由反查能力（可选接口 + 纯解析函数，无 build tag）。
//
// 背景：Web 管理页「当前生效路由」需要反映系统路由表里这条路由是否真的存在，
// 而不是根据策略 apply_status 推断。Windows 降级 global 策略的常见状态
// partial_reconnect 只说明 SSH 回包保护不完整，路由本身已落地可转发；
// 用整条策略的状态套到每条路由上会把已生效路由误显示成「待应用」。
//
// RouteInspector 是主 Platform 接口之外的**可选**能力：既有 mock 只实现 Platform，
// 通过类型断言获取不到时自动降级为乐观展示，零回归。
// 本文件只含接口、能力探测与纯文本解析；平台命令/系统调用放在 *_goos.go。
package platform

import (
	"net"
	"strings"
)

// RouteInspector 是「查询系统 IPv4 路由表」的可选只读能力。
//
// 选择批量接口 ActiveRouteCIDRs 而非逐条 HasIPv4Route 的理由：
//   - 一次快照有 N 条路由，逐条接口在缺乏内层缓存时会触发 N 次 netsh / netlink
//     查询；批量接口只需一次系统查询，之后每条路由做 O(1) map 查表；
//   - 返回值天然就是「此刻系统路由表的 CIDR 集合」，可直接作为策略变更后的
//     缓存快照，调用方无需再拼装逐条结果；
//   - 语义更清晰：调用方拿到的是集合，而非无法区分「没有」与「查不到」的布尔值。
//
// 约定：查询成功返回非 nil map（可能为空，表示系统确实没有匹配路由）；
// 查询失败（命令执行错误 / 系统调用失败）返回 nil，供上层降级为乐观展示。
// 实现只允许运行 show / 读取类查询，绝不修改系统路由。
type RouteInspector interface {
	ActiveRouteCIDRs() map[string]bool
}

// AsRouteInspector 从主 Platform 值上安全获取只读反查能力。
// 未实现时返回 (nil, false)，调用方应降级为乐观展示，不得因此拒绝服务。
func AsRouteInspector(pf any) (RouteInspector, bool) {
	if pf == nil {
		return nil, false
	}
	ins, ok := pf.(RouteInspector)
	return ins, ok
}

// canonicalCIDR 把 CIDR 文本规范化为 net.IPNet.String() 形式（如 10.10.5.0/24）。
// 解析失败或 IPv6 返回 ("", false)；本期策略与反查均只覆盖 IPv4。
func canonicalCIDR(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	_, n, err := net.ParseCIDR(s)
	if err != nil || n == nil || n.IP.To4() == nil {
		return "", false
	}
	return n.String(), true
}

// parseNetshRouteCIDRs 从 `netsh interface ipv4 show route` 输出中提取所有目标 CIDR。
//
// 典型输出（英文系统）：
//
//	Publish  Type      Destination      Metric  NextHop
//	Yes      Manual    0.0.0.0/0         1       On-link
//	Yes      Manual    10.10.5.0/24      256     On-link
//	Yes      Manual    192.168.1.1/32    256     192.168.1.1
//
// 每行只取第一个可解析的 IPv4 CIDR 作为 Destination；NextHop 的 "On-link"、
// 裸网关 IP、Metric 数字都不带 "/"，不会被误收。接口名/网关精确匹配不在本层做：
// 展示层关心的是「这条网段是否出现在系统路由表」，而非具体走哪块网卡，
// 这与 parseDefaultRoute 的「找默认网关」职责明确区分。
//
// 额外兼容旧式 route print 两列写法（Destination=0.0.0.0, Mask=0.0.0.0）：
// 一行没有 CIDR token 时，若前两个字段都是合法 IPv4，则按目的+掩码合成 CIDR。
// 掩码必须连续，net.IPMask.Size() 返回的 bits!=32 一律跳过。
func parseNetshRouteCIDRs(output string) map[string]bool {
	out := make(map[string]bool)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		found := false
		for _, f := range fields {
			if cidr, ok := canonicalCIDR(f); ok {
				out[cidr] = true
				found = true
				break
			}
		}
		if found || len(fields) < 2 {
			continue
		}
		dest := net.ParseIP(fields[0])
		maskIP := net.ParseIP(fields[1])
		if dest == nil || dest.To4() == nil || maskIP == nil || maskIP.To4() == nil {
			continue
		}
		mask := net.IPMask(maskIP.To4())
		if ones, bits := mask.Size(); bits != 32 || ones < 0 {
			continue
		}
		out[(&net.IPNet{IP: dest.To4().Mask(mask), Mask: mask}).String()] = true
	}
	return out
}
