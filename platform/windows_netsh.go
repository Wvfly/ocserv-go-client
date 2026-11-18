//go:build windows
// +build windows

// Package platform —— netsh 命令构造/执行、物理默认网关解析、DNS 命令序列。
// 设计要点：每条命令做成纯函数 build*Args（便于单测），执行统一走可注入的
// netshRunner / commandRunner；失败只看 exit code，不解析本地化文本。
package platform

import (
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/govpn/ocserv-go-client/logger"
)

// netshRunner 执行 netsh 参数序列并返回合并输出；可注入以便离线单测。
type netshRunner func(args ...string) ([]byte, error)

// commandRunner 执行任意外部命令；注入后可捕获 netsh 与 ipconfig 的全部调用。
type commandRunner func(name string, args ...string) ([]byte, error)

// defaultCommandRunner 是真实实现：参数以切片传递，绝不使用 sh -c 式拼接。
var defaultCommandRunner commandRunner = func(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// newDefaultNetshRunner 把 commandRunner 包装成 netshRunner。
func newDefaultNetshRunner(cr commandRunner) netshRunner {
	return func(args ...string) ([]byte, error) { return cr("netsh", args...) }
}

// validIfaceName 白名单：仅字母数字、空格、下划线、连字符，长度 1..64。
// 从根上阻断命令注入（引号、&、|、换行、分号等一概拒绝）。
var validIfaceName = regexp.MustCompile(`^[A-Za-z0-9 _-]{1,64}$`)

// validateInterfaceName 校验接口名合法性。
func validateInterfaceName(name string) error {
	if !validIfaceName.MatchString(name) {
		return fmt.Errorf("%w: 非法适配器名 %q（仅允许字母、数字、空格、下划线、连字符，长度 1-64）", ErrTunnelSetup, name)
	}
	return nil
}

// quoted 返回带双引号的接口名，供 netsh 的 subinterface/interface 参数使用。
func quoted(name string) string { return `"` + name + `"` }

// named 返回 netsh 的 name="..." 形式参数。
func named(name string) string { return `name="` + name + `"` }

// maskString 把 net.IPMask 规范成点分十进制掩码（4 字节掩码可正确转成 255.255.255.0）。
func maskString(mask net.IPMask) string {
	if v4 := net.IP(mask).To4(); v4 != nil {
		return v4.String()
	}
	return net.IP(mask).String()
}

// buildSetAddressArgs: netsh interface ipv4 set address name="X" static IP MASK
func buildSetAddressArgs(name string, ip net.IP, mask net.IPMask) []string {
	if !validIfaceName.MatchString(name) || ip == nil || ip.To4() == nil || mask == nil {
		return nil
	}
	return []string{"interface", "ipv4", "set", "address", named(name), "static", ip.To4().String(), maskString(mask)}
}

// buildSetMTUArgs: netsh interface ipv4 set subinterface "X" mtu=N store=persistent
func buildSetMTUArgs(name string, mtu int) []string {
	if !validIfaceName.MatchString(name) || mtu <= 0 {
		return nil
	}
	return []string{"interface", "ipv4", "set", "subinterface", quoted(name), fmt.Sprintf("mtu=%d", mtu), "store=persistent"}
}

// buildSetMetricArgs: netsh interface ipv4 set interface "X" metric=1（使 DNS/路由优先）
func buildSetMetricArgs(name string) []string {
	if !validIfaceName.MatchString(name) {
		return nil
	}
	return []string{"interface", "ipv4", "set", "interface", quoted(name), "metric=1"}
}

// buildRouteArgs: netsh interface ipv4 {add|delete} route CIDR "iface" [via]
// via 为空表示 on-link（无下一跳），用于网关例外与直连路由。
func buildRouteArgs(verb, cidr, name, via string) []string {
	if (verb != "add" && verb != "delete") || !validIfaceName.MatchString(name) || cidr == "" {
		return nil
	}
	args := []string{"interface", "ipv4", verb, "route", cidr, quoted(name)}
	if via != "" {
		args = append(args, via)
	}
	return args
}

// buildDNSArgs: 主用 set ... static IP primary validate=no；备用 add ... IP index=N validate=no。
func buildDNSArgs(name string, servers []net.IP) [][]string {
	if !validIfaceName.MatchString(name) || len(servers) == 0 {
		return nil
	}
	var out [][]string
	for i, s := range servers {
		if s == nil || s.To4() == nil {
			return nil
		}
		if i == 0 {
			out = append(out, []string{"interface", "ipv4", "set", "dnsservers", named(name), "static", s.To4().String(), "primary", "validate=no"})
		} else {
			out = append(out, []string{"interface", "ipv4", "add", "dnsservers", named(name), s.To4().String(), fmt.Sprintf("index=%d", i+1), "validate=no"})
		}
	}
	return out
}

// buildRestoreAddressArgs: netsh interface ipv4 set address name="X" dhcp
func buildRestoreAddressArgs(name string) []string {
	if !validIfaceName.MatchString(name) {
		return nil
	}
	return []string{"interface", "ipv4", "set", "address", named(name), "dhcp"}
}

// buildRestoreDNSArgs: netsh interface ipv4 set dnsservers name="X" dhcp
func buildRestoreDNSArgs(name string) []string {
	if !validIfaceName.MatchString(name) {
		return nil
	}
	return []string{"interface", "ipv4", "set", "dnsservers", named(name), "dhcp"}
}

// netshRunnerOrDefault 返回执行器：优先注入的 runner，否则用真实 netsh。
func (p *windowsPlatform) netshRunnerOrDefault() netshRunner {
	if p.runner != nil {
		return p.runner
	}
	return newDefaultNetshRunner(p.commandRunnerOrDefault())
}

// commandRunnerOrDefault 返回外部命令执行器：优先注入，否则用真实 exec。
func (p *windowsPlatform) commandRunnerOrDefault() commandRunner {
	if p.cmdRunner != nil {
		return p.cmdRunner
	}
	return defaultCommandRunner
}

// runNetsh 统一执行 netsh；失败包裹 ErrTunnelSetup（退出码 6）。
// 只判断 exit code，不解析本地化错误文本；原始 output 保留在日志/错误中供排障。
func (p *windowsPlatform) runNetsh(r netshRunner, args ...string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: 空 netsh 命令", ErrTunnelSetup)
	}
	out, err := r(args...)
	joined := strings.Join(args, " ")
	if err != nil {
		return fmt.Errorf("%w: netsh %s 失败: %v, output=%s", ErrTunnelSetup, joined, err, strings.TrimSpace(string(out)))
	}
	logger.WithStage(logger.StageTUN).Debugf("netsh %s -> %s", joined, strings.TrimSpace(string(out)))
	return nil
}

// flushDNS 刷新解析缓存；通过 commandRunner 注入，便于单测捕获调用。
func (p *windowsPlatform) flushDNS() error {
	out, err := p.commandRunnerOrDefault()("ipconfig", "/flushdns")
	if err != nil {
		return fmt.Errorf("%w: ipconfig /flushdns 失败: %v, output=%s", ErrTunnelSetup, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// parseDefaultRoute 从 `netsh interface ipv4 show route` 输出里解析默认网关与路由 metric。
// 只认字段形态（0.0.0.0/0 或 0.0.0.0 0.0.0.0），不依赖本地化表头文字。
func parseDefaultRoute(output string) (gw net.IP, metric string, ok bool) {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		isDefault := false
		for _, f := range fields {
			if f == "0.0.0.0/0" {
				isDefault = true
				break
			}
		}
		if !isDefault && fields[0] == "0.0.0.0" &&
			(fields[1] == "0.0.0.0" || strings.HasPrefix(fields[1], "0.0.0.0/")) {
			isDefault = true
		}
		if !isDefault {
			continue
		}
		// 从该行找第一个非 0.0.0.0 的 IPv4 作为网关（跳过 CIDR 与 metric 数字）。
		for _, f := range fields {
			ip := net.ParseIP(f)
			if ip != nil && ip.To4() != nil && !ip.IsUnspecified() && !strings.Contains(f, "/") {
				gw = ip.To4()
				break
			}
		}
		if gw == nil {
			continue
		}
		// metric 是该行第一个纯数字字段。
		for _, f := range fields {
			if _, e := strconv.Atoi(f); e == nil {
				metric = f
				break
			}
		}
		return gw, metric, true
	}
	return nil, "", false
}

// parseInterfaceIndex 从 `netsh interface ipv4 show interfaces` 输出里找接口索引。
// 优先匹配与默认路由 metric 相同的接口；否则取第一个非 Loopback 的已连接接口索引。
func parseInterfaceIndex(output, metric string) string {
	fallback := ""
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		idx := fields[0]
		if _, e := strconv.Atoi(idx); e != nil {
			continue
		}
		if idx == "1" { // Loopback Pseudo-Interface 1
			continue
		}
		if fallback == "" {
			fallback = idx
		}
		if metric != "" && fields[1] == metric {
			return idx
		}
	}
	return fallback
}

// findPhysicalGateway 解析当前物理默认网关及其接口索引，供 full tunnel 的 gw/32 例外路由使用。
func findPhysicalGateway(r netshRunner) (net.IP, string, error) {
	out, err := r("interface", "ipv4", "show", "route")
	if err != nil {
		return nil, "", fmt.Errorf("读取 IPv4 路由表失败: %v", err)
	}
	gw, metric, ok := parseDefaultRoute(string(out))
	if !ok {
		return nil, "", fmt.Errorf("未找到 IPv4 默认网关")
	}
	ifaces, ifErr := r("interface", "ipv4", "show", "interfaces")
	if ifErr != nil {
		// 网关已拿到，接口索引缺失时降级：由调用方 Warn 并跳过例外路由。
		return gw, "", nil
	}
	return gw, parseInterfaceIndex(string(ifaces), metric), nil
}
