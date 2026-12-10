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
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/windows"
	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/govpn/ocserv-go-client/logger"
)

// netshRunner 执行 netsh 参数序列并返回合并输出；可注入以便离线单测。
type netshRunner func(args ...string) ([]byte, error)

// commandRunner 执行任意外部命令；注入后可捕获 netsh 与 ipconfig 的全部调用。
type commandRunner func(name string, args ...string) ([]byte, error)

// defaultCommandRunner 是真实实现：参数以切片传递，绝不使用 sh -c 式拼接。
//
// Windows 后台进程（-D，DETACHED_PROCESS 启动）没有控制台，裸 exec 启动
// netsh/ipconfig 这类控制台程序时，系统会自动为其分配一个新控制台窗口，
// 命令结束即销毁 —— 表现为桌面终端快速闪动。切换路由模式会连续执行多条
// netsh，因而闪成一串。显式设置 CREATE_NO_WINDOW 抑制该窗口即可根治。
//
// 注意：CREATE_NO_WINDOW 与 DETACHED_PROCESS 互斥，不可同设；这里只设前者。
// CombinedOutput() 语义保持不变（捕获 stdout+stderr 供解码与排障）。
var defaultCommandRunner commandRunner = func(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd.CombinedOutput()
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

// isInterfaceIndex 判断 name 是否为纯数字的接口索引。
//
// netsh 的 route 子命令对 interface 参数有两种写法：
//   - 接口名（含字母/空格）：必须加双引号，如 "Ethernet 2"；
//   - 接口索引（纯数字，来自 `netsh interface ipv4 show interfaces` 的 Idx 列）：必须裸写，如 6。
//
// 给索引加引号会让 netsh 去找名为 "6" 的适配器并报“找不到接口”(exit 1)。
// 现场 global_exclude_lan 失败正是 `add route 10.88.36.1/32 "6"` 触发此问题。
func isInterfaceIndex(name string) bool {
	if name == "" {
		return false
	}
	for _, c := range name {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// interfaceArg 按 netsh 语义生成接口参数：索引裸写、名称加引号。
// 纯数字是 netsh 保留给索引的语法，与用户给网卡起名 "6" 的极端情况语义一致。
func interfaceArg(name string) string {
	if isInterfaceIndex(name) {
		return name
	}
	return quoted(name)
}

// decodeConsoleOutput 把 Windows 控制台命令输出转成可读 UTF-8 文本。
//
// 中文 Windows 的 netsh/ipconfig 输出是 GBK(CP936)，直接 string([]byte) 会乱码，
// 排障时看不出“对象已存在 / 找不到接口”等真实原因。
// 注意：不能用 utf8.Valid 做“已是 UTF-8 就跳过”的判断——相当一部分 GBK 双字节
// 序列碰巧满足 UTF-8 编码规则，会被误判为合法 UTF-8 而跳过解码、继续乱码。
// 因此这里只对纯 ASCII 直通；凡含非 ASCII 字节一律按 GBK 解码（netsh 是传统
// 控制台程序，跟随系统 ACP，中文系统即 CP936）。解码失败降级原文，不改变错误链。
func decodeConsoleOutput(b []byte) string {
	s := strings.TrimSpace(string(b))
	if s == "" || isASCII(s) {
		return s
	}
	decoded, err := simplifiedchinese.GBK.NewDecoder().Bytes([]byte(s))
	if err != nil || !utf8.Valid(decoded) {
		return s
	}
	return string(decoded)
}

// isASCII 判断文本是否全为 7 位 ASCII（含空串）。
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// isAlreadyExistsNetshOutput 判断 netsh 的原始输出（可能是 GBK 字节）是否表示
// “路由对象已存在”。netsh add route 遇到目标路由已在路由表中时会报此错并返回
// exit 1；此时该路由已处于我们期望的状态，应视为幂等成功而非致命失败。
//
// 覆盖两种协议/本地化形态：
//   - 简体中文 ACP(CP936)："对象已存在。"（由 decodeConsoleOutput 解码为 UTF-8）；
//   - 英文系统："The object already exists." / "already exists"。
//
// 判定基于本地化文本而非 exit code：netsh 的退出码恒为 1，无法区分“已存在”
// 与“真失败”，只有输出文本带语义。误判方向是保守的——只有明确出现“已存在”
// 字样才幂等，其余一律按真失败处理。
func isAlreadyExistsNetshOutput(out []byte) bool {
	return isAlreadyExistsText(decodeConsoleOutput(out))
}

// isAlreadyExistsText 对可读文本做“已存在”判定，大小写与首尾空白不敏感。
// 同时兼容 error.Error() 已嵌入解码后 output 的调用场景（runNetsh 的错误文本）。
func isAlreadyExistsText(text string) bool {
	t := strings.ToLower(strings.TrimSpace(text))
	if t == "" {
		return false
	}
	// 中文（GBK 已由 decodeConsoleOutput 解码为 UTF-8）。
	if strings.Contains(t, "对象已存在") || strings.Contains(t, "已存在") {
		return true
	}
	// 英文。
	return strings.Contains(t, "already exists")
}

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

// buildRouteArgs: netsh interface ipv4 {add|delete} route CIDR <iface> [via]
// via 为空表示 on-link（无下一跳），用于直连路由。
// 接口索引（纯数字）裸写、接口名加引号，详见 interfaceArg 注释。
func buildRouteArgs(verb, cidr, name, via string) []string {
	if (verb != "add" && verb != "delete") || !validIfaceName.MatchString(name) || cidr == "" {
		return nil
	}
	args := []string{"interface", "ipv4", verb, "route", cidr, interfaceArg(name)}
	if via != "" {
		args = append(args, via)
	}
	return args
}

// defaultRouteMetric 是默认路由（0.0.0.0/0 指向 TUN）的显式路由 metric。
//
// Windows 选路规则：最长前缀优先；前缀等长（本场景都是 /0）时 metric 小者优先。
// netsh add route 不带 metric 时由系统按链路速度推算，TUN 通常得到 257，
// 而物理网卡默认路由常为 25~45，于是流量全走物理网卡、VPN 不通。
// 显式 metric=1 保证 VPN 默认路由胜出。
//
// 注意：这是"路由 metric"，与 buildSetMetricArgs 设置的"接口 metric"是两个概念，
// 接口 metric=1 不会自动让路由 metric 变成 1（现场 257 即因此而来）。
const defaultRouteMetric = 1

// buildRouteArgsWithMetric 在 buildRouteArgs 之上为 add 命令附加显式 metric=<n>。
// 仅用于默认路由指向 TUN 的场景；其它路由（LAN 例外、隧道具体网段）
// 必须继续调用 buildRouteArgs，绝不能带 metric，避免改变其选路优先级。
//
// 参数顺序遵循 Microsoft Learn 语法：
//
//	netsh interface ipv4 add route <prefix> <interface> [nexthop] [metric=N]
//	on-link（via 为空）：... add route 0.0.0.0/0 "govpn0" metric=1
//	带 nexthop：         ... add route <cidr> <iface> <via> metric=1
//
// 约束：
//   - 仅 verb=="add" 生效；delete 按 prefix+iface+nexthop 匹配，带 metric 反而删不掉；
//   - metric<=0 时退化为 buildRouteArgs（不附加 metric）；
//   - buildRouteArgs 校验失败返回 nil 时原样返回 nil。
//
// 调用方负责判定是否为默认路由（本函数不按 cidr 自行判断，保持纯参数拼接语义）。
func buildRouteArgsWithMetric(verb, cidr, name, via string, metric int) []string {
	args := buildRouteArgs(verb, cidr, name, via)
	if args == nil || verb != "add" || metric <= 0 {
		return args
	}
	return append(args, fmt.Sprintf("metric=%d", metric))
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

// buildRestoreAddressArgs: netsh interface ipv4 set address name="X" source=dhcp
//
// 微软语法为 set address [name=]X [source=]{dhcp|static ...}，source= 不可省略。
// 裸写 dhcp 会被 netsh 当成路径参数解析，报“文件名、目录名或卷标语法不正确”。
func buildRestoreAddressArgs(name string) []string {
	if !validIfaceName.MatchString(name) {
		return nil
	}
	return []string{"interface", "ipv4", "set", "address", named(name), "source=dhcp"}
}

// buildRestoreDNSArgs: netsh interface ipv4 set dnsservers name="X" source=dhcp
//
// 微软语法为 set dnsserver [name=]X [source=]{dhcp|static ...}，官方示例
// set dnsserver name="Local Area Connection" source=dhcp。裸 dhcp 无 source= 时
// 被当作文件名参数，导致断开连接时 DNS 恢复失败（exit 1）、非正常退出。
func buildRestoreDNSArgs(name string) []string {
	if !validIfaceName.MatchString(name) {
		return nil
	}
	return []string{"interface", "ipv4", "set", "dnsservers", named(name), "source=dhcp"}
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
	// 中文系统 netsh 输出为 GBK，先解码再拼错误，避免排障时看到乱码。
	text := decodeConsoleOutput(out)
	if err != nil {
		return fmt.Errorf("%w: netsh %s 失败: %v, output=%s", ErrTunnelSetup, joined, err, text)
	}
	logger.WithStage(logger.StageTUN).Debugf("netsh %s -> %s", joined, text)
	return nil
}

// flushDNS 刷新解析缓存；通过 commandRunner 注入，便于单测捕获调用。
func (p *windowsPlatform) flushDNS() error {
	out, err := p.commandRunnerOrDefault()("ipconfig", "/flushdns")
	if err != nil {
		return fmt.Errorf("%w: ipconfig /flushdns 失败: %v, output=%s", ErrTunnelSetup, err, decodeConsoleOutput(out))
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

// findPhysicalGateway 解析当前物理默认网关及其接口索引，
// 供 ApplyPlan 的 LAN 例外经原物理接口转发使用。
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
		// 网关已拿到，接口索引缺失时降级：由调用方 Warn，LAN 例外仍经网关转发。
		return gw, "", nil
	}
	return gw, parseInterfaceIndex(string(ifaces), metric), nil
}
