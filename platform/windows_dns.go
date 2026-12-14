//go:build windows
// +build windows

// Package platform —— Windows DNS 记账与只读解析（build tag windows）。
//
// 所有 netsh/ipconfig 调用都走 windows_netsh.go 中可注入的 runner/cmdRunner，
// 单测用中英文 fixture 覆盖解析、备份、恢复与护栏，不触碰真实系统配置。
package platform

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/model"
)

// buildDNSReadArgs 构造只读命令：netsh interface ipv4 show dnsservers name="X"。
// 接口名非法时返回 nil，调用方必须先判空再执行。
func buildDNSReadArgs(name string) []string {
	if !validIfaceName.MatchString(name) {
		return nil
	}
	return []string{"interface", "ipv4", "show", "dnsservers", named(name)}
}

// dnsSection 标识当前正处于 netsh 输出的哪个多行字段段。
type dnsSection int

const (
	dnsSectionNone   dnsSection = iota
	dnsSectionStatic            // "Statically Configured DNS Servers:" 段
	dnsSectionDHCP              // "DNS servers configured through DHCP:" 段（只跳过，不采集）
)

// parseDNSStateOutput 解析 netsh show dnsservers 文本（已由 decodeConsoleOutput
// 转成 UTF-8），返回“静态配置的 DNS 服务器”列表与 DHCP 启用标志。只认字段形态，
// 不依赖固定列宽；英文与简体中文输出都覆盖。
//
// 典型输出（英文）：
//
//	Configuration for interface "govpn0"
//	    DHCP enabled:                         No
//	    IP Address:                           10.8.0.2
//	    Subnet Prefix:                        10.8.0.0/24 (mask 255.255.255.0)
//	    Statically Configured DNS Servers:    8.8.8.8
//	                                          1.1.1.1
//	    Register with which suffix:           Primary only
//
// 简体中文可能是 “DHCP 已启用: 否” / “静态配置的 DNS 服务器:”，也可能保留
// 英文的 “DHCP enabled”。两种都识别。
//
// DNS 来源判定（R0）支持两种 netsh 输出形态：
//  1. 老版本：显式 “DHCP enabled: Yes/No” 标志行 —— 直接取布尔值；
//  2. 新版本（中文 Win10/11 实测）：完全不输出 DHCP 标志行，只输出两个段头之一 ——
//     “通过 DHCP 配置的 DNS 服务器:” 或 “静态配置的 DNS 服务器:”。
//     段头本身就是 netsh 对 DNS 来源的权威陈述（不是猜测），据此判定 DHCP 开关。
//
// 三种指示都没有时返回 error —— 上层据此拒绝改 DNS（R0），绝不猜测原值。
func parseDNSStateOutput(raw string) (model.DNSState, error) {
	state := model.DNSState{Existed: true}
	haveDHCPFlag := false      // 显式 DHCP 标志行
	haveDHCPSection := false   // “通过 DHCP 配置的 DNS 服务器” 段头
	haveStaticSection := false // “静态配置的 DNS 服务器” 段头
	section := dnsSectionNone

	for _, ln := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(ln)
		if line == "" {
			continue
		}
		// compact 去掉所有空白，兼容任意列宽与中英文混排。
		compact := strings.ToLower(strings.Join(strings.Fields(line), ""))

		// 1) DHCP 显式标志行：DHCP enabled / DHCP 已启用（老版本 Windows）。
		if !haveDHCPFlag && (strings.HasPrefix(compact, "dhcpenabled") || strings.HasPrefix(compact, "dhcp已启用")) {
			if v, ok := parseDHCPFlag(line); ok {
				state.DHCP = v
				haveDHCPFlag = true
				section = dnsSectionNone
				continue
			}
		}

		// 2) 字段段头。
		switch {
		case strings.HasPrefix(compact, "staticallyconfigureddnsservers") ||
			strings.HasPrefix(compact, "静态配置的dns服务器"):
			section = dnsSectionStatic
			haveStaticSection = true
			state.Servers = append(state.Servers, ipsInTail(line)...)
			continue
		case strings.HasPrefix(compact, "dnsserversconfiguredthroughdhcp") ||
			strings.HasPrefix(compact, "通过dhcp配置的dns服务器"):
			// DHCP 下发的 DNS 不需要备份：恢复时走 source=dhcp 由系统重新获取。
			// 段头出现即权威表明该适配器 DNS 由 DHCP 提供（新版本 netsh 无标志行）。
			section = dnsSectionDHCP
			haveDHCPSection = true
			continue
		case strings.Contains(line, ":"):
			// 其它带冒号的行（IP Address / Subnet Prefix / 用哪个前缀/后缀注册 等）结束当前段。
			section = dnsSectionNone
			continue
		}

		// 3) 段内续行：逐 token 取 IPv4；出现非 IP token 立即结束该段，
		//    避免把后续字段里的地址误当 DNS 服务器。
		if section == dnsSectionStatic {
			for _, tok := range splitDNSValues(line) {
				ip := parseIPv4Token(tok)
				if ip == "" {
					section = dnsSectionNone
					break
				}
				state.Servers = append(state.Servers, ip)
			}
		}
	}

	// R0：优先级 —— 显式 DHCP 标志行 > DHCP 段头 > 静态段头。
	// 段头是 netsh 对来源的权威陈述，不是猜测；三者皆无才拒绝改 DNS。
	if !haveDHCPFlag {
		switch {
		case haveDHCPSection:
			state.DHCP = true
		case haveStaticSection:
			state.DHCP = false
		default:
			return state, fmt.Errorf("无法从 netsh 输出解析 DNS 配置来源（既无 DHCP 标志行也无 DNS 段头，原始 DNS 不猜测）")
		}
	}
	state.Servers = dedupeDNSAddresses(state.Servers)
	return state, nil
}

// parseDHCPFlag 从形如 “DHCP enabled: Yes” / “DHCP 已启用: 否” 的行取布尔值。
// 第二个返回值表示是否成功识别；无法识别时调用方按 R0 护栏处理。
func parseDHCPFlag(line string) (bool, bool) {
	idx := strings.Index(line, ":")
	if idx < 0 {
		return false, false
	}
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(line[idx+1:])))
	if len(fields) == 0 {
		return false, false
	}
	switch fields[0] {
	case "yes", "true", "enabled", "是", "开启":
		return true, true
	case "no", "false", "disabled", "否", "关闭":
		return false, true
	default:
		return false, false
	}
}

// ipsInTail 解析段头冒号之后同一行内的 IPv4（可能为空，地址在续行）。
func ipsInTail(line string) []string {
	idx := strings.Index(line, ":")
	if idx < 0 {
		return nil
	}
	var out []string
	for _, tok := range splitDNSValues(line[idx+1:]) {
		if ip := parseIPv4Token(tok); ip != "" {
			out = append(out, ip)
		}
	}
	return out
}

// splitDNSValues 按逗号、分号与空白切分 DNS 地址列表。
func splitDNSValues(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\r'
	})
}

// parseIPv4Token 把单个 token 规范化为 IPv4 点分十进制；非法返回空串。
func parseIPv4Token(tok string) string {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return ""
	}
	ip := net.ParseIP(tok)
	if ip == nil || ip.To4() == nil {
		return ""
	}
	return ip.To4().String()
}

// dedupeDNSAddresses 保序去重，避免 netsh 偶发重复行导致备份列表膨胀。
func dedupeDNSAddresses(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// readDNSState 执行只读 netsh 命令并解析；输出先经 GBK→UTF-8 解码。
func (p *windowsPlatform) readDNSState(name string) (model.DNSState, error) {
	args := buildDNSReadArgs(name)
	if args == nil {
		return model.DNSState{}, fmt.Errorf("构造 DNS 读取命令失败（name=%q）", name)
	}
	out, err := p.netshRunnerOrDefault()(args...)
	raw := decodeConsoleOutput(out)
	if err != nil {
		// 诊断：打印 netsh 原始输出，便于用户反馈时直接定位命令失败原因。
		logger.WithStage(logger.StageTUN).Warnf("读取适配器 %s DNS 的 netsh 命令失败: netsh %s: %v, 原始输出=%q",
			name, strings.Join(args, " "), err, raw)
		return model.DNSState{}, fmt.Errorf("netsh %s 失败: %v, output=%s",
			strings.Join(args, " "), err, raw)
	}
	state, parseErr := parseDNSStateOutput(raw)
	if parseErr != nil {
		// 诊断：解析失败时把 netsh 原文完整打出来（GBK 已解码），下次反馈可据此
		// 直接确认失败点是 DHCP 标志行缺失、段头措辞差异还是其它格式变化。
		logger.WithStage(logger.StageTUN).Warnf("解析适配器 %s DNS 的 netsh 输出失败（拒绝猜测原值）: %v, 原始输出=%q",
			name, parseErr, raw)
		return model.DNSState{}, parseErr
	}
	return state, nil
}

// backupDNSState 在改 DNS 之前持久化系统原始配置（先记账后改）。
//
// 取舍（R0，已上报主理人）：读回失败且当前无记账时直接拒绝改 DNS——宁可不连，
// 也不覆盖无法确知的原始配置；若已有记账（重连轮次）则跳过读取，首写胜出保护原值。
func (p *windowsPlatform) backupDNSState(name string) error {
	if _, err := diagnostics.LoadDNSLedger(); err == nil {
		// 记账已存在：首写胜出，跳过备份，原始值不会被当前生效值污染（R2）。
		return nil
	} else if !errors.Is(err, diagnostics.ErrDNSLedgerNotFound) {
		return fmt.Errorf("%w: 读取 DNS 记账失败，拒绝改 DNS: %v", ErrTunnelSetup, err)
	}

	state, err := p.readDNSState(name)
	if err != nil {
		// 诊断：readDNSState 已打印 netsh 原文，这里补一条备份失败上下文。
		logger.WithStage(logger.StageTUN).Warnf("备份适配器 %s 原始 DNS 失败，拒绝改 DNS: %v", name, err)
		return fmt.Errorf("%w: 读取适配器 %s 原始 DNS 失败，拒绝改 DNS: %v", ErrTunnelSetup, name, err)
	}
	ledger := &diagnostics.DNSLedger{
		PID:             os.Getpid(),
		Kind:            "windows_adapter",
		Adapter:         name,
		DHCPEnabled:     state.DHCP,
		OriginalServers: append([]string(nil), state.Servers...),
	}
	if err := diagnostics.SaveDNSLedgerIfAbsent(ledger); err != nil {
		if errors.Is(err, diagnostics.ErrDNSLedgerExists) {
			return nil
		}
		return fmt.Errorf("%w: 写入原始 DNS 记账失败，拒绝改 DNS: %v", ErrTunnelSetup, err)
	}
	logger.WithStage(logger.StageTUN).Infof("已记账适配器 %s 原始 DNS: dhcp=%t servers=%v",
		name, state.DHCP, state.Servers)
	return nil
}

// ApplyDNS 先记账原始 DNS，再按既有 buildDNSArgs 设置 TUN 适配器 DNS + flushdns。
// SetDNS（Platform 接口方法）直接委托本方法，保证连接期与即时改走同一路径。
func (p *windowsPlatform) ApplyDNS(cfg model.DNSConfig) error {
	if len(cfg.Servers) == 0 {
		return nil
	}
	if len(cfg.Search) > 0 {
		logger.WithStage(logger.StageTUN).Warnf("Windows netsh 不支持 DNS 搜索域，已忽略 %d 项", len(cfg.Search))
	}
	name := p.devName
	if e := validateInterfaceName(name); e != nil {
		return e
	}

	p.dnsMu.Lock()
	defer p.dnsMu.Unlock()

	if e := p.backupDNSState(name); e != nil {
		return e
	}
	groups := buildDNSArgs(name, cfg.Servers)
	if groups == nil {
		return fmt.Errorf("%w: 非法 DNS 地址（仅支持 IPv4）", ErrTunnelSetup)
	}
	for _, args := range groups {
		if e := p.runNetsh(p.netshRunnerOrDefault(), args...); e != nil {
			return e
		}
	}
	p.dnsApplied = true
	if e := p.flushDNS(); e != nil {
		// DNS 已设置成功，flushdns 失败仅 Warn，不阻断连接（沿用既有语义）。
		logger.WithStage(logger.StageTUN).Warnf("刷新 DNS 缓存失败: %v", e)
	}
	logger.WithStage(logger.StageTUN).Infof("已为 TUN %s 设置 %d 个 DNS", name, len(cfg.Servers))
	return nil
}

// RestoreDNS 按持久化记账恢复系统原始 DNS（连接保持，主动回退与断开共用路径）。
//
// R6 护栏：无记账或记账不合法时返回 ErrDNSNoBackup，绝不执行任何 netsh DNS 命令，
// 取代旧版“无条件 source=dhcp”对静态 IP 的破坏性行为。
// 恢复动作全部成功才 ClearDNSLedger；失败保留记账供下次/启动自愈。
func (p *windowsPlatform) RestoreDNS() error {
	p.dnsMu.Lock()
	defer p.dnsMu.Unlock()

	ledger, err := diagnostics.LoadDNSLedger()
	if err != nil {
		if errors.Is(err, diagnostics.ErrDNSLedgerNotFound) {
			return diagnostics.ErrDNSNoBackup
		}
		return err
	}
	if ledger.Kind != "windows_adapter" {
		return fmt.Errorf("%w: DNS 记账类型 %q 不是 windows_adapter", diagnostics.ErrDNSNoBackup, ledger.Kind)
	}
	name := p.devName
	if e := validateInterfaceName(name); e != nil {
		return e
	}
	if ledger.Adapter != "" && ledger.Adapter != name {
		return fmt.Errorf("%w: 记账适配器 %q 与当前 %q 不一致，拒绝跨适配器恢复",
			diagnostics.ErrDNSNoBackup, ledger.Adapter, name)
	}

	var groups [][]string
	switch {
	case ledger.DHCPEnabled:
		// 绝不裸写 dhcp：微软语法必须带 source=dhcp（历史踩坑）。
		args := buildRestoreDNSArgs(name)
		if args == nil {
			return fmt.Errorf("%w: 构造 DHCP DNS 恢复命令失败", ErrTunnelSetup)
		}
		groups = append(groups, args)
	case len(ledger.OriginalServers) > 0:
		servers := make([]net.IP, 0, len(ledger.OriginalServers))
		for _, s := range ledger.OriginalServers {
			ip := net.ParseIP(strings.TrimSpace(s))
			if ip == nil || ip.To4() == nil {
				return fmt.Errorf("%w: 记账中的静态 DNS %q 非法，拒绝猜测恢复", diagnostics.ErrDNSNoBackup, s)
			}
			servers = append(servers, ip.To4())
		}
		groups = buildDNSArgs(name, servers)
		if groups == nil {
			return fmt.Errorf("%w: 构造静态 DNS 恢复命令失败", ErrTunnelSetup)
		}
	default:
		// DHCP 关闭且无静态地址：原始配置不可知，零命令返回。
		return diagnostics.ErrDNSNoBackup
	}

	// 与旧 Restore 语义一致：即使 netsh 失败也执行 flushdns，收集错误后继续清理。
	var restoreErr error
	for _, args := range groups {
		if e := p.runNetsh(p.netshRunnerOrDefault(), args...); e != nil && restoreErr == nil {
			restoreErr = e
		}
	}
	if e := p.flushDNS(); e != nil {
		// flushdns 是缓存刷新而非 DNS 配置本身，沿用 SetDNS 的 Warn-only 语义。
		logger.WithStage(logger.StageTUN).Warnf("恢复后刷新 DNS 缓存失败: %v", e)
	}
	if restoreErr != nil {
		logger.WithStage(logger.StageTUN).Warnf("恢复 DNS 失败，保留记账供自愈: %v", restoreErr)
		return restoreErr
	}
	if e := diagnostics.ClearDNSLedger(); e != nil {
		logger.WithStage(logger.StageTUN).Warnf("恢复成功但清除 DNS 记账失败: %v", e)
		return e
	}
	p.dnsApplied = false
	logger.WithStage(logger.StageTUN).Infof("适配器 %s 的原始 DNS 已从记账恢复", name)
	return nil
}

// DNSState 只读返回当前适配器 DNS 快照，用于诊断；不写配置、不触碰记账。
func (p *windowsPlatform) DNSState() (model.DNSState, error) {
	name := p.devName
	if e := validateInterfaceName(name); e != nil {
		return model.DNSState{}, e
	}
	p.dnsMu.Lock()
	defer p.dnsMu.Unlock()
	return p.readDNSState(name)
}

// 编译期断言：windowsPlatform 实现可选 DNSManager。
var _ DNSManager = (*windowsPlatform)(nil)
