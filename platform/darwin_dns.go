//go:build darwin
// +build darwin

// Package platform —— macOS(darwin) DNS 层：networksetup 设置 / 记账 / 恢复。
//
// 本文件由 T01 一次性锁定类型定义与全部函数签名；T03 仅填充 panic stub，
// 并新增本文件内的私有辅助函数与 darwin_dns_test.go。不得修改 platform/darwin.go
// 及任何无 tag 纯函数层。
//
// 止血铁律：所有 DNS 错误都常规包裹返回；darwin.go 的 SetDNS 与 session.connectDNS
// 会把失败降级为 Warn，绝不阻断连接。写命令全部经 p.runnerOrDefault() 执行。
package platform

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/model"
)

// darwinDNSLedgerKind 是 darwin networksetup 记账的专用 Kind。
// diagnostics.DNSLedger 用 omitempty，新增 Kind 值无需改底座结构。
const darwinDNSLedgerKind = "darwin_networksetup"

// darwinSearchBackup 是写入 DNSLedger.OriginalContent 的 JSON 结构，
// 复用字符串字段保存搜索域，避免改动 diagnostics.DNSLedger 结构。
type darwinSearchBackup struct {
	Search []string `json:"search"`
}

// darwinCommand 是一条待执行命令（名称 + 参数），统一供命令构造函数返回。
type darwinCommand struct {
	name string
	args []string
}

// ---- 命令构造 / 输出解析纯函数（确定性、无 I/O）----

// buildNetworksetupServiceListCmd 构造：networksetup -listallnetworkservices。
func buildNetworksetupServiceListCmd() (string, []string) {
	return "networksetup", []string{"-listallnetworkservices"}
}

// buildNetworksetupHardwarePortsCmd 构造：networksetup -listallhardwareports。
// 用于把物理接口名（en0/en1…）映射为 networksetup 网络服务名（Wi-Fi/Ethernet…）。
func buildNetworksetupHardwarePortsCmd() (string, []string) {
	return "networksetup", []string{"-listallhardwareports"}
}

// parseNetworksetupServices 解析服务列表，跳过 * 前缀的禁用服务与提示行。
func parseNetworksetupServices(output []byte) []string {
	var services []string
	for _, raw := range strings.Split(string(output), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "*") {
			continue // 禁用服务
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "an asterisk") ||
			strings.Contains(lower, "denotes that a network service is disabled") {
			continue // 首行提示："An asterisk (*) denotes that a network service is disabled."
		}
		services = append(services, line)
	}
	return services
}

// parseNetworksetupHardwarePort 从 -listallhardwareports 输出中找出 Device 为 device 的
// "Hardware Port:" 名称；找不到返回空串。按块顺序扫描，Device 行紧随其 Hardware Port 行。
func parseNetworksetupHardwarePort(output []byte, device string) string {
	port := ""
	for _, raw := range strings.Split(string(output), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "Hardware Port:") {
			port = strings.TrimSpace(strings.TrimPrefix(line, "Hardware Port:"))
			continue
		}
		if strings.HasPrefix(line, "Device:") {
			dev := strings.TrimSpace(strings.TrimPrefix(line, "Device:"))
			if dev == device && port != "" {
				return port
			}
			port = ""
		}
	}
	return ""
}

// buildNetworksetupGetDNSCmd 构造：networksetup -getdnsservers <service>。
func buildNetworksetupGetDNSCmd(service string) (string, []string) {
	return "networksetup", []string{"-getdnsservers", service}
}

// buildNetworksetupSetDNSCmd 构造：networksetup -setdnsservers <service> <ips...>。
// ips 为空时用 empty（macOS 恢复 DHCP DNS 的正确写法，绝不能裸 dhcp）。
func buildNetworksetupSetDNSCmd(service string, ips []net.IP) (string, []string) {
	args := []string{"-setdnsservers", service}
	for _, ip := range ips {
		if ip != nil {
			args = append(args, ip.String())
		}
	}
	if len(args) == 2 {
		args = append(args, "empty")
	}
	return "networksetup", args
}

// buildNetworksetupGetSearchCmd 构造：networksetup -getsearchdomains <service>。
func buildNetworksetupGetSearchCmd(service string) (string, []string) {
	return "networksetup", []string{"-getsearchdomains", service}
}

// buildNetworksetupSetSearchCmd 构造：networksetup -setsearchdomains <service> <domains...>（空→empty）。
func buildNetworksetupSetSearchCmd(service string, domains []string) (string, []string) {
	args := []string{"-setsearchdomains", service}
	for _, d := range domains {
		if d = strings.TrimSpace(d); d != "" {
			args = append(args, d)
		}
	}
	if len(args) == 2 {
		args = append(args, "empty")
	}
	return "networksetup", args
}

// parseNetworksetupGenericLines 逐行解析 networksetup 输出：去空行、忽略 "There aren't any …"
// 之类的无配置提示（CRLF 由 TrimSpace 处理）。
func parseNetworksetupGenericLines(output []byte) []string {
	var lines []string
	for _, raw := range strings.Split(string(output), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "there aren't any") ||
			strings.Contains(lower, "there are no") ||
			strings.Contains(lower, "not configured") {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

// parseNetworksetupDNS 解析 getdnsservers 输出。
// "There aren't any DNS Servers configured on …" → nil（DHCP/自动），不返回 error；
// 非法行被过滤，无任何合法 IP 时返回 nil。
func parseNetworksetupDNS(output []byte) []net.IP {
	var ips []net.IP
	for _, line := range parseNetworksetupGenericLines(output) {
		if ip := net.ParseIP(line); ip != nil {
			ips = append(ips, ip)
		}
	}
	return ips
}

// parseNetworksetupSearch 解析 getsearchdomains 输出为搜索域列表（无配置→nil）。
func parseNetworksetupSearch(output []byte) []string {
	return parseNetworksetupGenericLines(output)
}

// buildFlushDNSCmds 构造刷新缓存命令：dscacheutil -flushcache + killall -HUP mDNSResponder。
// best-effort：任一失败只 Warn，不影响主流程。
func buildFlushDNSCmds() []darwinCommand {
	return []darwinCommand{
		{name: "dscacheutil", args: []string{"-flushcache"}},
		{name: "killall", args: []string{"-HUP", "mDNSResponder"}},
	}
}

// ---- 搜索域编解码（复用 DNSLedger.OriginalContent）----

func encodeDarwinSearch(domains []string) (string, error) {
	if len(domains) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(darwinSearchBackup{Search: domains})
	if err != nil {
		return "", fmt.Errorf("序列化搜索域备份失败: %w", err)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

func decodeDarwinSearch(encoded string) ([]string, error) {
	if encoded == "" {
		return nil, nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("搜索域备份非法 base64: %w", err)
	}
	var backup darwinSearchBackup
	if err := json.Unmarshal(raw, &backup); err != nil {
		return nil, fmt.Errorf("解析搜索域备份失败: %w", err)
	}
	return backup.Search, nil
}

// flushDNS best-effort 刷新缓存：失败只记录 Warn，不改变返回值。
func (p *darwinPlatform) flushDNS() {
	for _, cmd := range buildFlushDNSCmds() {
		if _, err := p.runnerOrDefault()(cmd.name, cmd.args...); err != nil {
			logger.WithStage(logger.StageTUN).Warnf("刷新 DNS 缓存命令 %s 失败（忽略）: %v", cmd.name, err)
		}
	}
}

// realResolveService 确定作用的 networksetup 网络服务名：
//  1. 优先用 p.excludedIface（T02 解析的物理接口 en0/en1…）经 -listallhardwareports
//     映射为 "Hardware Port:" 名（如 Wi-Fi/Ethernet）；
//  2. 映射失败或 excludedIface 为空 → Warn 并降级为第一个启用服务。
//
// 选中服务名记入 p.dnsService；只读，不改 excludedIface。
func (p *darwinPlatform) realResolveService() (string, error) {
	iface := strings.TrimSpace(p.excludedIface)
	if iface == "" {
		// 连接期 connectDNS 早于 ApplyPlan（session.go:912 vs :925），此时
		// excludedIface 尚未解析。若直接降级到 services[0]，而它恰好不是活动
		// 网卡对应的服务（如 Thunderbolt Bridge 排在 Wi-Fi 前），账本会记错
		// 服务、DNS 改在错误服务上——页面"设置DNS后恢复不到原值"的根因。
		// 这里主动读一次 route -n get default 发现物理口，尽量选对服务。
		if out, err := p.runnerOrDefault()("route", "-n", "get", "default"); err == nil {
			if _, dev, perr := parseRouteGetDefault(out); perr == nil {
				iface = strings.TrimSpace(dev)
			}
		}
	}
	if iface != "" {
		name, args := buildNetworksetupHardwarePortsCmd()
		out, err := p.runnerOrDefault()(name, args...)
		if err == nil {
			if port := parseNetworksetupHardwarePort(out, iface); port != "" {
				p.dnsService = port
				return port, nil
			}
			logger.WithStage(logger.StageTUN).Warnf("物理接口 %s 未映射到网络服务，降级为第一个启用服务", iface)
		} else {
			logger.WithStage(logger.StageTUN).Warnf("读取硬件端口映射失败（%v），降级为第一个启用服务", err)
		}
	} else {
		logger.WithStage(logger.StageTUN).Warn("物理接口未知，使用第一个启用的网络服务作为 DNS 作用服务")
	}

	name, args := buildNetworksetupServiceListCmd()
	out, err := p.runnerOrDefault()(name, args...)
	if err != nil {
		return "", fmt.Errorf("读取网络服务列表失败: %w", err)
	}
	services := parseNetworksetupServices(out)
	if len(services) == 0 {
		return "", fmt.Errorf("无可用网络服务，无法确定 DNS 作用服务")
	}
	p.dnsService = services[0]
	return services[0], nil
}

// backupDNSLedger 首写胜出记账：账本已存在时完全跳过备份读取，避免把当前生效值
// 误当原值写入；否则先读 getdnsservers/getsearchdomains，再 SaveDNSLedgerIfAbsent。
// 首读失败（getdnsservers 返回 error）时返回错误，调用方据此不写生效 DNS（R0）。
func (p *darwinPlatform) backupDNSLedger(service string) error {
	if _, err := diagnostics.LoadDNSLedger(); err == nil {
		return nil // 已记账：跳过备份，首写胜出天然防污染
	}

	getDNSName, getDNSArgs := buildNetworksetupGetDNSCmd(service)
	dnsOut, err := p.runnerOrDefault()(getDNSName, getDNSArgs...)
	if err != nil {
		logger.WithStage(logger.StageTUN).Warnf("读取原始 DNS 失败，拒绝改写生效 DNS: %v", err)
		return fmt.Errorf("读取原始 DNS 失败（拒绝改写）: %w", err)
	}
	getSearchName, getSearchArgs := buildNetworksetupGetSearchCmd(service)
	searchOut, searchErr := p.runnerOrDefault()(getSearchName, getSearchArgs...)
	if searchErr != nil {
		// 搜索域只是附加信息，读取失败按空处理，不阻断 DNS 服务器备份。
		logger.WithStage(logger.StageTUN).Warnf("读取原始搜索域失败（按空备份）: %v", searchErr)
	}

	servers := parseNetworksetupDNS(dnsOut)
	dhcp := servers == nil
	serverStrings := make([]string, 0, len(servers))
	for _, ip := range servers {
		serverStrings = append(serverStrings, ip.String())
	}
	encodedSearch, err := encodeDarwinSearch(parseNetworksetupSearch(searchOut))
	if err != nil {
		return fmt.Errorf("备份搜索域失败，拒绝改写 DNS: %w", err)
	}

	ledger := &diagnostics.DNSLedger{
		PID:             os.Getpid(),
		Kind:            darwinDNSLedgerKind,
		Adapter:         service,
		DHCPEnabled:     dhcp,
		OriginalServers: serverStrings,
		OriginalContent: encodedSearch,
	}
	if err := diagnostics.SaveDNSLedgerIfAbsent(ledger); err != nil {
		if errors.Is(err, diagnostics.ErrDNSLedgerExists) {
			return nil // 并发下已被其它路径记账：首写胜出，跳过
		}
		return fmt.Errorf("%w: 写入原始 DNS 记账失败，拒绝改写 DNS: %v", ErrTunnelSetup, err)
	}
	return nil
}

// applyDNSLocked 是 realSetDNS / realApplyDNS 共用的内部实现，要求调用方已持 dnsMu。
func (p *darwinPlatform) applyDNSLocked(cfg model.DNSConfig) error {
	// 作用服务必须与建账/恢复严格一致（"首写胜出"的延伸护栏）：
	// 连接期 connectDNS 在 ApplyPlan 之前执行，excludedIface 尚为空，
	// realResolveService 降级选 -listallnetworkservices 第一项（服务 A）建账；
	// 页面即时设置时 excludedIface 已就绪，hardwareports 映射可能得到另一服务 B。
	// 若两条路径各解析各的，设置改在服务 B、恢复按账本改服务 A，
	// 用户看到的就是"设置后恢复不到原配置"。
	// 账本已存在时一律复用 ledger.Adapter，保证设置与恢复作用于同一服务。
	service := ""
	if ledger, err := diagnostics.LoadDNSLedger(); err == nil && ledger != nil &&
		ledger.Kind == darwinDNSLedgerKind {
		service = strings.TrimSpace(ledger.Adapter)
	}
	if service == "" {
		resolved, err := p.realResolveService()
		if err != nil {
			return err
		}
		service = resolved
	}
	p.dnsService = service
	if err := p.backupDNSLedger(service); err != nil {
		return err
	}

	name, args := buildNetworksetupSetDNSCmd(service, cfg.Servers)
	if out, err := p.runnerOrDefault()(name, args...); err != nil {
		return fmt.Errorf("networksetup 设置 DNS 失败: %w（%s）", err, strings.TrimSpace(string(out)))
	}
	name, args = buildNetworksetupSetSearchCmd(service, cfg.Search)
	if out, err := p.runnerOrDefault()(name, args...); err != nil {
		return fmt.Errorf("networksetup 设置搜索域失败: %w（%s）", err, strings.TrimSpace(string(out)))
	}
	p.flushDNS()
	logger.WithStage(logger.StageTUN).Infof("已为网络服务 %q 设置 %d 个 DNS（darwin）", service, len(cfg.Servers))
	return nil
}

// realSetDNS 建连期设置 DNS：先记账（首写胜出）再改生效值 + flush。
func (p *darwinPlatform) realSetDNS(cfg model.DNSConfig) error {
	p.dnsMu.Lock()
	defer p.dnsMu.Unlock()
	return p.applyDNSLocked(cfg)
}

// realApplyDNS 即时改 DNS：dnsMu 串行；账已存在跳过备份直接用当前 service。
func (p *darwinPlatform) realApplyDNS(cfg model.DNSConfig) error {
	p.dnsMu.Lock()
	defer p.dnsMu.Unlock()
	return p.applyDNSLocked(cfg)
}

// realRestoreDNS 严格校验 ledger.Kind 后按原值恢复，全部成功才清账。
// 任一步写失败保留账本供下次/启动自愈；无账本或 Kind 不符返回 ErrDNSNoBackup，
// 绝不执行任何 networksetup 写命令（对齐 linux.go:403 / windows_dns.go:329）。
func (p *darwinPlatform) realRestoreDNS() error {
	p.dnsMu.Lock()
	defer p.dnsMu.Unlock()

	ledger, err := diagnostics.LoadDNSLedger()
	if err != nil {
		if errors.Is(err, diagnostics.ErrDNSLedgerNotFound) {
			return diagnostics.ErrDNSNoBackup
		}
		return err
	}
	if ledger.Kind != darwinDNSLedgerKind {
		return fmt.Errorf("%w: DNS 记账类型 %q 不是 %s", diagnostics.ErrDNSNoBackup, ledger.Kind, darwinDNSLedgerKind)
	}

	service := strings.TrimSpace(ledger.Adapter)
	if service == "" {
		service = strings.TrimSpace(p.dnsService)
	}
	if service == "" {
		return fmt.Errorf("%w: 记账缺少作用服务名，拒绝猜测恢复", diagnostics.ErrDNSNoBackup)
	}
	search, err := decodeDarwinSearch(ledger.OriginalContent)
	if err != nil {
		return err // 解码失败不猜测，且不执行任何写命令

	}
	// DHCP 用 empty；静态用原 IPs，逐个校验合法性，拒绝猜测恢复。
	var restoreIPs []net.IP
	if !ledger.DHCPEnabled {
		for _, raw := range ledger.OriginalServers {
			ip := net.ParseIP(strings.TrimSpace(raw))
			if ip == nil {
				return fmt.Errorf("%w: 记账中的静态 DNS %q 非法，拒绝猜测恢复", diagnostics.ErrDNSNoBackup, raw)
			}
			restoreIPs = append(restoreIPs, ip)
		}
	}

	var restoreErr error
	name, args := buildNetworksetupSetDNSCmd(service, restoreIPs)
	if out, err := p.runnerOrDefault()(name, args...); err != nil {
		restoreErr = fmt.Errorf("恢复 DNS 服务器失败: %w（%s）", err, strings.TrimSpace(string(out)))
	}
	name, args = buildNetworksetupSetSearchCmd(service, search)
	if out, err := p.runnerOrDefault()(name, args...); err != nil && restoreErr == nil {
		restoreErr = fmt.Errorf("恢复搜索域失败: %w（%s）", err, strings.TrimSpace(string(out)))
	}
	p.flushDNS()

	if restoreErr != nil {
		logger.WithStage(logger.StageTUN).Warnf("恢复 DNS 失败，保留记账供自愈: %v", restoreErr)
		return restoreErr
	}
	if err := diagnostics.ClearDNSLedger(); err != nil {
		logger.WithStage(logger.StageTUN).Warnf("恢复成功但清除 DNS 记账失败: %v", err)
		return err
	}
	logger.WithStage(logger.StageTUN).Infof("已从记账恢复网络服务 %q 的 DNS", service)
	return nil
}

// realDNSState 只读返回 networksetup 的 DNS/搜索域快照，不写配置、不碰账本。
// Servers/DHCP 来自 getdnsservers；搜索域以 JSON 形式放入 Content 供诊断（无专用字段）。
func (p *darwinPlatform) realDNSState() (model.DNSState, error) {
	service := strings.TrimSpace(p.dnsService)
	if service == "" {
		resolved, err := p.realResolveService()
		if err != nil {
			return model.DNSState{}, err
		}
		service = resolved
	}

	name, args := buildNetworksetupGetDNSCmd(service)
	dnsOut, err := p.runnerOrDefault()(name, args...)
	if err != nil {
		return model.DNSState{}, fmt.Errorf("读取 DNS 快照失败: %w", err)
	}
	servers := parseNetworksetupDNS(dnsOut)
	state := model.DNSState{DHCP: servers == nil}
	for _, ip := range servers {
		state.Servers = append(state.Servers, ip.String())
	}

	name, args = buildNetworksetupGetSearchCmd(service)
	searchOut, err := p.runnerOrDefault()(name, args...)
	if err != nil {
		logger.WithStage(logger.StageTUN).Warnf("读取搜索域快照失败（按空处理）: %v", err)
	} else if content, encErr := encodeDarwinSearch(parseNetworksetupSearch(searchOut)); encErr == nil {
		state.Content = []byte(content)
	}
	return state, nil
}
