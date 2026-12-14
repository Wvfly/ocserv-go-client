//go:build windows
// +build windows

// Package platform —— Windows DNS 记账/恢复离线单测。
// 用中英文 fixture 覆盖 netsh 解析，用可注入 cmdRunner 断言命令序列，
// 全程不触碰真实 netsh / 注册表 / 系统 DNS。
package platform

import (
	"errors"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/model"
)

// ---- netsh show dnsservers fixture（已解码 UTF-8，中英文两种系统输出）----

const fixtureENStaticDNS = `Configuration for interface "govpn0"
    DHCP enabled:                         No
    IP Address:                           10.8.0.2
    Subnet Prefix:                        10.8.0.0/24 (mask 255.255.255.0)
    Statically Configured DNS Servers:    8.8.8.8
                                          1.1.1.1
    Register with which suffix:           Primary only
    WINS servers:
`

const fixtureENDHCPDNS = `Configuration for interface "govpn0"
    DHCP enabled:                         Yes
    IP Address:                           192.168.1.20
    Subnet Prefix:                        192.168.1.0/24 (mask 255.255.255.0)
    DNS servers configured through DHCP:  192.168.1.1
                                          192.168.1.2
    Register with which suffix:           Primary only
    WINS servers:
`

const fixtureZHStaticDNS = `接口 "govpn0" 的配置
    DHCP 已启用:                          否
    IP 地址:                              10.8.0.2
    子网前缀:                             10.8.0.0/24 (掩码 255.255.255.0)
    静态配置的 DNS 服务器:                 223.5.5.5, 114.114.114.114
    用哪个后缀注册:                        仅主要
    WINS 服务器:
`

const fixtureZHDHCPDNS = `接口 "govpn0" 的配置
    DHCP enabled:                         Yes
    IP 地址:                              192.168.1.20
    通过 DHCP 配置的 DNS 服务器:           192.168.1.1
                                          192.168.1.2
    用哪个后缀注册:                        仅主要
`

// ---- 真机中文 Windows 10/11 netsh 输出（本机实测）----
// 关键差异：完全没有 “DHCP enabled / DHCP 已启用” 标志行，只有段头；
// 段头语言是 “通过 DHCP 配置的 DNS 服务器” / “静态配置的 DNS 服务器”，
// 且字段名为 “用哪个前缀注册”（不是旧 fixture 的“用哪个后缀注册”）。
const fixtureZHRealDHCPNone = `接口 "govpn0" 的配置
    通过 DHCP 配置的 DNS 服务器:      无      
    用哪个前缀注册:                   只是主要
`

const fixtureZHRealDHCPWithIPs = `接口 "WLAN" 的配置
    通过 DHCP 配置的 DNS 服务器:      10.10.10.10    
                                          10.10.10.11
    用哪个前缀注册:                   只是主要
`

const fixtureZHRealStaticNone = `接口 "govpn0" 的配置
    静态配置的 DNS 服务器:            无      
    用哪个前缀注册:                   只是主要
`

const fixtureZHRealStaticWithIPs = `接口 "govpn0" 的配置
    静态配置的 DNS 服务器:            223.5.5.5    
                                          114.114.114.114
    用哪个前缀注册:                   只是主要
`

// useTempDNSLedgerForPlatform 把 ledger 隔离到临时目录，避免测试碰真实记账文件。
func useTempDNSLedgerForPlatform(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dns_ledger.json")
	t.Setenv("GOVPN_DNS_LEDGER_PATH", path)
	return path
}

// seedDHCPDNSLedger 供既有 Restore 顺序测试复用：写入一份 DHCP=true 的记账，
// 使 Restore 的 DNS 段走 ledger 恢复（新语义）而不是旧的无条件 DHCP。
func seedDHCPDNSLedger(t *testing.T, adapter string) {
	t.Helper()
	useTempDNSLedgerForPlatform(t)
	if err := diagnostics.SaveDNSLedgerIfAbsent(&diagnostics.DNSLedger{
		Kind:        "windows_adapter",
		Adapter:     adapter,
		DHCPEnabled: true,
	}); err != nil {
		t.Fatalf("预置 DHCP DNS 记账失败: %v", err)
	}
}

// dnsCmdRecorder 捕获 netsh / ipconfig 调用，可选注入错误与输出。
type dnsCmdRecorder struct {
	calls  [][]string
	errFor func(call []string) error
	outFor func(call []string) []byte
}

func (r *dnsCmdRecorder) command(name string, args ...string) ([]byte, error) {
	call := append([]string{name}, args...)
	r.calls = append(r.calls, call)
	if r.errFor != nil {
		if err := r.errFor(call); err != nil {
			return []byte("boom"), err
		}
	}
	if r.outFor != nil {
		return r.outFor(call), nil
	}
	return []byte("ok"), nil
}

func (r *dnsCmdRecorder) commandsContain(verb string) bool {
	for _, c := range r.calls {
		for _, tok := range c {
			if tok == verb {
				return true
			}
		}
	}
	return false
}

func TestParseDNSStateOutputFixtures(t *testing.T) {
	cases := []struct {
		name        string
		raw         string
		wantDHCP    bool
		wantServers []string
	}{
		{"英文静态+英文DHCP头", fixtureENStaticDNS, false, []string{"8.8.8.8", "1.1.1.1"}},
		{"英文DHCP启用", fixtureENDHCPDNS, true, nil},
		{"中文静态+中文DHCP头", fixtureZHStaticDNS, false, []string{"223.5.5.5", "114.114.114.114"}},
		{"中文界面英文DHCP头", fixtureZHDHCPDNS, true, nil},
		// 真机输出：无 DHCP 标志行，靠段头判定来源（本次 bug 的确切失败点）。
		{"真机中文DHCP段头-无", fixtureZHRealDHCPNone, true, nil},
		{"真机中文DHCP段头-有地址", fixtureZHRealDHCPWithIPs, true, nil},
		{"真机中文静态段头-无", fixtureZHRealStaticNone, false, nil},
		{"真机中文静态段头-有地址", fixtureZHRealStaticWithIPs, false, []string{"223.5.5.5", "114.114.114.114"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state, err := parseDNSStateOutput(tc.raw)
			if err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if !state.Existed {
				t.Fatal("netsh 成功返回即表示接口存在")
			}
			if state.DHCP != tc.wantDHCP {
				t.Fatalf("DHCP = %t, want %t", state.DHCP, tc.wantDHCP)
			}
			if len(state.Servers) != len(tc.wantServers) {
				t.Fatalf("Servers = %v, want %v", state.Servers, tc.wantServers)
			}
			for i := range tc.wantServers {
				if state.Servers[i] != tc.wantServers[i] {
					t.Errorf("Servers[%d] = %q, want %q", i, state.Servers[i], tc.wantServers[i])
				}
			}
		})
	}
}

// R0 守护：既无 DHCP 标志行、也无任何 DNS 段头时，不得猜测原始配置。
// 注意：仅有静态段头已足以权威判定来源（真机 Win10/11 无 DHCP 标志行），
// 因此本用例改用“连段头都没有”的异常/裁剪输出来触发拒绝。
func TestParseDNSStateOutputRequiresSourceIndicator(t *testing.T) {
	raw := "Configuration for interface \"govpn0\"\n    Register with which suffix: Primary only\n"
	if _, err := parseDNSStateOutput(raw); err == nil {
		t.Fatal("缺少任何 DNS 来源指示必须返回错误，避免上层猜测原值")
	}
}

func TestBuildDNSReadArgs(t *testing.T) {
	want := []string{"interface", "ipv4", "show", "dnsservers", `name="govpn0"`}
	if got := buildDNSReadArgs("govpn0"); !reflect.DeepEqual(got, want) {
		t.Fatalf("buildDNSReadArgs = %v, want %v", got, want)
	}
	if got := buildDNSReadArgs(`bad"name`); got != nil {
		t.Fatalf("非法接口名应返回 nil, got %v", got)
	}
}

// 无 ledger：零 netsh DNS 命令、零 flushdns（R6 护栏，取代旧的无条件 DHCP）。
func TestWindowsRestoreDNSNoLedgerZeroCommands(t *testing.T) {
	useTempDNSLedgerForPlatform(t)
	rec := &dnsCmdRecorder{}
	p := &windowsPlatform{devName: "govpn0", cmdRunner: rec.command}

	if err := p.RestoreDNS(); !errors.Is(err, diagnostics.ErrDNSNoBackup) {
		t.Fatalf("无 ledger 应返回 ErrDNSNoBackup, got %v", err)
	}
	if len(rec.calls) != 0 {
		t.Fatalf("无 ledger 时不得执行任何命令: %v", rec.calls)
	}
}

// DHCPEnabled=true：必须带 source=dhcp（绝不裸 dhcp），并清 ledger。
func TestWindowsRestoreDNSDHCPUsesSourceDHCP(t *testing.T) {
	useTempDNSLedgerForPlatform(t)
	if err := diagnostics.SaveDNSLedgerIfAbsent(&diagnostics.DNSLedger{
		Kind: "windows_adapter", Adapter: "govpn0", DHCPEnabled: true,
	}); err != nil {
		t.Fatalf("写 ledger 失败: %v", err)
	}

	rec := &dnsCmdRecorder{}
	p := &windowsPlatform{devName: "govpn0", cmdRunner: rec.command}
	if err := p.RestoreDNS(); err != nil {
		t.Fatalf("RestoreDNS 失败: %v", err)
	}
	// 硬编码期望值（不调用 buildRestoreDNSArgs 当 oracle），确保本测试能独立抓住
	// "source=dhcp 被改成裸 dhcp" 这类回归；格式契约另见 TestRestoreBuildersUseSourceDHCP。
	want := [][]string{
		{"netsh", "interface", "ipv4", "set", "dnsservers", `name="govpn0"`, "source=dhcp"},
		{"ipconfig", "/flushdns"},
	}
	if !reflect.DeepEqual(rec.calls, want) {
		t.Fatalf("DHCP 恢复命令序列不符\n got=%v\nwant=%v", rec.calls, want)
	}
	if _, err := diagnostics.LoadDNSLedger(); !errors.Is(err, diagnostics.ErrDNSLedgerNotFound) {
		t.Fatalf("恢复成功后应清 ledger: %v", err)
	}
}

// DHCPEnabled=false 且有静态地址：按原顺序写回 static primary + add index=N。
func TestWindowsRestoreDNSStaticWritesBack(t *testing.T) {
	useTempDNSLedgerForPlatform(t)
	if err := diagnostics.SaveDNSLedgerIfAbsent(&diagnostics.DNSLedger{
		Kind: "windows_adapter", Adapter: "govpn0", DHCPEnabled: false,
		OriginalServers: []string{"192.168.1.1", "192.168.1.2"},
	}); err != nil {
		t.Fatalf("写 ledger 失败: %v", err)
	}

	rec := &dnsCmdRecorder{}
	p := &windowsPlatform{devName: "govpn0", cmdRunner: rec.command}
	if err := p.RestoreDNS(); err != nil {
		t.Fatalf("RestoreDNS 失败: %v", err)
	}
	want := [][]string{
		append([]string{"netsh"}, buildDNSArgs("govpn0", []net.IP{net.ParseIP("192.168.1.1"), net.ParseIP("192.168.1.2")})[0]...),
		append([]string{"netsh"}, buildDNSArgs("govpn0", []net.IP{net.ParseIP("192.168.1.1"), net.ParseIP("192.168.1.2")})[1]...),
		{"ipconfig", "/flushdns"},
	}
	if !reflect.DeepEqual(rec.calls, want) {
		t.Fatalf("静态恢复命令序列不符\n got=%v\nwant=%v", rec.calls, want)
	}
	if _, err := diagnostics.LoadDNSLedger(); !errors.Is(err, diagnostics.ErrDNSLedgerNotFound) {
		t.Fatalf("恢复成功后应清 ledger: %v", err)
	}
}

// 恢复命令失败：保留 ledger 供自愈（与 Linux 统一语义）。
func TestWindowsRestoreDNSFailureKeepsLedger(t *testing.T) {
	useTempDNSLedgerForPlatform(t)
	if err := diagnostics.SaveDNSLedgerIfAbsent(&diagnostics.DNSLedger{
		Kind: "windows_adapter", Adapter: "govpn0", DHCPEnabled: true,
	}); err != nil {
		t.Fatalf("写 ledger 失败: %v", err)
	}

	rec := &dnsCmdRecorder{errFor: func(call []string) error {
		if len(call) > 0 && call[0] == "netsh" {
			return errors.New("netsh failed")
		}
		return nil
	}}
	p := &windowsPlatform{devName: "govpn0", cmdRunner: rec.command}
	if err := p.RestoreDNS(); err == nil {
		t.Fatal("netsh 恢复失败应返回错误")
	}
	if !rec.commandsContain("/flushdns") {
		t.Fatal("即使 netsh 失败也应执行 flushdns（与旧 Restore 语义一致）")
	}
	got, err := diagnostics.LoadDNSLedger()
	if err != nil {
		t.Fatalf("恢复失败后必须保留 ledger: %v", err)
	}
	if !got.DHCPEnabled {
		t.Fatalf("保留的 ledger 内容被篡改: %+v", got)
	}
}

// 读回失败护栏：无 ledger 且 netsh show 失败时拒绝改 DNS（R0 取舍，已上报主理人）。
func TestWindowsSetDNSRefusesWhenReadbackFails(t *testing.T) {
	useTempDNSLedgerForPlatform(t)
	rec := &dnsCmdRecorder{errFor: func(call []string) error {
		if len(call) > 3 && call[0] == "netsh" && call[3] == "show" {
			return errors.New("show dnsservers failed")
		}
		return nil
	}}
	p := &windowsPlatform{devName: "govpn0", cmdRunner: rec.command}
	err := p.SetDNS(model.DNSConfig{Servers: []net.IP{net.ParseIP("8.8.8.8")}})
	if !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("读回失败应拒绝改 DNS 并返回 ErrTunnelSetup, got %v", err)
	}
	if rec.commandsContain("set") {
		t.Fatalf("读回失败时不得执行 set dnsservers: %v", rec.calls)
	}
	if _, err := diagnostics.LoadDNSLedger(); !errors.Is(err, diagnostics.ErrDNSLedgerNotFound) {
		t.Fatalf("读回失败时不得记账: %v", err)
	}
}

// 记账已存在：ApplyDNS 跳过读取，首写胜出不污染原始值（R2）。
func TestWindowsApplyDNSExistingLedgerSkipsReadback(t *testing.T) {
	useTempDNSLedgerForPlatform(t)
	if err := diagnostics.SaveDNSLedgerIfAbsent(&diagnostics.DNSLedger{
		Kind: "windows_adapter", Adapter: "govpn0", DHCPEnabled: false,
		OriginalServers: []string{"192.168.1.1"},
	}); err != nil {
		t.Fatalf("写 ledger 失败: %v", err)
	}

	rec := &dnsCmdRecorder{outFor: func(call []string) []byte {
		if len(call) > 0 && call[0] == "netsh" {
			return []byte(fixtureENDHCPDNS)
		}
		return []byte("ok")
	}}
	p := &windowsPlatform{devName: "govpn0", cmdRunner: rec.command}
	if err := p.ApplyDNS(model.DNSConfig{Servers: []net.IP{net.ParseIP("8.8.8.8")}}); err != nil {
		t.Fatalf("ApplyDNS 失败: %v", err)
	}
	for _, c := range rec.calls {
		if len(c) > 3 && c[0] == "netsh" && c[3] == "show" {
			t.Fatalf("已有 ledger 时不应再读回原始 DNS: %v", rec.calls)
		}
	}
	got, err := diagnostics.LoadDNSLedger()
	if err != nil {
		t.Fatalf("读取 ledger 失败: %v", err)
	}
	if got.DHCPEnabled || len(got.OriginalServers) != 1 || got.OriginalServers[0] != "192.168.1.1" {
		t.Fatalf("R2 回归：原始 DNS 记账被污染: %+v", got)
	}
}

// DNSState 只读：仅执行 show dnsservers，不写配置、不记账、不 flushdns。
func TestWindowsDNSStateReadOnly(t *testing.T) {
	useTempDNSLedgerForPlatform(t)
	rec := &dnsCmdRecorder{outFor: func(call []string) []byte {
		return []byte(fixtureENStaticDNS)
	}}
	p := &windowsPlatform{devName: "govpn0", cmdRunner: rec.command}
	state, err := p.DNSState()
	if err != nil {
		t.Fatalf("DNSState 失败: %v", err)
	}
	if state.DHCP || len(state.Servers) != 2 || state.Servers[0] != "8.8.8.8" || state.Servers[1] != "1.1.1.1" {
		t.Fatalf("DNSState 快照不符: %+v", state)
	}
	if len(rec.calls) != 1 || !strings.Contains(strings.Join(rec.calls[0], " "), "show dnsservers") {
		t.Fatalf("DNSState 应只执行一次只读命令: %v", rec.calls)
	}
	if _, err := diagnostics.LoadDNSLedger(); !errors.Is(err, diagnostics.ErrDNSLedgerNotFound) {
		t.Fatalf("DNSState 不得触碰记账: %v", err)
	}
}
