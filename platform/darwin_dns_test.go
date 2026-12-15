//go:build darwin
// +build darwin

// Package platform —— darwin T03 DNS 层纯函数与 fake runner 单测。
//
// 本机（Linux）只能交叉编译（GOOS=darwin GOARCH=arm64 go test -c ./platform）；
// 在 macOS runner 上可直接 go test ./platform -run DarwinT03。
// 所有测试通过 fake runner 记录命令、用临时路径隔离账本，零系统副作用。
package platform

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/model"
)

// darwinT03FakeRunner 记录每次命令调用；按子命令（args[0]）返回预设输出/错误，
// 未命中时返回缺省 out/err。零真实系统副作用。
type darwinT03FakeRunner struct {
	calls   [][]string
	out     []byte
	err     error
	resp    map[string][]byte
	respErr map[string]error
}

func (f *darwinT03FakeRunner) run(name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	key := ""
	if len(args) > 0 {
		key = args[0]
	}
	// respErr 独立生效：即使没有为 key 预设输出，也要能注入命令失败
	// （如首读失败止血测试只设 respErr["-getdnsservers"] 而不设 resp）。
	if f.respErr != nil {
		if err, ok := f.respErr[key]; ok && err != nil {
			var out []byte
			if f.resp != nil {
				out = f.resp[key]
			}
			return out, err
		}
	}
	if f.resp != nil {
		if out, ok := f.resp[key]; ok {
			return out, nil
		}
	}
	return f.out, f.err
}

func darwinT03SetLedgerPath(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dns_ledger.json")
	t.Setenv("GOVPN_DNS_LEDGER_PATH", path)
	return path
}

func darwinT03HasCall(calls [][]string, want []string) bool {
	for _, call := range calls {
		if reflect.DeepEqual(call, want) {
			return true
		}
	}
	return false
}

func darwinT03HasWrite(calls [][]string) bool {
	for _, call := range calls {
		for _, arg := range call {
			if arg == "-setdnsservers" || arg == "-setsearchdomains" {
				return true
			}
		}
	}
	return false
}

// ---- 纯函数：命令构造 ----

func TestDarwinT03BuildNetworksetupCommands(t *testing.T) {
	ips := []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("1.1.1.1")}

	// 命令构造是纯函数：把每个 (name,args) 结果收拢成一条 case 再统一断言，
	// 避免 Go 不支持在结构体字面量中直接展开多返回值。
	type cmdCase struct {
		name    string
		gotName string
		gotArgs []string
		want    []string
	}
	add := func(name, gotName string, gotArgs, want []string) cmdCase {
		return cmdCase{name: name, gotName: gotName, gotArgs: gotArgs, want: want}
	}
	fromPair := func(label string, pair func() (string, []string), want []string) cmdCase {
		n, a := pair()
		return add(label, n, a, want)
	}

	cases := []cmdCase{
		fromPair("service list", buildNetworksetupServiceListCmd, []string{"-listallnetworkservices"}),
		fromPair("get dns", func() (string, []string) { return buildNetworksetupGetDNSCmd("Wi-Fi") }, []string{"-getdnsservers", "Wi-Fi"}),
		fromPair("set dns", func() (string, []string) { return buildNetworksetupSetDNSCmd("Wi-Fi", ips) }, []string{"-setdnsservers", "Wi-Fi", "8.8.8.8", "1.1.1.1"}),
		fromPair("set dns empty", func() (string, []string) { return buildNetworksetupSetDNSCmd("Wi-Fi", nil) }, []string{"-setdnsservers", "Wi-Fi", "empty"}),
		fromPair("get search", func() (string, []string) { return buildNetworksetupGetSearchCmd("Wi-Fi") }, []string{"-getsearchdomains", "Wi-Fi"}),
		fromPair("set search", func() (string, []string) {
			return buildNetworksetupSetSearchCmd("Wi-Fi", []string{"a.local", "b.local"})
		}, []string{"-setsearchdomains", "Wi-Fi", "a.local", "b.local"}),
		fromPair("set search empty", func() (string, []string) { return buildNetworksetupSetSearchCmd("Wi-Fi", nil) }, []string{"-setsearchdomains", "Wi-Fi", "empty"}),
		// 服务名含空格时作为单个参数传入（不经 shell，不走字符串拼接）。
		fromPair("service with space", func() (string, []string) { return buildNetworksetupSetDNSCmd("Wi-Fi 2", ips) }, []string{"-setdnsservers", "Wi-Fi 2", "8.8.8.8", "1.1.1.1"}),
		fromPair("search service with space", func() (string, []string) { return buildNetworksetupSetSearchCmd("USB Ethernet", []string{"c.local"}) }, []string{"-setsearchdomains", "USB Ethernet", "c.local"}),
	}
	for _, tc := range cases {
		if tc.gotName != "networksetup" {
			t.Errorf("%s: 命令名 = %q，期望 networksetup", tc.name, tc.gotName)
		}
		if !reflect.DeepEqual(tc.gotArgs, tc.want) {
			t.Errorf("%s: 参数 = %v，期望 %v", tc.name, tc.gotArgs, tc.want)
		}
	}
}

func TestDarwinT03BuildFlushDNSCmds(t *testing.T) {
	cmds := buildFlushDNSCmds()
	if len(cmds) != 2 {
		t.Fatalf("flush 命令数 = %d，期望 2", len(cmds))
	}
	want := []darwinCommand{
		{name: "dscacheutil", args: []string{"-flushcache"}},
		{name: "killall", args: []string{"-HUP", "mDNSResponder"}},
	}
	for i := range want {
		if cmds[i].name != want[i].name || !reflect.DeepEqual(cmds[i].args, want[i].args) {
			t.Errorf("flush[%d] = %+v，期望 %+v", i, cmds[i], want[i])
		}
	}
}

// ---- 纯函数：输出解析 ----

func TestDarwinT03ParseNetworksetupServices(t *testing.T) {
	in := []byte("An asterisk (*) denotes that a network service is disabled.\r\n" +
		"Wi-Fi\r\n" +
		"*Bluetooth PAN\r\n" +
		"Ethernet\r\n" +
		"\r\n" +
		"  Thunderbolt Bridge  \r\n")
	got := parseNetworksetupServices(in)
	want := []string{"Wi-Fi", "Ethernet", "Thunderbolt Bridge"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseNetworksetupServices = %v，期望 %v", got, want)
	}
}

func TestDarwinT03ParseNetworksetupDNS(t *testing.T) {
	t.Run("normal", func(t *testing.T) {
		got := parseNetworksetupDNS([]byte("8.8.8.8\n1.1.1.1\n"))
		want := []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("1.1.1.1")}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("parseNetworksetupDNS = %v，期望 %v", got, want)
		}
	})
	t.Run("no servers", func(t *testing.T) {
		got := parseNetworksetupDNS([]byte("There aren't any DNS Servers configured on Wi-Fi.\n"))
		if got != nil {
			t.Fatalf("无服务器文本应返回 nil，实际 %v", got)
		}
	})
	t.Run("crlf and invalid lines", func(t *testing.T) {
		got := parseNetworksetupDNS([]byte("8.8.8.8\r\ngarbage line\r\nnot-an-ip\r\n"))
		want := []net.IP{net.ParseIP("8.8.8.8")}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("CRLF/非法行过滤 = %v，期望 %v", got, want)
		}
	})
}

func TestDarwinT03ParseNetworksetupHardwarePort(t *testing.T) {
	in := []byte("Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: aa:bb:cc:dd:ee:ff\n\n" +
		"Hardware Port: Ethernet\nDevice: en1\nEthernet Address: 11:22:33:44:55:66\n")
	if got := parseNetworksetupHardwarePort(in, "en1"); got != "Ethernet" {
		t.Errorf("en1 映射 = %q，期望 Ethernet", got)
	}
	if got := parseNetworksetupHardwarePort(in, "en0"); got != "Wi-Fi" {
		t.Errorf("en0 映射 = %q，期望 Wi-Fi", got)
	}
	if got := parseNetworksetupHardwarePort(in, "en9"); got != "" {
		t.Errorf("未知接口应返回空串，实际 %q", got)
	}
}

func TestDarwinT03SearchRoundTrip(t *testing.T) {
	in := []string{"corp.local", "example.com"}
	encoded, err := encodeDarwinSearch(in)
	if err != nil {
		t.Fatalf("encodeDarwinSearch: %v", err)
	}
	got, err := decodeDarwinSearch(encoded)
	if err != nil {
		t.Fatalf("decodeDarwinSearch: %v", err)
	}
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("搜索域往返 = %v，期望 %v", got, in)
	}
	empty, err := decodeDarwinSearch("")
	if err != nil || empty != nil {
		t.Fatalf("空串解码 = (%v,%v)，期望 (nil,nil)", empty, err)
	}
}

// ---- ledger 行为：fake runner + 临时账本 ----

func TestDarwinT03RestoreDNSRejectsForeignKind(t *testing.T) {
	darwinT03SetLedgerPath(t)
	// 伪造其它 Kind 的账本：必须返回 ErrDNSNoBackup 且不执行任何写命令。
	ledger := &diagnostics.DNSLedger{
		PID:         os.Getpid(),
		Kind:        "windows_adapter",
		Adapter:     "Wi-Fi",
		DHCPEnabled: true,
	}
	if err := diagnostics.SaveDNSLedgerIfAbsent(ledger); err != nil {
		t.Fatalf("预置账本失败: %v", err)
	}

	fake := &darwinT03FakeRunner{}
	p := &darwinPlatform{runner: fake.run, dnsService: "Wi-Fi"}
	err := p.realRestoreDNS()
	if !errors.Is(err, diagnostics.ErrDNSNoBackup) {
		t.Fatalf("realRestoreDNS 错误 = %v，期望包裹 ErrDNSNoBackup", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("Kind 校验应在任何命令前返回，实际调用: %v", fake.calls)
	}
	if darwinT03HasWrite(fake.calls) {
		t.Fatalf("不应执行 networksetup 写命令: %v", fake.calls)
	}
	if _, err := diagnostics.LoadDNSLedger(); err != nil {
		t.Fatalf("校验失败时账本应保留: %v", err)
	}
}

func TestDarwinT03ApplyDNSFirstWriteWins(t *testing.T) {
	darwinT03SetLedgerPath(t)
	// 账本已存在且带原始值：realApplyDNS 不得用当前生效值覆盖 OriginalServers。
	ledger := &diagnostics.DNSLedger{
		PID:             os.Getpid(),
		Kind:            darwinDNSLedgerKind,
		Adapter:         "Wi-Fi",
		DHCPEnabled:     false,
		OriginalServers: []string{"9.9.9.9"},
	}
	if err := diagnostics.SaveDNSLedgerIfAbsent(ledger); err != nil {
		t.Fatalf("预置账本失败: %v", err)
	}

	fake := &darwinT03FakeRunner{resp: map[string][]byte{
		"-listallnetworkservices": []byte("Wi-Fi\r\nEthernet\r\n"),
	}}
	p := &darwinPlatform{runner: fake.run} // excludedIface 为空 → 降级第一个启用服务
	cfg := model.DNSConfig{
		Servers: []net.IP{net.ParseIP("1.1.1.1")},
		Search:  []string{"corp.local"},
	}
	if err := p.realApplyDNS(cfg); err != nil {
		t.Fatalf("realApplyDNS 失败: %v", err)
	}

	got, err := diagnostics.LoadDNSLedger()
	if err != nil {
		t.Fatalf("读取账本失败: %v", err)
	}
	if !reflect.DeepEqual(got.OriginalServers, []string{"9.9.9.9"}) {
		t.Fatalf("原始备份被覆盖: OriginalServers = %v，期望 [9.9.9.9]", got.OriginalServers)
	}
	wantSet := []string{"networksetup", "-setdnsservers", "Wi-Fi", "1.1.1.1"}
	if !darwinT03HasCall(fake.calls, wantSet) {
		t.Fatalf("未设置生效 DNS，调用序列: %v", fake.calls)
	}
	if p.dnsService != "Wi-Fi" {
		t.Errorf("dnsService = %q，期望 Wi-Fi", p.dnsService)
	}
}

func TestDarwinT03RestoreDNSRestoresDHCPAndSearch(t *testing.T) {
	darwinT03SetLedgerPath(t)
	content, err := encodeDarwinSearch([]string{"corp.local", "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	ledger := &diagnostics.DNSLedger{
		PID:             os.Getpid(),
		Kind:            darwinDNSLedgerKind,
		Adapter:         "Wi-Fi",
		DHCPEnabled:     true,
		OriginalContent: content,
	}
	if err := diagnostics.SaveDNSLedgerIfAbsent(ledger); err != nil {
		t.Fatalf("预置账本失败: %v", err)
	}

	fake := &darwinT03FakeRunner{}
	p := &darwinPlatform{runner: fake.run, dnsService: "Wi-Fi"}
	if err := p.realRestoreDNS(); err != nil {
		t.Fatalf("realRestoreDNS 失败: %v", err)
	}
	// DHCP 恢复必须是 empty，绝不裸 dhcp；搜索域按原值写回。
	if !darwinT03HasCall(fake.calls, []string{"networksetup", "-setdnsservers", "Wi-Fi", "empty"}) {
		t.Errorf("未用 empty 恢复 DHCP DNS，调用序列: %v", fake.calls)
	}
	if !darwinT03HasCall(fake.calls, []string{"networksetup", "-setsearchdomains", "Wi-Fi", "corp.local", "example.com"}) {
		t.Errorf("未恢复搜索域，调用序列: %v", fake.calls)
	}
	if !darwinT03HasCall(fake.calls, []string{"dscacheutil", "-flushcache"}) {
		t.Errorf("未刷新 DNS 缓存，调用序列: %v", fake.calls)
	}
	if _, err := diagnostics.LoadDNSLedger(); !errors.Is(err, diagnostics.ErrDNSLedgerNotFound) {
		t.Fatalf("恢复成功后账本应被清除，实际: %v", err)
	}
}

func TestDarwinT03SetDNSBlocksOnFirstReadFailure(t *testing.T) {
	darwinT03SetLedgerPath(t)
	fake := &darwinT03FakeRunner{
		resp: map[string][]byte{
			"-listallhardwareports": []byte("Hardware Port: Wi-Fi\nDevice: en0\n"),
		},
		respErr: map[string]error{
			"-getdnsservers": errors.New("networksetup read failed"),
		},
	}
	p := &darwinPlatform{runner: fake.run, excludedIface: "en0"}
	if err := p.realSetDNS(model.DNSConfig{Servers: []net.IP{net.ParseIP("8.8.8.8")}}); err == nil {
		t.Fatal("首读失败应返回错误，实际 nil")
	}
	if darwinT03HasWrite(fake.calls) {
		t.Fatalf("首读失败不应写生效 DNS，调用序列: %v", fake.calls)
	}
	if fake.calls[0][1] != "-listallhardwareports" {
		t.Errorf("应优先按物理接口映射服务，首次调用: %v", fake.calls[0])
	}
	if p.dnsService != "Wi-Fi" {
		t.Errorf("dnsService = %q，期望 Wi-Fi", p.dnsService)
	}
	if _, err := diagnostics.LoadDNSLedger(); !errors.Is(err, diagnostics.ErrDNSLedgerNotFound) {
		t.Fatalf("首读失败不应留下账本，实际: %v", err)
	}
}

// TestDarwinT03ResolveServiceDiscoversPhysicalIface 锁定连接期建账选对服务：
// excludedIface 为空时（connectDNS 早于 ApplyPlan），必须主动 route -n get default
// 发现物理口 en0 并映射到真实服务 Ethernet，而不是降级到 services[0] 的 Wi-Fi。
// 这是"页面设置DNS后恢复不到原值"的根因护栏。
func TestDarwinT03ResolveServiceDiscoversPhysicalIface(t *testing.T) {
	fake := &darwinT03FakeRunner{resp: map[string][]byte{
		"-n":                      []byte("gateway: 192.168.1.1\ninterface: en0\n"),
		"-listallhardwareports":   []byte("Hardware Port: Ethernet\nDevice: en0\n"),
		"-listallnetworkservices": []byte("Wi-Fi\r\nEthernet\r\n"),
	}}
	p := &darwinPlatform{runner: fake.run} // excludedIface 空：模拟连接期时序
	svc, err := p.realResolveService()
	if err != nil {
		t.Fatalf("realResolveService 失败: %v", err)
	}
	if svc != "Ethernet" {
		t.Fatalf("作用服务 = %q，期望 Ethernet（主动发现 en0，不降级 Wi-Fi）", svc)
	}
	if !darwinT03HasCall(fake.calls, []string{"route", "-n", "get", "default"}) {
		t.Fatalf("未主动发现物理口，调用序列: %v", fake.calls)
	}
}

// TestDarwinT03ApplyDNSUsesLedgerAdapter 锁定"设置/恢复同源"：
// 账本已记下 Adapter=Ethernet 时，即使 excludedIface 就绪会映射到 Wi-Fi，
// 即时设置也必须作用在账本服务 Ethernet，与恢复路径严格一致。
func TestDarwinT03ApplyDNSUsesLedgerAdapter(t *testing.T) {
	darwinT03SetLedgerPath(t)
	ledger := &diagnostics.DNSLedger{
		PID:         os.Getpid(),
		Kind:        darwinDNSLedgerKind,
		Adapter:     "Ethernet",
		DHCPEnabled: true,
	}
	if err := diagnostics.SaveDNSLedgerIfAbsent(ledger); err != nil {
		t.Fatalf("预置账本失败: %v", err)
	}
	fake := &darwinT03FakeRunner{resp: map[string][]byte{
		"-listallhardwareports":   []byte("Hardware Port: Wi-Fi\nDevice: en0\n"),
		"-listallnetworkservices": []byte("Wi-Fi\r\nEthernet\r\n"),
	}}
	p := &darwinPlatform{runner: fake.run, excludedIface: "en0"}
	cfg := model.DNSConfig{Servers: []net.IP{net.ParseIP("8.8.8.8")}}
	if err := p.realApplyDNS(cfg); err != nil {
		t.Fatalf("realApplyDNS 失败: %v", err)
	}
	wantSet := []string{"networksetup", "-setdnsservers", "Ethernet", "8.8.8.8"}
	if !darwinT03HasCall(fake.calls, wantSet) {
		t.Fatalf("设置未作用在账本服务，期望 %v，实际调用: %v", wantSet, fake.calls)
	}
	// 绝不能改在 Wi-Fi（映射服务）——那正是恢复无效的根因。
	badSet := []string{"networksetup", "-setdnsservers", "Wi-Fi", "8.8.8.8"}
	if darwinT03HasCall(fake.calls, badSet) {
		t.Fatalf("设置作用在错误服务 Wi-Fi（与恢复不同源）: %v", fake.calls)
	}
}

func TestDarwinT03DNSStateReadOnly(t *testing.T) {
	darwinT03SetLedgerPath(t)
	fake := &darwinT03FakeRunner{resp: map[string][]byte{
		"-getdnsservers":    []byte("8.8.8.8\r\n1.1.1.1\r\n"),
		"-getsearchdomains": []byte("corp.local\r\n"),
	}}
	p := &darwinPlatform{runner: fake.run, dnsService: "Wi-Fi"}
	state, err := p.realDNSState()
	if err != nil {
		t.Fatalf("realDNSState 失败: %v", err)
	}
	if state.DHCP {
		t.Error("有静态 DNS 时 DHCP 应为 false")
	}
	if !reflect.DeepEqual(state.Servers, []string{"8.8.8.8", "1.1.1.1"}) {
		t.Errorf("Servers = %v，期望 [8.8.8.8 1.1.1.1]", state.Servers)
	}
	if darwinT03HasWrite(fake.calls) {
		t.Fatalf("DNSState 是只读操作，不应写配置: %v", fake.calls)
	}
	if _, err := diagnostics.LoadDNSLedger(); !errors.Is(err, diagnostics.ErrDNSLedgerNotFound) {
		t.Fatalf("DNSState 不应碰账本，实际: %v", err)
	}
}

// 保留 strings 引用，避免将来扩展断言时遗漏 import。
var _ = strings.TrimSpace
