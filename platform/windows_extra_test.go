//go:build windows
// +build windows

// Package platform —— Windows 增量补强离线单测（QA 独立验证）。
// 针对架构 V2/V6 成败关键路径补齐覆盖：DLL 符号缺失/LoadLibrary 失败不 panic、
// recover 真正兜住 lazy DLL panic、建连期不添加网关 /32 的守卫、Restore 末尾关 TUN
// 与错误收集、netsh 全构造器的注入防护、TUN Write 正常/失败与致命读错误。
// 全部通过注入实现，不触碰真实 wintun.dll / 注册表 / netsh / 管理员权限。
package platform

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"

	"github.com/govpn/ocserv-go-client/model"
)

// writeValidPE64Into 在 dir 下放一个字段合法的 amd64 假 wintun.dll，
// 使 checkPE64 通过，从而让预检走到 loadLibraryEx / getProcAddress 注入点。
func writeValidPE64Into(t *testing.T, dir string) string {
	t.Helper()
	buf := make([]byte, 0x40+24)
	copy(buf[0:2], []byte("MZ"))
	binary.LittleEndian.PutUint32(buf[0x3c:0x40], 0x40)
	copy(buf[0x40:0x44], []byte("PE\x00\x00"))
	binary.LittleEndian.PutUint16(buf[0x44:0x46], imageFileMachineAMD64)
	path := filepath.Join(dir, "wintun.dll")
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		t.Fatalf("写假 wintun.dll 失败: %v", err)
	}
	return path
}

// fakeDLL 把 osExecutable/PATH 指到含假 DLL 的临时目录，返回该目录。
func fakeDLL(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeValidPE64Into(t, dir)
	origExe := osExecutable
	osExecutable = func() (string, error) { return filepath.Join(dir, "govpn.exe"), nil }
	t.Cleanup(func() { osExecutable = origExe })
	t.Setenv("PATH", dir)
	return dir
}

// ---------- V2 成败关键：DLL 符号缺失 / LoadLibrary 失败 / recover 兜底 ----------

func TestPreflightDLLSymbolMissingNoPanic(t *testing.T) {
	fakeDLL(t)
	origLoad, origGet, origMod := loadLibraryEx, getProcAddress, wintunModule
	defer func() { loadLibraryEx, getProcAddress, wintunModule = origLoad, origGet, origMod }()

	loadLibraryEx = func(string, windows.Handle, uintptr) (windows.Handle, error) {
		return windows.Handle(0x1234), nil
	}
	getProcAddress = func(_ windows.Handle, name string) (uintptr, error) {
		if name == "WintunSetLogger" {
			return 0, errors.New("ordinal not found")
		}
		return 0x1000, nil
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("符号缺失路径发生 panic: %v", r)
		}
	}()

	_, err := preflightWintunDLL()
	if !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("符号缺失应返回 ErrTunnelSetup，实际: %v", err)
	}
	if !strings.Contains(err.Error(), "WintunSetLogger") || !strings.Contains(err.Error(), "https://www.wintun.net/") {
		t.Fatalf("错误应含缺失符号名与下载地址，实际: %v", err)
	}
}

func TestPreflightDLLoadFailure(t *testing.T) {
	fakeDLL(t)
	origLoad, origMod := loadLibraryEx, wintunModule
	defer func() { loadLibraryEx, wintunModule = origLoad, origMod }()

	loadLibraryEx = func(string, windows.Handle, uintptr) (windows.Handle, error) {
		return 0, errors.New("load failed by stub")
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("LoadLibrary 失败路径发生 panic: %v", r)
		}
	}()

	_, err := preflightWintunDLL()
	if !errors.Is(err, ErrTunnelSetup) || !strings.Contains(err.Error(), "无法加载 wintun.dll") {
		t.Fatalf("加载失败应返回含清晰提示的 ErrTunnelSetup，实际: %v", err)
	}
}

func TestCreateTUNRecoversLazyDLLPanic(t *testing.T) {
	fakeDLL(t)
	origLoad, origMod := loadLibraryEx, wintunModule
	defer func() { loadLibraryEx, wintunModule = origLoad, origMod }()

	// 模拟第三方 lazy DLL 的 Addr() 在符号/DLL 缺失时 panic。
	loadLibraryEx = func(string, windows.Handle, uintptr) (windows.Handle, error) {
		panic("simulated lazy DLL Addr() panic")
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("CreateTUN 未用 recover 兜住 lazy DLL panic: %v", r)
		}
	}()

	p := &windowsPlatform{}
	dev, err := p.CreateTUN("govpn0", 1406)
	if dev != nil || !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("panic 应转成 (nil, ErrTunnelSetup)，实际 dev=%v err=%v", dev, err)
	}
	if !strings.Contains(err.Error(), "wintun 调用异常") {
		t.Fatalf("兜底错误应标明 wintun 调用异常，实际: %v", err)
	}
}

func TestRecoverWintunPanicDirect(t *testing.T) {
	boom := func() (err error) {
		defer recoverWintunPanic(&err)
		panic("fake lazy proc panic")
	}
	err := boom()
	if !errors.Is(err, ErrTunnelSetup) || !strings.Contains(err.Error(), "fake lazy proc panic") {
		t.Fatalf("recoverWintunPanic 应转成带原 panic 值的 ErrTunnelSetup，实际: %v", err)
	}
}

// ---------- 建连期守卫：无论是否缓存网关/接口，AddRoutes 都不得添加 gw/32 ----------
func TestAddRoutesNeverAddsGatewayException(t *testing.T) {
	defaultRoute := model.Route{Dest: net.IPNet{IP: net.ParseIP("0.0.0.0").To4(), Mask: net.CIDRMask(0, 32)}}
	want := `interface ipv4 add route 0.0.0.0/0 "govpn0" metric=1`

	cases := []struct {
		name  string
		gw    net.IP
		iface string
	}{
		{"无默认网关", nil, ""},
		{"有网关但无原接口", net.ParseIP("192.168.1.1").To4(), ""},
		{"有网关且有原接口", net.ParseIP("192.168.1.1").To4(), "12"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &windowsPlatform{
				devName: "govpn0", excludedGW: tc.gw, excludedIface: tc.iface,
			}
			var calls []string
			p.runner = func(args ...string) ([]byte, error) {
				calls = append(calls, strings.Join(args, " "))
				return nil, nil
			}
			dev := &wintunTUN{name: "govpn0"}
			if err := p.AddRoutes(dev, []model.Route{defaultRoute}); err != nil {
				t.Fatalf("AddRoutes 失败: %v", err)
			}
			if len(calls) != 1 || calls[0] != want {
				t.Fatalf("只应加带 metric=1 的默认路由（绝不加网关 /32）\n got=%v\nwant=[%s]", calls, want)
			}
			for _, c := range calls {
				if strings.Contains(c, "/32") {
					t.Fatalf("建连期不得添加任何 /32 钉住路由: %s", c)
				}
			}
			if len(p.addedRoutes) != 1 || p.addedRoutes[0].OnInterface != "govpn0" {
				t.Fatalf("addedRoutes 应只记录走 TUN 的默认路由，实际 %+v", p.addedRoutes)
			}
		})
	}
}

// ---------- Restore：末尾关 TUN 顺序 + 收集全部错误但返回首个 ----------

func TestRestoreClosesTUNAndCollectsFirstError(t *testing.T) {
	// T02：DNS 恢复改为按记账执行，预置 DHCP=true 记账以保持原断言的命令序列。
	seedDHCPDNSLedger(t, "govpn0")
	origEnd, origClose := wintunSessionEnd, wintunAdapterClose
	defer func() { wintunSessionEnd, wintunAdapterClose = origEnd, origClose }()

	var calls []string
	wintunSessionEnd = func(wintun.Session) { calls = append(calls, "session.end") }
	wintunAdapterClose = func(*wintun.Adapter) error {
		calls = append(calls, "adapter.close")
		return errors.New("close adapter failed")
	}

	p := &windowsPlatform{
		devName:    "govpn0",
		addedAddr:  true,
		dnsApplied: true,
		addedRoutes: []routeSpec{
			{Dest: net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)}, OnInterface: "govpn0"},
		},
		tun: &wintunTUN{name: "govpn0", adapter: new(wintun.Adapter)},
	}
	errDNS := errors.New("dns failed")
	errRoute := errors.New("route failed")
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.Contains(joined, "dnsservers") && strings.Contains(joined, "dhcp") {
			return nil, errDNS
		}
		if strings.Contains(joined, "delete route") {
			return nil, errRoute
		}
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	}

	err := p.Restore()
	// 首个错误来自 DNS 恢复；后续清理（路由/地址/TUN）仍须执行。
	if err == nil || !strings.Contains(err.Error(), "dns failed") {
		t.Fatalf("应返回首个错误（DNS），实际: %v", err)
	}
	wantTail := []string{
		`interface ipv4 set dnsservers name="govpn0" source=dhcp`,
		"ipconfig /flushdns",
		`interface ipv4 delete route 10.0.0.0/8 "govpn0"`,
		`interface ipv4 set address name="govpn0" source=dhcp`,
		"session.end",
		"adapter.close",
	}
	if !reflect.DeepEqual(calls, wantTail) {
		t.Fatalf("Restore 顺序/错误收集后调用序列不符\n got=%v\nwant=%v", calls, wantTail)
	}
}

// ---------- netsh 构造器注入防护扩展 ----------

func TestNetshBuildersRejectInjectionAndIPv6(t *testing.T) {
	bad := `evil" |calc&`
	if got := buildSetMTUArgs(bad, 1406); got != nil {
		t.Errorf("buildSetMTUArgs 应拒绝恶意接口名，实际: %v", got)
	}
	if got := buildRouteArgs("add", "0.0.0.0/0", bad, ""); got != nil {
		t.Errorf("buildRouteArgs 应拒绝恶意接口名，实际: %v", got)
	}
	if got := buildDNSArgs(bad, []net.IP{net.ParseIP("10.8.0.1")}); got != nil {
		t.Errorf("buildDNSArgs 应拒绝恶意接口名，实际: %v", got)
	}
	if got := buildRestoreDNSArgs(bad); got != nil {
		t.Errorf("buildRestoreDNSArgs 应拒绝恶意接口名，实际: %v", got)
	}
	if got := buildRestoreAddressArgs(bad); got != nil {
		t.Errorf("buildRestoreAddressArgs 应拒绝恶意接口名，实际: %v", got)
	}
	// IP 规范化：仅 IPv4，IPv6 / nil 应被拒，禁止原始字符串直接拼入命令。
	if got := buildSetAddressArgs("govpn0", net.ParseIP("::1"), net.CIDRMask(24, 32)); got != nil {
		t.Errorf("IPv6 地址应被拒绝，实际: %v", got)
	}
	if got := buildDNSArgs("govpn0", []net.IP{net.ParseIP("10.8.0.1"), net.ParseIP("::1")}); got != nil {
		t.Errorf("IPv6 DNS 应被拒绝，实际: %v", got)
	}
	if got := buildSetAddressArgs("govpn0", nil, net.CIDRMask(24, 32)); got != nil {
		t.Errorf("nil 地址应被拒绝，实际: %v", got)
	}
}

// ---------- 回归：DHCP 恢复命令必须带 source= 前缀（微软 netsh 语法） ----------

// TestRestoreBuildersUseSourceDHCP 防止裸 dhcp 回归：微软 netsh 语法是
// set dnsserver|set address [name=]X [source=]{dhcp|static ...}，官方示例
// set dnsserver name="Local Area Connection" source=dhcp。裸 dhcp 会被当作
// 文件名参数，报“文件名、目录名或卷标语法不正确”，导致断开连接时恢复失败。
func TestRestoreBuildersUseSourceDHCP(t *testing.T) {
	cases := []struct {
		name string
		got  []string
		want []string
	}{
		{
			name: "DNS恢复",
			got:  buildRestoreDNSArgs("govpn0"),
			want: []string{"interface", "ipv4", "set", "dnsservers", `name="govpn0"`, "source=dhcp"},
		},
		{
			name: "地址恢复",
			got:  buildRestoreAddressArgs("govpn0"),
			want: []string{"interface", "ipv4", "set", "address", `name="govpn0"`, "source=dhcp"},
		},
		{
			name: "含空格接口名",
			got:  buildRestoreDNSArgs("Ethernet 2"),
			want: []string{"interface", "ipv4", "set", "dnsservers", `name="Ethernet 2"`, "source=dhcp"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got == nil {
				t.Fatal("恢复命令构造器不应返回 nil")
			}
			if !reflect.DeepEqual(tc.got, tc.want) {
				t.Fatalf("生成命令不符\n got=%v\nwant=%v", tc.got, tc.want)
			}
			// 显式校验：必须出现 source=dhcp，且不能以裸 dhcp 结尾。
			joined := strings.Join(tc.got, " ")
			if !strings.Contains(joined, "source=dhcp") {
				t.Fatalf("缺少 source=dhcp: %s", joined)
			}
			if tc.got[len(tc.got)-1] == "dhcp" {
				t.Fatalf("不应以裸 dhcp 结尾: %s", joined)
			}
		})
	}
}

// ---------- TUN：Write 正常/失败 + 致命读错误 ----------

func TestWintunTUNWritePaths(t *testing.T) {
	origAlloc, origSend := wintunAllocateSendPacket, wintunSendPacket
	defer func() { wintunAllocateSendPacket, wintunSendPacket = origAlloc, origSend }()

	var sent []byte
	wintunAllocateSendPacket = func(_ wintun.Session, size int) ([]byte, error) {
		return make([]byte, size), nil
	}
	wintunSendPacket = func(_ wintun.Session, pkt []byte) { sent = append(sent[:0], pkt...) }

	tun := &wintunTUN{name: "govpn0"}
	payload := []byte{0x45, 0x00, 0x00, 0x14, 0xde, 0xad}
	n, err := tun.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("Write 正常路径应全量写入，实际 n=%d err=%v", n, err)
	}
	if !reflect.DeepEqual(sent, payload) {
		t.Fatalf("发送内容不符\n got=%v\nwant=%v", sent, payload)
	}

	wintunAllocateSendPacket = func(wintun.Session, int) ([]byte, error) {
		return nil, errors.New("ring full")
	}
	if _, err := tun.Write(payload); !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("分配发送包失败应返回 ErrTunnelSetup，实际: %v", err)
	}
}

func TestWintunTUNReadFatalError(t *testing.T) {
	origRecv := wintunReceivePacket
	defer func() { wintunReceivePacket = origRecv }()
	wintunReceivePacket = func(wintun.Session) ([]byte, error) {
		return nil, errors.New("fatal receive failure")
	}
	tun := &wintunTUN{name: "govpn0"}
	if _, err := tun.Read(make([]byte, 64)); !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("非 NO_MORE_ITEMS 的读错误应返回 ErrTunnelSetup，实际: %v", err)
	}
}

// ---------- findPhysicalGateway 降级：网关已得但接口表读取失败 ----------

func TestFindPhysicalGatewayDegradesWhenInterfaceQueryFails(t *testing.T) {
	r := func(args ...string) ([]byte, error) {
		if len(args) >= 4 && args[3] == "route" {
			return []byte("Yes Manual 0.0.0.0/0 25 192.168.1.1\n"), nil
		}
		return nil, errors.New("show interfaces failed")
	}
	gw, iface, err := findPhysicalGateway(r)
	if err != nil {
		t.Fatalf("接口表读取失败应降级不报错，实际: %v", err)
	}
	if gw == nil || gw.String() != "192.168.1.1" || iface != "" {
		t.Fatalf("降级应返回 (网关, 空接口)，实际 gw=%v iface=%q", gw, iface)
	}
}
