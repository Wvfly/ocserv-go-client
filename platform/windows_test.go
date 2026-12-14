//go:build windows
// +build windows

// Package platform —— Windows 平台离线单测：全部通过注入实现，不触碰真实
// wintun.dll / 注册表 / netsh，可在普通权限 Windows 上 go test ./platform 运行。
package platform

import (
	"encoding/binary"
	"errors"
	"io"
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

// ---------- 1. CheckPrivilege：注入 tokenElevated 覆盖 true/false ----------
func TestWindowsCheckPrivilege(t *testing.T) {
	orig := tokenElevated
	defer func() { tokenElevated = orig }()

	p := &windowsPlatform{}
	tokenElevated = func() bool { return false }
	err := p.CheckPrivilege()
	if !errors.Is(err, ErrNoPrivilege) {
		t.Fatalf("未提权应返回 ErrNoPrivilege，实际: %v", err)
	}
	if !strings.Contains(err.Error(), "以管理员身份运行") {
		t.Fatalf("错误文案应提示以管理员身份运行，实际: %v", err)
	}

	tokenElevated = func() bool { return true }
	if err := p.CheckPrivilege(); err != nil {
		t.Fatalf("已提权应返回 nil，实际: %v", err)
	}
}

// ---------- 2/11. DLL 缺失：错误文案含 ErrTunnelSetup/下载地址 且绝不 panic ----------
func TestPreflightWintunDLLMissing(t *testing.T) {
	origExe := osExecutable
	defer func() { osExecutable = origExe }()
	dir := t.TempDir()
	osExecutable = func() (string, error) { return filepath.Join(dir, "govpn.exe"), nil }
	t.Setenv("PATH", dir)

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("DLL 缺失路径发生 panic: %v", r)
		}
	}()
	_, err := preflightWintunDLL()
	if !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("DLL 缺失应返回 ErrTunnelSetup，实际: %v", err)
	}
	if !strings.Contains(err.Error(), "wintun.dll") || !strings.Contains(err.Error(), "https://www.wintun.net/") {
		t.Fatalf("错误文案应含 wintun.dll 与下载地址，实际: %v", err)
	}
}

func TestCreateTUNMissingDLLNoPanic(t *testing.T) {
	origExe := osExecutable
	defer func() { osExecutable = origExe }()
	dir := t.TempDir()
	osExecutable = func() (string, error) { return filepath.Join(dir, "govpn.exe"), nil }
	t.Setenv("PATH", dir)

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("CreateTUN 在 DLL 缺失时发生 panic: %v", r)
		}
	}()
	p := &windowsPlatform{}
	dev, err := p.CreateTUN("govpn0", 1406)
	if dev != nil || !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("CreateTUN 应返回 (nil, ErrTunnelSetup)，实际 dev=%v err=%v", dev, err)
	}
}

// ---------- 3. checkPE64：amd64 / x86 / 非 PE ----------
func writeFakePE(t *testing.T, machine uint16) string {
	t.Helper()
	buf := make([]byte, 0x40+24)
	copy(buf[0:2], []byte("MZ"))
	binary.LittleEndian.PutUint32(buf[0x3c:0x40], 0x40)
	copy(buf[0x40:0x44], []byte("PE\x00\x00"))
	binary.LittleEndian.PutUint16(buf[0x44:0x46], machine)
	path := filepath.Join(t.TempDir(), "wintun.dll")
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		t.Fatalf("写临时 PE 文件失败: %v", err)
	}
	return path
}

func TestCheckPE64(t *testing.T) {
	if err := checkPE64(writeFakePE(t, 0x8664)); err != nil {
		t.Fatalf("amd64 PE 应通过，实际: %v", err)
	}
	if err := checkPE64(writeFakePE(t, 0x014c)); err == nil {
		t.Fatal("x86 PE 应被拒绝")
	}
	bad := filepath.Join(t.TempDir(), "notpe.dll")
	if err := os.WriteFile(bad, []byte("this is definitely not a PE file................"), 0o600); err != nil {
		t.Fatalf("写临时文件失败: %v", err)
	}
	if err := checkPE64(bad); err == nil {
		t.Fatal("非 PE 文件应被拒绝")
	}
}

// ---------- 4/5/6. netsh 参数构造与注入防护 ----------
func TestBuildSetAddressArgs(t *testing.T) {
	got := buildSetAddressArgs("govpn0", net.ParseIP("10.8.0.2"), net.CIDRMask(24, 32))
	want := []string{"interface", "ipv4", "set", "address", `name="govpn0"`, "static", "10.8.0.2", "255.255.255.0"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("设地址参数不符\n got=%v\nwant=%v", got, want)
	}
	for _, bad := range []string{`gov"pn0`, "govpn0\n", "a|b", "a&b", "a;b", strings.Repeat("a", 65), ""} {
		if args := buildSetAddressArgs(bad, net.ParseIP("10.8.0.2"), net.CIDRMask(24, 32)); args != nil {
			t.Fatalf("非法接口名 %q 应被拒绝，实际生成: %v", bad, args)
		}
	}
	if err := validateInterfaceName("govpn0"); err != nil {
		t.Fatalf("合法接口名应通过: %v", err)
	}
	if err := validateInterfaceName(`gov"pn0`); !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("含引号接口名应返回 ErrTunnelSetup，实际: %v", err)
	}
}

func TestBuildRouteArgs(t *testing.T) {
	withVia := buildRouteArgs("add", "10.0.0.0/8", "govpn0", "192.168.1.1")
	wantVia := []string{"interface", "ipv4", "add", "route", "10.0.0.0/8", `"govpn0"`, "192.168.1.1"}
	if !reflect.DeepEqual(withVia, wantVia) {
		t.Fatalf("经网关路由参数不符\n got=%v\nwant=%v", withVia, wantVia)
	}
	// 数字接口索引必须裸写：netsh 把 "12" 当接口名（找不到），把 12 当索引。
	noVia := buildRouteArgs("add", "192.168.1.1/32", "12", "")
	wantNoVia := []string{"interface", "ipv4", "add", "route", "192.168.1.1/32", "12"}
	if !reflect.DeepEqual(noVia, wantNoVia) {
		t.Fatalf("数字接口索引（裸写）参数不符\n got=%v\nwant=%v", noVia, wantNoVia)
	}
	def := buildRouteArgs("add", "0.0.0.0/0", "govpn0", "")
	if len(def) != 6 || def[4] != "0.0.0.0/0" || def[5] != `"govpn0"` {
		t.Fatalf("默认路由参数不符: %v", def)
	}
	if buildRouteArgs("drop", "0.0.0.0/0", "govpn0", "") != nil {
		t.Fatal("非法 verb 应被拒绝")
	}
}

func TestBuildDNSArgs(t *testing.T) {
	one := buildDNSArgs("govpn0", []net.IP{net.ParseIP("10.8.0.1")})
	if len(one) != 1 || !reflect.DeepEqual(one[0], []string{
		"interface", "ipv4", "set", "dnsservers", `name="govpn0"`, "static", "10.8.0.1", "primary", "validate=no",
	}) {
		t.Fatalf("主 DNS 参数不符: %v", one)
	}
	three := buildDNSArgs("govpn0", []net.IP{net.ParseIP("10.8.0.1"), net.ParseIP("10.8.0.2"), net.ParseIP("10.8.0.3")})
	if len(three) != 3 {
		t.Fatalf("3 个 DNS 应生成 3 组命令，实际 %d", len(three))
	}
	if !reflect.DeepEqual(three[1], []string{
		"interface", "ipv4", "add", "dnsservers", `name="govpn0"`, "10.8.0.2", "index=2", "validate=no",
	}) {
		t.Fatalf("备 DNS index=2 不符: %v", three[1])
	}
	if !strings.Contains(strings.Join(three[2], " "), "index=3") {
		t.Fatalf("第三 DNS 应为 index=3: %v", three[2])
	}
	if buildDNSArgs("govpn0", nil) != nil {
		t.Fatal("空 DNS 列表应返回 nil")
	}
}

func TestBuildSetMTUAndMetricArgs(t *testing.T) {
	mtu := buildSetMTUArgs("govpn0", 1406)
	wantMTU := []string{"interface", "ipv4", "set", "subinterface", `"govpn0"`, "mtu=1406", "store=persistent"}
	if !reflect.DeepEqual(mtu, wantMTU) {
		t.Fatalf("MTU 参数不符\n got=%v\nwant=%v", mtu, wantMTU)
	}
	metric := buildSetMetricArgs("govpn0")
	wantMetric := []string{"interface", "ipv4", "set", "interface", `"govpn0"`, "metric=1"}
	if !reflect.DeepEqual(metric, wantMetric) {
		t.Fatalf("metric 参数不符\n got=%v\nwant=%v", metric, wantMetric)
	}
}

// ---------- 7. findPhysicalGateway：注入 fake route 输出 ----------
func TestFindPhysicalGateway(t *testing.T) {
	routeOut := "Publish  Type      Destination       Metric          NextHop\n" +
		"Yes      Manual    0.0.0.0/0         25              192.168.1.1\n" +
		"Yes      Manual    10.0.0.0/8        256             On-link\n"
	ifOut := "Idx     Met         MTU   State        Name\n" +
		"12          25  1500  connected    Ethernet\n" +
		"1           50  4294967295  connected    Loopback Pseudo-Interface 1\n"
	r := func(args ...string) ([]byte, error) {
		// 实际调用为 netsh interface ipv4 show {route|interfaces}，关键字在 args[3]。
		if len(args) >= 4 && args[3] == "route" {
			return []byte(routeOut), nil
		}
		if len(args) >= 4 && args[3] == "interfaces" {
			return []byte(ifOut), nil
		}
		return nil, errors.New("unexpected netsh command")
	}
	gw, iface, err := findPhysicalGateway(r)
	if err != nil {
		t.Fatalf("解析默认网关失败: %v", err)
	}
	if gw == nil || gw.String() != "192.168.1.1" {
		t.Fatalf("网关应为 192.168.1.1，实际: %v", gw)
	}
	if iface != "12" {
		t.Fatalf("接口索引应为 12，实际: %q", iface)
	}

	noRoute := func(args ...string) ([]byte, error) {
		return []byte("Yes Manual 10.0.0.0/8 256 On-link\n"), nil
	}
	if _, _, err := findPhysicalGateway(noRoute); err == nil {
		t.Fatal("无默认路由应返回明确错误")
	}
}

// ---------- 8. AddRoutes：建连期绝不添加网关 /32，只加下发的默认路由 ----------
func TestWindowsAddRoutesNoGatewayException(t *testing.T) {
	// 即使 ConfigureAddress 已缓存网关与原接口，也不得据此生成 gw/32：
	// global_exclude_lan 下服务端常态下发默认路由，gw/32 会压过 LAN 例外网段。
	p := &windowsPlatform{
		devName:       "govpn0",
		excludedGW:    net.ParseIP("192.168.1.1").To4(),
		excludedIface: "12",
	}
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return nil, nil
	}
	defaultRoute := model.Route{Dest: net.IPNet{IP: net.ParseIP("0.0.0.0").To4(), Mask: net.CIDRMask(0, 32)}}
	dev := &wintunTUN{name: "govpn0"}
	if err := p.AddRoutes(dev, []model.Route{defaultRoute}); err != nil {
		t.Fatalf("AddRoutes 失败: %v", err)
	}
	want := []string{`interface ipv4 add route 0.0.0.0/0 "govpn0" metric=1`}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("应只添加带 metric=1 的默认路由（不得有网关 /32）\n got=%v\nwant=%v", calls, want)
	}
	for _, c := range calls {
		if strings.Contains(c, "/32") {
			t.Fatalf("建连期不得添加任何 /32 钉住路由: %s", c)
		}
	}
	if len(p.addedRoutes) != 1 {
		t.Fatalf("应只记录 1 条默认路由供 Restore 逆序删除，实际 %d", len(p.addedRoutes))
	}
	if p.addedRoutes[0].OnInterface != "govpn0" {
		t.Fatalf("默认路由必须走 TUN，实际接口 %q", p.addedRoutes[0].OnInterface)
	}
}

// ---------- 9. Restore：逆序 + 幂等 ----------
func TestWindowsRestoreOrderAndIdempotent(t *testing.T) {
	// T02：DNS 恢复改为按记账执行，预置 DHCP=true 记账以保持原断言的命令序列。
	seedDHCPDNSLedger(t, "govpn0")
	p := &windowsPlatform{
		devName:    "govpn0",
		addedAddr:  true,
		dnsApplied: true,
		addedRoutes: []routeSpec{
			{Dest: net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)}, OnInterface: "govpn0"},
			{Dest: net.IPNet{IP: net.ParseIP("192.168.1.1").To4(), Mask: net.CIDRMask(32, 32)}, OnInterface: "12"},
		},
	}
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	}

	if err := p.Restore(); err != nil {
		t.Fatalf("Restore 失败: %v", err)
	}
	want := []string{
		`interface ipv4 set dnsservers name="govpn0" source=dhcp`,
		`ipconfig /flushdns`,
		`interface ipv4 delete route 192.168.1.1/32 12`,
		`interface ipv4 delete route 10.0.0.0/8 "govpn0"`,
		`interface ipv4 set address name="govpn0" source=dhcp`,
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("Restore 逆序不符\n got=%v\nwant=%v", calls, want)
	}
	if !p.restored {
		t.Fatal("Restore 后 restored 标志应为 true")
	}
	if err := p.Restore(); err != nil {
		t.Fatalf("第二次 Restore 应无错误: %v", err)
	}
	if len(calls) != len(want) {
		t.Fatalf("第二次 Restore 不应产生副作用，实际调用 %d 次", len(calls))
	}
}

// ---------- 10. wintunTUN：Close 幂等、超长包拒绝、closed 后 EOF、包边界与 Release ----------
func TestWintunTUNClosedAndOversized(t *testing.T) {
	origEnd, origClose := wintunSessionEnd, wintunAdapterClose
	defer func() { wintunSessionEnd, wintunAdapterClose = origEnd, origClose }()
	endCount, closeCount := 0, 0
	wintunSessionEnd = func(wintun.Session) { endCount++ }
	wintunAdapterClose = func(*wintun.Adapter) error { closeCount++; return nil }

	tun := &wintunTUN{name: "govpn0", adapter: new(wintun.Adapter)}
	if _, err := tun.Write(make([]byte, wintun.PacketSizeMax+1)); !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("超长包应返回 ErrTunnelSetup，实际: %v", err)
	}
	if err := tun.Close(); err != nil {
		t.Fatalf("第一次 Close 失败: %v", err)
	}
	if err := tun.Close(); err != nil {
		t.Fatalf("第二次 Close 应幂等: %v", err)
	}
	if endCount != 1 || closeCount != 1 {
		t.Fatalf("Close 应各调用一次 End/CloseAdapter，实际 end=%d close=%d", endCount, closeCount)
	}
	if _, err := tun.Read(make([]byte, 16)); !errors.Is(err, io.EOF) {
		t.Fatalf("closed 后 Read 应返回 io.EOF，实际: %v", err)
	}
	if _, err := tun.Write([]byte{0x45}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("closed 后 Write 应返回 io.ErrClosedPipe，实际: %v", err)
	}
}

// L3 TUN 包是原子的：buffer 足够时一次返回完整包；buffer 不足时绝不拆包，
// 而是归还环形缓冲并明确报错，避免上层把残段当独立 IP 包封帧（服务端会踢线）。
func TestWintunTUNReadReleasesWholePacket(t *testing.T) {
	origRecv, origRel := wintunReceivePacket, wintunReleaseReceivePacket
	defer func() { wintunReceivePacket, wintunReleaseReceivePacket = origRecv, origRel }()
	released := 0
	packet := []byte{0x45, 0x00, 0x00, 0x08, 1, 2, 3, 4}
	wintunReceivePacket = func(wintun.Session) ([]byte, error) { return packet, nil }
	wintunReleaseReceivePacket = func(wintun.Session, []byte) { released++ }

	tun := &wintunTUN{name: "govpn0"}
	buf := make([]byte, 64)
	n, err := tun.Read(buf)
	if err != nil {
		t.Fatalf("正常读失败: %v", err)
	}
	if n != len(packet) || !reflect.DeepEqual(buf[:n], packet) {
		t.Fatalf("应一次返回完整 IP 包，got n=%d buf=%v want=%v", n, buf[:n], packet)
	}
	if released != 1 {
		t.Fatalf("必须恰好 ReleaseReceivePacket 一次，实际 %d", released)
	}
}

func TestWintunTUNReadRejectsUndersizedBuffer(t *testing.T) {
	origRecv, origRel := wintunReceivePacket, wintunReleaseReceivePacket
	defer func() { wintunReceivePacket, wintunReleaseReceivePacket = origRecv, origRel }()
	released := 0
	packet := []byte{1, 2, 3, 4, 5}
	wintunReceivePacket = func(wintun.Session) ([]byte, error) { return packet, nil }
	wintunReleaseReceivePacket = func(wintun.Session, []byte) { released++ }

	tun := &wintunTUN{name: "govpn0"}
	buf := make([]byte, 2)
	n, err := tun.Read(buf)
	if n != 0 {
		t.Fatalf("buffer 不足时不得返回残段，实际 n=%d", n)
	}
	if !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("buffer 不足应返回 ErrTunnelSetup，实际: %v", err)
	}
	if released != 1 {
		t.Fatalf("拒绝拆包时也必须 ReleaseReceivePacket 一次，实际 %d", released)
	}
}

func TestWintunTUNReadWaitsOnNoMoreItems(t *testing.T) {
	origRecv, origRel, origEv, origWait := wintunReceivePacket, wintunReleaseReceivePacket, wintunReadWaitEvent, wintunWait
	defer func() {
		wintunReceivePacket, wintunReleaseReceivePacket, wintunReadWaitEvent, wintunWait = origRecv, origRel, origEv, origWait
	}()
	wintunReleaseReceivePacket = func(wintun.Session, []byte) {}
	recvCalls := 0
	wintunReceivePacket = func(wintun.Session) ([]byte, error) {
		recvCalls++
		if recvCalls == 1 {
			return nil, windows.ERROR_NO_MORE_ITEMS
		}
		return []byte{0x45, 0x00}, nil
	}
	wintunReadWaitEvent = func(wintun.Session) windows.Handle { return windows.Handle(42) }
	waitCalled := false
	wintunWait = func(h windows.Handle, ms uint32) (uint32, error) {
		waitCalled = true
		if h != windows.Handle(42) || ms != windows.INFINITE {
			t.Errorf("等待参数不符: h=%v ms=%d", h, ms)
		}
		return windows.WAIT_OBJECT_0, nil
	}

	tun := &wintunTUN{name: "govpn0"}
	buf := make([]byte, 8)
	n, err := tun.Read(buf)
	if err != nil {
		t.Fatalf("等待后应读到包: %v", err)
	}
	if n != 2 || buf[0] != 0x45 {
		t.Fatalf("读到的包不符: n=%d buf=%v", n, buf[:n])
	}
	if !waitCalled || recvCalls != 2 {
		t.Fatalf("应等待读事件后重试 ReceivePacket: wait=%v recvCalls=%d", waitCalled, recvCalls)
	}
}
