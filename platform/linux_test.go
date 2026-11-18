//go:build linux
// +build linux

// Linux 平台离线单测：通过注入 fakeLinkOperator 与 netlink.Dummy 纯数据 link，
// 全程不触碰真实 netlink 连接 / root 权限，可在普通 Linux 上 go test ./platform 运行。
package platform

import (
	"errors"
	"io"
	"net"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/govpn/ocserv-go-client/model"
)

// ---------- fake：可注入的 netlink 操作 ----------

type fakeLinkOperator struct {
	link      netlink.Link
	linkErr   error
	addrErr   error
	setUpErr  error
	routeFn   func(*netlink.Route) error
	routes    []netlink.Route
	routeErr  error
	addrDelOK bool

	calls        []string
	routeDelDsts []string
}

func (f *fakeLinkOperator) LinkByName(name string) (netlink.Link, error) {
	f.calls = append(f.calls, "LinkByName")
	return f.link, f.linkErr
}

func (f *fakeLinkOperator) LinkSetUp(link netlink.Link) error {
	f.calls = append(f.calls, "LinkSetUp")
	return f.setUpErr
}

func (f *fakeLinkOperator) AddrAdd(link netlink.Link, addr *netlink.Addr) error {
	f.calls = append(f.calls, "AddrAdd")
	return f.addrErr
}

func (f *fakeLinkOperator) AddrDel(link netlink.Link, addr *netlink.Addr) error {
	f.calls = append(f.calls, "AddrDel")
	return nil
}

func (f *fakeLinkOperator) RouteAdd(route *netlink.Route) error {
	f.calls = append(f.calls, "RouteAdd")
	if f.routeFn != nil {
		return f.routeFn(route)
	}
	return nil
}

func (f *fakeLinkOperator) RouteDel(route *netlink.Route) error {
	f.calls = append(f.calls, "RouteDel")
	dst := "<nil>"
	if route.Dst != nil {
		dst = route.Dst.String()
	}
	f.routeDelDsts = append(f.routeDelDsts, dst)
	return nil
}

func (f *fakeLinkOperator) RouteList(link netlink.Link, family int) ([]netlink.Route, error) {
	f.calls = append(f.calls, "RouteList")
	return f.routes, f.routeErr
}

func (f *fakeLinkOperator) countCall(name string) int {
	n := 0
	for _, c := range f.calls {
		if c == name {
			n++
		}
	}
	return n
}

// fakeTUN 满足 TUNDevice，仅提供 Name()；Restore 不接管 fakeTUN（p.tun 为 *water.Interface，测试置 nil）。
type fakeTUN struct {
	name string
}

func (f *fakeTUN) Name() string                { return f.name }
func (f *fakeTUN) Read(p []byte) (int, error)  { return 0, io.EOF }
func (f *fakeTUN) Write(p []byte) (int, error) { return len(p), nil }
func (f *fakeTUN) Close() error                { return nil }

func newFakeLink(flags net.Flags) netlink.Link {
	return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 42, Name: "govpn0", Flags: flags}}
}

func testTunnelParams() (net.IP, net.IPMask) {
	return net.ParseIP("172.25.4.15").To4(), net.CIDRMask(16, 32)
}

// ---------- T02：ConfigureAddress 置 UP 与幂等 ----------

// TestConfigureAddressBringUpWhenDown 验证 DOWN 态会调用 LinkSetUp 并置 broughtUp。
func TestConfigureAddressBringUpWhenDown(t *testing.T) {
	fake := &fakeLinkOperator{link: newFakeLink(0)}
	p := &linuxPlatform{ops: fake}
	ip, mask := testTunnelParams()

	if err := p.ConfigureAddress(&fakeTUN{name: "govpn0"}, ip, mask); err != nil {
		t.Fatalf("ConfigureAddress 失败: %v", err)
	}
	if got := fake.countCall("LinkSetUp"); got != 1 {
		t.Fatalf("DOWN 态应调用 LinkSetUp 1 次，实际 %d 次，calls=%v", got, fake.calls)
	}
	if fake.countCall("AddrAdd") != 1 {
		t.Fatalf("应先 AddrAdd 再 LinkSetUp，calls=%v", fake.calls)
	}
	if !p.broughtUp {
		t.Fatal("本次置 UP 后 broughtUp 应为 true")
	}
	if p.addedAddr == nil || p.addedAddr.IPNet == nil || !p.addedAddr.IPNet.IP.Equal(ip) {
		t.Fatalf("addedAddr 未正确登记: %+v", p.addedAddr)
	}
}

// TestConfigureAddressIdempotentWhenAlreadyUp 验证已 UP 时跳过 LinkSetUp（幂等）。
func TestConfigureAddressIdempotentWhenAlreadyUp(t *testing.T) {
	fake := &fakeLinkOperator{link: newFakeLink(net.FlagUp | net.FlagRunning)}
	p := &linuxPlatform{ops: fake}
	ip, mask := testTunnelParams()

	if err := p.ConfigureAddress(&fakeTUN{name: "govpn0"}, ip, mask); err != nil {
		t.Fatalf("ConfigureAddress 失败: %v", err)
	}
	if got := fake.countCall("LinkSetUp"); got != 0 {
		t.Fatalf("已 UP 态不应调用 LinkSetUp，实际 %d 次，calls=%v", got, fake.calls)
	}
	if p.broughtUp {
		t.Fatal("接口本已 UP，broughtUp 应为 false")
	}
}

// TestConfigureAddressLinkSetUpError 验证 LinkSetUp 失败返回 ErrTunnelSetup 错误链、不 panic。
func TestConfigureAddressLinkSetUpError(t *testing.T) {
	fake := &fakeLinkOperator{link: newFakeLink(0), setUpErr: errors.New("operation not permitted")}
	p := &linuxPlatform{ops: fake}
	ip, mask := testTunnelParams()

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("LinkSetUp 失败路径发生 panic: %v", r)
		}
	}()
	err := p.ConfigureAddress(&fakeTUN{name: "govpn0"}, ip, mask)
	if !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("LinkSetUp 失败应返回 ErrTunnelSetup，实际: %v", err)
	}
	if p.broughtUp {
		t.Fatal("置 UP 失败时 broughtUp 不应为 true")
	}
}

// ---------- T03/F2：EEXIST 不误删 ----------

// TestAddRoutesEEXISTNotRecorded 验证 RouteAdd 返回 EEXIST 时不 append、不报错、Restore 不删。
func TestAddRoutesEEXISTNotRecorded(t *testing.T) {
	fake := &fakeLinkOperator{
		link: newFakeLink(net.FlagUp),
		routeFn: func(*netlink.Route) error {
			return syscall.EEXIST
		},
	}
	p := &linuxPlatform{ops: fake, devName: "govpn0"}
	routes := []model.Route{{
		Dest: net.IPNet{IP: net.ParseIP("172.25.0.0").To4(), Mask: net.CIDRMask(16, 32)},
	}}

	if err := p.AddRoutes(&fakeTUN{name: "govpn0"}, routes); err != nil {
		t.Fatalf("EEXIST 应被容忍不报错，实际: %v", err)
	}
	if len(p.addedRoute) != 0 {
		t.Fatalf("EEXIST 路由不得记入 addedRoute，实际 %d 条", len(p.addedRoute))
	}
	if err := p.Restore(); err != nil {
		t.Fatalf("Restore 失败: %v", err)
	}
	if got := fake.countCall("RouteDel"); got != 0 {
		t.Fatalf("EEXIST 路由不应被 Restore 删除，实际删除 %d 次", got)
	}
}

// TestAddRoutesOnlySuccessRecorded 验证混合场景：仅成功新增的路由进 addedRoute。
func TestAddRoutesOnlySuccessRecorded(t *testing.T) {
	fake := &fakeLinkOperator{
		link: newFakeLink(net.FlagUp),
		routeFn: func(r *netlink.Route) error {
			if r.Dst.String() == "10.0.0.0/8" {
				return syscall.EEXIST
			}
			return nil
		},
	}
	p := &linuxPlatform{ops: fake, devName: "govpn0"}
	routes := []model.Route{
		{Dest: net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)}},
		{Dest: net.IPNet{IP: net.ParseIP("172.25.0.0").To4(), Mask: net.CIDRMask(16, 32)}},
	}
	if err := p.AddRoutes(&fakeTUN{name: "govpn0"}, routes); err != nil {
		t.Fatalf("AddRoutes 失败: %v", err)
	}
	if len(p.addedRoute) != 1 || p.addedRoute[0].Dst.String() != "172.25.0.0/16" {
		t.Fatalf("仅应记录成功新增的路由，实际: %+v", p.addedRoute)
	}
}

// TestAddRoutesNonExistError 验证非 EEXIST 错误返回 ErrTunnelSetup。
func TestAddRoutesNonExistError(t *testing.T) {
	fake := &fakeLinkOperator{
		link: newFakeLink(net.FlagUp),
		routeFn: func(*netlink.Route) error {
			return errors.New("network unreachable")
		},
	}
	p := &linuxPlatform{ops: fake, devName: "govpn0"}
	routes := []model.Route{{
		Dest: net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)},
	}}
	err := p.AddRoutes(&fakeTUN{name: "govpn0"}, routes)
	if !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("非 EEXIST 错误应返回 ErrTunnelSetup，实际: %v", err)
	}
	if len(p.addedRoute) != 0 {
		t.Fatalf("失败路由不得记入 addedRoute，实际 %d 条", len(p.addedRoute))
	}
}

// ---------- T03：诊断不 panic ----------

// TestLogNetworkStateTolerant 验证诊断在成功/失败两种路由表读取下都不 panic、不中断。
func TestLogNetworkStateTolerant(t *testing.T) {
	onLink := net.IPNet{IP: net.ParseIP("172.25.0.0").To4(), Mask: net.CIDRMask(16, 32)}
	cases := []struct {
		name  string
		link  netlink.Link
		linkE error
		rs    []netlink.Route
		rErr  error
	}{
		{name: "正常含 on-link 路由", link: newFakeLink(net.FlagUp), rs: []netlink.Route{{Dst: &onLink, LinkIndex: 42, Table: 254 /* RT_TABLE_MAIN */}}},
		{name: "LinkByName 失败", linkE: errors.New("no such device")},
		{name: "RouteList 失败", link: newFakeLink(net.FlagUp), rErr: errors.New("netlink permission denied")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeLinkOperator{link: tc.link, linkErr: tc.linkE, routes: tc.rs, routeErr: tc.rErr}
			p := &linuxPlatform{ops: fake}
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("诊断路径发生 panic: %v", r)
				}
			}()
			p.logNetworkState(&fakeTUN{name: "govpn0"})
		})
	}
}

// TestAddRoutesTriggersDiagnostics 验证 AddRoutes 收口点会触发诊断（RouteList 被调用）。
func TestAddRoutesTriggersDiagnostics(t *testing.T) {
	fake := &fakeLinkOperator{link: newFakeLink(net.FlagUp)}
	p := &linuxPlatform{ops: fake, devName: "govpn0"}
	if err := p.AddRoutes(&fakeTUN{name: "govpn0"}, nil); err != nil {
		t.Fatalf("AddRoutes 空路由失败: %v", err)
	}
	if got := fake.countCall("RouteList"); got != 1 {
		t.Fatalf("AddRoutes 收口应触发 1 次诊断 RouteList，实际 %d 次", got)
	}
}

// ---------- T03：Restore 逆序、只删已登记 ----------

// TestRestoreDeletesRegisteredRoutesInReverse 验证 Restore 逆序删除且只删 p.addedRoute 中的条目。
func TestRestoreDeletesRegisteredRoutesInReverse(t *testing.T) {
	r1 := &netlink.Route{LinkIndex: 42, Dst: &net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)}}
	r2 := &netlink.Route{LinkIndex: 42, Dst: &net.IPNet{IP: net.ParseIP("172.25.0.0").To4(), Mask: net.CIDRMask(16, 32)}}
	fake := &fakeLinkOperator{link: newFakeLink(net.FlagUp)}
	p := &linuxPlatform{
		ops:        fake,
		devName:    "govpn0",
		addedRoute: []*netlink.Route{r1, r2},
	}

	if err := p.Restore(); err != nil {
		t.Fatalf("Restore 失败: %v", err)
	}
	want := []string{"172.25.0.0/16", "10.0.0.0/8"}
	if len(fake.routeDelDsts) != len(want) {
		t.Fatalf("应删除 %d 条登记路由，实际 %d 条: %v", len(want), len(fake.routeDelDsts), fake.routeDelDsts)
	}
	for i := range want {
		if fake.routeDelDsts[i] != want[i] {
			t.Fatalf("Restore 删除顺序不符: got=%v want=%v", fake.routeDelDsts, want)
		}
	}
	if fake.countCall("RouteDel") != 2 {
		t.Fatalf("RouteDel 应恰好调用 2 次，实际 %d", fake.countCall("RouteDel"))
	}
}

// TestLinkOpsFallback 验证未注入 ops 时回退到生产实现，避免 nil panic。
func TestLinkOpsFallback(t *testing.T) {
	p := &linuxPlatform{}
	if p.linkOps() == nil {
		t.Fatal("未注入 ops 时应回退到 netlinkOps，不应为 nil")
	}
}
