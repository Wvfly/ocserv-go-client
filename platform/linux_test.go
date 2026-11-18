//go:build linux
// +build linux

// Linux 平台离线单测：通过注入 fakeLinkOperator 与 netlink.Dummy 纯数据 link，
// 全程不触碰真实 netlink 连接 / root 权限，可在普通 Linux 上 go test ./platform 运行。
package platform

import (
	"errors"
	"io"
	"net"
	"strings"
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

// ---------- T02/H1：裸默认路由绝不进主表 ----------

// TestAddRoutesBlocksDefaultRoute 守护 H1 最高优先级补丁：
// 服务端误下发 0.0.0.0/0 时 AddRoutes 必须 Warn + 跳过，不调用 RouteAdd、
// 不登记 addedRoute（Restore 也不会碰主表默认路由），其它具体网段照常添加。
func TestAddRoutesBlocksDefaultRoute(t *testing.T) {
	var addedDsts []string
	fake := &fakeLinkOperator{
		link: newFakeLink(net.FlagUp),
		routeFn: func(r *netlink.Route) error {
			if r.Dst != nil {
				addedDsts = append(addedDsts, r.Dst.String())
			}
			return nil
		},
	}
	p := &linuxPlatform{ops: fake, devName: "govpn0"}
	routes := []model.Route{
		{Dest: net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}}, // 0.0.0.0/0
		{Dest: net.IPNet{IP: net.ParseIP("172.25.0.0").To4(), Mask: net.CIDRMask(16, 32)}},
		{Dest: net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)}},
	}

	if err := p.AddRoutes(&fakeTUN{name: "govpn0"}, routes); err != nil {
		t.Fatalf("H1 拦截不应中断 AddRoutes: %v", err)
	}
	if got := fake.countCall("RouteAdd"); got != 2 {
		t.Fatalf("默认路由不得调用 RouteAdd，期望 2 次具体网段添加，实际 %d 次；added=%v", got, addedDsts)
	}
	for _, dst := range addedDsts {
		if dst == "0.0.0.0/0" {
			t.Fatalf("默认路由被写入主表: %v", addedDsts)
		}
	}
	for _, r := range p.addedRoute {
		if r.Dst != nil && r.Dst.String() == "0.0.0.0/0" {
			t.Fatal("默认路由不得登记到 addedRoute（Restore 会误删主表默认路由）")
		}
	}
	if len(p.addedRoute) != 2 {
		t.Fatalf("仅具体网段应登记，实际 %d 条", len(p.addedRoute))
	}
}

// TestAddRoutesBlocksOnlyDefault 验证仅含默认路由的输入完全不触发 RouteAdd，且不 panic。
func TestAddRoutesBlocksOnlyDefault(t *testing.T) {
	fake := &fakeLinkOperator{link: newFakeLink(net.FlagUp)}
	p := &linuxPlatform{ops: fake, devName: "govpn0"}
	routes := []model.Route{
		{Dest: net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}},
		{Dest: net.IPNet{IP: net.ParseIP("0.0.0.0").To4(), Mask: net.CIDRMask(0, 32)}, Via: net.ParseIP("192.168.146.2").To4()},
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("H1 拦截路径发生 panic: %v", r)
		}
	}()
	if err := p.AddRoutes(&fakeTUN{name: "govpn0"}, routes); err != nil {
		t.Fatalf("AddRoutes 失败: %v", err)
	}
	if fake.countCall("RouteAdd") != 0 {
		t.Fatalf("全部为默认路由时不应调用 RouteAdd，实际 %d 次", fake.countCall("RouteAdd"))
	}
	if len(p.addedRoute) != 0 {
		t.Fatalf("不应登记任何默认路由, 实际 %d 条", len(p.addedRoute))
	}
}

// ---------- T02/Linux 策略路由：fake netlink 验证先加后删与回滚 ----------

type fakePolicyOps struct {
	ruleAddErr error
	ruleDelErr error
	ctxIP      net.IP
	ctxGW      net.IP
	ctxErr     error
	calls      []string
}

func (f *fakePolicyOps) RuleAdd(rule *netlink.Rule) error {
	f.calls = append(f.calls, "RuleAdd:"+rule.String())
	return f.ruleAddErr
}

func (f *fakePolicyOps) RuleDel(rule *netlink.Rule) error {
	f.calls = append(f.calls, "RuleDel:"+rule.String())
	return f.ruleDelErr
}

func (f *fakePolicyOps) DiscoverContext() (net.IP, net.IP, error) {
	f.calls = append(f.calls, "DiscoverContext")
	return f.ctxIP, f.ctxGW, f.ctxErr
}

func linuxGlobalPlan() *RoutePlan {
	defaultDst := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	split := net.IPNet{IP: net.ParseIP("10.10.5.0").To4(), Mask: net.CIDRMask(24, 32)}
	return &RoutePlan{
		UsePolicyRouting:  true,
		RequestedMode:     ModeGlobal,
		PolicyTableRoutes: []model.Route{{Dest: defaultDst}, {Dest: split}},
	}
}

// TestApplyPlanPolicyRoutingOrder 验证 rule/table 添加顺序与优先级、table 编号正确。
func TestApplyPlanPolicyRoutingOrder(t *testing.T) {
	fakeLink := &fakeLinkOperator{link: newFakeLink(net.FlagUp)}
	pol := &fakePolicyOps{
		ctxIP: net.ParseIP("192.168.146.30").To4(),
		ctxGW: net.ParseIP("192.168.146.2").To4(),
	}
	p := &linuxPlatform{
		ops:       fakeLink,
		policyOps: pol,
		devName:   "govpn0",
		routeCtx: RouteContext{
			TunIP:    net.ParseIP("172.25.4.15").To4(),
			PhysIP:   pol.ctxIP,
			PhysGW:   pol.ctxGW,
			ServerIP: net.ParseIP("203.0.113.9").To4(),
		},
	}
	if err := p.ApplyPlan(linuxGlobalPlan()); err != nil {
		t.Fatalf("ApplyPlan 失败: %v", err)
	}

	// 两条 rule 先于任何 table 路由；物理 rule 优先级 100，隧道 rule 101。
	if len(pol.calls) < 2 || !strings.HasPrefix(pol.calls[0], "RuleAdd:") || !strings.HasPrefix(pol.calls[1], "RuleAdd:") {
		t.Fatalf("应先加 rule，实际调用: %v", pol.calls)
	}
	// netlink.Rule.String() 格式为 "ip rule <priority>: from <src>/32 to all table <table>"。
	if !strings.Contains(pol.calls[0], "ip rule 100:") || !strings.Contains(pol.calls[0], "table 100") {
		t.Errorf("物理 rule 应为 priority 100 / table 100: %s", pol.calls[0])
	}
	if !strings.Contains(pol.calls[1], "ip rule 101:") || !strings.Contains(pol.calls[1], "table 101") {
		t.Errorf("隧道 rule 应为 priority 101 / table 101: %s", pol.calls[1])
	}
	if fakeLink.countCall("RouteAdd") != 4 {
		t.Errorf("期望 4 条路由（table100 默认 / server32 / table101 默认+split），实际 %d", fakeLink.countCall("RouteAdd"))
	}
	if len(p.routeState.rules) != 2 || len(p.routeState.routes) != 4 {
		t.Errorf("状态登记异常: rules=%d routes=%d", len(p.routeState.rules), len(p.routeState.routes))
	}
	if cap := p.Capability(); !cap.SourceBasedRouting || !cap.CanHotSwitchGlobal {
		t.Errorf("Linux Capability 上报错误: %+v", cap)
	}
}

// TestApplyPlanRollbackOnFailure 验证任一步失败后 undo 栈逆序回滚，不留半残资源。
func TestApplyPlanRollbackOnFailure(t *testing.T) {
	fakeLink := &fakeLinkOperator{link: newFakeLink(net.FlagUp)}
	pol := &fakePolicyOps{
		ruleAddErr: errors.New("operation not permitted"),
		ctxIP:      net.ParseIP("192.168.146.30").To4(),
		ctxGW:      net.ParseIP("192.168.146.2").To4(),
	}
	p := &linuxPlatform{
		ops:       fakeLink,
		policyOps: pol,
		devName:   "govpn0",
		routeCtx:  RouteContext{TunIP: net.ParseIP("172.25.4.15").To4()},
	}
	err := p.ApplyPlan(linuxGlobalPlan())
	if err == nil {
		t.Fatal("RuleAdd 失败时 ApplyPlan 应返回错误")
	}
	if p.routeState != nil {
		t.Fatal("失败后不应保留 routeState")
	}
	if fakeLink.countCall("RouteAdd") != 0 {
		t.Fatalf("rule 失败后不应继续添加路由，实际 %d 次", fakeLink.countCall("RouteAdd"))
	}
}

// TestApplyPlanSwitchAddsNewBeforeDeletingOld 验证热切换“先加后删”。
func TestApplyPlanSwitchAddsNewBeforeDeletingOld(t *testing.T) {
	fakeLink := &fakeLinkOperator{link: newFakeLink(net.FlagUp)}
	pol := &fakePolicyOps{ctxIP: net.ParseIP("192.168.146.30").To4(), ctxGW: net.ParseIP("192.168.146.2").To4()}
	p := &linuxPlatform{
		ops:       fakeLink,
		policyOps: pol,
		devName:   "govpn0",
		routeCtx:  RouteContext{TunIP: net.ParseIP("172.25.4.15").To4(), PhysIP: pol.ctxIP, PhysGW: pol.ctxGW},
	}
	if err := p.ApplyPlan(linuxGlobalPlan()); err != nil {
		t.Fatalf("首次应用失败: %v", err)
	}
	fakeLink.calls = nil
	pol.calls = nil

	customPlan := &RoutePlan{
		RequestedMode: ModeCustom,
		TunnelRoutes: []model.Route{{
			Dest: net.IPNet{IP: net.ParseIP("10.99.0.0").To4(), Mask: net.CIDRMask(16, 32)},
		}},
	}
	if err := p.ApplyPlan(customPlan); err != nil {
		t.Fatalf("切换失败: %v", err)
	}
	addIdx, delIdx := -1, -1
	for i, c := range fakeLink.calls {
		if c == "RouteAdd" && addIdx < 0 {
			addIdx = i
		}
		if c == "RouteDel" && delIdx < 0 {
			delIdx = i
		}
	}
	if addIdx < 0 || delIdx < 0 || addIdx > delIdx {
		t.Fatalf("热切换应先加后删, calls=%v", fakeLink.calls)
	}
	if got := len(pol.calls); got != 2 {
		t.Errorf("旧策略的 rule 应被清理（2 次 RuleDel），实际调用: %v", pol.calls)
	}
}

// TestClearPlanIdempotent 验证 ClearPlan 幂等且逆序删除 rule/table/routes。
func TestClearPlanIdempotent(t *testing.T) {
	fakeLink := &fakeLinkOperator{link: newFakeLink(net.FlagUp)}
	pol := &fakePolicyOps{ctxIP: net.ParseIP("192.168.146.30").To4(), ctxGW: net.ParseIP("192.168.146.2").To4()}
	p := &linuxPlatform{
		ops:       fakeLink,
		policyOps: pol,
		devName:   "govpn0",
		routeCtx:  RouteContext{TunIP: net.ParseIP("172.25.4.15").To4(), PhysIP: pol.ctxIP, PhysGW: pol.ctxGW},
	}
	if err := p.ApplyPlan(linuxGlobalPlan()); err != nil {
		t.Fatalf("ApplyPlan 失败: %v", err)
	}
	if err := p.ClearPlan(); err != nil {
		t.Fatalf("第一次 ClearPlan 失败: %v", err)
	}
	ruleDel, routeDel := 0, 0
	for _, c := range pol.calls {
		if strings.HasPrefix(c, "RuleDel:") {
			ruleDel++
		}
	}
	routeDel = fakeLink.countCall("RouteDel")
	if ruleDel != 2 || routeDel != 3 {
		t.Errorf("应逆序删除 2 条 rule / 3 条路由（table100 默认 + table101 默认/split）, 实际 rule=%d route=%d", ruleDel, routeDel)
	}
	fakeLink.calls = nil
	pol.calls = nil
	if err := p.ClearPlan(); err != nil {
		t.Fatalf("第二次 ClearPlan 应幂等成功: %v", err)
	}
	if fakeLink.countCall("RouteDel") != 0 || len(pol.calls) != 0 {
		t.Error("幂等 ClearPlan 不应重复删除")
	}
}

// TestApplyPlanRejectsNonGlobalPolicyRouting 验证非 global 策略不得滥用策略路由（红线）。
func TestApplyPlanRejectsNonGlobalPolicyRouting(t *testing.T) {
	p := &linuxPlatform{}
	plan := &RoutePlan{UsePolicyRouting: true, RequestedMode: ModeCustom}
	if err := p.ApplyPlan(plan); err == nil {
		t.Fatal("非 global 策略启用策略路由应被拒绝")
	}
}
