// 「确保默认路由落地」整条 EEXIST 对账流的跨平台真实单测（无 build tag、无 root、无内核依赖）。
//
// 本文件直接执行生产函数 ensureTunnelDefaultRoute，覆盖用户真机 5e13826 断网现场的
// 全部分支：缺失补加 / 已正确认领 / metric 错修正 / 仅物理路由显式失败 / 非 EEXIST 真失败。
// fake 模拟内核按 fib_info 判重与 main 表 Table=254 读回，断言真实有效、非恒真。
package platform

import (
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
)

// defaultEnsureOps 是有状态的 fake 路由表，模拟内核关键行为：
//   - RouteAdd 对「同目标 + 同表 + 同网关有无/值 + 同出接口」判 EEXIST（刻意忽略 metric，
//     复现真机上 metric 不同仍报 EEXIST 的场景）；
//   - 主表路由读回时 Table 归一化为 254（RT_TABLE_MAIN），与 netlink.RouteList 一致。
type defaultEnsureOps struct {
	link       netlink.Link
	routes     []netlink.Route
	addErr     error // 非 nil 时 RouteAdd 一律返回该错误（非 EEXIST 失败用例）
	forceExist bool  // true 时任何默认路由 RouteAdd 都返回 EEXIST（异常内核用例）
	deleted    []netlink.Route
	adds       []netlink.Route
}

func (o *defaultEnsureOps) LinkByName(string) (netlink.Link, error)   { return o.link, nil }
func (o *defaultEnsureOps) LinkSetUp(netlink.Link) error              { return nil }
func (o *defaultEnsureOps) AddrAdd(netlink.Link, *netlink.Addr) error { return nil }
func (o *defaultEnsureOps) AddrDel(netlink.Link, *netlink.Addr) error { return nil }

func normMainTable(table int) int {
	if table == 0 {
		return 254
	}
	return table
}

func defaultEnsureSameKey(a, b netlink.Route) bool {
	if a.Dst == nil || b.Dst == nil || a.Dst.String() != b.Dst.String() {
		return false
	}
	if normMainTable(a.Table) != normMainTable(b.Table) {
		return false
	}
	if (a.Gw == nil) != (b.Gw == nil) {
		return false
	}
	if a.Gw != nil && !a.Gw.Equal(b.Gw) {
		return false
	}
	return a.LinkIndex == b.LinkIndex
}

func (o *defaultEnsureOps) RouteAdd(route *netlink.Route) error {
	if o.addErr != nil {
		return o.addErr
	}
	if o.forceExist && route.Dst != nil && route.Dst.String() == "0.0.0.0/0" {
		return syscall.EEXIST
	}
	for _, r := range o.routes {
		if defaultEnsureSameKey(r, *route) {
			return syscall.EEXIST
		}
	}
	cp := *route
	cp.Table = normMainTable(cp.Table)
	o.routes = append(o.routes, cp)
	o.adds = append(o.adds, cp)
	return nil
}

func (o *defaultEnsureOps) RouteDel(route *netlink.Route) error {
	o.deleted = append(o.deleted, *route)
	for i := range o.routes {
		if defaultEnsureSameKey(o.routes[i], *route) {
			o.routes = append(o.routes[:i], o.routes[i+1:]...)
			return nil
		}
	}
	return syscall.ENOENT
}

func (o *defaultEnsureOps) RouteList(netlink.Link, int) ([]netlink.Route, error) {
	return append([]netlink.Route(nil), o.routes...), nil
}

const (
	defaultEnsureTun = 42
	defaultEnsurePhy = 2
)

func defaultEnsurePhysicalRoute() netlink.Route {
	dst := ensureTestDefaultDst()
	return netlink.Route{
		Table: 254, Dst: &dst,
		Gw:        net.ParseIP("192.168.146.2").To4(),
		LinkIndex: defaultEnsurePhy, Priority: 100,
	}
}

func defaultEnsureProjectRoute(metric int) netlink.Route {
	dst := ensureTestDefaultDst()
	return netlink.Route{Table: 254, Dst: &dst, LinkIndex: defaultEnsureTun, Priority: metric}
}

func defaultEnsureWantedRoute() netlink.Route {
	dst := ensureTestDefaultDst()
	return netlink.Route{LinkIndex: defaultEnsureTun, Dst: &dst, Priority: MainTableDefaultMetric}
}

// defaultEnsureCheckPhysical 变异测试视角：任何路径都不得删除/修改带网关的用户物理默认路由。
func defaultEnsureCheckPhysical(t *testing.T, ops *defaultEnsureOps) {
	t.Helper()
	found := false
	for _, r := range ops.routes {
		if r.Gw == nil || r.Dst == nil || r.Dst.String() != "0.0.0.0/0" {
			continue
		}
		found = true
		if r.LinkIndex != defaultEnsurePhy || !r.Gw.Equal(net.ParseIP("192.168.146.2").To4()) {
			t.Fatalf("用户物理默认路由被修改: %+v", r)
		}
	}
	if !found {
		t.Fatal("用户物理默认路由被删除")
	}
	for _, d := range ops.deleted {
		if d.Gw != nil && d.Dst != nil && d.Dst.String() == "0.0.0.0/0" {
			t.Fatalf("用户物理默认路由被删除: %+v", d)
		}
	}
}

func countProjectDefaults(routes []netlink.Route, tunIndex int) int {
	n := 0
	for i := range routes {
		if isProjectTunnelDefault(&routes[i], tunIndex) {
			n++
		}
	}
	return n
}

// runEnsure 调用生产函数并把 onClaimed 回调收集为切片，模拟 Linux 侧 state/undo 登记。
func runEnsure(ops *defaultEnsureOps) (claimed []*netlink.Route, err error) {
	want := defaultEnsureWantedRoute()
	err = ensureTunnelDefaultRoute(ops, &want, defaultEnsureTun, MainTableDefaultMetric, 2, // 2 = AF_INET = netlink.FAMILY_V4（Linux 专用常量，纯函数层以参数注入）
		func(r *netlink.Route) { claimed = append(claimed, r) })
	return claimed, err
}

// 场景 1：默认路由缺失 → 正常添加并登记认领。
func TestEnsureDefaultRouteAddsWhenMissing(t *testing.T) {
	ops := &defaultEnsureOps{
		link:   &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: defaultEnsureTun}},
		routes: []netlink.Route{defaultEnsurePhysicalRoute()},
	}
	claimed, err := runEnsure(ops)
	if err != nil {
		t.Fatalf("默认路由缺失时应成功添加: %v", err)
	}
	if len(claimed) != 1 || claimed[0].Priority != MainTableDefaultMetric {
		t.Fatalf("应认领一条 metric=%d 的默认路由, claimed=%+v", MainTableDefaultMetric, claimed)
	}
	if findCorrectTunnelDefault(ops.routes, defaultEnsureTun, MainTableDefaultMetric) == nil {
		t.Fatalf("系统路由表中未出现正确的 TUN 默认路由: %+v", ops.routes)
	}
	if countProjectDefaults(ops.routes, defaultEnsureTun) != 1 {
		t.Fatalf("应恰好有一条本项目默认路由: %+v", ops.routes)
	}
	defaultEnsureCheckPhysical(t, ops)
}

// 场景 2：默认路由已存在且完全正确 → 认领进 state，不重复添加、不误删。
func TestEnsureDefaultRouteClaimsExistingCorrect(t *testing.T) {
	ops := &defaultEnsureOps{
		link: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: defaultEnsureTun}},
		routes: []netlink.Route{
			defaultEnsurePhysicalRoute(),
			defaultEnsureProjectRoute(MainTableDefaultMetric),
		},
	}
	claimed, err := runEnsure(ops)
	if err != nil {
		t.Fatalf("已存在正确默认路由时应认领并成功: %v", err)
	}
	if len(claimed) != 1 || claimed[0].Priority != MainTableDefaultMetric ||
		claimed[0].LinkIndex != defaultEnsureTun {
		t.Fatalf("应认领系统里那条正确的默认路由, claimed=%+v", claimed)
	}
	if len(ops.adds) != 0 {
		t.Errorf("已存在正确默认路由时不应再成功 RouteAdd: %+v", ops.adds)
	}
	if countProjectDefaults(ops.routes, defaultEnsureTun) != 1 {
		t.Fatalf("不得产生重复默认路由: %+v", ops.routes)
	}
	defaultEnsureCheckPhysical(t, ops)
}

// 场景 3：EEXIST 但 metric 错误 → 先删后加修正为 metric=50，用户物理默认路由不受影响。
func TestEnsureDefaultRouteFixesWrongMetric(t *testing.T) {
	ops := &defaultEnsureOps{
		link: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: defaultEnsureTun}},
		routes: []netlink.Route{
			defaultEnsurePhysicalRoute(),
			defaultEnsureProjectRoute(0), // 历史残留：on-link dev TUN 但 metric 错
		},
	}
	claimed, err := runEnsure(ops)
	if err != nil {
		t.Fatalf("metric 错误应被自动修正而非失败: %v", err)
	}
	final := findCorrectTunnelDefault(ops.routes, defaultEnsureTun, MainTableDefaultMetric)
	if final == nil {
		t.Fatalf("修正后应存在 metric=%d 的正确默认路由，实际: %+v", MainTableDefaultMetric, ops.routes)
	}
	if final.Priority != MainTableDefaultMetric || final.LinkIndex != defaultEnsureTun || final.Gw != nil {
		t.Fatalf("修正后的默认路由形态错误: %+v", final)
	}
	if countProjectDefaults(ops.routes, defaultEnsureTun) != 1 {
		t.Fatalf("修正后应恰好一条本项目默认路由: %+v", ops.routes)
	}
	if len(claimed) != 1 || claimed[0].Priority != MainTableDefaultMetric {
		t.Fatalf("应认领修正后的正确路由: claimed=%+v", claimed)
	}

	wrongDeleted := false
	for _, d := range ops.deleted {
		if isProjectTunnelDefault(&d, defaultEnsureTun) && d.Priority != MainTableDefaultMetric {
			wrongDeleted = true
		}
	}
	if !wrongDeleted {
		t.Fatalf("metric 错误的旧默认路由未被删除: deleted=%+v", ops.deleted)
	}
	defaultEnsureCheckPhysical(t, ops)
}

// 场景 4：只有用户物理默认路由 + 内核仍报 EEXIST → 必须显式失败，绝不静默 return nil。
func TestEnsureDefaultRouteFailsExplicitlyWhenOnlyPhysical(t *testing.T) {
	ops := &defaultEnsureOps{
		link:       &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: defaultEnsureTun}},
		routes:     []netlink.Route{defaultEnsurePhysicalRoute()},
		forceExist: true,
	}
	claimed, err := runEnsure(ops)
	if err == nil {
		t.Fatal("无法确保默认路由落地时必须返回显式错误（旧代码在此静默 return nil 导致外网不通）")
	}
	if !strings.Contains(err.Error(), "无法确保") {
		t.Errorf("错误应明确说明无法确保默认路由: %v", err)
	}
	if len(claimed) != 0 {
		t.Fatalf("失败路径不得认领任何路由: claimed=%+v", claimed)
	}
	if findCorrectTunnelDefault(ops.routes, defaultEnsureTun, MainTableDefaultMetric) != nil {
		t.Fatal("失败路径不应存在正确的 TUN 默认路由（否则测试场景不成立）")
	}
	defaultEnsureCheckPhysical(t, ops)
}

// 场景 5：RouteAdd 真失败（非 EEXIST）→ 原样返回错误，不做任何认领。
func TestEnsureDefaultRouteNonEEXISTError(t *testing.T) {
	ops := &defaultEnsureOps{
		link:   &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: defaultEnsureTun}},
		routes: []netlink.Route{defaultEnsurePhysicalRoute()},
		addErr: syscall.EPERM,
	}
	claimed, err := runEnsure(ops)
	if err == nil || !errors.Is(err, syscall.EPERM) {
		t.Fatalf("非 EEXIST 失败必须返回底层错误, 实际: %v", err)
	}
	if len(claimed) != 0 {
		t.Fatalf("失败路径不得认领资源: claimed=%+v", claimed)
	}
	defaultEnsureCheckPhysical(t, ops)
}
