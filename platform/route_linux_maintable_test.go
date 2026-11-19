//go:build linux
// +build linux

// Linux 执行层集成单测（fake netlink + fake sysctl，无 root）：
// 验证 ApplyPlan 的下发顺序 rp_filter → 服务端/32/LAN 例外 → 默认路由（最后），
// 默认路由必须带 tunIndex + metric=50；ClearPlan 逆序且只删本项目 TUN 默认路由，
// 绝不碰用户原有物理默认路由；rp_filter 在写入前 loose、清理后恢复。
package platform

import (
	"net"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/govpn/ocserv-go-client/diagnostics"
)

// loggingRpMgr 在真实 rp_filter 决策管理器外包一层，把调整/恢复时刻写进共享日志，
// 以便与 fake netlink 的 RouteAdd/RouteDel 交错顺序做精确断言。
type loggingRpMgr struct {
	log   *[]string
	inner RpFilterManager
}

func (m *loggingRpMgr) EnsureLoose(ifaces []string, mode string) *diagnostics.RpFilterSnapshot {
	*m.log = append(*m.log, "rp_filter_loose")
	return m.inner.EnsureLoose(ifaces, mode)
}

func (m *loggingRpMgr) RestoreOriginals() *diagnostics.RpFilterSnapshot {
	*m.log = append(*m.log, "rp_filter_restore")
	return m.inner.RestoreOriginals()
}

func (m *loggingRpMgr) Adjustment() *diagnostics.RpFilterSnapshot {
	return m.inner.Adjustment()
}

var _ RpFilterManager = (*loggingRpMgr)(nil)

// loggingLinkOperator 包装 fakeLinkOperator，记录每条路由操作的完整对象与先后次序。
type loggingLinkOperator struct {
	*fakeLinkOperator
	log           *[]string
	deletedRoutes []netlink.Route
}

func (f *loggingLinkOperator) RouteAdd(route *netlink.Route) error {
	switch {
	case route.Dst != nil && route.Dst.String() == "0.0.0.0/0" && route.Gw == nil:
		*f.log = append(*f.log, "add:default")
	case route.Dst != nil && strings.HasSuffix(route.Dst.String(), "/32"):
		*f.log = append(*f.log, "add:server32")
	case route.Gw != nil:
		*f.log = append(*f.log, "add:exclude")
	default:
		*f.log = append(*f.log, "add:tunnel")
	}
	return f.fakeLinkOperator.RouteAdd(route)
}

func (f *loggingLinkOperator) RouteDel(route *netlink.Route) error {
	*f.log = append(*f.log, "del:"+routeDst(route))
	f.deletedRoutes = append(f.deletedRoutes, *route)
	return f.fakeLinkOperator.RouteDel(route)
}

var _ linkOperator = (*loggingLinkOperator)(nil)

func mainTableFixture(t *testing.T, log *[]string, physGW net.IP) (*linuxPlatform, *loggingLinkOperator, *fakeRpSysctl) {
	t.Helper()
	defDst := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	// 用户原有物理默认路由：带网关、出接口 index=2 —— 绝不能本项目被删除。
	userDefault := netlink.Route{Table: 254, Dst: &defDst, Gw: physGW, LinkIndex: 2}
	base := &fakeLinkOperator{
		link:   newFakeLink(net.FlagUp), // 本项目 TUN index=42
		routes: []netlink.Route{userDefault},
	}
	ops := &loggingLinkOperator{fakeLinkOperator: base, log: log}
	sys := newFakeRpSysctl(map[string]int{
		rpFilterKey("all"):    1,
		rpFilterKey("ens33"):  1,
		rpFilterKey("govpn0"): 1,
	})
	p := &linuxPlatform{
		ops:       ops,
		policyOps: &orphanPolicyOps{fakePolicyOps: &fakePolicyOps{}},
		devName:   "govpn0",
		rpFilterMgr: &loggingRpMgr{
			log:   log,
			inner: newSysctlRpFilterManager(sys.read, sys.write),
		},
		linkByIndex: func(index int) (netlink.Link, error) {
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: index, Name: "ens33"}}, nil
		},
		routeCtx: RouteContext{
			TunIP:    net.ParseIP("172.25.0.6").To4(),
			PhysIP:   net.ParseIP("192.168.146.30").To4(),
			PhysGW:   physGW,
			ServerIP: net.ParseIP("203.0.113.9").To4(),
		},
	}
	return p, ops, sys
}

// TestLinuxMainTableApplyOrder 验证下发顺序与默认路由属性。
func TestLinuxMainTableApplyOrder(t *testing.T) {
	useTempRpLedger(t)
	physGW := net.ParseIP("192.168.146.2").To4()
	var log []string
	p, _, sys := mainTableFixture(t, &log, physGW)

	plan := mainTableTestPlan(net.ParseIP("203.0.113.9").To4())
	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("主表方案 ApplyPlan 失败: %v", err)
	}

	// rp_filter 必须是第一条（在任何路由写入之前）。
	if len(log) == 0 || log[0] != "rp_filter_loose" {
		t.Fatalf("rp_filter 必须先于路由写入，实际顺序: %v", log)
	}
	defIdx := -1
	for i, entry := range log {
		if entry == "add:default" {
			defIdx = i
		}
	}
	if defIdx <= 0 || defIdx != len(log)-1 {
		t.Fatalf("默认路由必须最后添加，实际顺序: %v", log)
	}
	// 服务端 /32 必须在 LAN 例外之前。
	serverIdx, excludeIdx := -1, -1
	for i, entry := range log {
		if entry == "add:server32" && serverIdx < 0 {
			serverIdx = i
		}
		if entry == "add:exclude" && excludeIdx < 0 {
			excludeIdx = i
		}
	}
	if serverIdx < 0 || excludeIdx < 0 || serverIdx > excludeIdx {
		t.Fatalf("服务端 /32 必须先于 LAN 例外，实际顺序: %v", log)
	}

	// 默认路由实例必须带 TUN index=42 与 metric=50，且无网关。
	var defRoute *netlink.Route
	for _, r := range p.routeState.routes {
		if r.Dst != nil && r.Dst.String() == "0.0.0.0/0" && r.Gw == nil {
			defRoute = r
		}
	}
	if defRoute == nil {
		t.Fatalf("state 中缺少本项目 TUN 默认路由: %+v", p.routeState.routes)
	}
	if defRoute.LinkIndex != 42 {
		t.Errorf("默认路由 LinkIndex=%d, 期望 42（TUN）", defRoute.LinkIndex)
	}
	if defRoute.Priority != MainTableDefaultMetric {
		t.Errorf("默认路由 metric(Priority)=%d, 期望 %d", defRoute.Priority, MainTableDefaultMetric)
	}

	// 服务端 /32 必须钉物理网关 + 物理出接口 index=2。
	for _, r := range p.routeState.routes {
		if r.Dst != nil && r.Dst.String() == "203.0.113.9/32" {
			if r.Gw == nil || !r.Gw.Equal(physGW) || r.LinkIndex != 2 {
				t.Errorf("服务端 /32 未正确钉物理网关/出接口: %+v", r)
			}
		}
	}

	// rp_filter 已由 strict 调为 loose。
	for _, key := range []string{rpFilterKey("all"), rpFilterKey("ens33"), rpFilterKey("govpn0")} {
		if sys.values[key] != 2 {
			t.Errorf("%s = %d, 期望 loose(2)", key, sys.values[key])
		}
	}
}

// TestLinuxMainTableClearReverseAndUserDefaultUntouched 验证清理逆序、只删本项目默认路由、
// 用户物理默认路由保留、rp_filter 恢复。
func TestLinuxMainTableClearReverseAndUserDefaultUntouched(t *testing.T) {
	useTempRpLedger(t)
	physGW := net.ParseIP("192.168.146.2").To4()
	var log []string
	p, ops, sys := mainTableFixture(t, &log, physGW)

	if err := p.ApplyPlan(mainTableTestPlan(net.ParseIP("203.0.113.9").To4())); err != nil {
		t.Fatalf("ApplyPlan 失败: %v", err)
	}
	log = nil // 只观察清理阶段顺序

	if err := p.ClearPlan(); err != nil {
		t.Fatalf("ClearPlan 失败: %v", err)
	}
	if len(log) == 0 || log[0] != "del:0.0.0.0/0" {
		t.Fatalf("清理必须首先删除主表默认路由，实际顺序: %v", log)
	}
	last := log[len(log)-1]
	if last != "rp_filter_restore" {
		t.Fatalf("rp_filter 必须最后恢复，实际末项: %s (全部 %v)", last, log)
	}

	// 用户原有物理默认路由（带网关、index=2）绝不能被删；
	// 服务端 /32 与 LAN 例外虽然也带网关，但目标不是 /0，不受此判据影响。
	for _, r := range ops.deletedRoutes {
		if r.Dst != nil && r.Dst.String() == "0.0.0.0/0" && r.LinkIndex != 42 {
			t.Fatalf("删除的默认路由出接口不是本项目 TUN（疑似误删用户物理默认路由）: %+v", r)
		}
	}

	// rp_filter 已恢复 strict(1) 原值。
	for _, key := range []string{rpFilterKey("all"), rpFilterKey("ens33"), rpFilterKey("govpn0")} {
		if sys.values[key] != 1 {
			t.Errorf("%s = %d, 期望恢复 strict(1)", key, sys.values[key])
		}
	}
	if err := p.ClearPlan(); err != nil {
		t.Fatalf("二次 ClearPlan 应幂等: %v", err)
	}
}

// TestCleanResidualRemovesOnlyProjectTunnelDefault 验证 rescue 清理：
// 快照明确标记且出接口精确匹配时删除本项目 TUN 默认路由，用户物理默认路由保留。
func TestCleanResidualRemovesOnlyProjectTunnelDefault(t *testing.T) {
	useTempRpLedger(t)
	physGW := net.ParseIP("192.168.146.2").To4()
	defDst := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	userDefault := netlink.Route{Table: 254, Dst: &defDst, Gw: physGW, LinkIndex: 2}
	projectDefault := netlink.Route{Table: 254, Dst: &defDst, LinkIndex: 42, Priority: MainTableDefaultMetric}

	base := &fakeLinkOperator{
		link:   newFakeLink(net.FlagUp), // index=42，即快照 TunName="govpn0"
		routes: []netlink.Route{userDefault, projectDefault},
	}
	var log []string
	ops := &loggingLinkOperator{fakeLinkOperator: base, log: &log}
	p := &linuxPlatform{
		ops:       ops,
		policyOps: &fakePolicyOps{},
		devName:   "govpn0",
	}
	snap := &diagnostics.PlanSnapshot{
		Mode:               ModeGlobal,
		TunnelDefaultRoute: true,
		TunName:            "govpn0",
		MainRoutes: []diagnostics.MainRouteSpec{
			{DestCIDR: "0.0.0.0/0", Origin: "tunnel-default"},
		},
	}

	report := p.CleanResidual(snap)
	if len(ops.deletedRoutes) != 1 {
		t.Fatalf("应只删除本项目 TUN 默认路由一条, 实际删除 %d 条: %+v", len(ops.deletedRoutes), ops.deletedRoutes)
	}
	got := ops.deletedRoutes[0]
	if got.Gw != nil || got.LinkIndex != 42 {
		t.Fatalf("删除的不是本项目 on-link TUN 默认路由: %+v", got)
	}
	if len(report.Removed) != 1 {
		t.Errorf("清理报告应记录 1 条删除: %+v", report)
	}
}

// TestCleanResidualRefusesDefaultWithoutSnapshotMark 验证没有快照标记时绝不删任何默认路由。
func TestCleanResidualRefusesDefaultWithoutSnapshotMark(t *testing.T) {
	useTempRpLedger(t)
	defDst := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	projectDefault := netlink.Route{Table: 254, Dst: &defDst, LinkIndex: 42, Priority: MainTableDefaultMetric}
	base := &fakeLinkOperator{link: newFakeLink(net.FlagUp), routes: []netlink.Route{projectDefault}}
	var log []string
	ops := &loggingLinkOperator{fakeLinkOperator: base, log: &log}
	p := &linuxPlatform{ops: ops, policyOps: &fakePolicyOps{}, devName: "govpn0"}
	snap := &diagnostics.PlanSnapshot{
		Mode:       ModeGlobal,
		TunName:    "govpn0",
		MainRoutes: []diagnostics.MainRouteSpec{{DestCIDR: "0.0.0.0/0", Origin: "tunnel-default"}},
	}
	p.CleanResidual(snap)
	if len(ops.deletedRoutes) != 0 {
		t.Fatalf("无 TunnelDefaultRoute 标记时不得删除默认路由: %+v", ops.deletedRoutes)
	}
}
