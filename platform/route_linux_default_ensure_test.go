//go:build linux
// +build linux

// Linux 执行层 auditResidual 根因回归单测（fake netlink，无 root）。
//
// 守护用户真机 5e13826 断网现场：服务端 /32、LAN 例外、隧道网段都在，唯独
// 0.0.0.0/0 dev govpn0 metric 50 缺失。真正精确的根因是自检第 3 步用
// routeIdentity 纯键比对，而 state 登记的表号是 0、RouteList 读回是 254，
// 导致刚加的默认路由被当场当孤儿删除。本文件验证该误删不再发生，
// 同时验证历史残留仍会被正常清理、用户物理默认路由永不触碰。
package platform

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
)

// TestAuditResidualKeepsJustAddedDefaultRoute 是根因回归测试：
// 变异测试——把 isKnownTunnelDefault 改回 knownRoutes[routeIdentity(r)] 即必失败。
func TestAuditResidualKeepsJustAddedDefaultRoute(t *testing.T) {
	ops := &defaultEnsureOps{
		link: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: defaultEnsureTun}},
		routes: []netlink.Route{
			defaultEnsurePhysicalRoute(),
			defaultEnsureProjectRoute(MainTableDefaultMetric), // RouteList 读回 Table=254
		},
	}
	p := &linuxPlatform{ops: ops, policyOps: &fakePolicyOps{}, devName: "govpn0"}
	// state 里登记的是 RouteAdd 时构造的对象：Table=0（buildMainTableOps 未设表号）。
	dst := ensureTestDefaultDst()
	stateRoute := netlink.Route{
		Table: 0, Dst: &dst, LinkIndex: defaultEnsureTun, Priority: MainTableDefaultMetric,
	}
	state := &routeExecutionState{routes: []*netlink.Route{&stateRoute}, defaultRouteLanded: true}
	p.routeState = state

	p.auditResidual(state)

	if len(ops.deleted) != 0 {
		t.Fatalf("自检误删了本次刚加的默认路由（外网将不通）: deleted=%+v", ops.deleted)
	}
	if findCorrectTunnelDefault(ops.routes, defaultEnsureTun, MainTableDefaultMetric) == nil {
		t.Fatalf("自检后正确的默认路由必须仍在系统中: %+v", ops.routes)
	}
	defaultEnsureCheckPhysical(t, ops)
}

// TestAuditResidualStillCleansStaleDefaultRoute 验证修复没有把清理能力一起关掉：
// 本次 state 未登记默认路由时，系统里的历史残留仍应被自检精确清理。
func TestAuditResidualStillCleansStaleDefaultRoute(t *testing.T) {
	ops := &defaultEnsureOps{
		link: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: defaultEnsureTun}},
		routes: []netlink.Route{
			defaultEnsurePhysicalRoute(),
			defaultEnsureProjectRoute(0), // 历史残留：metric 错误的 on-link TUN 默认路由
		},
	}
	p := &linuxPlatform{ops: ops, policyOps: &fakePolicyOps{}, devName: "govpn0"}
	state := &routeExecutionState{}

	p.auditResidual(state)

	cleaned := false
	for _, d := range ops.deleted {
		if isProjectTunnelDefault(&d, defaultEnsureTun) {
			cleaned = true
		}
	}
	if !cleaned {
		t.Fatalf("历史残留的 TUN 默认路由应被自检清理: deleted=%+v", ops.deleted)
	}
	defaultEnsureCheckPhysical(t, ops)
}

// TestApplyPlanDefaultRouteSurvivesAudit 端到端验证：走完整 ApplyPlan 后默认路由仍在，
// 且成功日志字段 defaultRouteLanded 为真（用户不再看到 applied/ok 却外网不通）。
func TestApplyPlanDefaultRouteSurvivesAudit(t *testing.T) {
	useTempRpLedger(t)
	physGW := net.ParseIP("192.168.146.2").To4()
	ops := &defaultEnsureOps{
		link:   &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: defaultEnsureTun, Name: "govpn0", Flags: net.FlagUp}},
		routes: []netlink.Route{defaultEnsurePhysicalRoute()},
	}
	p := &linuxPlatform{
		ops:       ops,
		policyOps: &fakePolicyOps{},
		devName:   "govpn0",
		routeCtx: RouteContext{
			TunIP:    net.ParseIP("172.25.0.6").To4(),
			PhysIP:   net.ParseIP("192.168.146.30").To4(),
			PhysGW:   physGW,
			ServerIP: net.ParseIP("203.0.113.9").To4(),
		},
	}
	if err := p.ApplyPlan(mainTableTestPlan(net.ParseIP("203.0.113.9").To4())); err != nil {
		t.Fatalf("ApplyPlan 失败: %v", err)
	}
	if !p.routeState.defaultRouteLanded {
		t.Fatal("defaultRouteLanded 应为真")
	}
	if findCorrectTunnelDefault(ops.routes, defaultEnsureTun, MainTableDefaultMetric) == nil {
		t.Fatalf("ApplyPlan 后系统里必须仍有正确的 TUN 默认路由: %+v", ops.routes)
	}
	defaultEnsureCheckPhysical(t, ops)
}
