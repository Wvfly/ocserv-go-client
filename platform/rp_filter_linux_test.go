//go:build linux
// +build linux

// Linux 平台接线测试：ApplyPlan/ClearPlan 触发 rp_filter 调整与恢复、
// 物理出接口自动发现、sysctl 写失败不阻断连接、可选接口安全降级。
package platform

import (
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
)

// useTempRpLedger 与 core 测试共用（定义于 rp_filter_core_test.go）。

// rpApplyFixture 构造带真实 rp 管理器与物理出接口发现的 linuxPlatform。
func rpApplyFixture(t *testing.T, sys *fakeRpSysctl) (*linuxPlatform, *fakeLinkOperator, *orphanPolicyOps) {
	t.Helper()
	defaultDst := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	ops := &fakeLinkOperator{
		link: newFakeLink(net.FlagUp),
		routes: []netlink.Route{{
			Table: 254, Dst: &defaultDst,
			Gw: net.ParseIP("192.168.146.2").To4(), LinkIndex: 2,
		}},
	}
	pol := &orphanPolicyOps{fakePolicyOps: &fakePolicyOps{}}
	return &linuxPlatform{
		ops:         ops,
		policyOps:   pol,
		devName:     "govpn0",
		rpFilterMgr: newSysctlRpFilterManager(sys.read, sys.write),
		linkByIndex: func(index int) (netlink.Link, error) {
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: index, Name: "ens33"}}, nil
		},
		routeCtx: RouteContext{
			TunIP:  net.ParseIP("172.25.7.186").To4(),
			PhysIP: net.ParseIP("192.168.146.129").To4(),
			PhysGW: net.ParseIP("192.168.146.2").To4(),
		},
	}, ops, pol
}

// TestApplyPlanEnablesAndRestoresRpFilter 验证启用策略路由时自动 loose、
// 切回非 PBR 与 ClearPlan 时恢复；物理出接口 ens33 由主表默认路由解析出来。
func TestApplyPlanEnablesAndRestoresRpFilter(t *testing.T) {
	useTempRpLedger(t)
	allKey, physKey, tunKey := rpFilterKey("all"), rpFilterKey("ens33"), rpFilterKey("govpn0")
	sys := newFakeRpSysctl(map[string]int{allKey: 1, physKey: 1, tunKey: 1})
	p, _, _ := rpApplyFixture(t, sys)

	if err := p.ApplyPlan(linuxGlobalPlan()); err != nil {
		t.Fatalf("ApplyPlan 失败: %v", err)
	}
	if sys.values[allKey] != 2 || sys.values[physKey] != 2 || sys.values[tunKey] != 2 {
		t.Fatalf("PBR 启用后 all/物理口/TUN 都应为 loose: %+v", sys.values)
	}
	adj := p.rpFilterManagerOrDefault().Adjustment()
	if adj == nil || len(adj.Changed) != 3 {
		t.Fatalf("诊断快照应记录三项改动: %+v", adj)
	}

	// 切回 tunnel_only：按源选路不再需要，原值立即恢复。
	if err := p.ApplyPlan(&RoutePlan{RequestedMode: ModeTunnelOnly}); err != nil {
		t.Fatalf("切回 tunnel_only 失败: %v", err)
	}
	if sys.values[allKey] != 1 || sys.values[physKey] != 1 || sys.values[tunKey] != 1 {
		t.Fatalf("非 PBR 应恢复 strict 原值: %+v", sys.values)
	}

	// 再启用后走 ClearPlan（断开链路）恢复。
	if err := p.ApplyPlan(linuxGlobalPlan()); err != nil {
		t.Fatalf("再次 ApplyPlan 失败: %v", err)
	}
	if err := p.ClearPlan(); err != nil {
		t.Fatalf("ClearPlan 失败: %v", err)
	}
	if sys.values[allKey] != 1 || sys.values[physKey] != 1 || sys.values[tunKey] != 1 {
		t.Fatalf("ClearPlan 应恢复 strict 原值: %+v", sys.values)
	}
}

// TestRpFilterFailureDoesNotBlockApply 验证 sysctl 只读/写入失败时连接照常建立。
func TestRpFilterFailureDoesNotBlockApply(t *testing.T) {
	useTempRpLedger(t)
	allKey := rpFilterKey("all")
	sys := newFakeRpSysctl(map[string]int{allKey: 1, rpFilterKey("ens33"): 1, rpFilterKey("govpn0"): 1})
	sys.writeErr = map[string]error{allKey: errors.New("permission denied")}
	p, _, _ := rpApplyFixture(t, sys)

	if err := p.ApplyPlan(linuxGlobalPlan()); err != nil {
		t.Fatalf("rp_filter 写失败不得阻断 ApplyPlan: %v", err)
	}
	adj := p.rpFilterManagerOrDefault().Adjustment()
	if adj == nil || !strings.Contains(adj.Warning, "permission denied") {
		t.Fatalf("写失败告警必须进入诊断快照: %+v", adj)
	}
	// 路由仍完整落地（两条 rule + 四条 table 路由，见 linuxGlobalPlan）。
	if p.routeState == nil || len(p.routeState.rules) != 2 {
		t.Fatalf("路由计划应完整落地: %+v", p.routeState)
	}
}

// TestRpFilterManagerOptional 验证可选接口降级：未注入时 noop，不触碰任何 sysctl。
func TestRpFilterManagerOptional(t *testing.T) {
	p := &linuxPlatform{}
	mgr := p.rpFilterManagerOrDefault()
	if _, ok := mgr.(noopRpFilterManager); !ok {
		t.Fatalf("未注入时应降级为 noop, got %T", mgr)
	}
	if adj := mgr.EnsureLoose([]string{"ens33"}, ModeGlobal); adj != nil {
		t.Fatalf("noop 不应产生调整记录: %+v", adj)
	}
	// linuxPlatform 必须直接实现可选接口，否则 policy 层的诊断快照与 session 启动自愈
	// 的类型断言会永远失败（上一版曾因 Restore 命名冲突踩坑）。
	exposed, ok := AsRpFilterManager(p)
	if !ok {
		t.Fatal("linuxPlatform 必须实现可选 RpFilterManager 接口")
	}
	if adj := exposed.EnsureLoose([]string{"ens33"}, ModeGlobal); adj != nil {
		t.Fatalf("noop 委托不得产生调整记录: %+v", adj)
	}
	if adj := exposed.RestoreOriginals(); adj != nil {
		t.Fatalf("noop 委托不得产生恢复记录: %+v", adj)
	}
}
