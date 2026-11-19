//go:build linux
// +build linux

// 孤儿 rule/table 路由回归测试（真机 11:31:33 断网现场）：
//   - EEXIST 的三元组精确匹配项必须被 state 认领，策略切换时能被删除；
//   - 他人规则（同 table 不同 src / 优先级错位）EEXIST 必须跳过且不认领；
//   - 专用 table 100/101 的 EEXIST 路由认领，主表 EEXIST 路由仍不认领；
//   - 切换后自检只读发现孤儿并精确清理，主表与他人的规则绝不触碰。
package platform

import (
	"net"
	"strings"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/govpn/ocserv-go-client/model"
)

// orphanPolicyOps 在 fakePolicyOps 之上叠加两项能力：
//   - 指定 src+table 的 RuleAdd 返回 EEXIST（模拟上次崩溃/上次策略残留）；
//   - 只读 RuleList（实现可选 ruleLister，供切换后自检使用）。
type orphanPolicyOps struct {
	*fakePolicyOps
	existSrc    net.IP
	existTable  int
	listedRules []netlink.Rule
	listErr     error
}

func (f *orphanPolicyOps) RuleAdd(rule *netlink.Rule) error {
	f.calls = append(f.calls, "RuleAdd:"+rule.String())
	if f.existSrc != nil && rule.Src != nil && rule.Table == f.existTable &&
		ip4Equal(rule.Src.IP, f.existSrc) {
		return syscall.EEXIST
	}
	return f.ruleAddErr
}

func (f *orphanPolicyOps) RuleList(int) ([]netlink.Rule, error) {
	return f.listedRules, f.listErr
}

// orphanLinkOperator 让指定 table+CIDR 的 RouteAdd 返回 EEXIST。
type orphanLinkOperator struct {
	*fakeLinkOperator
	existTable int
	existDst   string
}

func (f *orphanLinkOperator) RouteAdd(route *netlink.Route) error {
	f.calls = append(f.calls, "RouteAdd")
	if f.existTable == route.Table && route.Dst != nil && route.Dst.String() == f.existDst {
		return syscall.EEXIST
	}
	return nil
}

const (
	testPhysIP  = "192.168.146.129"
	testTunIP   = "172.25.7.186"
	testGWText  = "192.168.146.2" // 避免与既有 testPhysGW(net.IP) 重名
	testOtherIP = "10.0.0.7"
)

func orphanFixture(pol *orphanPolicyOps, ops linkOperator) *linuxPlatform {
	return &linuxPlatform{
		ops:       ops,
		policyOps: pol,
		devName:   "govpn0",
		routeCtx: RouteContext{
			TunIP:    net.ParseIP(testTunIP).To4(),
			PhysIP:   net.ParseIP(testPhysIP).To4(),
			PhysGW:   net.ParseIP(testGWText).To4(),
			ServerIP: net.ParseIP("203.0.113.9").To4(),
		},
	}
}

func countRuleDel(calls []string, needle string) int {
	n := 0
	for _, c := range calls {
		if strings.HasPrefix(c, "RuleDel:") && strings.Contains(c, needle) {
			n++
		}
	}
	return n
}

// TestEEXISTRuleClaimedAndRemovedOnSwitch 是核心根因测试：
// rule 100 已存在（EEXIST）且三元组精确匹配本项目 → 必须进入 state；
// 切回 tunnel_only 时 clearState 必须删掉它。旧代码不登记，本测试会失败。
func TestEEXISTRuleClaimedAndRemovedOnSwitch(t *testing.T) {
	pol := &orphanPolicyOps{
		fakePolicyOps: &fakePolicyOps{},
		existSrc:      net.ParseIP(testPhysIP).To4(),
		existTable:    PhysicalRouteTableID,
	}
	ops := &fakeLinkOperator{link: newFakeLink(net.FlagUp)}
	p := orphanFixture(pol, ops)

	if err := p.ApplyPlan(linuxGlobalPlan()); err != nil {
		t.Fatalf("首次 ApplyPlan 失败: %v", err)
	}
	if len(p.routeState.rules) != 2 {
		t.Fatalf("EEXIST 的物理 rule 必须被认领，期望 rules=2，实际 %d（调用: %v）",
			len(p.routeState.rules), pol.calls)
	}

	pol.calls = nil
	ops.calls = nil
	tunnelOnly := &RoutePlan{RequestedMode: ModeTunnelOnly}
	if err := p.ApplyPlan(tunnelOnly); err != nil {
		t.Fatalf("切回 tunnel_only 失败: %v", err)
	}
	if got := countRuleDel(pol.calls, "table 100"); got != 1 {
		t.Errorf("切换时必须删除被认领的孤儿 rule 100，实际 RuleDel(table 100)=%d，calls=%v", got, pol.calls)
	}
	if got := countRuleDel(pol.calls, "table 101"); got != 1 {
		t.Errorf("切换时必须删除 rule 101，实际 RuleDel(table 101)=%d，calls=%v", got, pol.calls)
	}
	if got := countRuleDel(pol.calls, testPhysIP); got != 1 {
		t.Errorf("必须按本次 physIP 精确删除 rule，实际=%d，calls=%v", got, pol.calls)
	}
}

// TestEEXISTForeignRuleNeverClaimed 验证同 table 他人规则（src 不匹配）与优先级错位的规则
// 遇到 EEXIST 时保持跳过：不进 state、不进 undo、不删除。
func TestEEXISTForeignRuleNeverClaimed(t *testing.T) {
	// 子场景 1：同 table/priority，但 src 是他人 IP（直接喂给 addRuleWithUndo 模拟 EEXIST）。
	foreign := &orphanPolicyOps{
		fakePolicyOps: &fakePolicyOps{},
		existSrc:      net.ParseIP(testOtherIP).To4(),
		existTable:    PhysicalRouteTableID,
	}
	p := orphanFixture(foreign, &fakeLinkOperator{link: newFakeLink(net.FlagUp)})
	ctx := p.routeCtx
	state := &routeExecutionState{}
	var undo []routeUndo
	foreignRule := policyRule(net.ParseIP(testOtherIP).To4(), PhysicalRouteTableID, PhysicalRulePriority)
	if err := p.addRuleWithUndo(foreign, foreignRule, ctx, state, &undo); err != nil {
		t.Fatalf("他人规则 EEXIST 应被容忍: %v", err)
	}
	if len(state.rules) != 0 || len(undo) != 0 {
		t.Fatalf("他人 EEXIST rule 不得认领: state=%d undo=%d", len(state.rules), len(undo))
	}

	// 子场景 2：src 与优先级错位（table 100 / priority 101），即使 src 匹配也不认领。
	misaligned := &orphanPolicyOps{
		fakePolicyOps: &fakePolicyOps{},
		existSrc:      net.ParseIP(testPhysIP).To4(),
		existTable:    PhysicalRouteTableID,
	}
	p2 := orphanFixture(misaligned, &fakeLinkOperator{link: newFakeLink(net.FlagUp)})
	ctx2 := p2.routeCtx
	state2 := &routeExecutionState{}
	var undo2 []routeUndo
	bad := policyRule(ctx2.PhysIP, PhysicalRouteTableID, TunnelRulePriority)
	if err := p2.addRuleWithUndo(misaligned, bad, ctx2, state2, &undo2); err != nil {
		t.Fatalf("错配规则 EEXIST 应被容忍: %v", err)
	}
	if len(state2.rules) != 0 || len(undo2) != 0 {
		t.Errorf("优先级错位的 EEXIST 规则不得认领: state=%d undo=%d", len(state2.rules), len(undo2))
	}
}

// TestEEXISTTableRouteClaimedButMainRouteNot 验证 table 100/101 的 EEXIST 路由被认领，
// 主表（同 CIDR 可能是用户自建）EEXIST 仍保持跳过不认领。
func TestEEXISTTableRouteClaimedButMainRouteNot(t *testing.T) {
	t.Run("table100 route claimed", func(t *testing.T) {
		pol := &orphanPolicyOps{fakePolicyOps: &fakePolicyOps{}}
		ops := &orphanLinkOperator{
			fakeLinkOperator: &fakeLinkOperator{link: newFakeLink(net.FlagUp)},
			existTable:       PhysicalRouteTableID,
			existDst:         "0.0.0.0/0",
		}
		p := orphanFixture(pol, ops)
		if err := p.ApplyPlan(linuxGlobalPlan()); err != nil {
			t.Fatalf("ApplyPlan 失败: %v", err)
		}
		if len(p.routeState.routes) != 4 {
			t.Fatalf("table100 默认路由 EEXIST 必须认领，期望 routes=4，实际 %d", len(p.routeState.routes))
		}
		ops.calls = nil
		if err := p.ClearPlan(); err != nil {
			t.Fatalf("ClearPlan 失败: %v", err)
		}
		if got := ops.countCall("RouteDel"); got != 4 {
			t.Errorf("认领的 table100 路由必须被删除，期望 4 次 RouteDel，实际 %d", got)
		}
	})

	t.Run("main table route not claimed", func(t *testing.T) {
		pol := &orphanPolicyOps{fakePolicyOps: &fakePolicyOps{}}
		ops := &orphanLinkOperator{
			fakeLinkOperator: &fakeLinkOperator{link: newFakeLink(net.FlagUp)},
			existTable:       0,
			existDst:         "203.0.113.9/32",
		}
		p := orphanFixture(pol, ops)
		if err := p.ApplyPlan(linuxGlobalPlan()); err != nil {
			t.Fatalf("ApplyPlan 失败: %v", err)
		}
		if len(p.routeState.routes) != 3 {
			t.Fatalf("主表 EEXIST 路由不得认领，期望 routes=3，实际 %d", len(p.routeState.routes))
		}
		ops.calls = nil
		if err := p.ClearPlan(); err != nil {
			t.Fatalf("ClearPlan 失败: %v", err)
		}
		if got := ops.countCall("RouteDel"); got != 3 {
			t.Errorf("未认领的主表路由不得删除，期望 3 次 RouteDel，实际 %d", got)
		}
	})
}

// auditLinkOperator 在 fakeLinkOperator 上按 (table,dst) 记录删除，便于断言主表未被触碰。
type auditLinkOperator struct {
	*fakeLinkOperator
	deleted []string
}

func (f *auditLinkOperator) RouteDel(route *netlink.Route) error {
	f.deleted = append(f.deleted, routeIdentity(route))
	return f.fakeLinkOperator.RouteDel(route)
}

// TestAuditResidualCleansOrphansOnly 验证切换后自检：
// 切到 tunnel_only（本次 state 无 rule）时，系统里残留的本项目 rule/table 路由被精确清理；
// 他人规则与主表默认路由绝不触碰。这正是真机 11:31:33 现场缺 rule 100 清理的场景。
func TestAuditResidualCleansOrphansOnly(t *testing.T) {
	physIP := net.ParseIP(testPhysIP).To4()
	tunIP := net.ParseIP(testTunIP).To4()
	orphanRule := policyRule(physIP, PhysicalRouteTableID, PhysicalRulePriority)
	foreignRule := policyRule(net.ParseIP(testOtherIP).To4(), PhysicalRouteTableID, PhysicalRulePriority)
	staleTunRule := policyRule(tunIP, TunnelRouteTableID, TunnelRulePriority)

	pol := &orphanPolicyOps{
		fakePolicyOps: &fakePolicyOps{},
		listedRules:   []netlink.Rule{*orphanRule, *foreignRule, *staleTunRule},
	}
	defaultDst := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	orphanDst := net.IPNet{IP: net.ParseIP("8.8.8.0").To4(), Mask: net.CIDRMask(24, 32)}
	mainDst := defaultDst
	ops := &auditLinkOperator{
		fakeLinkOperator: &fakeLinkOperator{
			link: newFakeLink(net.FlagUp),
			routes: []netlink.Route{
				{Dst: &orphanDst, Table: PhysicalRouteTableID},
				{Dst: &defaultDst, Table: TunnelRouteTableID, LinkIndex: 42},   // 上次崩溃残留
				{Dst: &mainDst, Table: 254, Gw: net.ParseIP(testGWText).To4()}, // 主表默认路由：命脉
			},
		},
	}
	p := orphanFixture(pol, ops)

	if err := p.ApplyPlan(&RoutePlan{RequestedMode: ModeTunnelOnly}); err != nil {
		t.Fatalf("ApplyPlan 失败: %v", err)
	}
	if got := countRuleDel(pol.calls, testPhysIP); got != 1 {
		t.Errorf("自检应精确删除本项目孤儿 rule 100，实际=%d，calls=%v", got, pol.calls)
	}
	if got := countRuleDel(pol.calls, testTunIP); got != 1 {
		t.Errorf("自检应精确删除本项目残留 rule 101，实际=%d，calls=%v", got, pol.calls)
	}
	if got := countRuleDel(pol.calls, testOtherIP); got != 0 {
		t.Errorf("自检绝不能删除他人规则，实际=%d，calls=%v", got, pol.calls)
	}
	wantDeleted := []string{
		routeIdentity(&netlink.Route{Dst: &orphanDst, Table: PhysicalRouteTableID}),
		routeIdentity(&netlink.Route{Dst: &defaultDst, Table: TunnelRouteTableID}),
	}
	for _, want := range wantDeleted {
		found := false
		for _, got := range ops.deleted {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("自检应删除孤儿路由 %s，实际删除: %v", want, ops.deleted)
		}
	}
	for _, got := range ops.deleted {
		if strings.HasPrefix(got, "254|") {
			t.Errorf("自检绝不能删除主表路由，实际删除: %v", ops.deleted)
		}
	}
}

// TestAuditResidualKeepsOwnRules 验证自检不会把本次刚登记的规则当成孤儿删除
// （含 netlink 返回 16 字节 IPv4 表示时的归一化）。
func TestAuditResidualKeepsOwnRules(t *testing.T) {
	physIP := net.ParseIP(testPhysIP).To4()
	tunIP := net.ParseIP(testTunIP).To4()
	pol := &orphanPolicyOps{
		fakePolicyOps: &fakePolicyOps{},
		listedRules: []netlink.Rule{
			*policyRule(physIP, PhysicalRouteTableID, PhysicalRulePriority),
			*policyRule(tunIP, TunnelRouteTableID, TunnelRulePriority),
		},
	}
	p := orphanFixture(pol, &fakeLinkOperator{link: newFakeLink(net.FlagUp)})
	if err := p.ApplyPlan(linuxGlobalPlan()); err != nil {
		t.Fatalf("ApplyPlan 失败: %v", err)
	}
	for _, c := range pol.calls {
		if strings.HasPrefix(c, "RuleDel:") {
			t.Errorf("自检误删本次登记的规则: %v", pol.calls)
		}
	}
}

// TestProjectResourceIdentityBoundaries 直接覆盖两个判定函数的边界（IPv6/非法掩码不认领）。
func TestProjectResourceIdentityBoundaries(t *testing.T) {
	ctx := RouteContext{
		PhysIP: net.ParseIP(testPhysIP).To4(),
		TunIP:  net.ParseIP(testTunIP).To4(),
	}
	if !isProjectRule(policyRule(ctx.PhysIP, PhysicalRouteTableID, PhysicalRulePriority), ctx) {
		t.Error("本次上下文的物理 rule 应被认领")
	}
	wrongMask := policyRule(ctx.PhysIP, PhysicalRouteTableID, PhysicalRulePriority)
	wrongMask.Src = &net.IPNet{IP: ctx.PhysIP, Mask: net.CIDRMask(24, 32)}
	if isProjectRule(wrongMask, ctx) {
		t.Error("非 /32 源规则不得认领")
	}
	wrongTable := policyRule(ctx.PhysIP, TunnelRouteTableID, PhysicalRulePriority)
	if isProjectRule(wrongTable, ctx) {
		t.Error("table/priority 错位的规则不得认领")
	}
	dst := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	if !isProjectTableRoute(&netlink.Route{Dst: &dst, Table: PhysicalRouteTableID}) {
		t.Error("table100 默认路由应判定为本项目专用路由")
	}
	if isProjectTableRoute(&netlink.Route{Dst: &dst, Table: 254}) {
		t.Error("主表路由不得判定为本项目专用路由")
	}
	// 保证 model 包在本文件被真实使用（默认路由判据与生产路径一致）。
	if !IsDefaultRouteV4(&model.Route{Dest: dst}) {
		t.Error("0.0.0.0/0 必须判定为默认路由")
	}
}
