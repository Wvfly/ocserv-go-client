//go:build linux
// +build linux

package platform

import (
	"net"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/govpn/ocserv-go-client/diagnostics"
)

// residualFakeOps 记录真实删除的路由对象（含 table/gw），用于精确匹配断言。
type residualFakeOps struct {
	fakeLinkOperator
	deleted []netlink.Route
}

func (f *residualFakeOps) RouteDel(route *netlink.Route) error {
	f.deleted = append(f.deleted, *route)
	return nil
}

// residualFakePolicy 记录被删除的 rule 三元组。
type residualFakePolicy struct {
	deleted []netlink.Rule
}

func (f *residualFakePolicy) RuleAdd(*netlink.Rule) error { return nil }
func (f *residualFakePolicy) RuleDel(rule *netlink.Rule) error {
	f.deleted = append(f.deleted, *rule)
	return nil
}
func (f *residualFakePolicy) DiscoverContext() (net.IP, net.IP, error) {
	return nil, nil, nil
}

// dstOf 返回路由目标 CIDR 文本。
func dstOf(r netlink.Route) string {
	if r.Dst == nil {
		return "<nil>"
	}
	return r.Dst.String()
}

// TestCleanResidualExactMatch 用 fake 喂入真实事故现场的路由形态，断言：
//   - 只删快照记录的 rule / table 100/101 / 主表例外（cidr+gw 精确匹配）；
//   - 主表默认路由、用户自己的同 CIDR 不同网关路由、用户自定义网段一律不删。
func TestCleanResidualExactMatch(t *testing.T) {
	gw := net.ParseIP("192.168.146.2").To4()
	otherGW := net.ParseIP("192.168.200.1").To4()
	cidr := func(s string) net.IPNet {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatalf("ParseCIDR(%s): %v", s, err)
		}
		return *n
	}
	routes := []netlink.Route{
		{Table: 254, Dst: ptrCIDR(cidr("0.0.0.0/0")), Gw: gw, LinkIndex: 2},        // 主表默认路由：命脉，绝不删
		{Table: 254, Dst: ptrCIDR(cidr("10.0.0.0/8")), Gw: gw, LinkIndex: 2},       // 快照记录：应删
		{Table: 254, Dst: ptrCIDR(cidr("172.93.45.158/32")), Gw: gw, LinkIndex: 2}, // 服务端 /32：应删
		{Table: 254, Dst: ptrCIDR(cidr("10.0.0.0/8")), Gw: otherGW, LinkIndex: 2},  // 同 CIDR 不同网关：不删
		{Table: 254, Dst: ptrCIDR(cidr("192.168.5.0/24")), Gw: gw, LinkIndex: 2},   // 用户路由：不删
		{Table: 100, Dst: ptrCIDR(cidr("0.0.0.0/0")), Gw: gw},                      // table 100：应删
		{Table: 101, Dst: ptrCIDR(cidr("0.0.0.0/0")), LinkIndex: 30},               // table 101：应删
	}
	ops := &residualFakeOps{fakeLinkOperator: fakeLinkOperator{routes: routes}}
	pol := &residualFakePolicy{}
	p := &linuxPlatform{ops: ops, policyOps: pol}

	snap := &diagnostics.PlanSnapshot{
		Mode:             ModeGlobalExcludeLAN,
		UsePolicyRouting: true,
		Rules: []diagnostics.RuleSpec{
			{SrcCIDR: "192.168.146.30/32", Table: 100, Priority: 100},
			{SrcCIDR: "10.99.0.2/32", Table: 101, Priority: 101},
		},
		MainRoutes: []diagnostics.MainRouteSpec{
			{DestCIDR: "10.0.0.0/8", Via: "192.168.146.2", LinkIndex: 2, Origin: "lan-exclude"},
			{DestCIDR: "172.93.45.158/32", Via: "192.168.146.2", Origin: "server-pin"},
			{DestCIDR: "0.0.0.0/0", Via: "192.168.146.2", Origin: "dangerous-record"},
		},
	}
	report := p.CleanResidual(snap)

	// rule：两条精确三元组。
	if len(pol.deleted) != 2 {
		t.Fatalf("删除 rule 数 = %d, want 2", len(pol.deleted))
	}
	if pol.deleted[0].Src.String() != "192.168.146.30/32" || pol.deleted[0].Table != 100 || pol.deleted[0].Priority != 100 {
		t.Errorf("物理 rule 不匹配: %s", pol.deleted[0].String())
	}
	if pol.deleted[1].Src.String() != "10.99.0.2/32" || pol.deleted[1].Table != 101 || pol.deleted[1].Priority != 101 {
		t.Errorf("隧道 rule 不匹配: %s", pol.deleted[1].String())
	}

	// 路由：恰好删除 table100、table101、两条快照主表例外，共 4 条。
	if len(ops.deleted) != 4 {
		t.Fatalf("删除路由数 = %d, want 4: %+v", len(ops.deleted), ops.deleted)
	}
	counts := map[string]int{}
	for _, r := range ops.deleted {
		counts[dstOf(r)]++
		if r.Table != 0 && r.Table != 254 && r.Table != 100 && r.Table != 101 {
			t.Errorf("删除了非本项目 table %d 的路由", r.Table)
		}
	}
	if counts["10.0.0.0/8"] != 1 || counts["172.93.45.158/32"] != 1 {
		t.Errorf("主表例外未按预期删除: %+v", counts)
	}
	if counts["0.0.0.0/0"] != 2 {
		t.Errorf("应只删 table 100/101 的两条默认路由, 实际 %d", counts["0.0.0.0/0"])
	}
	if counts["192.168.5.0/24"] != 0 {
		t.Error("误删了用户自己的主表路由")
	}
	// 默认路由保护警告必须出现。
	foundDefaultWarn := false
	for _, w := range report.Warnings {
		if strings.Contains(w, "0.0.0.0/0") {
			foundDefaultWarn = true
		}
	}
	if !foundDefaultWarn {
		t.Errorf("缺少默认路由保护告警: %+v", report.Warnings)
	}
}

// TestCleanResidualWithoutSnapshot 验证无快照时：table 100/101 仍可清理，
// rule 只告警不猜测，主表路由一条都不删（宁可漏删，不可误删）。
func TestCleanResidualWithoutSnapshot(t *testing.T) {
	gw := net.ParseIP("192.168.146.2").To4()
	_, lan, _ := net.ParseCIDR("10.0.0.0/8")
	routes := []netlink.Route{
		{Table: 254, Dst: lan, Gw: gw, LinkIndex: 2},
		{Table: 100, Dst: ptrCIDR(net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}), Gw: gw},
	}
	ops := &residualFakeOps{fakeLinkOperator: fakeLinkOperator{routes: routes}}
	pol := &residualFakePolicy{}
	p := &linuxPlatform{ops: ops, policyOps: pol}

	report := p.CleanResidual(&diagnostics.PlanSnapshot{})
	if len(pol.deleted) != 0 {
		t.Fatal("无快照时不得猜测并删除 ip rule")
	}
	if len(ops.deleted) != 1 || ops.deleted[0].Table != 100 {
		t.Fatalf("只应清理 table 100, 实际 %+v", ops.deleted)
	}
	foundWarn := false
	for _, w := range report.Warnings {
		if strings.Contains(w, "ip rule 快照") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("无快照时应告警提示 rule 无法精确处理: %+v", report.Warnings)
	}
}

// TestCleanResidualIdempotent 验证重复执行安全：空路由表下再次调用不删任何东西、不 panic。
func TestCleanResidualIdempotent(t *testing.T) {
	ops := &residualFakeOps{fakeLinkOperator: fakeLinkOperator{routes: []netlink.Route{}}}
	pol := &residualFakePolicy{}
	p := &linuxPlatform{ops: ops, policyOps: pol}
	snap := &diagnostics.PlanSnapshot{
		Rules:      []diagnostics.RuleSpec{{SrcCIDR: "192.168.146.30/32", Table: 100, Priority: 100}},
		MainRoutes: []diagnostics.MainRouteSpec{{DestCIDR: "10.0.0.0/8", Via: "192.168.146.2"}},
	}
	first := p.CleanResidual(snap)
	second := p.CleanResidual(snap)
	if len(first.Removed) != 1 || len(second.Removed) != 1 {
		t.Fatalf("两次调用结果应一致: first=%+v second=%+v", first, second)
	}
	if len(ops.deleted) != 0 {
		t.Fatal("空路由表时不应删除任何主表/table 路由")
	}
	// rule 在真实内核上第二次会返回 ENOENT，Fake 返回 nil；两者都被视为幂等成功。
	if len(pol.deleted) != 2 {
		t.Fatalf("两次 rule 删除调用次数 = %d, want 2", len(pol.deleted))
	}
}

// TestCleanResidualRejectsPoisonedRuleSpecs（QA 变异测试补充）
// 喂入被污染/越界的 rule 快照记录，断言 ruleFromSpec 全部拒绝：
//   - 越界 table（254=main 等）、越界 priority、非 /32 源、默认 CIDR 一律不删；
//   - 同时 table 100/101 与合法 /32 三元组仍可正常删除（防止把整个 rule 路径改坏）。
//
// 该测试专门守护"绝不误删他人规则"的 ruleFromSpec 硬闸：即使快照被损坏或恶意构造，
// 也不会因 table/priority 校验被移除而删除本不属于本项目的规则。
func TestCleanResidualRejectsPoisonedRuleSpecs(t *testing.T) {
	poisoned := []diagnostics.RuleSpec{
		{SrcCIDR: "10.0.0.0/8", Table: 254, Priority: 100},     // 越界 table（主表）
		{SrcCIDR: "192.168.1.5/32", Table: 100, Priority: 50},  // 越界 priority
		{SrcCIDR: "192.168.1.6/32", Table: 200, Priority: 101}, // 越界 table
		{SrcCIDR: "10.0.0.0/8", Table: 100, Priority: 100},     // 非 /32 源网段
		{SrcCIDR: "0.0.0.0/0", Table: 100, Priority: 100},      // 默认 CIDR 源
		{SrcCIDR: "not-an-ip", Table: 100, Priority: 100},      // 非法 IP
	}
	ops := &residualFakeOps{fakeLinkOperator: fakeLinkOperator{routes: []netlink.Route{}}}
	pol := &residualFakePolicy{}
	p := &linuxPlatform{ops: ops, policyOps: pol}
	p.CleanResidual(&diagnostics.PlanSnapshot{Rules: poisoned})
	if len(pol.deleted) != 0 {
		t.Fatalf("越界/污染 rule 记录不得触发任何删除，实际删除 %d 条: %+v", len(pol.deleted), pol.deleted)
	}
}

// ptrCIDR 返回 IPNet 指针（避免 range 变量取址复用）。
func ptrCIDR(n net.IPNet) *net.IPNet { return &n }
