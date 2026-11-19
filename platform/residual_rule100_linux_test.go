//go:build linux
// +build linux

// 真机 12:48:10 现场回归：rescue --force 后 rule 100 未删净。
// 根因：快照只记了 rule 101，缺 rule 100 的 physIP 源；旧 CleanResidual 只按
// 快照删 rule，而 auditResidual 会 RuleList 扫描孤儿——两处行为不一致。
// 本文件用 fake 重现"快照缺 rule 100 但系统里确实有本项目 rule 100"，
// 断言 rescue 能补删、他人规则一条不动，并与 auditResidual 行为一致。
package platform

import (
	"net"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/govpn/ocserv-go-client/diagnostics"
)

// rule100PolicyOps 同时提供只读 RuleList（实现可选 ruleLister）与物理 IP 重新发现。
type rule100PolicyOps struct {
	deleted []netlink.Rule
	listed  []netlink.Rule
	physIP  net.IP
	physGW  net.IP
}

func (f *rule100PolicyOps) RuleAdd(*netlink.Rule) error { return nil }
func (f *rule100PolicyOps) RuleDel(rule *netlink.Rule) error {
	f.deleted = append(f.deleted, *rule)
	return nil
}
func (f *rule100PolicyOps) RuleList(int) ([]netlink.Rule, error) { return f.listed, nil }
func (f *rule100PolicyOps) DiscoverContext() (net.IP, net.IP, error) {
	return f.physIP, f.physGW, nil
}

func (f *rule100PolicyOps) deletedSrc(table int) []string {
	var out []string
	for _, r := range f.deleted {
		if r.Table == table && r.Src != nil {
			out = append(out, r.Src.String())
		}
	}
	return out
}

func rescueRule100Fixture(discoverable bool) (*linuxPlatform, *rule100PolicyOps) {
	physIP := net.ParseIP("192.168.146.129").To4()
	otherIP := net.ParseIP("10.0.0.7").To4()
	tunIP := net.ParseIP("172.25.7.186").To4()
	pol := &rule100PolicyOps{
		listed: []netlink.Rule{
			*policyRule(physIP, PhysicalRouteTableID, PhysicalRulePriority),  // 项目 rule 100：快照漏记
			*policyRule(tunIP, TunnelRouteTableID, TunnelRulePriority),       // 快照已记
			*policyRule(otherIP, PhysicalRouteTableID, PhysicalRulePriority), // 他人规则
			{Table: 254, Priority: PhysicalRulePriority, Src: &net.IPNet{
				IP: physIP, Mask: net.CIDRMask(32, 32),
			}}, // 越界 table
			*policyRule(physIP, PhysicalRouteTableID, TunnelRulePriority), // table/priority 错位
		},
	}
	if discoverable {
		pol.physIP = physIP
		pol.physGW = net.ParseIP("192.168.146.2").To4()
	}
	p := &linuxPlatform{
		ops:       &residualFakeOps{fakeLinkOperator: fakeLinkOperator{routes: []netlink.Route{}}},
		policyOps: pol,
	}
	return p, pol
}

// incompleteSnapshot 复刻用户现场：只有 rule 101，没有 rule 100，也没有 IP 字段。
func incompleteSnapshot() *diagnostics.PlanSnapshot {
	return &diagnostics.PlanSnapshot{
		Mode:             ModeGlobalExcludeLAN,
		UsePolicyRouting: true,
		Rules: []diagnostics.RuleSpec{
			{SrcCIDR: "172.25.7.186/32", Table: TunnelRouteTableID, Priority: TunnelRulePriority},
		},
	}
}

// TestRescueDeletesOrphanRule100MissingFromSnapshot 是本次 BugFix 的决定性测试：
// 快照缺 rule 100 时，rescue 必须重新发现物理 IP 并精确删除它；他人规则绝不删。
func TestRescueDeletesOrphanRule100MissingFromSnapshot(t *testing.T) {
	p, pol := rescueRule100Fixture(true)
	report := p.CleanResidual(incompleteSnapshot())

	physicalDeleted := pol.deletedSrc(PhysicalRouteTableID)
	if len(physicalDeleted) != 1 || physicalDeleted[0] != "192.168.146.129/32" {
		t.Fatalf("缺快照的 rule 100 必须被补删: deleted=%v", physicalDeleted)
	}
	if got := pol.deletedSrc(TunnelRouteTableID); len(got) != 1 || got[0] != "172.25.7.186/32" {
		t.Fatalf("快照中的 rule 101 应删且不重复删: deleted=%v", got)
	}
	if len(pol.deleted) != 2 {
		t.Fatalf("只应删本项目两条 rule，实际: %+v", pol.deleted)
	}
	if len(report.Removed) == 0 {
		t.Fatal("清理结果应包含已删除项供 rescue 打印中文反馈")
	}
}

// TestRescueKeepsRule100WhenPhysIPUnidentifiable 验证"绝不误删"：
// 快照缺 rule 100 且主表默认路由也无法发现物理 IP 时，只告警、不猜测、不删。
func TestRescueKeepsRule100WhenPhysIPUnidentifiable(t *testing.T) {
	p, pol := rescueRule100Fixture(false)
	report := p.CleanResidual(incompleteSnapshot())
	if len(pol.deleted) != 1 || pol.deleted[0].Table != TunnelRouteTableID {
		t.Fatalf("无法确定物理 IP 时只能删快照里的 rule 101: %+v", pol.deleted)
	}
	foundWarn := false
	for _, w := range report.Warnings {
		if strings.Contains(w, "跳过") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("跳过扫描时必须告警: %+v", report.Warnings)
	}
}

// TestRescueAndAuditConsistentOnRule100 断言两处孤儿清理行为已统一：
// 同一份现场（快照缺 rule 100）下，rescue 与策略切换后的自检都能删掉 rule 100，
// 且都不碰他人规则——杜绝"自检能删、rescue 删不掉"的再次发生。
func TestRescueAndAuditConsistentOnRule100(t *testing.T) {
	t.Run("rescue", func(t *testing.T) {
		p, pol := rescueRule100Fixture(true)
		p.CleanResidual(incompleteSnapshot())
		if got := pol.deletedSrc(PhysicalRouteTableID); len(got) != 1 {
			t.Fatalf("rescue 应删 rule 100: %v", got)
		}
	})

	t.Run("auditResidual", func(t *testing.T) {
		physIP := net.ParseIP("192.168.146.129").To4()
		pol := &orphanPolicyOps{
			fakePolicyOps: &fakePolicyOps{},
			listedRules: []netlink.Rule{
				*policyRule(physIP, PhysicalRouteTableID, PhysicalRulePriority),
				*policyRule(net.ParseIP("10.0.0.7").To4(), PhysicalRouteTableID, PhysicalRulePriority),
			},
		}
		p := orphanFixture(pol, &fakeLinkOperator{link: newFakeLink(net.FlagUp)})
		if err := p.ApplyPlan(&RoutePlan{RequestedMode: ModeTunnelOnly}); err != nil {
			t.Fatalf("ApplyPlan 失败: %v", err)
		}
		if got := countRuleDel(pol.calls, "192.168.146.129"); got != 1 {
			t.Fatalf("自检应删 rule 100: %d calls=%v", got, pol.calls)
		}
		if got := countRuleDel(pol.calls, "10.0.0.7"); got != 0 {
			t.Fatalf("自检不得删他人规则: %d calls=%v", got, pol.calls)
		}
	})
}
