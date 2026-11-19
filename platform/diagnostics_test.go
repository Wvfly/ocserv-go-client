package platform

import (
	"net"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/model"
)

// TestPlanSnapshotFromPlanPolicyRouting 验证 global_exclude_lan 的 rule 三元组、
// table 路由与主表例外（含服务端 /32 钉住）都被完整记录，且默认路由不进可清理列表。
func TestPlanSnapshotFromPlanPolicyRouting(t *testing.T) {
	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	lan := net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)}
	gw := net.ParseIP("192.168.146.2").To4()
	plan := &RoutePlan{
		UsePolicyRouting:  true,
		RequestedMode:     ModeGlobalExcludeLAN,
		PolicyTableRoutes: []model.Route{{Dest: def}},
		ExcludeRoutes:     []model.Route{{Dest: lan, Via: gw}},
	}
	snap := PlanSnapshotFromPlan(plan,
		net.ParseIP("10.99.0.2").To4(), net.ParseIP("192.168.146.30").To4(), gw,
		net.ParseIP("172.93.45.158").To4())
	if snap == nil {
		t.Fatal("快照不应为 nil")
	}
	if len(snap.Rules) != 2 {
		t.Fatalf("rules 数量 = %d, want 2: %+v", len(snap.Rules), snap.Rules)
	}
	if snap.Rules[0].SrcCIDR != "192.168.146.30/32" || snap.Rules[0].Table != 100 || snap.Rules[0].Priority != 100 {
		t.Errorf("物理 rule 错误: %+v", snap.Rules[0])
	}
	if snap.Rules[1].SrcCIDR != "10.99.0.2/32" || snap.Rules[1].Table != 101 || snap.Rules[1].Priority != 101 {
		t.Errorf("隧道 rule 错误: %+v", snap.Rules[1])
	}
	foundTable100 := false
	for _, r := range snap.TableRoutes {
		if r.Table == 100 && r.DestCIDR == "0.0.0.0/0" && r.Via == "192.168.146.2" {
			foundTable100 = true
		}
		if r.Table != 100 && r.Table != 101 {
			t.Errorf("出现非本项目 table: %+v", r)
		}
	}
	if !foundTable100 {
		t.Fatalf("缺少 table 100 默认路由记录: %+v", snap.TableRoutes)
	}
	origins := map[string]bool{}
	for _, r := range snap.MainRoutes {
		origins[r.Origin] = true
		if r.DestCIDR == "0.0.0.0/0" {
			t.Fatal("默认路由绝不可进入可清理的主表例外列表")
		}
	}
	if !origins["server-pin"] || !origins["lan-exclude"] {
		t.Fatalf("缺少服务端钉住或 LAN 例外记录: %+v", snap.MainRoutes)
	}
}

// TestPlanSnapshotWindowsDefaultNeverCleanable 验证 Windows 降级计划的主表默认路由
// 只进入 OtherRoutes（仅展示），绝不进入 MainRoutes（清理目标）。
func TestPlanSnapshotWindowsDefaultNeverCleanable(t *testing.T) {
	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	plan := &RoutePlan{RequestedMode: ModeGlobal, DefaultRoute: &model.Route{Dest: def}}
	snap := PlanSnapshotFromPlan(plan, nil, nil, nil, nil)
	if len(snap.MainRoutes) != 0 {
		t.Fatalf("Windows 降级默认路由不得作为清理目标: %+v", snap.MainRoutes)
	}
	found := false
	for _, other := range snap.OtherRoutes {
		if strings.Contains(other, "0.0.0.0/0") {
			found = true
		}
	}
	if !found {
		t.Fatalf("默认路由应仅作为禁止清理项记录: %+v", snap.OtherRoutes)
	}
}

// TestPlanSnapshotFromNil 验证 nil 计划返回 nil，调用方需按无快照处理。
func TestPlanSnapshotFromNil(t *testing.T) {
	if got := PlanSnapshotFromPlan(nil, nil, nil, nil, nil); got != nil {
		t.Fatalf("nil 计划应返回 nil, 实际 %+v", got)
	}
}

// 编译期确认返回类型与诊断包一致（防止跨包结构漂移）。
var _ *diagnostics.PlanSnapshot = PlanSnapshotFromPlan(&RoutePlan{}, nil, nil, nil, nil)
