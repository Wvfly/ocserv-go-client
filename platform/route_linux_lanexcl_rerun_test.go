//go:build linux
// +build linux

// Linux 主表执行层回归：用户增删改一条 LAN 例外后热应用，未变化的例外必须保留。
//
// 根因：LAN 例外 RouteAdd 命中 EEXIST 时"跳过不认领"，而 ApplyPlan 结尾
// clearState(old) 无差别全删旧 state。第二次 apply 时未变化的例外缺席新 state
// 却被旧 state 删除，导致内网不通。修复为"从上份 state 精确认领 + 只删差集"。
//
// 本文件为 Linux 集成路径；纯判据的可执行回归在 route_lifecycle_test.go（无 build tag）。
package platform

import (
	"net"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/govpn/ocserv-go-client/model"
)

// lanTestNet 解析测试用 CIDR，失败即终止测试。
func lanTestNet(t *testing.T, cidr string) net.IPNet {
	t.Helper()
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("非法 CIDR %q: %v", cidr, err)
	}
	return *network
}

// lanExcludeStateDsts 收集 state 中钉物理网关的例外（服务端 /32 与默认路由除外）。
func lanExcludeStateDsts(state *routeExecutionState, serverIP net.IP) map[string]bool {
	out := make(map[string]bool)
	if state == nil {
		return out
	}
	for _, r := range state.routes {
		if r == nil || r.Dst == nil || r.Gw == nil {
			continue
		}
		if r.Dst.String() == serverIP.String()+"/32" {
			continue
		}
		out[r.Dst.String()] = true
	}
	return out
}

// TestLinuxApplyPlanTwiceKeepsLANExcludes 重复 apply 同一 global_exclude_lan 计划：
// 所有 add 命中 EEXIST，旧 state 的 LAN 例外一条都不能被删，且必须仍在新 state 中。
func TestLinuxApplyPlanTwiceKeepsLANExcludes(t *testing.T) {
	useTempRpLedger(t)
	physGW := net.ParseIP("192.168.146.2").To4()
	serverIP := net.ParseIP("203.0.113.9").To4()
	var log []string
	p, ops, _ := mainTableFixture(t, &log, physGW)
	plan := mainTableTestPlan(serverIP)

	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("首次 ApplyPlan 失败: %v", err)
	}
	wantLAN := lanExcludeStateDsts(p.routeState, serverIP)
	if len(wantLAN) != 3 {
		t.Fatalf("首次应用应有三条 LAN 例外, 实际 %v", wantLAN)
	}

	// 把首次落地的路由反馈给 fake，模拟内核中已存在的对象。
	existing := append([]netlink.Route(nil), ops.routes...)
	for _, r := range p.routeState.routes {
		if r != nil {
			existing = append(existing, *r)
		}
	}
	ops.routes = existing
	ops.routeFn = func(*netlink.Route) error { return syscall.EEXIST }

	ops.routeDelDsts = nil
	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("重复 ApplyPlan 应幂等成功: %v", err)
	}
	for _, dst := range ops.routeDelDsts {
		if wantLAN[dst] {
			t.Fatalf("重复 apply 误删仍在使用的 LAN 例外 %s（删除列表 %v）", dst, ops.routeDelDsts)
		}
	}
	gotLAN := lanExcludeStateDsts(p.routeState, serverIP)
	for cidr := range wantLAN {
		if !gotLAN[cidr] {
			t.Errorf("重复 apply 后 LAN 例外 %s 应从新 state 缺席, 实际 %v", cidr, gotLAN)
		}
	}
}

// TestLinuxApplyPlanAddOneLANExcludeKeepsOthers 新增一条 LAN 例外时：
// 未变化的例外走 EEXIST 认领，差集为空，只有新例外被 RouteAdd；其余不得删除。
func TestLinuxApplyPlanAddOneLANExcludeKeepsOthers(t *testing.T) {
	useTempRpLedger(t)
	physGW := net.ParseIP("192.168.146.2").To4()
	serverIP := net.ParseIP("203.0.113.9").To4()
	var log []string
	p, ops, _ := mainTableFixture(t, &log, physGW)
	plan := mainTableTestPlan(serverIP)

	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("首次 ApplyPlan 失败: %v", err)
	}
	wantLAN := lanExcludeStateDsts(p.routeState, serverIP)

	existing := append([]netlink.Route(nil), ops.routes...)
	for _, r := range p.routeState.routes {
		if r != nil {
			existing = append(existing, *r)
		}
	}
	ops.routes = existing
	added := ""
	ops.routeFn = func(r *netlink.Route) error {
		if r.Dst != nil && r.Dst.String() == "192.168.88.0/24" {
			added = r.Dst.String()
			return nil
		}
		return syscall.EEXIST
	}

	// 在原有计划上追加一条 LAN 例外（服务端 /32 仍在首位）。
	next := *plan
	next.ExcludeRoutes = append(append([]model.Route(nil), plan.ExcludeRoutes...),
		model.Route{Dest: lanTestNet(t, "192.168.88.0/24"), Via: physGW})
	ops.routeDelDsts = nil
	if err := p.ApplyPlan(&next); err != nil {
		t.Fatalf("新增 LAN 例外后 ApplyPlan 失败: %v", err)
	}
	if added == "" {
		t.Fatal("新增的 LAN 例外未触发 RouteAdd")
	}
	for _, dst := range ops.routeDelDsts {
		if wantLAN[dst] {
			t.Fatalf("新增一条例外不得删除其余例外 %s（删除列表 %v）", dst, ops.routeDelDsts)
		}
	}
	if !lanExcludeStateDsts(p.routeState, serverIP)["192.168.88.0/24"] {
		t.Fatalf("新 state 应含新增的 LAN 例外: %v", p.routeState.routes)
	}
}
