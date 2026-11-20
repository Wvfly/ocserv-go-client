// 回归测试：Linux 主表 EEXIST 跳过认领 + 旧 state 全删 导致的 LAN 例外误删。
//
// 判据被抽到无 build tag 的 route_lifecycle.go，因此本文件可在 Windows 本机
// 直接 go test 执行（Linux 集成路径另有 *_linux 测试做交叉编译覆盖）。
// 变异测试：把 stateRouteDifference 改为直接返回 oldRoutes，本文件的前两个用例
// 会精确失败。
package platform

import (
	"net"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
)

func lifecycleRoute(t *testing.T, cidr string, gw net.IP) *netlink.Route {
	t.Helper()
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("非法 CIDR %q: %v", cidr, err)
	}
	return &netlink.Route{Dst: network, Gw: gw, LinkIndex: 2}
}

func lifecycleStateDsts(routes []*netlink.Route) string {
	parts := make([]string, 0, len(routes))
	for _, r := range routes {
		if r != nil && r.Dst != nil {
			parts = append(parts, r.Dst.String())
		}
	}
	return strings.Join(parts, ",")
}

// TestLANExcludeRerunSamePlanDeletesNothing 复现 P0 现象链：
// 第二次 apply 同一计划时三条 LAN 例外全部命中 EEXIST，只有从上份 state
// 精确认领进新 state，差集才为空；否则 clearState(old) 会把它们全删。
func TestLANExcludeRerunSamePlanDeletesNothing(t *testing.T) {
	gw := net.ParseIP("192.168.146.2").To4()
	old := []*netlink.Route{
		lifecycleRoute(t, "10.0.0.0/8", gw),
		lifecycleRoute(t, "172.16.0.0/12", gw),
		lifecycleRoute(t, "192.168.0.0/16", gw),
	}
	claimed := make([]*netlink.Route, 0, len(old))
	for _, r := range old {
		if !canClaimFromPrevious(r, old) {
			t.Fatalf("与上一份 state 完全相同的 LAN 例外 %s 应可认领", r.Dst)
		}
		claimed = append(claimed, r)
	}
	if diff := stateRouteDifference(old, claimed); len(diff) != 0 {
		t.Fatalf("重复应用同一计划不得删除任何 LAN 例外, diff=%s", lifecycleStateDsts(diff))
	}

	// 陌生路由绝不认领：同 CIDR 但网关不同（可能是用户自建），仍跳过不认领。
	stranger := lifecycleRoute(t, "10.0.0.0/8", net.ParseIP("10.1.1.1").To4())
	if canClaimFromPrevious(stranger, old) {
		t.Error("同 CIDR 但网关不同的路由不得从上一份 state 认领（误删用户路由红线）")
	}
	// 无 CIDR 的非法对象也不得认领。
	if canClaimFromPrevious(&netlink.Route{Gw: gw}, old) {
		t.Error("缺少目的网段的路由不得认领")
	}
}

// TestLANExcludeAddOneKeepsOthers 用户新增一条例外时，未变化的旧例外走 EEXIST
// 认领，差集必须为空——否则新增一条会导致其余例外全部消失、内网不通。
func TestLANExcludeAddOneKeepsOthers(t *testing.T) {
	gw := net.ParseIP("192.168.146.2").To4()
	old := []*netlink.Route{
		lifecycleRoute(t, "10.0.0.0/8", gw),
		lifecycleRoute(t, "172.16.0.0/12", gw),
		lifecycleRoute(t, "192.168.0.0/16", gw),
	}
	next := append([]*netlink.Route(nil), old...)
	next = append(next, lifecycleRoute(t, "192.168.88.0/24", gw)) // 新增项 RouteAdd 成功
	if diff := stateRouteDifference(old, next); len(diff) != 0 {
		t.Fatalf("新增一条 LAN 例外不得删除其余例外, diff=%s", lifecycleStateDsts(diff))
	}
}

// TestLANExcludeDeleteOnlyDifference 删除一条例外时差集必须精确命中该项，
// 其余共用路由原样保留（与 Windows 的差集语义一致）。
func TestLANExcludeDeleteOnlyDifference(t *testing.T) {
	gw := net.ParseIP("192.168.146.2").To4()
	old := []*netlink.Route{
		lifecycleRoute(t, "10.0.0.0/8", gw),
		lifecycleRoute(t, "172.16.0.0/12", gw),
		lifecycleRoute(t, "192.168.0.0/16", gw),
	}
	next := []*netlink.Route{old[0], old[2]} // 172.16.0.0/12 不再需要
	diff := stateRouteDifference(old, next)
	if len(diff) != 1 || diff[0].Dst.String() != "172.16.0.0/12" {
		t.Fatalf("只应删除差集 172.16.0.0/12, diff=%s", lifecycleStateDsts(diff))
	}
}

// TestRouteLifecycleKeyNormalizesMainTable 确认 Table 0/254 等价，
// 否则认领自 RouteList 的默认路由会把 Table=0 的登记项误判为差集并删除。
func TestRouteLifecycleKeyNormalizesMainTable(t *testing.T) {
	r0 := lifecycleRoute(t, "0.0.0.0/0", nil)
	r0.Table = 0
	r254 := lifecycleRoute(t, "0.0.0.0/0", nil)
	r254.Table = 254
	if routeLifecycleKey(r0) != routeLifecycleKey(r254) {
		t.Fatalf("主表 0/254 应等价: %q vs %q", routeLifecycleKey(r0), routeLifecycleKey(r254))
	}
	old := []*netlink.Route{r0}
	if !canClaimFromPrevious(r254, old) {
		t.Error("内核读回的 Table=254 默认路由应能从 Table=0 的登记项认领")
	}
	if diff := stateRouteDifference(old, []*netlink.Route{r254}); len(diff) != 0 {
		t.Fatalf("表号归一化后差集应为空, diff=%s", lifecycleStateDsts(diff))
	}
	// 专用表 100/101 不得与主表混淆。
	r100 := lifecycleRoute(t, "0.0.0.0/0", nil)
	r100.Table = 100
	if canClaimFromPrevious(r100, old) {
		t.Error("table 100 路由不得从主表登记项认领")
	}
}

// TestStateRuleDifferenceSkipsStillUsedRules 历史 PBR 分支的 rule 同样只删差集，
// 避免重复 apply 时把仍在使用且已认领的 rule 删除。
func TestStateRuleDifferenceSkipsStillUsedRules(t *testing.T) {
	mk := func(table, prio int) *netlink.Rule {
		r := netlink.NewRule()
		r.Table = table
		r.Priority = prio
		return r
	}
	old := []*netlink.Rule{mk(100, 100), mk(101, 101)}
	if diff := stateRuleDifference(old, append([]*netlink.Rule(nil), old...)); len(diff) != 0 {
		t.Fatalf("重复 apply 不得删除仍在使用的 rule, diff=%d", len(diff))
	}
	next := []*netlink.Rule{mk(101, 101)}
	diff := stateRuleDifference(old, next)
	if len(diff) != 1 || diff[0].Table != 100 {
		t.Fatalf("只应删除 table 100 的差集 rule, diff=%d", len(diff))
	}
}
