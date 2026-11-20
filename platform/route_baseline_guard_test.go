// 建连期保底路由保护的纯判据回归（无 build tag，任意 GOOS 可真实执行）。
//
// 用户红线：仅隧道路由策略的保底网段，切到任何策略都不能删；同时绝不能因为
// “同 CIDR”就豁免用户自建路由或用户已显式删除的路由。
package platform

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/govpn/ocserv-go-client/model"
)

func guardNet(t *testing.T, cidr string) net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("非法 CIDR %q: %v", cidr, err)
	}
	return *n
}

func guardRoute(t *testing.T, cidr string, gw net.IP, ifindex int) *netlink.Route {
	t.Helper()
	dst := guardNet(t, cidr)
	route := &netlink.Route{Dst: &dst, LinkIndex: ifindex}
	if gw != nil {
		route.Gw = gw
	}
	return route
}

// TestIsProtectedBaselineStrictIdentity 守护严格身份判据：只有 CIDR+网关+出口
// 三者全同才保护；用户自建同 CIDR 不同出口/网关一律不豁免。
func TestIsProtectedBaselineStrictIdentity(t *testing.T) {
	baseline := []baselineRouteID{
		{CIDR: "10.8.0.0/16", GW: "<nil>", Iface: "if42", Table: "t0"},
	}
	needed := map[string]bool{"10.8.0.0/16": true, "10.9.0.0/16": true}

	cases := []struct {
		name string
		id   baselineRouteID
		want bool
	}{
		{"建连期保底且仍需要", baselineRouteID{CIDR: "10.8.0.0/16", GW: "<nil>", Iface: "if42", Table: "t0"}, true},
		{"同 CIDR 但不同出口（用户自建）", baselineRouteID{CIDR: "10.8.0.0/16", GW: "<nil>", Iface: "if2", Table: "t0"}, false},
		{"同 CIDR 但不同网关（用户自建）", baselineRouteID{CIDR: "10.8.0.0/16", GW: "192.168.1.1", Iface: "if42", Table: "t0"}, false},
		{"同 CIDR 同出口但不同表（用户自建）", baselineRouteID{CIDR: "10.8.0.0/16", GW: "<nil>", Iface: "if42", Table: "t101"}, false},
		{"用户已删除的网段", baselineRouteID{CIDR: "10.9.0.0/16", GW: "<nil>", Iface: "if42", Table: "t0"}, false},
		{"非建连期的用户路由", baselineRouteID{CIDR: "172.20.0.0/16", GW: "<nil>", Iface: "if42", Table: "t0"}, false},
		{"默认路由永不保护", baselineRouteID{CIDR: "0.0.0.0/0", GW: "<nil>", Iface: "if42", Table: "t0"}, false},
		{"目标为空", baselineRouteID{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isProtectedBaseline(tc.id, baseline, needed); got != tc.want {
				t.Fatalf("isProtectedBaseline(%+v) = %t, 期望 %t", tc.id, got, tc.want)
			}
		})
	}
}

// TestFilterProtectedNetlinkRoutesSwitch 模拟策略切换差集删除：
// 旧 state 里的保底网段被豁免，旧策略的 LAN 例外/服务端 /32/默认路由照常删除。
func TestFilterProtectedNetlinkRoutesSwitch(t *testing.T) {
	baseline := []*netlink.Route{
		guardRoute(t, "10.8.0.0/16", nil, 42),
	}
	// 当前 tunnel_only 计划仍需要该网段。
	needed := map[string]bool{"10.8.0.0/16": true}
	stale := []*netlink.Route{
		guardRoute(t, "10.8.0.0/16", nil, 42),       // 保底：保留
		guardRoute(t, "192.168.0.0/16", nil, 2),     // 旧 LAN 例外：删除
		guardRoute(t, "203.0.113.9/32", nil, 2),     // 旧服务端 /32：删除
		guardRoute(t, "0.0.0.0/0", nil, 42),         // 旧 TUN 默认路由：删除
	}
	got := filterProtectedNetlinkRoutes(stale, baseline, needed)
	want := []string{"192.168.0.0/16", "203.0.113.9/32", "0.0.0.0/0"}
	if len(got) != len(want) {
		t.Fatalf("差集过滤后应剩 %d 条，实际 %d 条: %v", len(want), len(got), routeDstsForTest(got))
	}
	for i, r := range got {
		if routeDst(r) != want[i] {
			t.Errorf("第 %d 条应为 %s，实际 %s", i, want[i], routeDst(r))
		}
	}
}

// TestFilterProtectedNetlinkRoutesUserDeleted 守护“用户已删网段仍可删除”：
// 即使 CIDR/出口与建连期登记项完全一致，只要当前 plan 不再需要，就不豁免。
func TestFilterProtectedNetlinkRoutesUserDeleted(t *testing.T) {
	baseline := []*netlink.Route{guardRoute(t, "10.8.0.0/16", nil, 42)}
	stale := []*netlink.Route{guardRoute(t, "10.8.0.0/16", nil, 42)}
	got := filterProtectedNetlinkRoutes(stale, baseline, map[string]bool{})
	if len(got) != 1 {
		t.Fatalf("用户已删除的网段不得豁免删除，实际剩 %d 条", len(got))
	}
}

// TestPlanNeededCIDRsExcludesDefault 当前计划仍需集合必须含隧道网段、排除默认路由。
func TestPlanNeededCIDRsExcludesDefault(t *testing.T) {
	plan := &RoutePlan{
		TunnelRoutes:      []model.Route{{Dest: guardNet(t, "10.8.0.0/16")}, {Dest: guardNet(t, "0.0.0.0/0")}},
		PolicyTableRoutes: []model.Route{{Dest: guardNet(t, "10.9.0.0/16")}},
	}
	needed := planNeededCIDRs(plan)
	if !needed["10.8.0.0/16"] || !needed["10.9.0.0/16"] {
		t.Fatalf("隧道/PBR 网段应计入 needed: %v", needed)
	}
	if needed["0.0.0.0/0"] {
		t.Fatalf("默认路由不得计入 needed（由 H1 单管）: %v", needed)
	}
}

// TestBaselineIdentityNormalizesMainTable 守护 Table 0/254 归一化：
// RouteAdd 构造的主表路由（0）与内核读回（254）必须得到同一身份，
// 否则建连期保底会被误判成陌生路由；同时非主表（101）不得被认领。
func TestBaselineIdentityNormalizesMainTable(t *testing.T) {
	constructed := guardRoute(t, "10.8.0.0/16", nil, 42)
	constructed.Table = 0
	readback := guardRoute(t, "10.8.0.0/16", nil, 42)
	readback.Table = 254
	otherTable := guardRoute(t, "10.8.0.0/16", nil, 42)
	otherTable.Table = 101

	want := netlinkRouteBaselineID(constructed)
	if got := netlinkRouteBaselineID(readback); got != want {
		t.Fatalf("Table 0 与 254 应归一化同一身份, got=%+v want=%+v", got, want)
	}
	if got := netlinkRouteBaselineID(otherTable); got == want {
		t.Fatalf("非主表 101 不应与主表身份相同: %+v", got)
	}
}

func routeDstsForTest(routes []*netlink.Route) []string {
	out := make([]string, 0, len(routes))
	for _, r := range routes {
		out = append(out, routeDst(r))
	}
	return out
}
