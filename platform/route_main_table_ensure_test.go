// 主表默认路由「确保存在且正确」判据的跨平台纯函数单测（无 build tag、无 root、无内核依赖）。
//
// 直接守护真机 5e13826 断网根因：
//   - state 登记的路由 Table=0，RouteList 读回 Table=254，二者 identity 键不同；
//     isKnownTunnelDefault 必须按语义认领，绝不能让 auditResidual 把刚加的默认路由当孤儿删掉。
//   - findCorrectTunnelDefault 必须同时校验 on-link dev <当前TUN>、metric 精确匹配，
//     且绝不能把带网关的用户物理默认路由当作「正确」。
package platform

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
)

func ensureTestDefaultDst() net.IPNet {
	return net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
}

// TestIsKnownTunnelDefaultTableNormalization 是根因回归测试：
// 变异测试——若把语义判据改回 routeIdentity 纯键比对，本测试必然失败。
func TestIsKnownTunnelDefaultTableNormalization(t *testing.T) {
	const tunIndex = 42
	dst := ensureTestDefaultDst()

	// state 里刚登记的路由：Table=0（buildMainTableOps 未显式设表号）。
	stateRoute := netlink.Route{Table: 0, Dst: &dst, LinkIndex: tunIndex, Priority: MainTableDefaultMetric}
	// 系统 RouteList 读回的同一条路由：内核落入 main 表，Table=254。
	sysRoute := netlink.Route{Table: 254, Dst: &dst, LinkIndex: tunIndex, Priority: MainTableDefaultMetric}

	// 前置条件：state 未设表号（0），系统读回落入 main 表（254）——纯键比对必然失配。
	if stateRoute.Table == sysRoute.Table {
		t.Fatal("前置条件错误：本测试要验证的正是 Table 0 vs 254 归一化差异")
	}

	known := []*netlink.Route{&stateRoute}
	if !isKnownTunnelDefault(known, &sysRoute, tunIndex) {
		t.Fatal("Table 0/254 归一化差异下，刚登记的 TUN 默认路由必须被认领（否则会被自检误删导致外网不通）")
	}

	// 变异测试：metric 不同也仍视为已认领——宁可放过重复项，也绝不误删工作路由。
	wrongMetric := netlink.Route{Table: 254, Dst: &dst, LinkIndex: tunIndex, Priority: 0}
	if !isKnownTunnelDefault(known, &wrongMetric, tunIndex) {
		t.Error("同 TUN 的 on-link /0 即使 metric 不同也应视为已认领，避免自检误删")
	}
}

// TestIsKnownTunnelDefaultNeverClaimsPhysical 验证带网关的用户物理默认路由
// 永远不会被认领为本项目路由（也就不会被自检/ClearPlan 触碰）。
func TestIsKnownTunnelDefaultNeverClaimsPhysical(t *testing.T) {
	const tunIndex = 42
	dst := ensureTestDefaultDst()
	physGW := net.ParseIP("192.168.146.2").To4()

	stateRoute := netlink.Route{Table: 254, Dst: &dst, LinkIndex: tunIndex, Priority: MainTableDefaultMetric}
	known := []*netlink.Route{&stateRoute}

	cases := []struct {
		name  string
		route *netlink.Route
	}{
		{"物理默认路由带网关", &netlink.Route{Table: 254, Dst: &dst, Gw: physGW, LinkIndex: 2, Priority: 100}},
		{"物理默认路由同 TUN 出口但带网关", &netlink.Route{Table: 254, Dst: &dst, Gw: physGW, LinkIndex: tunIndex}},
		{"非默认目标", &netlink.Route{Table: 254, Dst: &net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)}, LinkIndex: tunIndex}},
		{"指向别的网卡", &netlink.Route{Table: 254, Dst: &dst, LinkIndex: 9}},
		{"nil 路由", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if isKnownTunnelDefault(known, tc.route, tunIndex) {
				t.Fatalf("用户/他人路由不得被认领为本项目默认路由: %+v", tc.route)
			}
		})
	}

	// 无已认领路由时，系统里的 TUN 默认路由应判为孤儿（供自检清理历史残留）。
	if isKnownTunnelDefault(nil, &stateRoute, tunIndex) {
		t.Error("state 为空时不应认领任何路由，否则历史残留永远无法清理")
	}
}

// TestFindCorrectTunnelDefaultStrict 验证「正确默认路由」判据的严格性：
// 目标、出接口、网关、metric 四项任一不符都不能算落地成功。
func TestFindCorrectTunnelDefaultStrict(t *testing.T) {
	const tunIndex = 42
	const metric = MainTableDefaultMetric
	dst := ensureTestDefaultDst()
	physGW := net.ParseIP("192.168.146.2").To4()

	correct := netlink.Route{Table: 254, Dst: &dst, LinkIndex: tunIndex, Priority: metric}
	cases := []struct {
		name   string
		routes []netlink.Route
		want   bool
	}{
		{"正确项存在（Table=254）", []netlink.Route{correct}, true},
		{"正确项存在（Table=0 未归一化）", []netlink.Route{{Table: 0, Dst: &dst, LinkIndex: tunIndex, Priority: metric}}, true},
		{"仅 metric 错误", []netlink.Route{{Table: 254, Dst: &dst, LinkIndex: tunIndex, Priority: 0}}, false},
		{"仅物理默认路由带网关", []netlink.Route{{Table: 254, Dst: &dst, Gw: physGW, LinkIndex: 2, Priority: 100}}, false},
		{"仅指向别的网卡", []netlink.Route{{Table: 254, Dst: &dst, LinkIndex: 9, Priority: metric}}, false},
		{"仅非默认目标", []netlink.Route{{Table: 254, Dst: &net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)}, LinkIndex: tunIndex, Priority: metric}}, false},
		{"空表", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := findCorrectTunnelDefault(tc.routes, tunIndex, metric)
			if (got != nil) != tc.want {
				t.Fatalf("findCorrectTunnelDefault = %+v (nil=%t), 期望命中=%t", got, got == nil, tc.want)
			}
			if got != nil && (got.Priority != metric || got.LinkIndex != tunIndex || got.Gw != nil) {
				t.Fatalf("命中的路由形态不正确: %+v", got)
			}
		})
	}
}
