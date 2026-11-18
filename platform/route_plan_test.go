// 路由决策纯函数单测：无 build tag、无 root、无 netlink 依赖，跨平台可跑。
// 核心断言：任何输入都不产生 0.0.0.0/0 默认路由，也不产生例外路由。
package platform

import (
	"net"
	"testing"

	"github.com/govpn/ocserv-go-client/model"
)

// TestPlanFullTunnelNeverEmitsDefaultRoute 覆盖架构文档 §3.3/T01 各输入分支，
// 守护本期安全红线：恒不产生默认路由/例外路由。
func TestPlanFullTunnelNeverEmitsDefaultRoute(t *testing.T) {
	defaultRoute := model.Route{
		Dest: net.IPNet{IP: net.IPv4(0, 0, 0, 0).To4(), Mask: net.CIDRMask(0, 32)},
	}
	splitRoute := model.Route{
		Dest: net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)},
		Via:  net.ParseIP("172.25.0.1").To4(),
	}
	serverIP := net.ParseIP("203.0.113.9").To4()
	origGW := net.ParseIP("192.168.146.2").To4()

	cases := []struct {
		name         string
		full         bool
		serverRoutes []model.Route
		serverIP     net.IP
		origGW       net.IP
	}{
		{name: "full=true 且下发默认路由", full: true, serverRoutes: []model.Route{defaultRoute}, serverIP: serverIP, origGW: origGW},
		{name: "full=false 空路由", full: false, serverRoutes: nil, serverIP: nil, origGW: nil},
		{name: "serverIP 与 origGW 均为 nil", full: true, serverRoutes: nil, serverIP: nil, origGW: nil},
		{name: "routes 非空含默认与 split", full: true, serverRoutes: []model.Route{defaultRoute, splitRoute}, serverIP: serverIP, origGW: origGW},
		{name: "仅 split 路由", full: false, serverRoutes: []model.Route{splitRoute}, serverIP: serverIP, origGW: origGW},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := PlanFullTunnel(tc.full, tc.serverRoutes, tc.serverIP, tc.origGW)

			if plan.DefaultRoute != nil {
				t.Fatalf("任何输入都不得产生默认路由，实际: %+v", plan.DefaultRoute)
			}
			if IsDefaultRouteV4(plan.DefaultRoute) {
				t.Fatal("默认路由判据不应命中（DefaultRoute 应为 nil）")
			}
			if len(plan.ExceptionRoutes) != 0 {
				t.Fatalf("本期不得产生例外路由，实际 %d 条: %+v", len(plan.ExceptionRoutes), plan.ExceptionRoutes)
			}
			if plan.Reason == "" {
				t.Fatal("Reason 不应为空，便于诊断展示")
			}
		})
	}
}

// TestIsDefaultRouteV4 校验默认路由判据本身的正确性，避免未来扩展绕过红线。
func TestIsDefaultRouteV4(t *testing.T) {
	cases := []struct {
		name  string
		route *model.Route
		want  bool
	}{
		{
			name:  "IPv4 默认路由",
			route: &model.Route{Dest: net.IPNet{IP: net.IPv4(0, 0, 0, 0).To4(), Mask: net.CIDRMask(0, 32)}},
			want:  true,
		},
		{
			name:  "IPv4 非默认网段",
			route: &model.Route{Dest: net.IPNet{IP: net.ParseIP("172.25.0.0").To4(), Mask: net.CIDRMask(16, 32)}},
			want:  false,
		},
		{
			name:  "IPv4 /32 主机路由",
			route: &model.Route{Dest: net.IPNet{IP: net.ParseIP("203.0.113.9").To4(), Mask: net.CIDRMask(32, 32)}},
			want:  false,
		},
		{
			name:  "IPv6 默认路由不算 IPv4 默认",
			route: &model.Route{Dest: net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}},
			want:  false,
		},
		{name: "nil 路由", route: nil, want: false},
		{
			name:  "目的 IP 为空",
			route: &model.Route{Dest: net.IPNet{Mask: net.CIDRMask(0, 32)}},
			want:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsDefaultRouteV4(tc.route); got != tc.want {
				t.Fatalf("IsDefaultRouteV4(%v) = %t, 期望 %t", tc.route, got, tc.want)
			}
		})
	}
}
