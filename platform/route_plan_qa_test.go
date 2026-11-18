// QA 独立强化的安全红线回归测试：无 build tag、无 netlink 依赖，跨平台可跑。
// 守护本期硬约束：PlanFullTunnel 对任何输入都不产生 0.0.0.0/0 默认路由与例外路由，
// 且 IsDefaultRouteV4 判据对规范 IPv4 默认路由精准命中、对非默认路由不误判。
package platform

import (
	"net"
	"testing"

	"github.com/govpn/ocserv-go-client/model"
)

// TestQAPlanFullTunnelSafetyMatrix 以输入矩阵独立复核安全红线。
// 覆盖 full=true/false、serverRoutes（默认路由/重复默认路由/例外/IPv6 默认/IPv4-mapped 默认/普通网段/
// 空/nil）、serverIP（nil/0.0.0.0/正常/IPv4-mapped）、origGW（nil/0.0.0.0/正常）组合，
// 断言任何组合下都不产生默认路由与例外路由。
func TestQAPlanFullTunnelSafetyMatrix(t *testing.T) {
	zero := net.IPv4zero.To4()
	def4 := model.Route{Dest: net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}}
	def4WithGW := model.Route{Dest: net.IPNet{IP: net.ParseIP("0.0.0.0").To4(), Mask: net.CIDRMask(0, 32)}, Via: net.ParseIP("192.168.146.2").To4()}
	def6 := model.Route{Dest: net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}}
	defMapped := model.Route{Dest: net.IPNet{IP: net.ParseIP("::ffff:0.0.0.0"), Mask: net.CIDRMask(0, 32)}}
	exception := model.Route{Dest: net.IPNet{IP: net.ParseIP("203.0.113.9").To4(), Mask: net.CIDRMask(32, 32)}, Via: net.ParseIP("192.168.146.2").To4()}
	split := model.Route{Dest: net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)}}

	routeSets := [][]model.Route{
		nil,
		{},
		{def4},
		{def4, def4WithGW},
		{def4, exception, split},
		{def6},
		{defMapped},
		{exception},
	}
	serverIPs := []net.IP{nil, zero, net.ParseIP("203.0.113.9").To4(), net.ParseIP("::ffff:203.0.113.9")}
	gateways := []net.IP{nil, zero, net.ParseIP("192.168.146.2").To4()}

	cases := 0
	for _, full := range []bool{true, false} {
		for _, rs := range routeSets {
			for _, sip := range serverIPs {
				for _, gw := range gateways {
					plan := PlanFullTunnel(full, rs, sip, gw)
					cases++
					if plan.DefaultRoute != nil {
						t.Fatalf("full=%v serverIP=%v origGW=%v: 任何输入都不得产生默认路由，实际 %+v", full, sip, gw, *plan.DefaultRoute)
					}
					if len(plan.ExceptionRoutes) != 0 {
						t.Fatalf("full=%v serverIP=%v origGW=%v: 本期不得产生例外路由，实际 %d 条", full, sip, gw, len(plan.ExceptionRoutes))
					}
					if IsDefaultRouteV4(plan.DefaultRoute) {
						t.Fatal("DefaultRoute 应为 nil，默认路由判据不应命中")
					}
					if plan.Reason == "" {
						t.Fatal("Reason 不应为空，便于诊断展示")
					}
				}
			}
		}
	}
	t.Logf("QA 红线输入矩阵通过：共 %d 组输入，均不产生默认路由/例外路由", cases)
}

// TestQAIsDefaultRouteV4Boundary 校验默认路由判据的边界正确性，
// 避免未来扩展时判据误判导致红线被绕过。
func TestQAIsDefaultRouteV4Boundary(t *testing.T) {
	cases := []struct {
		name  string
		route *model.Route
		want  bool
	}{
		{"IPv4 0.0.0.0/0", &model.Route{Dest: net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}}, true},
		{"IPv4-mapped 0.0.0.0/0", &model.Route{Dest: net.IPNet{IP: net.ParseIP("::ffff:0.0.0.0"), Mask: net.CIDRMask(0, 32)}}, true},
		{"0.0.0.0/32 主机路由非默认", &model.Route{Dest: net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(32, 32)}}, false},
		{"0.0.0.0/8 非默认", &model.Route{Dest: net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(8, 32)}}, false},
		{"普通 172.25.0.0/16 网段", &model.Route{Dest: net.IPNet{IP: net.ParseIP("172.25.0.0").To4(), Mask: net.CIDRMask(16, 32)}}, false},
		{"IPv6 ::/0 不算 IPv4 默认", &model.Route{Dest: net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}}, false},
		{"Mask 为 nil", &model.Route{Dest: net.IPNet{IP: net.IPv4zero.To4()}}, false},
		{"目的 IP 为 nil", &model.Route{Dest: net.IPNet{Mask: net.CIDRMask(0, 32)}}, false},
		{"nil 路由", nil, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsDefaultRouteV4(tc.route); got != tc.want {
				t.Fatalf("IsDefaultRouteV4(%v) = %t, 期望 %t", tc.route, got, tc.want)
			}
		})
	}
}
