//go:build linux
// +build linux

// 真机 bug(d65850c) 回归测试：global_exclude_lan 的 LAN 例外路由必须携带物理出接口 LinkIndex。
// 通过 fakeLinkOperator.RouteList 喂入带 LinkIndex 的主表默认路由，全程不触碰真实 netlink/root。
// 本机 Windows 无法运行（ELF），用 GOOS=linux go test -c 做编译期验证，真实 Linux 上可直接跑。
package platform

import (
	"errors"
	"net"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/govpn/ocserv-go-client/model"
)

const (
	testPhysIfIndex = 100 // 模拟物理网卡 eth0 的 ifindex（必须区别于 TUN 的 42）
	testTunIfIndex  = 42  // newFakeLink 返回的 TUN ifindex
)

var (
	testPhysGW = net.ParseIP("192.168.146.2").To4()
	testLANNet = net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)}
)

// defaultRouteWithPhysLink 构造一条主表 IPv4 默认路由（模拟 eth0 的系统默认路由）。
func defaultRouteWithPhysLink(gw net.IP, idx int) netlink.Route {
	dst := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	return netlink.Route{Dst: &dst, Gw: gw, LinkIndex: idx, Table: 254}
}

// excludeLANPlan 构造 global_exclude_lan 计划：1 条 LAN 例外（Via=物理网关）+ 隧道表默认路由。
func excludeLANPlan() *RoutePlan {
	tunDefault := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	return &RoutePlan{
		UsePolicyRouting:  true,
		RequestedMode:     ModeGlobalExcludeLAN,
		PolicyTableRoutes: []model.Route{{Dest: tunDefault}},
		ExcludeRoutes:     []model.Route{{Dest: testLANNet, Via: testPhysGW}},
	}
}

// newExcludeLANFixture 注入 fake 并返回平台、fake、策略 fake 与 RouteAdd 捕获切片。
// routeFn 记录每次 RouteAdd 的路由副本，便于断言 LinkIndex/Gw/Table 的最终取值。
func newExcludeLANFixture(routes []netlink.Route, routeErr error) (*linuxPlatform, *fakeLinkOperator, *fakePolicyOps, *[]*netlink.Route) {
	fakeLink := &fakeLinkOperator{link: newFakeLink(net.FlagUp), routes: routes, routeErr: routeErr}
	added := make([]*netlink.Route, 0, 8)
	fakeLink.routeFn = func(r *netlink.Route) error {
		captured := *r
		added = append(added, &captured)
		return nil
	}
	pol := &fakePolicyOps{ctxIP: net.ParseIP("192.168.146.30").To4(), ctxGW: testPhysGW}
	p := &linuxPlatform{
		ops:       fakeLink,
		policyOps: pol,
		devName:   "govpn0",
		routeCtx: RouteContext{
			TunIP:  net.ParseIP("172.25.4.15").To4(),
			PhysIP: pol.ctxIP,
			PhysGW: testPhysGW,
		},
	}
	return p, fakeLink, pol, &added
}

// findExcludeAdded 从捕获的 RouteAdd 记录中按目的网段找出 LAN 例外路由。
func findExcludeAdded(t *testing.T, added []*netlink.Route) *netlink.Route {
	t.Helper()
	for _, r := range added {
		if r.Dst != nil && r.Dst.String() == testLANNet.String() {
			return r
		}
	}
	t.Fatalf("未捕获到 LAN 例外路由 %s 的 RouteAdd，实际: %+v", testLANNet.String(), added)
	return nil
}

// TestExcludeRoutesUsePhysicalLinkIndex 是本次 bug 的核心回归：
// 旧代码 LinkIndex=0 会导致内核 "no such device"，此断言在旧代码上必然失败。
func TestExcludeRoutesUsePhysicalLinkIndex(t *testing.T) {
	def := defaultRouteWithPhysLink(testPhysGW, testPhysIfIndex)
	p, fakeLink, _, added := newExcludeLANFixture([]netlink.Route{def}, nil)
	if err := p.ApplyPlan(excludeLANPlan()); err != nil {
		t.Fatalf("ApplyPlan 失败: %v", err)
	}
	if n := fakeLink.countCall("RouteList"); n != 1 {
		t.Fatalf("应为解析物理出接口读取 1 次主表路由，实际 RouteList %d 次", n)
	}
	got := findExcludeAdded(t, *added)
	if got.LinkIndex != testPhysIfIndex {
		t.Fatalf("LAN 例外路由 LinkIndex = %d，期望物理出接口 %d（旧代码为 0 → no such device）",
			got.LinkIndex, testPhysIfIndex)
	}
	if got.LinkIndex == testTunIfIndex {
		t.Fatal("LAN 例外路由不得误用 TUN 出接口")
	}
	if got.Table != 0 {
		t.Fatalf("LAN 例外路由应留在主表(table=0)，实际 table=%d", got.Table)
	}
}

// TestExcludeRoutesKeepGatewayWithLinkIndex 验证有 Gw 时 LinkIndex 与 Gw 同时正确设置，
// 且 TUN 例外/隧道表路由不被污染。
func TestExcludeRoutesKeepGatewayWithLinkIndex(t *testing.T) {
	def := defaultRouteWithPhysLink(testPhysGW, testPhysIfIndex)
	p, _, _, added := newExcludeLANFixture([]netlink.Route{def}, nil)
	if err := p.ApplyPlan(excludeLANPlan()); err != nil {
		t.Fatalf("ApplyPlan 失败: %v", err)
	}
	got := findExcludeAdded(t, *added)
	if got.LinkIndex != testPhysIfIndex || !got.Gw.Equal(testPhysGW) {
		t.Fatalf("LAN 例外路由应同时设置 LinkIndex=%d 与 Gw=%v，实际 LinkIndex=%d Gw=%v",
			testPhysIfIndex, testPhysGW, got.LinkIndex, got.Gw)
	}
	// 隧道表默认路由必须仍走 TUN，不能被物理出接口覆盖。
	for _, r := range *added {
		if r.Table == 101 && r.Dst != nil && r.Dst.String() == "0.0.0.0/0" {
			if r.LinkIndex != testTunIfIndex {
				t.Fatalf("table 101 隧道默认路由应钉 TUN(%d)，实际 %d", testTunIfIndex, r.LinkIndex)
			}
		}
	}
}

// TestExcludeRoutesFallbackWhenNoDefaultRoute 验证降级路径：
// 找不到主表默认路由或 RouteList 失败时不崩、不中断 ApplyPlan，回退为不设 LinkIndex（旧行为）。
func TestExcludeRoutesFallbackWhenNoDefaultRoute(t *testing.T) {
	t.Run("无默认路由", func(t *testing.T) {
		other := net.IPNet{IP: net.ParseIP("172.25.0.0").To4(), Mask: net.CIDRMask(16, 32)}
		p, _, _, added := newExcludeLANFixture(
			[]netlink.Route{{Dst: &other, Gw: testPhysGW, LinkIndex: 9, Table: 254}}, nil)
		if err := p.ApplyPlan(excludeLANPlan()); err != nil {
			t.Fatalf("解析失败应降级而非报错: %v", err)
		}
		got := findExcludeAdded(t, *added)
		if got.LinkIndex != 0 {
			t.Fatalf("降级应回退为不设 LinkIndex(0)，实际 %d", got.LinkIndex)
		}
		if !got.Gw.Equal(testPhysGW) {
			t.Fatalf("降级仍应保留原 Gw，实际 %v", got.Gw)
		}
	})

	t.Run("RouteList 报错", func(t *testing.T) {
		p, _, _, added := newExcludeLANFixture(nil, errors.New("netlink permission denied"))
		if err := p.ApplyPlan(excludeLANPlan()); err != nil {
			t.Fatalf("RouteList 失败应降级而非中断 ApplyPlan: %v", err)
		}
		got := findExcludeAdded(t, *added)
		if got.LinkIndex != 0 {
			t.Fatalf("RouteList 失败应回退 LinkIndex=0，实际 %d", got.LinkIndex)
		}
	})

	t.Run("默认路由无出接口", func(t *testing.T) {
		def := defaultRouteWithPhysLink(testPhysGW, 0) // LinkIndex=0：内核/内核态未报告出接口
		p, _, _, added := newExcludeLANFixture([]netlink.Route{def}, nil)
		if err := p.ApplyPlan(excludeLANPlan()); err != nil {
			t.Fatalf("出接口不可用时不应报错: %v", err)
		}
		if got := findExcludeAdded(t, *added); got.LinkIndex != 0 {
			t.Fatalf("出接口不可用应回退 LinkIndex=0，实际 %d", got.LinkIndex)
		}
	})
}

// TestGlobalPolicyRoutesUnaffected 验证 UsePolicyRouting=true 的 global 计划不受本次修复影响：
// table 100/101 分支仍正确设置 Table 与 LinkIndex，无 LAN 例外时不额外读路由表。
func TestGlobalPolicyRoutesUnaffected(t *testing.T) {
	def := defaultRouteWithPhysLink(testPhysGW, testPhysIfIndex)
	p, fakeLink, _, added := newExcludeLANFixture([]netlink.Route{def}, nil)
	if err := p.ApplyPlan(linuxGlobalPlan()); err != nil {
		t.Fatalf("global 计划 ApplyPlan 失败: %v", err)
	}
	// fixture 未注入 ServerIP：table100 默认路由 1 条 + table101 默认/split 2 条 = 3。
	if n := fakeLink.countCall("RouteAdd"); n != 3 {
		t.Fatalf("global 应添加 3 条策略路由，实际 %d", n)
	}
	if n := fakeLink.countCall("RouteList"); n != 0 {
		t.Fatalf("无 LAN 例外时不应为物理出接口额外读路由表，实际 RouteList %d 次", n)
	}
	tunTableHits := 0
	physTableHits := 0
	for _, r := range *added {
		switch r.Table {
		case 101:
			tunTableHits++
			if r.LinkIndex != testTunIfIndex {
				t.Fatalf("table 101 路由应钉 TUN(%d)，实际 %d", testTunIfIndex, r.LinkIndex)
			}
		case 100:
			physTableHits++
			if !r.Gw.Equal(testPhysGW) {
				t.Fatalf("table 100 默认路由应走物理网关 %v，实际 %v", testPhysGW, r.Gw)
			}
		}
	}
	if tunTableHits != 2 || physTableHits != 1 {
		t.Fatalf("table 100/101 命中数异常: table100=%d table101=%d", physTableHits, tunTableHits)
	}
}

// TestNonGlobalPolicyRoutingRedLineKept 验证 SSH 红线未被改动：非 global 策略不得启用策略路由。
func TestNonGlobalPolicyRoutingRedLineKept(t *testing.T) {
	p, _, _, _ := newExcludeLANFixture(nil, nil)
	plan := &RoutePlan{UsePolicyRouting: true, RequestedMode: ModeCustom}
	if err := p.ApplyPlan(plan); err == nil {
		t.Fatal("非 global 策略启用策略路由仍应被拒绝（SSH 红线）")
	}
}
