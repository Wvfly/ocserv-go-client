//go:build linux
// +build linux

// QA 独立强化的 Linux 专有回归测试：注入 fakeLinkOperator，不触碰真实 netlink/root。
// 本机 Windows 无法运行（ELF），仅用 GOOS=linux go test -c 做编译期验证，
// 需在真实 Linux 环境下 go test ./platform 实跑。
package platform

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/govpn/ocserv-go-client/model"
)

// TestQARouteDstNoRangeAlias 守护 F2 的 range 变量地址复用修复：
// 多条路由全部成功时，addedRoute 中每条 Dst 必须各自保留自己的目的网段，
// 不得因直接取 &r.Dest 而全部指向最后一次迭代值（工程师已用 dst := r.Dest 修复）。
func TestQARouteDstNoRangeAlias(t *testing.T) {
	fake := &fakeLinkOperator{link: newFakeLink(net.FlagUp)}
	p := &linuxPlatform{ops: fake, devName: "govpn0"}
	routes := []model.Route{
		{Dest: net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)}},
		{Dest: net.IPNet{IP: net.ParseIP("172.25.0.0").To4(), Mask: net.CIDRMask(16, 32)}},
		{Dest: net.IPNet{IP: net.ParseIP("192.168.10.0").To4(), Mask: net.CIDRMask(24, 32)}},
	}
	if err := p.AddRoutes(&fakeTUN{name: "govpn0"}, routes); err != nil {
		t.Fatalf("AddRoutes 失败: %v", err)
	}
	want := []string{"10.0.0.0/8", "172.25.0.0/16", "192.168.10.0/24"}
	if len(p.addedRoute) != len(want) {
		t.Fatalf("应记录 %d 条路由，实际 %d 条", len(want), len(p.addedRoute))
	}
	for i, w := range want {
		if got := p.addedRoute[i].Dst.String(); got != w {
			t.Fatalf("addedRoute[%d].Dst = %s, 期望 %s（疑似 range 变量地址复用回归）", i, got, w)
		}
	}
}

// TestQAConfigureAddressOrder 验证插入点 B：AddrAdd 必须先于 LinkSetUp（地址就绪后置 UP），
// 而非现有测试仅统计调用次数。
func TestQAConfigureAddressOrder(t *testing.T) {
	fake := &fakeLinkOperator{link: newFakeLink(0)}
	p := &linuxPlatform{ops: fake}
	ip, mask := testTunnelParams()
	if err := p.ConfigureAddress(&fakeTUN{name: "govpn0"}, ip, mask); err != nil {
		t.Fatalf("ConfigureAddress 失败: %v", err)
	}
	addrIdx, upIdx := -1, -1
	for i, c := range fake.calls {
		switch c {
		case "AddrAdd":
			if addrIdx < 0 {
				addrIdx = i
			}
		case "LinkSetUp":
			if upIdx < 0 {
				upIdx = i
			}
		}
	}
	if addrIdx < 0 || upIdx < 0 || addrIdx > upIdx {
		t.Fatalf("应先 AddrAdd 再 LinkSetUp（插入点 B），实际 calls=%v", fake.calls)
	}
}

// TestQARestoreNeverDeletesDefaultRoute 守护安全红线：即使 fake 路由表中存在 0.0.0.0/0
// 默认路由（模拟 ens33 系统默认路由），Restore 也只删本次登记的隧道路由，绝不删默认路由。
func TestQARestoreNeverDeletesDefaultRoute(t *testing.T) {
	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	fake := &fakeLinkOperator{
		link:   newFakeLink(net.FlagUp),
		routes: []netlink.Route{{Dst: &def, Gw: net.ParseIP("192.168.146.2").To4(), LinkIndex: 1}},
	}
	p := &linuxPlatform{
		ops:        fake,
		devName:    "govpn0",
		addedRoute: []*netlink.Route{{LinkIndex: 42, Dst: &net.IPNet{IP: net.ParseIP("172.25.0.0").To4(), Mask: net.CIDRMask(16, 32)}}},
	}
	if err := p.Restore(); err != nil {
		t.Fatalf("Restore 失败: %v", err)
	}
	for _, d := range fake.routeDelDsts {
		if d == "0.0.0.0/0" {
			t.Fatal("Restore 绝不能删除系统默认路由 0.0.0.0/0")
		}
	}
	if len(fake.routeDelDsts) != 1 || fake.routeDelDsts[0] != "172.25.0.0/16" {
		t.Fatalf("Restore 应仅删除本次登记的隧道路由，实际删除: %v", fake.routeDelDsts)
	}
}
