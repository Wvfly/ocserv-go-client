//go:build linux
// +build linux

// 保底网段跨 global_exclude_lan → tunnel_only → custom 全程切换回归（Linux fake）。
//
// 用户红线：建连期 AddRoutes 登记的隧道网段任何策略切换都不得 RouteDel；
// 旧策略的默认路由/服务端 /32/LAN 三段必须精确进差集被删。
// 本文件用 fake netlink 模拟内核 EEXIST 语义，无 root、不触碰真实系统。
package platform

import (
	"net"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/govpn/ocserv-go-client/model"
)

func TestLinuxBaselineSurvivesAllStrategySwitches(t *testing.T) {
	useTempRpLedger(t)
	physGW := net.ParseIP("192.168.146.2").To4()
	serverIP := net.ParseIP("203.0.113.9").To4()
	var log []string
	p, ops, _ := mainTableFixture(t, &log, physGW)

	// 建连期：AddRoutes 成功把服务端下发网段 S 登记进 p.addedRoute，内核中已存在。
	baselineDst := guardNet(t, "10.8.0.0/16")
	baseline := &netlink.Route{LinkIndex: 42, Dst: &baselineDst}
	p.addedRoute = append(p.addedRoute, baseline)
	ops.routes = append(ops.routes, *baseline)
	// fake 内核：身份键已存在则 EEXIST，否则登记，忠实模拟建连期先加的策略重叠。
	ops.routeFn = func(r *netlink.Route) error {
		for i := range ops.routes {
			if routeLifecycleKey(&ops.routes[i]) == routeLifecycleKey(r) {
				return syscall.EEXIST
			}
		}
		cp := *r
		ops.routes = append(ops.routes, cp)
		return nil
	}

	server := []model.Route{{Dest: baselineDst}}
	lan := DefaultLANStringsForTest()
	tunIP := net.ParseIP("172.25.0.6").To4()
	physIP := net.ParseIP("192.168.146.30").To4()
	cap := linuxCapability()
	build := func(mode string) *RoutePlan {
		plan := BuildPlan(mode, server, nil, lan, tunIP, physIP, physGW, serverIP, cap)
		return &plan
	}
	plans := []struct {
		mode string
		plan *RoutePlan
	}{
		{ModeGlobalExcludeLAN, build(ModeGlobalExcludeLAN)},
		{ModeTunnelOnly, build(ModeTunnelOnly)},
		{ModeCustom, build(ModeCustom)},
		{ModeGlobalExcludeCustom, build(ModeGlobalExcludeCustom)},
	}
	for _, tc := range plans {
		ops.routeDelDsts = nil
		if err := p.ApplyPlan(tc.plan); err != nil {
			t.Fatalf("切到 %s 失败: %v", tc.mode, err)
		}
		for _, dst := range ops.routeDelDsts {
			if dst == "10.8.0.0/16" {
				t.Fatalf("切到 %s 时误删建连期保底网段 10.8.0.0/16（删除列表 %v）", tc.mode, ops.routeDelDsts)
			}
		}
	}

	// 从 global 切 tunnel_only 的那一轮必须删掉旧策略三件套。
	ops.routeDelDsts = nil
	if err := p.ApplyPlan(build(ModeGlobalExcludeLAN)); err != nil {
		t.Fatalf("重回 global 失败: %v", err)
	}
	ops.routeDelDsts = nil
	if err := p.ApplyPlan(build(ModeTunnelOnly)); err != nil {
		t.Fatalf("切 tunnel_only 失败: %v", err)
	}
	wantDeleted := map[string]bool{
		"0.0.0.0/0": true, "203.0.113.9/32": true,
		"10.0.0.0/8": true, "172.16.0.0/12": true, "192.168.0.0/16": true,
	}
	for _, dst := range ops.routeDelDsts {
		delete(wantDeleted, dst)
	}
	if len(wantDeleted) > 0 {
		t.Fatalf("旧策略路由未全部进差集删除，缺失 %v（实际删除 %v）", wantDeleted, ops.routeDelDsts)
	}
}

// DefaultLANStringsForTest 返回固定三段 RFC1918（platform 包不能 import policy）。
func DefaultLANStringsForTest() []string {
	return []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
}
