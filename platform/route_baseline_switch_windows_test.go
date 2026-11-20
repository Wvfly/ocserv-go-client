//go:build windows
// +build windows

// 保底网段跨策略切换回归（Windows fake netsh，无真实系统改动）。
//
// 用户红线：建连期 AddRoutes 登记的隧道网段任何策略切换都不得被 delete；
// 同时用户经 DelRoute 移除的目标 CIDR 必须照常被删（不能"同 CIDR 一律不删"）。
package platform

import (
	"errors"
	"net"
	"strings"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/govpn/ocserv-go-client/model"
)

// TestWindowsBaselineSurvivesStrategySwitches 模拟建连期已把 S 加入系统路由表
// （add 报“对象已存在”），随后 global → tunnel_only → custom 切换：
// 差集删除不得命中 S，但旧默认路由/LAN 例外必须被精确删除。
func TestWindowsBaselineSurvivesStrategySwitches(t *testing.T) {
	gbkErr, encErr := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("对象已存在。"))
	if encErr != nil {
		t.Fatalf("构造 GBK 错误输出失败: %v", encErr)
	}
	const baselineCIDR = "10.8.0.0/16"
	var calls []string
	runner := func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		// 建连期 S 已在系统中：策略 add 命中“对象已存在”。
		if strings.Contains(joined, " add route ") && strings.Contains(joined, baselineCIDR) {
			return gbkErr, errors.New("exit status 1")
		}
		return nil, nil
	}
	p := newRerunTestPlatform(runner, noopCmdRunner)
	p.addedRoutes = []routeSpec{{Dest: mustCIDR(t, baselineCIDR), OnInterface: "govpn0"}}

	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	server := []model.Route{{Dest: mustCIDR(t, baselineCIDR)}}
	excludes := []model.Route{
		{Dest: mustCIDR(t, "10.0.0.0/8")},
		{Dest: mustCIDR(t, "172.16.0.0/12")},
		{Dest: mustCIDR(t, "192.168.0.0/16")},
	}
	global := &RoutePlan{
		RequestedMode: ModeGlobalExcludeLAN,
		DefaultRoute:  &model.Route{Dest: def},
		ExcludeRoutes: excludes,
		TunnelRoutes:  server,
	}
	if err := p.ApplyPlan(global); err != nil {
		t.Fatalf("首次 global 应用失败: %v", err)
	}

	for _, tc := range []struct {
		mode string
		plan *RoutePlan
	}{
		{ModeTunnelOnly, &RoutePlan{RequestedMode: ModeTunnelOnly, TunnelRoutes: server}},
		{ModeCustom, &RoutePlan{RequestedMode: ModeCustom, TunnelRoutes: server}},
		{ModeGlobalExcludeCustom, &RoutePlan{
			RequestedMode: ModeGlobalExcludeCustom,
			DefaultRoute:  &model.Route{Dest: def},
			ExcludeRoutes: excludes, TunnelRoutes: server,
		}},
	} {
		calls = nil
		if err := p.ApplyPlan(tc.plan); err != nil {
			t.Fatalf("切到 %s 失败: %v", tc.mode, err)
		}
		for _, c := range calls {
			if strings.Contains(c, " delete route ") && strings.Contains(c, baselineCIDR) {
				t.Fatalf("切到 %s 误删建连期保底网段 %s: %s", tc.mode, baselineCIDR, c)
			}
		}
	}
}

// TestWindowsBaselineProtectedWhenNewRouteSpecDiffers 覆盖真正的保护路径：
// 旧策略 state 中登记的 S（旧网关）与本次 added 登记的 S（新网关）三元组不同，
// 普通差集保护 containsRouteSpec 不再生效；此时只有建连期身份判据能豁免删除，
// 否则系统里由 AddRoutes 建立的保底路由会被 delete 掉。
func TestWindowsBaselineProtectedWhenNewRouteSpecDiffers(t *testing.T) {
	gbkErr, encErr := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("对象已存在。"))
	if encErr != nil {
		t.Fatalf("构造 GBK 错误输出失败: %v", encErr)
	}
	const baselineCIDR = "10.8.0.0/16"
	oldVia := net.ParseIP("192.168.1.1").To4()
	newVia := net.ParseIP("192.168.1.254").To4()
	var calls []string
	runner := func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.Contains(joined, " add route ") && strings.Contains(joined, baselineCIDR) {
			return gbkErr, errors.New("exit status 1")
		}
		return nil, nil
	}
	p := newRerunTestPlatform(runner, noopCmdRunner)
	p.addedRoutes = []routeSpec{{Dest: mustCIDR(t, baselineCIDR), Via: oldVia, OnInterface: "govpn0"}}
	// 旧策略 state 里 S 的登记项：网关是建连期的 oldVia。
	p.setPlanRoutes([]routeSpec{{Dest: mustCIDR(t, baselineCIDR), Via: oldVia, OnInterface: "govpn0"}})

	// 新计划里同 CIDR 换成 newVia：added 与 old 三元组不同，普通差集保护失效。
	plan := &RoutePlan{RequestedMode: ModeCustom, TunnelRoutes: []model.Route{
		{Dest: mustCIDR(t, baselineCIDR), Via: newVia},
	}}
	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("应用失败: %v", err)
	}
	for _, c := range calls {
		if strings.Contains(c, " delete route ") && strings.Contains(c, baselineCIDR) {
			t.Fatalf("新路由三元组变化时误删建连期保底网段: %s", c)
		}
	}
}

// TestWindowsUserTargetCIDRStillDeletable 证伪“同 CIDR 一律不删”：
// 用户经 DelRoute 移除的网段（不在 p.addedRoutes 中）必须照常 delete。
func TestWindowsUserTargetCIDRStillDeletable(t *testing.T) {
	const userCIDR = "192.168.88.0/24"
	var calls []string
	runner := func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return nil, nil
	}
	p := newRerunTestPlatform(runner, noopCmdRunner)
	// 建连期保底只有 S，不含用户后来加的 userCIDR。
	p.addedRoutes = []routeSpec{{Dest: mustCIDR(t, "10.8.0.0/16"), OnInterface: "govpn0"}}

	withUser := &RoutePlan{RequestedMode: ModeCustom, TunnelRoutes: []model.Route{
		{Dest: mustCIDR(t, "10.8.0.0/16")}, {Dest: mustCIDR(t, userCIDR)},
	}}
	if err := p.ApplyPlan(withUser); err != nil {
		t.Fatalf("首次应用失败: %v", err)
	}
	// 用户 DelRoute 掉 userCIDR：新计划不再含它。
	calls = nil
	withoutUser := &RoutePlan{RequestedMode: ModeCustom, TunnelRoutes: []model.Route{
		{Dest: mustCIDR(t, "10.8.0.0/16")},
	}}
	if err := p.ApplyPlan(withoutUser); err != nil {
		t.Fatalf("删除用户路由后应用失败: %v", err)
	}
	deleted := false
	for _, c := range calls {
		if strings.Contains(c, " delete route ") && strings.Contains(c, userCIDR) {
			deleted = true
		}
	}
	if !deleted {
		t.Fatalf("用户 DelRoute 的目标 CIDR %s 必须被删除，实际调用: %v", userCIDR, calls)
	}
}
