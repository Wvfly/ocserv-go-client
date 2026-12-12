// Windows 全局降级分支服务端 /32 钉物理网关 + Linux 零影响回归守护。
// 无 build tag：BuildPlan 是纯函数，跨平台可测；cap 参数决定进入哪个分支。
package platform

import (
	"net"
	"testing"

	"github.com/govpn/ocserv-go-client/model"
)

// assertExceptionMatchesExclude 断言兼容字段 ExceptionRoutes 与 ExcludeRoutes 内容一致。
func assertExceptionMatchesExclude(t *testing.T, plan *RoutePlan) {
	t.Helper()
	if len(plan.ExceptionRoutes) != len(plan.ExcludeRoutes) {
		t.Fatalf("ExceptionRoutes(%d) 与 ExcludeRoutes(%d) 长度不一致",
			len(plan.ExceptionRoutes), len(plan.ExcludeRoutes))
	}
	for i := range plan.ExcludeRoutes {
		if plan.ExcludeRoutes[i].Dest.String() != plan.ExceptionRoutes[i].Dest.String() ||
			!plan.ExcludeRoutes[i].Via.Equal(plan.ExceptionRoutes[i].Via) {
			t.Errorf("ExceptionRoutes[%d] != ExcludeRoutes[%d]: %+v vs %+v",
				i, i, plan.ExceptionRoutes[i], plan.ExcludeRoutes[i])
		}
	}
}

// assertServerPinFirst 断言例外首条为 serverIP/32 且 Via=physGW。
func assertServerPinFirst(t *testing.T, routes []model.Route, serverIP, physGW net.IP) {
	t.Helper()
	if len(routes) == 0 {
		t.Fatal("ExcludeRoutes 为空，缺少服务端 /32")
	}
	if !isServerPinRoute(routes[0], serverIP) {
		t.Fatalf("ExcludeRoutes[0] 应为服务端 /32 %s, 实际 %+v", serverIP, routes[0])
	}
	if got := routes[0].Dest.String(); got != serverIP.String()+"/32" {
		t.Fatalf("ExcludeRoutes[0] = %s, 期望 %s/32", got, serverIP)
	}
	if !routes[0].Via.Equal(physGW) {
		t.Errorf("服务端 /32 未钉物理网关 %v, 实际 %v", physGW, routes[0].Via)
	}
}

// TestBuildPlanWindowsServerPin 覆盖 Windows 降级分支三种 globalish 模式的服务端 /32。
func TestBuildPlanWindowsServerPin(t *testing.T) {
	serverIP := net.ParseIP("203.0.113.9").To4() // 公网服务端，验证不会破坏 LAN 例外
	physGW := net.ParseIP("192.168.146.2").To4()
	lan := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}

	for _, mode := range []string{ModeGlobalExcludeLAN, ModeGlobalExcludeCustom} {
		t.Run(mode, func(t *testing.T) {
			plan := BuildPlan(mode, nil, nil, lan, nil, nil, physGW, serverIP, windowsCapability())
			if plan.DefaultRoute == nil || !IsDefaultRouteV4(plan.DefaultRoute) {
				t.Fatalf("%s: 默认路由仍应是 /0", mode)
			}
			if !plan.NeedReconnect {
				t.Errorf("%s: Windows 降级应标记 NeedReconnect", mode)
			}
			if len(plan.ExcludeRoutes) != 4 {
				t.Fatalf("%s: 例外应为 服务端/32 + 3 LAN = 4 条, 实际 %d: %+v",
					mode, len(plan.ExcludeRoutes), plan.ExcludeRoutes)
			}
			// 服务端 /32 排第一，公网地址不破坏 LAN 例外顺序。
			assertServerPinFirst(t, plan.ExcludeRoutes, serverIP, physGW)
			for i, want := range lan {
				got := plan.ExcludeRoutes[i+1]
				if got.Dest.String() != want {
					t.Errorf("%s: LAN 例外[%d] = %s, 期望 %s（服务端 /32 不得破坏 LAN 顺序）",
						mode, i, got.Dest.String(), want)
				}
				if !got.Via.Equal(physGW) {
					t.Errorf("%s: LAN 例外 %s 未钉物理网关 %v", mode, want, physGW)
				}
			}
			assertExceptionMatchesExclude(t, &plan)
		})
	}

	t.Run(ModeGlobal, func(t *testing.T) {
		// 纯 global 无 LAN 例外，但同样要有服务端 /32。
		plan := BuildPlan(ModeGlobal, nil, nil, lan, nil, nil, physGW, serverIP, windowsCapability())
		if len(plan.ExcludeRoutes) != 1 {
			t.Fatalf("纯 global 应只有服务端 /32 一条例外, 实际 %d: %+v",
				len(plan.ExcludeRoutes), plan.ExcludeRoutes)
		}
		assertServerPinFirst(t, plan.ExcludeRoutes, serverIP, physGW)
		assertExceptionMatchesExclude(t, &plan)
	})
}

// TestBuildPlanWindowsServerPinZeroFallback 覆盖 serverIP 缺失/非法时零回退（不加 /32、不 panic）。
func TestBuildPlanWindowsServerPinZeroFallback(t *testing.T) {
	physGW := net.ParseIP("192.168.146.2").To4()
	lan := []string{"10.0.0.0/8", "192.168.0.0/16"}

	for _, bad := range []net.IP{nil, net.IPv4zero.To4(), net.IPv6loopback} {
		plan := BuildPlan(ModeGlobalExcludeLAN, nil, nil, lan, nil, nil, physGW, bad, windowsCapability())
		if len(plan.ExcludeRoutes) != 2 {
			t.Fatalf("serverIP=%v 非法时应只保留 2 条 LAN 例外, 实际 %d: %+v",
				bad, len(plan.ExcludeRoutes), plan.ExcludeRoutes)
		}
		for i, want := range lan {
			if got := plan.ExcludeRoutes[i].Dest.String(); got != want {
				t.Errorf("serverIP=%v: ExcludeRoutes[%d] = %s, 期望 %s", bad, i, got, want)
			}
			if IsDefaultRouteV4(&plan.ExcludeRoutes[i]) {
				t.Errorf("serverIP=%v: 不得生成默认路由例外", bad)
			}
		}
		assertExceptionMatchesExclude(t, &plan)
	}

	// 纯 global + serverIP=nil：不 panic、不伪造 /32，例外为空。
	plan := BuildPlan(ModeGlobal, nil, nil, nil, nil, nil, physGW, nil, windowsCapability())
	if len(plan.ExcludeRoutes) != 0 || len(plan.ExceptionRoutes) != 0 {
		t.Fatalf("serverIP=nil 的纯 global 不应产生例外, 实际 %+v", plan)
	}
}

// TestWindowsServerPinLinuxUnaffected 回归守护：Linux 分支 ExcludeRoutes 结构与改动前完全一致。
func TestWindowsServerPinLinuxUnaffected(t *testing.T) {
	serverIP := net.ParseIP("203.0.113.9").To4()
	physGW := net.ParseIP("192.168.146.2").To4()
	lan := []string{"10.0.0.0/8", "192.168.0.0/16"}

	plan := BuildPlan(ModeGlobalExcludeLAN, nil, nil, lan, nil, nil, physGW, serverIP, linuxCapability())
	// 改动前结构：服务端 /32 第一 + 2 条 LAN 例外，共 3 条，顺序固定。
	if len(plan.ExcludeRoutes) != 3 {
		t.Fatalf("Linux 例外应为 服务端/32 + 2 LAN = 3 条, 实际 %d: %+v",
			len(plan.ExcludeRoutes), plan.ExcludeRoutes)
	}
	assertServerPinFirst(t, plan.ExcludeRoutes, serverIP, physGW)
	if got := plan.ExcludeRoutes[1].Dest.String(); got != "10.0.0.0/8" {
		t.Errorf("Linux ExcludeRoutes[1] = %s, 期望 10.0.0.0/8", got)
	}
	if got := plan.ExcludeRoutes[2].Dest.String(); got != "192.168.0.0/16" {
		t.Errorf("Linux ExcludeRoutes[2] = %s, 期望 192.168.0.0/16", got)
	}
	// Linux 分支特有价值保持原样，证明本次改动未触碰该分支。
	if plan.DefaultRouteMetric != MainTableDefaultMetric {
		t.Errorf("Linux 默认路由 metric = %d, 期望 %d", plan.DefaultRouteMetric, MainTableDefaultMetric)
	}
	if !plan.CleanableDefault {
		t.Error("Linux 默认路由应仍标记可清理")
	}
	if plan.NeedReconnect {
		t.Error("Linux 分支应仍可热切换, NeedReconnect=false")
	}
	if plan.UsePolicyRouting {
		t.Error("Linux 主表方案不应启用 PBR")
	}
	assertExceptionMatchesExclude(t, &plan)
}
