// 固定版/自定义版 LAN 例外在 BuildPlan 下游语义必须完全一致（无 build tag）。
package platform

import (
	"net"
	"testing"

	"github.com/govpn/ocserv-go-client/model"
)

// TestBuildPlanCustomLANModeSemantics 自定义版与固定版在三种能力路径下
// 必须产生同形态计划（同样的默认路由与 LAN 例外），差异只在后端能否编辑。
func TestBuildPlanCustomLANModeSemantics(t *testing.T) {
	server := []model.Route{testRoute("10.10.5.0/24", nil)}
	user := []model.Route{testRoute("10.20.0.0/16", nil)}
	lan := []string{"10.0.0.0/8", "192.168.0.0/16"}
	tunIP := net.ParseIP("172.25.0.6").To4()
	physIP := net.ParseIP("192.168.146.30").To4()
	physGW := net.ParseIP("192.168.146.2").To4()
	serverIP := net.ParseIP("203.0.113.9").To4()

	caps := []struct {
		name string
		cap  PlatformCapability
	}{
		{"linux-main-table", linuxCapability()},
		{"legacy-pbr", PlatformCapability{SourceBasedRouting: true, CanHotSwitchGlobal: true}},
		{"windows-degrade", PlatformCapability{SourceBasedRouting: false, CanHotSwitchGlobal: false, Note: "test"}},
	}
	for _, tc := range caps {
		t.Run(tc.name, func(t *testing.T) {
			fixed := BuildPlan(ModeGlobalExcludeLAN, server, user, lan, tunIP, physIP, physGW, serverIP, tc.cap)
			custom := BuildPlan(ModeGlobalExcludeCustom, server, user, lan, tunIP, physIP, physGW, serverIP, tc.cap)
			if !reflectPlansEqual(fixed, custom) {
				t.Fatalf("自定义版与固定版计划不一致:\nfixed=%+v\ncustom=%+v", fixed, custom)
			}
			if len(custom.ExcludeRoutes) == 0 {
				// Linux 主表含服务端 /32 + LAN；PBR/Windows 含 LAN，三者均非空。
				t.Fatalf("%s: 自定义版应下发 LAN 例外: %+v", tc.name, custom)
			}
			if custom.DefaultRoute == nil && !custom.UsePolicyRouting {
				t.Fatalf("%s: 自定义版应产生默认路由（主表或隧道表）: %+v", tc.name, custom)
			}
			if custom.RequestedMode != ModeGlobalExcludeCustom {
				t.Errorf("RequestedMode 应保留原始 mode, 实际 %q", custom.RequestedMode)
			}
		})
	}
}

// TestBuildPlanNewModeH1RedLine 新 mode 必须与固定版同属 global 类：
// Linux 主表/隧道表能产生默认路由；tunnel_only/custom 仍绝无默认路由。
func TestBuildPlanNewModeH1RedLine(t *testing.T) {
	server := []model.Route{testRoute("10.10.5.0/24", nil)}
	lan := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	tunIP := net.ParseIP("172.25.0.6").To4()
	physIP := net.ParseIP("192.168.146.30").To4()
	physGW := net.ParseIP("192.168.146.2").To4()
	serverIP := net.ParseIP("203.0.113.9").To4()

	linux := BuildPlan(ModeGlobalExcludeCustom, server, nil, lan, tunIP, physIP, physGW, serverIP, linuxCapability())
	if linux.DefaultRoute == nil || linux.DefaultRouteMetric != MainTableDefaultMetric || !linux.CleanableDefault {
		t.Fatalf("新 mode 在 Linux 必须产出 metric=50 可清理主表默认路由: %+v", linux)
	}
	if len(linux.ExcludeRoutes) != 4 { // 服务端 /32 + LAN 三段
		t.Fatalf("新 mode 必须下发服务端 /32 + LAN 三段, 实际 %d: %+v", len(linux.ExcludeRoutes), linux.ExcludeRoutes)
	}
	legacy := BuildPlan(ModeGlobalExcludeCustom, server, nil, lan, tunIP, physIP, physGW, serverIP,
		PlatformCapability{SourceBasedRouting: true, CanHotSwitchGlobal: true})
	if !legacy.UsePolicyRouting || len(legacy.PolicyTableRoutes) == 0 {
		t.Fatalf("新 mode 在历史 PBR 能力下必须产出隧道表默认路由: %+v", legacy)
	}
	degraded := BuildPlan(ModeGlobalExcludeCustom, server, nil, lan, tunIP, physIP, physGW, serverIP,
		PlatformCapability{SourceBasedRouting: false, CanHotSwitchGlobal: false, Note: "test"})
	if degraded.DefaultRoute == nil || !degraded.NeedReconnect {
		t.Fatalf("新 mode 在无源选路能力下必须降级为主表默认路由且需重连: %+v", degraded)
	}
	for _, mode := range []string{ModeTunnelOnly, ModeCustom} {
		plan := BuildPlan(mode, server, nil, lan, tunIP, physIP, physGW, serverIP, linuxCapability())
		if PlanHasDefaultV4(&plan) {
			t.Errorf("非 global 模式 %s 违反 H1 红线产生默认路由: %+v", mode, plan)
		}
	}
}

// reflectPlansEqual 比较两份计划的关键决策字段（Reason 含 mode 名称，不比较）。
func reflectPlansEqual(a, b RoutePlan) bool {
	if a.UsePolicyRouting != b.UsePolicyRouting || a.DefaultRouteMetric != b.DefaultRouteMetric ||
		a.CleanableDefault != b.CleanableDefault || a.NeedReconnect != b.NeedReconnect {
		return false
	}
	if (a.DefaultRoute == nil) != (b.DefaultRoute == nil) {
		return false
	}
	return routesEqual(a.TunnelRoutes, b.TunnelRoutes) &&
		routesEqual(a.ExcludeRoutes, b.ExcludeRoutes) &&
		routesEqual(a.ExceptionRoutes, b.ExceptionRoutes) &&
		routesEqual(a.PolicyTableRoutes, b.PolicyTableRoutes)
}

func routesEqual(a, b []model.Route) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Dest.String() != b[i].Dest.String() {
			return false
		}
		if (a[i].Via == nil) != (b[i].Via == nil) {
			return false
		}
		if a[i].Via != nil && !a[i].Via.Equal(b[i].Via) {
			return false
		}
	}
	return true
}
