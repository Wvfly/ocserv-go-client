// T01 BuildPlan 纯函数单测：四策略分支、能力降级、红线守护、可选接口契约。
// 无 build tag、无 root、无 netlink 依赖。
package platform

import (
	"net"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/model"
)

func testRoute(cidr string, via net.IP) model.Route {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return model.Route{Dest: *n, Via: via}
}

func linuxCapability() PlatformCapability {
	return PlatformCapability{SourceBasedRouting: true, CanHotSwitchGlobal: true, Note: "linux ip rule"}
}

func windowsCapability() PlatformCapability {
	return PlatformCapability{SourceBasedRouting: false, CanHotSwitchGlobal: false, Note: "windows 无 source-based routing"}
}

// TestBuildPlanFourModes 覆盖四种策略的核心产出。
func TestBuildPlanFourModes(t *testing.T) {
	server := []model.Route{testRoute("10.10.5.0/24", nil)}
	user := []model.Route{testRoute("192.168.77.0/24", nil)}
	lan := []string{"10.0.0.0/8", "192.168.0.0/16"}
	tunIP := net.ParseIP("172.25.0.6").To4()
	physIP := net.ParseIP("192.168.146.30").To4()
	physGW := net.ParseIP("192.168.146.2").To4()

	t.Run("tunnel_only", func(t *testing.T) {
		plan := BuildPlan(ModeTunnelOnly, server, user, lan, tunIP, physIP, physGW, linuxCapability())
		if plan.UsePolicyRouting || plan.DefaultRoute != nil || len(plan.PolicyTableRoutes) != 0 {
			t.Fatalf("tunnel_only 不应有策略路由/默认路由, 实际 %+v", plan)
		}
		if len(plan.TunnelRoutes) != 2 {
			t.Errorf("TunnelRoutes = %d 条, 期望 2", len(plan.TunnelRoutes))
		}
		if !strings.Contains(plan.Reason, "tunnel_only") {
			t.Errorf("Reason 缺少策略标识: %q", plan.Reason)
		}
	})

	t.Run("custom", func(t *testing.T) {
		plan := BuildPlan(ModeCustom, server, user, lan, tunIP, physIP, physGW, linuxCapability())
		if len(plan.TunnelRoutes) != 2 || plan.DefaultRoute != nil || plan.UsePolicyRouting {
			t.Fatalf("custom 产出异常: %+v", plan)
		}
		if !strings.Contains(plan.Reason, "custom") {
			t.Errorf("Reason 缺少策略标识: %q", plan.Reason)
		}
	})

	t.Run("global", func(t *testing.T) {
		plan := BuildPlan(ModeGlobal, server, user, nil, tunIP, physIP, physGW, linuxCapability())
		if !plan.UsePolicyRouting || plan.DefaultRoute != nil {
			t.Fatalf("global(Linux) 应走策略路由且主表默认路由为 nil: %+v", plan)
		}
		if len(plan.PolicyTableRoutes) == 0 || !IsDefaultRouteV4(&plan.PolicyTableRoutes[0]) {
			t.Fatalf("global 隧道表应含默认路由: %+v", plan.PolicyTableRoutes)
		}
		if len(plan.ExcludeRoutes) != 0 {
			t.Errorf("global 不应有 LAN 例外, 实际 %d 条", len(plan.ExcludeRoutes))
		}
		if plan.NeedReconnect {
			t.Error("Linux global 应可热切换, NeedReconnect 应为 false")
		}
	})

	t.Run("global_exclude_lan", func(t *testing.T) {
		plan := BuildPlan(ModeGlobalExcludeLAN, server, user, lan, tunIP, physIP, physGW, linuxCapability())
		if !plan.UsePolicyRouting || plan.DefaultRoute != nil {
			t.Fatalf("global_exclude_lan(Linux) 产出异常: %+v", plan)
		}
		if len(plan.ExcludeRoutes) != 2 {
			t.Fatalf("LAN 例外应为 2 条, 实际 %d: %+v", len(plan.ExcludeRoutes), plan.ExcludeRoutes)
		}
		if len(plan.ExceptionRoutes) != len(plan.ExcludeRoutes) {
			t.Error("ExceptionRoutes 应与 ExcludeRoutes 保持一致（兼容字段）")
		}
		for _, r := range plan.ExcludeRoutes {
			if !r.Via.Equal(physGW) {
				t.Errorf("LAN 例外应钉住物理网关 %v, 实际 %v", physGW, r.Via)
			}
		}
	})
}

// TestBuildPlanNonGlobalNeverEmitsDefault 是架构红线守护测试：
// 任何输入（含服务端下发默认、用户添加默认、LAN 例外含默认、能力任意、未知模式）
// 下，非 global 策略的计划都不得在任何字段出现 0.0.0.0/0。
func TestBuildPlanNonGlobalNeverEmitsDefault(t *testing.T) {
	defaultRoute := testRoute("0.0.0.0/0", nil)
	defaultWithGW := testRoute("0.0.0.0/0", net.ParseIP("192.168.146.2").To4())
	split := testRoute("10.0.0.0/8", nil)

	serverSets := [][]model.Route{nil, {}, {defaultRoute}, {defaultRoute, split}, {defaultWithGW}}
	userSets := [][]model.Route{nil, {defaultRoute}, {split, defaultRoute}}
	lanSets := [][]string{nil, {"0.0.0.0/0"}, {"10.0.0.0/8", "0.0.0.0/0"}, {"::/0"}}
	caps := []PlatformCapability{linuxCapability(), windowsCapability(), {}}
	modes := []string{ModeTunnelOnly, ModeCustom, "", "  ", "bogus", "tunnel_only "}

	cases := 0
	for _, mode := range modes {
		for _, serverSet := range serverSets {
			for _, userSet := range userSets {
				for _, lanSet := range lanSets {
					for _, cap := range caps {
						plan := BuildPlan(mode, serverSet, userSet, lanSet, nil, nil, nil, cap)
						cases++
						if plan.UsePolicyRouting {
							t.Fatalf("mode=%q: 非 global 不得启用策略路由", mode)
						}
						if plan.DefaultRoute != nil || PlanHasDefaultV4(&plan) {
							t.Fatalf("mode=%q: 非 global 策略产生了默认路由: %+v", mode, plan)
						}
						if len(plan.ExcludeRoutes) != 0 || len(plan.ExceptionRoutes) != 0 {
							t.Fatalf("mode=%q: 非 global 不应产生例外路由", mode)
						}
						for _, r := range plan.TunnelRoutes {
							if IsDefaultRouteV4(&r) {
								t.Fatalf("mode=%q: TunnelRoutes 含默认路由: %+v", mode, r)
							}
						}
						if plan.Reason == "" {
							t.Fatalf("mode=%q: Reason 不应为空", mode)
						}
					}
				}
			}
		}
	}
	t.Logf("红线矩阵通过：%d 组输入，非 global 策略均无默认路由", cases)
}

// TestBuildPlanGlobalCapabilityDegradation 验证 Windows 降级路径。
func TestBuildPlanGlobalCapabilityDegradation(t *testing.T) {
	server := []model.Route{testRoute("10.10.5.0/24", nil)}
	plan := BuildPlan(ModeGlobal, server, nil, nil, nil, nil, nil, windowsCapability())

	if plan.UsePolicyRouting {
		t.Error("无源选路能力时 UsePolicyRouting 应为 false")
	}
	if plan.DefaultRoute == nil || !IsDefaultRouteV4(plan.DefaultRoute) {
		t.Fatalf("Windows global 降级应产生主表默认路由: %+v", plan.DefaultRoute)
	}
	if !plan.NeedReconnect {
		t.Error("Windows global 降级应标记 NeedReconnect")
	}
	if !strings.Contains(plan.Reason, "SSH") {
		t.Errorf("降级理由应提示 SSH 风险: %q", plan.Reason)
	}
	if plan.RequestedMode != ModeGlobal {
		t.Errorf("RequestedMode 应保留原始意图, 实际 %q", plan.RequestedMode)
	}
}

// TestBuildPlanLANExcludeFiltering 验证 LAN 例外跳过非法/默认/重复项。
func TestBuildPlanLANExcludeFiltering(t *testing.T) {
	physGW := net.ParseIP("192.168.146.2").To4()
	plan := BuildPlan(ModeGlobalExcludeLAN, nil, nil,
		[]string{"0.0.0.0/0", "10.0.0.0/8", "bad-cidr", "172.16.0.0/12", "10.1.0.0/8", "::/0"},
		nil, nil, physGW, linuxCapability())

	if len(plan.ExcludeRoutes) != 2 {
		t.Fatalf("期望 2 条 LAN 例外, 实际 %d: %+v", len(plan.ExcludeRoutes), plan.ExcludeRoutes)
	}
	want := []string{"10.0.0.0/8", "172.16.0.0/12"}
	for i, r := range plan.ExcludeRoutes {
		if r.Dest.String() != want[i] {
			t.Errorf("ExcludeRoutes[%d] = %s, 期望 %s", i, r.Dest.String(), want[i])
		}
	}
}

// fakePlatformExecutor 用于验证可选接口的契约与类型断言行为。
type fakePlatformExecutor struct {
	applied   *RoutePlan
	cleared   bool
	capResult PlatformCapability
}

func (f *fakePlatformExecutor) ApplyPlan(plan *RoutePlan) error {
	f.applied = plan
	return nil
}

func (f *fakePlatformExecutor) ClearPlan() error {
	f.cleared = true
	return nil
}

func (f *fakePlatformExecutor) Capability() PlatformCapability {
	return f.capResult
}

var _ PlatformExecutor = (*fakePlatformExecutor)(nil)

// TestPlatformExecutorOptionalInterface 验证接口签名、类型断言与降级语义。
func TestPlatformExecutorOptionalInterface(t *testing.T) {
	wantCap := PlatformCapability{SourceBasedRouting: true, CanHotSwitchGlobal: true, Note: "fake"}
	exec := &fakePlatformExecutor{capResult: wantCap}

	got, ok := AsExecutor(exec)
	if !ok || got == nil {
		t.Fatalf("AsExecutor(fake) 应成功, 实际 ok=%t exec=%v", ok, got)
	}
	if got.Capability() != wantCap {
		t.Errorf("Capability() = %+v, 期望 %+v", got.Capability(), wantCap)
	}
	plan := BuildPlan(ModeTunnelOnly, nil, nil, nil, nil, nil, nil, wantCap)
	if err := got.ApplyPlan(&plan); err != nil {
		t.Fatalf("ApplyPlan() 失败: %v", err)
	}
	if exec.applied != &plan {
		t.Error("ApplyPlan 应收到传入的指针")
	}
	if err := got.ClearPlan(); err != nil || !exec.cleared {
		t.Errorf("ClearPlan() 失败: err=%v cleared=%t", err, exec.cleared)
	}

	// 未实现可选接口的主 Platform 值必须安全降级，不影响既有 mock。
	if _, ok := AsExecutor(struct{}{}); ok {
		t.Error("未实现 PlatformExecutor 的值不应被断言成功")
	}
	if _, ok := AsExecutor(nil); ok {
		t.Error("nil 不应被断言成功")
	}
}

// TestPlanFullTunnelRedLineKept 守护遗留入口语义未被扩展破坏。
func TestPlanFullTunnelRedLineKept(t *testing.T) {
	defaultRoute := testRoute("0.0.0.0/0", nil)
	plan := PlanFullTunnel(true, []model.Route{defaultRoute}, net.ParseIP("203.0.113.9"), net.ParseIP("192.168.146.2"))
	if plan.DefaultRoute != nil || len(plan.ExceptionRoutes) != 0 || len(plan.TunnelRoutes) != 0 || len(plan.PolicyTableRoutes) != 0 {
		t.Fatalf("PlanFullTunnel 应保持空计划语义: %+v", plan)
	}
	if plan.Reason == "" {
		t.Error("Reason 不应为空")
	}
}
