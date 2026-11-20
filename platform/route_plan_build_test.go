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

// linuxCapability 是新版 Linux 能力：global 类走主表默认路由方案（完全替换 PBR）。
func linuxCapability() PlatformCapability {
	return PlatformCapability{
		SourceBasedRouting:     true,
		CanHotSwitchGlobal:     true,
		PreferMainTableDefault: true,
		Note:                   "linux 主表默认路由 + 服务端/LAN 钉物理网关",
	}
}

// legacyPBRCapability 用于覆盖历史 PBR 兼容分支（非 global 类默认不产出该能力）。
func legacyPBRCapability() PlatformCapability {
	return PlatformCapability{SourceBasedRouting: true, CanHotSwitchGlobal: true, Note: "legacy pbr"}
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
		plan := BuildPlan(ModeTunnelOnly, server, user, lan, tunIP, physIP, physGW, nil, linuxCapability())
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
		plan := BuildPlan(ModeCustom, server, user, lan, tunIP, physIP, physGW, nil, linuxCapability())
		if len(plan.TunnelRoutes) != 2 || plan.DefaultRoute != nil || plan.UsePolicyRouting {
			t.Fatalf("custom 产出异常: %+v", plan)
		}
		if !strings.Contains(plan.Reason, "custom") {
			t.Errorf("Reason 缺少策略标识: %q", plan.Reason)
		}
	})

	t.Run("global", func(t *testing.T) {
		plan := BuildPlan(ModeGlobal, server, user, nil, tunIP, physIP, physGW, nil, linuxCapability())
		if plan.UsePolicyRouting || len(plan.PolicyTableRoutes) != 0 {
			t.Fatalf("Linux global 不得再走 PBR: %+v", plan)
		}
		if plan.DefaultRoute == nil || !IsDefaultRouteV4(plan.DefaultRoute) {
			t.Fatalf("Linux global 应产出主表默认路由: %+v", plan.DefaultRoute)
		}
		if plan.DefaultRouteMetric != MainTableDefaultMetric {
			t.Errorf("默认路由 metric = %d, 期望 %d", plan.DefaultRouteMetric, MainTableDefaultMetric)
		}
		if !plan.CleanableDefault {
			t.Error("Linux 主表默认路由应标记为可清理（本项目新建）")
		}
		if len(plan.TunnelRoutes) != 2 {
			t.Errorf("隧道下发网段应保留 2 条, 实际 %d", len(plan.TunnelRoutes))
		}
		if len(plan.ExcludeRoutes) != 0 {
			t.Errorf("global 未指定 LAN 例外且无 serverIP 时不应有例外, 实际 %d 条", len(plan.ExcludeRoutes))
		}
		if plan.NeedReconnect {
			t.Error("Linux global 应可热切换, NeedReconnect 应为 false")
		}
	})

	t.Run("global_exclude_lan", func(t *testing.T) {
		serverIP := net.ParseIP("203.0.113.9").To4()
		plan := BuildPlan(ModeGlobalExcludeLAN, server, user, lan, tunIP, physIP, physGW, serverIP, linuxCapability())
		if plan.UsePolicyRouting || plan.DefaultRoute == nil || plan.DefaultRouteMetric != MainTableDefaultMetric {
			t.Fatalf("global_exclude_lan(Linux) 产出异常: %+v", plan)
		}
		// 服务端 /32 必须排第一，随后是 LAN 例外；总数 = 1 + 2。
		if len(plan.ExcludeRoutes) != 3 {
			t.Fatalf("例外应为 服务端/32 + 2 条 LAN = 3 条, 实际 %d: %+v", len(plan.ExcludeRoutes), plan.ExcludeRoutes)
		}
		if !isServerPinRoute(plan.ExcludeRoutes[0], serverIP) {
			t.Fatalf("服务端 /32 必须排在最前（先于默认路由下发）: %+v", plan.ExcludeRoutes[0])
		}
		if len(plan.ExceptionRoutes) != len(plan.ExcludeRoutes) {
			t.Error("ExceptionRoutes 应与 ExcludeRoutes 保持一致（兼容字段）")
		}
		for _, r := range plan.ExcludeRoutes {
			if !r.Via.Equal(physGW) {
				t.Errorf("例外应钉住物理网关 %v, 实际 %v", physGW, r.Via)
			}
		}
	})
}

// TestBuildPlanMainTableServerPinGuards 验证服务端 /32 只对合法 IPv4 生效，
// 避免 nil / 0.0.0.0 / IPv6 被误钉住误伤流量。
func TestBuildPlanMainTableServerPinGuards(t *testing.T) {
	physGW := net.ParseIP("192.168.146.2").To4()
	for _, serverIP := range []net.IP{nil, net.IPv4zero.To4(), net.IPv6loopback} {
		plan := BuildPlan(ModeGlobalExcludeLAN, nil, nil, []string{"10.0.0.0/8"},
			nil, nil, physGW, serverIP, linuxCapability())
		for _, r := range plan.ExcludeRoutes {
			if IsDefaultRouteV4(&r) {
				t.Fatalf("例外中绝不可含默认路由: %+v", plan.ExcludeRoutes)
			}
			if r.Dest.String() == "0.0.0.0/32" || r.Dest.String() == "::1/128" {
				t.Fatalf("非法 serverIP 不得生成 /32 例外: %s", r.Dest.String())
			}
		}
		if len(plan.ExcludeRoutes) != 1 {
			t.Fatalf("非法 serverIP 时只应有 1 条 LAN 例外, 实际 %d", len(plan.ExcludeRoutes))
		}
	}
}

// TestBuildPlanLegacyPBRBranch 保持历史兼容分支可覆盖（崩溃残留清理仍依赖它）。
func TestBuildPlanLegacyPBRBranch(t *testing.T) {
	plan := BuildPlan(ModeGlobalExcludeLAN, []model.Route{testRoute("10.10.5.0/24", nil)}, nil,
		[]string{"10.0.0.0/8"}, nil, nil, nil, nil, legacyPBRCapability())
	if !plan.UsePolicyRouting {
		t.Fatal("历史 PBR 分支应启用 UsePolicyRouting")
	}
	if len(plan.PolicyTableRoutes) == 0 || !IsDefaultRouteV4(&plan.PolicyTableRoutes[0]) {
		t.Fatalf("历史 PBR 隧道表应含默认路由: %+v", plan.PolicyTableRoutes)
	}
	if plan.DefaultRoute != nil {
		t.Fatal("历史 PBR 分支主表默认路由应保持 nil")
	}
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
	caps := []PlatformCapability{linuxCapability(), windowsCapability(), {}, legacyPBRCapability()}
	modes := []string{ModeTunnelOnly, ModeCustom, "", "  ", "bogus", "tunnel_only "}

	cases := 0
	for _, mode := range modes {
		for _, serverSet := range serverSets {
			for _, userSet := range userSets {
				for _, lanSet := range lanSets {
					for _, cap := range caps {
						plan := BuildPlan(mode, serverSet, userSet, lanSet, nil, nil, nil, nil, cap)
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

// TestBuildPlanGlobalCapabilityDegradation 验证 Windows 降级路径零回退。
func TestBuildPlanGlobalCapabilityDegradation(t *testing.T) {
	server := []model.Route{testRoute("10.10.5.0/24", nil)}
	plan := BuildPlan(ModeGlobal, server, nil, nil, nil, nil, nil, nil, windowsCapability())

	if plan.UsePolicyRouting {
		t.Error("无源选路能力时 UsePolicyRouting 应为 false")
	}
	if plan.DefaultRoute == nil || !IsDefaultRouteV4(plan.DefaultRoute) {
		t.Fatalf("Windows global 降级应产生主表默认路由: %+v", plan.DefaultRoute)
	}
	if plan.CleanableDefault {
		t.Error("Windows 降级的默认路由是网络命脉，绝不可标记为可清理")
	}
	if plan.DefaultRouteMetric != 0 {
		t.Error("Windows 降级路径不得改动默认路由 metric（由 Windows 执行层自己的常量处理）")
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
		nil, nil, physGW, nil, linuxCapability())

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
	plan := BuildPlan(ModeTunnelOnly, nil, nil, nil, nil, nil, nil, nil, wantCap)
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

// TestBuildLANExcludeRoutesIPv4Only 守护 P2 最终防线：即使绕过 web/policy 校验，
// IPv6 与任意默认路由也不得生成 Via=IPv4 物理网关的例外路由（否则执行层整次失败）。
func TestBuildLANExcludeRoutesIPv4Only(t *testing.T) {
	gw := net.ParseIP("192.168.146.2").To4()
	routes := buildLANExcludeRoutes([]string{
		"10.0.0.0/8", "192.168.88.1/24", "0.0.0.0/0",
		"fc00::/7", "2001:db8::/32", "::/0", "not-a-cidr",
	}, gw)
	if len(routes) != 2 {
		t.Fatalf("只应保留两条 IPv4 非默认例外, 实际 %d: %+v", len(routes), routes)
	}
	got := make(map[string]bool, len(routes))
	for _, r := range routes {
		got[r.Dest.String()] = true
		if r.Via == nil || !r.Via.Equal(gw) {
			t.Errorf("LAN 例外未钉物理网关 %v: %+v", gw, r)
		}
	}
	for _, want := range []string{"10.0.0.0/8", "192.168.88.0/24"} {
		if !got[want] {
			t.Errorf("缺少应有的 LAN 例外 %s: %+v", want, got)
		}
	}
}
