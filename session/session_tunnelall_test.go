// Package session —— tunnelall 语义端到端测试。
// 验证 CSTP 解析出的 TunnelAll 标志经 attachPolicyAndWeb 传到 PolicyManager 后，
// /api/routes 的 rules 数据源（PolicyManager.serverRules）不再为空，且 H1 红线保持。
package session

import (
	"context"
	"net"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/platform"
)

// tunnelAllFakePlatform 同时实现 Platform 与 PlatformExecutor，
// 让 attachPolicyAndWeb 在离线环境下走完 NewManager → Apply 的真实链路。
type tunnelAllFakePlatform struct {
	plans []*platform.RoutePlan
}

func (f *tunnelAllFakePlatform) Name() string          { return "fake-tunnelall" }
func (f *tunnelAllFakePlatform) CheckPrivilege() error { return nil }
func (f *tunnelAllFakePlatform) Restore() error        { return nil }
func (f *tunnelAllFakePlatform) CreateTUN(string, int) (platform.TUNDevice, error) {
	return nil, nil
}
func (f *tunnelAllFakePlatform) ConfigureAddress(platform.TUNDevice, net.IP, net.IPMask) error {
	return nil
}
func (f *tunnelAllFakePlatform) SetMTU(platform.TUNDevice, int) error { return nil }
func (f *tunnelAllFakePlatform) AddRoutes(platform.TUNDevice, []model.Route) error {
	return nil
}
func (f *tunnelAllFakePlatform) SetDNS(model.DNSConfig) error { return nil }
func (f *tunnelAllFakePlatform) ApplyPlan(plan *platform.RoutePlan) error {
	f.plans = append(f.plans, plan)
	return nil
}
func (f *tunnelAllFakePlatform) ClearPlan() error { return nil }
func (f *tunnelAllFakePlatform) Capability() platform.PlatformCapability {
	// Windows 降级能力：global 需重连，符合用户已确认语义。
	return platform.PlatformCapability{SourceBasedRouting: false, CanHotSwitchGlobal: false}
}

// TestAttachPolicyAndWebTunnelAll 验证 tunnelall 下规则表非空、默认路由只由
// DefaultRoute 承载、TunnelRoutes 不含默认路由（SSH 红线 H1）。
func TestAttachPolicyAndWebTunnelAll(t *testing.T) {
	cfg := config.Default()
	cfg.Server = "203.0.113.9" // 用 IP 字面量避免测试触发 DNS 解析
	cfg.RouteMode = config.RouteModeGlobalExcludeLAN
	cfg.Web = false
	s := New(cfg)
	fake := &tunnelAllFakePlatform{}
	s.pf = fake

	// serverRoutes 为空正是服务端 tunnelall 的真实表现；tunnelAll=true 要求客户端自造默认路由。
	if err := s.attachPolicyAndWeb(context.Background(), net.ParseIP("172.25.4.15").To4(),
		nil, "govpn0", true); err != nil {
		t.Fatalf("attachPolicyAndWeb 失败: %v", err)
	}

	// /api/routes 的 rules 与 /api/status 的 routes 同源，均不得为空。
	view := s.Policy()
	if len(view.Rules) == 0 {
		t.Fatal("tunnelall 下规则表不应为空")
	}
	foundDefaultRule := false
	for _, r := range view.Rules {
		if r.CIDR == "0.0.0.0/0" {
			foundDefaultRule = true
		}
	}
	if !foundDefaultRule {
		t.Fatalf("tunnelall 规则表应含 0.0.0.0/0: %+v", view.Rules)
	}
	if snap := s.Snapshot(); len(snap.Routes) == 0 {
		t.Fatalf("tunnelall 下状态快照 routes 不应为空: %+v", snap.Routes)
	}

	// H1 红线：执行计划含默认路由，但只能落在 DefaultRoute，不能进 TunnelRoutes。
	if len(fake.plans) == 0 {
		t.Fatal("应至少执行一次 ApplyPlan")
	}
	plan := fake.plans[0]
	if plan.DefaultRoute == nil || !platform.PlanHasDefaultV4(plan) {
		t.Fatalf("global 计划必须含默认路由: %+v", plan)
	}
	for _, r := range plan.TunnelRoutes {
		if platform.IsDefaultRouteV4(&r) {
			t.Fatalf("TunnelRoutes 不得含默认路由（SSH 红线 H1）: %+v", plan.TunnelRoutes)
		}
	}
}
