// T02 PolicyManager 单测：状态机、fake executor 调用序列、失败回滚/降级、红线断言。
package policy

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/platform"
)

// fakeExecutor 记录调用序列，可注入失败与能力，验证 Manager 与 PlatformExecutor 的契约。
type fakeExecutor struct {
	plans    []*platform.RoutePlan
	calls    []string
	applyErr error
	clearErr error
	cap      platform.PlatformCapability
}

func (f *fakeExecutor) ApplyPlan(plan *platform.RoutePlan) error {
	f.calls = append(f.calls, "ApplyPlan")
	f.plans = append(f.plans, plan)
	return f.applyErr
}

func (f *fakeExecutor) ClearPlan() error {
	f.calls = append(f.calls, "ClearPlan")
	return f.clearErr
}

func (f *fakeExecutor) Capability() platform.PlatformCapability {
	f.calls = append(f.calls, "Capability")
	return f.cap
}

func linuxFakeCap() platform.PlatformCapability {
	return platform.PlatformCapability{SourceBasedRouting: true, CanHotSwitchGlobal: true, Note: "fake linux"}
}

func windowsFakeCap() platform.PlatformCapability {
	return platform.PlatformCapability{SourceBasedRouting: false, CanHotSwitchGlobal: false, Note: "fake windows"}
}

func managerSnapshot() ConfigSnapshot {
	return ConfigSnapshot{
		ServerIP: net.ParseIP("203.0.113.9").To4(),
		TunnelIP: net.ParseIP("172.25.4.15").To4(),
		PhysIP:   net.ParseIP("192.168.146.30").To4(),
		PhysGW:   net.ParseIP("192.168.146.2").To4(),
		ServerRoutes: []model.Route{{
			Dest: net.IPNet{IP: net.ParseIP("10.10.5.0").To4(), Mask: net.CIDRMask(24, 32)},
		}},
	}
}

func TestManagerApplyFourModes(t *testing.T) {
	tests := []struct {
		name       string
		mode       RouteMode
		confirmed  bool
		wantStatus ApplyStatus
	}{
		{name: "tunnel_only", mode: ModeTunnelOnly, wantStatus: StatusApplied},
		{name: "custom", mode: ModeCustom, wantStatus: StatusApplied},
		{name: "global", mode: ModeGlobal, confirmed: true, wantStatus: StatusApplied},
		{name: "global_exclude_lan", mode: ModeGlobalExcludeLAN, confirmed: true, wantStatus: StatusApplied},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec := &fakeExecutor{cap: linuxFakeCap()}
			mgr := NewManager(exec, managerSnapshot())
			result := mgr.Apply(context.Background(), Policy{Mode: tt.mode, SSHConfirmed: tt.confirmed})
			if result.Status != tt.wantStatus {
				t.Fatalf("Apply() = %+v, 期望状态 %s", result, tt.wantStatus)
			}
			if len(exec.plans) != 1 || exec.plans[0].RequestedMode != string(tt.mode) {
				t.Fatalf("ApplyPlan 调用异常: plans=%d", len(exec.plans))
			}
			view := mgr.Current()
			if view.Mode != tt.mode || view.ApplyStatus != tt.wantStatus {
				t.Errorf("Current() = %+v", view)
			}
			// 能力查询先于应用（决策需要 Capability）。
			if len(exec.calls) < 2 || exec.calls[0] != "Capability" || exec.calls[1] != "ApplyPlan" {
				t.Errorf("调用序列应为 Capability→ApplyPlan, 实际 %v", exec.calls)
			}
		})
	}
}

// TestManagerRedLineNonGlobalNoDefault 守护红线：非 global 策略下发的计划不得含默认路由。
func TestManagerRedLineNonGlobalNoDefault(t *testing.T) {
	base := managerSnapshot()
	base.ServerRoutes = append(base.ServerRoutes, model.Route{
		Dest: net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
	})
	for _, mode := range []RouteMode{ModeTunnelOnly, ModeCustom} {
		exec := &fakeExecutor{cap: linuxFakeCap()}
		mgr := NewManager(exec, base)
		p := Policy{Mode: mode, Rules: []RouteRule{{CIDR: "0.0.0.0/0"}}}
		result := mgr.Apply(context.Background(), p)
		// 校验层先拒绝规则中的默认路由；即便绕过（下方直接构造 serverRoutes），
		// BuildPlan 也必须过滤掉默认路由。
		if result.Status != StatusFailed && !strings.Contains(result.Message, "0.0.0.0/0") {
			t.Errorf("mode=%q 应拒绝默认路由, 实际 %+v", mode, result)
		}
		result = mgr.Apply(context.Background(), Policy{Mode: mode})
		if result.Status != StatusApplied {
			t.Fatalf("mode=%q 服务端下发默认路由时仍应成功, 实际 %+v", mode, result)
		}
		if platform.PlanHasDefaultV4(exec.plans[len(exec.plans)-1]) {
			t.Fatalf("mode=%q 非 global 计划含默认路由（红线）", mode)
		}
	}
}

func TestManagerApplyFailureKeepsCurrent(t *testing.T) {
	exec := &fakeExecutor{cap: linuxFakeCap(), applyErr: errors.New("permission denied")}
	mgr := NewManager(exec, managerSnapshot())
	before := mgr.Current()
	result := mgr.Apply(context.Background(), Policy{Mode: ModeCustom})
	if result.Status != StatusFailed || !strings.Contains(result.Message, "permission denied") {
		t.Fatalf("失败结果异常: %+v", result)
	}
	after := mgr.Current()
	if after.Mode != before.Mode || after.ApplyStatus != StatusFailed {
		t.Errorf("失败后不应提交新策略: before=%+v after=%+v", before, after)
	}
	// 失败的计划未被认定为已应用。
	if len(exec.plans) != 1 {
		t.Fatalf("应尝试执行一次 ApplyPlan, 实际 %d", len(exec.plans))
	}
}

func TestManagerGlobalDegradedStatus(t *testing.T) {
	exec := &fakeExecutor{cap: windowsFakeCap()}
	mgr := NewManager(exec, managerSnapshot())
	result := mgr.Apply(context.Background(), Policy{Mode: ModeGlobal, SSHConfirmed: true})
	if result.Status != StatusPartial || !result.NeedReconnect {
		t.Fatalf("Windows global 应标记 partial+重连, 实际 %+v", result)
	}
	if mgr.Current().ApplyStatus != StatusPartial {
		t.Error("Current().ApplyStatus 应同步为 partial")
	}
}

func TestManagerNoExecutorDegradesToDirty(t *testing.T) {
	mgr := NewManager(struct{}{}, managerSnapshot()) // 未实现 PlatformExecutor
	result := mgr.Apply(context.Background(), Policy{Mode: ModeTunnelOnly})
	if result.Status != StatusDirty || !result.NeedReconnect {
		t.Fatalf("无执行器应降级为 dirty, 实际 %+v", result)
	}
	if mgr.Current().Mode != ModeTunnelOnly {
		t.Error("降级时仍应记录策略模式")
	}
}

func TestManagerAddAndDelRoute(t *testing.T) {
	exec := &fakeExecutor{cap: linuxFakeCap()}
	mgr := NewManager(exec, managerSnapshot())

	// 初始规则集应继承服务端下发路由（origin=server）。
	view := mgr.Current()
	if len(view.Rules) != 1 || view.Rules[0].Origin != OriginServer || view.Rules[0].CIDR != "10.10.5.0/24" {
		t.Fatalf("初始规则集应继承服务端下发路由: %+v", view.Rules)
	}

	added := mgr.AddRoute(context.Background(), "192.168.77.0/24")
	if added.Status != StatusApplied {
		t.Fatalf("AddRoute 失败: %+v", added)
	}
	view = mgr.Current()
	if len(view.Rules) != 2 || view.Rules[1].Origin != OriginUser {
		t.Fatalf("用户路由追加失败: %+v", view.Rules)
	}

	// 服务端下发的 10.10.5.0/24 被删除后标 Deleted，下次连接不继承。
	deleted := mgr.DelRoute(context.Background(), "10.10.5.0/24")
	if deleted.Status != StatusApplied {
		t.Fatalf("DelRoute 失败: %+v", deleted)
	}
	view = mgr.Current()
	found := false
	for _, r := range view.Rules {
		if r.CIDR == "10.10.5.0/24" {
			found = r.Deleted && r.Origin == OriginServer
		}
	}
	if !found {
		t.Errorf("服务端路由删除后应标 Deleted=true 且保留 origin=server: %+v", view.Rules)
	}

	// 用户重新添加被删除的服务端路由：复活为 user 规则（用户优先）。
	revived := mgr.AddRoute(context.Background(), "10.10.5.0/24")
	if revived.Status != StatusApplied {
		t.Fatalf("复活路由失败: %+v", revived)
	}
	for _, r := range mgr.Current().Rules {
		if r.CIDR == "10.10.5.0/24" && (r.Origin != OriginUser || r.Deleted) {
			t.Errorf("复活后应为未删除的 user 规则: %+v", r)
		}
	}
}

func TestManagerRejectsDefaultAndInvalidCIDR(t *testing.T) {
	mgr := NewManager(&fakeExecutor{cap: linuxFakeCap()}, managerSnapshot())
	for _, cidr := range []string{"0.0.0.0/0", "not-a-cidr", "  "} {
		if got := mgr.AddRoute(context.Background(), cidr); got.Status != StatusFailed {
			t.Errorf("AddRoute(%q) 应失败, 实际 %+v", cidr, got)
		}
	}
	if got := mgr.DelRoute(context.Background(), "0.0.0.0/0"); got.Status != StatusFailed {
		t.Errorf("DelRoute(0.0.0.0/0) 应失败, 实际 %+v", got)
	}
}

func TestManagerClearIdempotent(t *testing.T) {
	exec := &fakeExecutor{cap: linuxFakeCap()}
	mgr := NewManager(exec, managerSnapshot())
	if err := mgr.Clear(context.Background()); err != nil {
		t.Fatalf("Clear 失败: %v", err)
	}
	if err := mgr.Clear(context.Background()); err != nil {
		t.Fatalf("第二次 Clear 应幂等成功: %v", err)
	}
	clears := 0
	for _, c := range exec.calls {
		if c == "ClearPlan" {
			clears++
		}
	}
	if clears != 2 {
		t.Errorf("ClearPlan 应被调用 2 次, 实际 %d (%v)", clears, exec.calls)
	}

	empty := NewManager(struct{}{}, managerSnapshot())
	if err := empty.Clear(context.Background()); err != nil {
		t.Errorf("无执行器时 Clear 应无副作用成功: %v", err)
	}
}

func TestManagerCancelledContext(t *testing.T) {
	exec := &fakeExecutor{cap: linuxFakeCap()}
	mgr := NewManager(exec, managerSnapshot())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := mgr.Apply(ctx, Policy{Mode: ModeTunnelOnly})
	if result.Status != StatusFailed || !strings.Contains(result.Message, "取消") {
		t.Fatalf("取消的 context 应返回失败, 实际 %+v", result)
	}
}
