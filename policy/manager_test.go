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

// TestManagerAddAndDelLANExclude 验证 LAN 例外增删：规范化、去重、默认路由红线、
// 以及增删后热应用到物理网关路由（ExcludeRoutes 立即增删，走 physGW）。
func TestManagerAddAndDelLANExclude(t *testing.T) {
	exec := &fakeExecutor{cap: linuxFakeCap()}
	mgr := NewManager(exec, managerSnapshot())

	// 初始三段 RFC1918 默认 LAN 例外。
	view := mgr.Current()
	if len(view.LANExcludes) != len(DefaultLANExcludes()) {
		t.Fatalf("初始 LAN 例外应为三段默认值: %+v", view.LANExcludes)
	}
	for _, want := range DefaultLANExcludes() {
		found := false
		for _, got := range view.LANExcludes {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("初始 LAN 例外缺少 %s: %+v", want, view.LANExcludes)
		}
	}

	// 只有 global 类策略才会把 LANExcludes 下发成物理网关钉住路由；
	// 增删操作只允许在自定义版 global_exclude_custom 下进行。
	if res := mgr.Apply(context.Background(), Policy{
		Mode: ModeGlobalExcludeCustom, Rules: view.Rules, SSHConfirmed: true,
	}); res.Status != StatusApplied {
		t.Fatalf("切换到 global_exclude_custom 失败: %+v", res)
	}

	// 新增非默认网段：CIDR 规范化，且立即热应用为走物理网关的例外路由。
	added := mgr.AddLANExclude(context.Background(), "192.168.88.1/24")
	if added.Status != StatusApplied {
		t.Fatalf("AddLANExclude 失败: %+v", added)
	}
	view = mgr.Current()
	if len(view.LANExcludes) != 4 || view.LANExcludes[len(view.LANExcludes)-1] != "192.168.88.0/24" {
		t.Fatalf("LAN 例外应追加规范化后的网段: %+v", view.LANExcludes)
	}
	plan := exec.plans[len(exec.plans)-1]
	lanOnGW := false
	for _, r := range plan.ExcludeRoutes {
		if r.Dest.String() == "192.168.88.0/24" && r.Via.Equal(net.ParseIP("192.168.146.2")) {
			lanOnGW = true
		}
	}
	if !lanOnGW {
		t.Fatalf("新增 LAN 例外必须热应用为走物理网关的 ExcludeRoutes: %+v", plan.ExcludeRoutes)
	}

	// 重复新增应失败，且不产生新的下发。
	plansBefore := len(exec.plans)
	dup := mgr.AddLANExclude(context.Background(), "192.168.88.0/24")
	if dup.Status != StatusFailed || !strings.Contains(dup.Message, "已存在") {
		t.Fatalf("重复新增 LAN 例外应失败: %+v", dup)
	}
	if len(exec.plans) != plansBefore {
		t.Fatalf("失败的新增不得下发执行器: before=%d after=%d", plansBefore, len(exec.plans))
	}

	// LAN 例外不得为默认路由。
	for _, bad := range []string{"0.0.0.0/0", "::/0"} {
		res := mgr.AddLANExclude(context.Background(), bad)
		if res.Status != StatusFailed || !strings.Contains(res.Message, "LAN 例外不得为默认路由") {
			t.Errorf("AddLANExclude(%q) 应拒绝默认路由: %+v", bad, res)
		}
		res = mgr.DelLANExclude(context.Background(), bad)
		if res.Status != StatusFailed || !strings.Contains(res.Message, "LAN 例外不得为默认路由") {
			t.Errorf("DelLANExclude(%q) 应拒绝默认路由: %+v", bad, res)
		}
	}

	// IPv6 非默认例外同样拒绝：Via=IPv4 物理网关无法下发，必须提前拦下。
	for _, bad := range []string{"fc00::/7", "2001:db8::/32"} {
		res := mgr.AddLANExclude(context.Background(), bad)
		if res.Status != StatusFailed || !strings.Contains(res.Message, "仅支持 IPv4") ||
			!strings.HasPrefix(res.Message, "增加 LAN 例外失败:") {
			t.Errorf("AddLANExclude(%q) 应在入口拒绝 IPv6: %+v", bad, res)
		}
		res = mgr.DelLANExclude(context.Background(), bad)
		if res.Status != StatusFailed || !strings.Contains(res.Message, "仅支持 IPv4") ||
			!strings.HasPrefix(res.Message, "删除 LAN 例外失败:") {
			t.Errorf("DelLANExclude(%q) 应在入口拒绝 IPv6: %+v", bad, res)
		}
	}

	// 删除成功：当前视图移除，热应用计划不再含该网段。
	deleted := mgr.DelLANExclude(context.Background(), "192.168.88.0/24")
	if deleted.Status != StatusApplied {
		t.Fatalf("DelLANExclude 失败: %+v", deleted)
	}
	view = mgr.Current()
	if len(view.LANExcludes) != 3 {
		t.Fatalf("删除后 LAN 例外应回到三段: %+v", view.LANExcludes)
	}
	plan = exec.plans[len(exec.plans)-1]
	for _, r := range plan.ExcludeRoutes {
		if r.Dest.String() == "192.168.88.0/24" {
			t.Fatalf("删除后热应用计划不应再含该 LAN 例外: %+v", plan.ExcludeRoutes)
		}
	}

	// 删除不存在的网段失败。
	missing := mgr.DelLANExclude(context.Background(), "172.20.0.0/16")
	if missing.Status != StatusFailed || !strings.Contains(missing.Message, "不存在") {
		t.Fatalf("删除不存在的 LAN 例外应失败: %+v", missing)
	}
}

// TestManagerLANExcludeModeGuard 守护 P1：只有自定义版 global_exclude_custom
// 可增删 LAN 例外；固定版 global_exclude_lan（三段固定）与非 global 策略
// 必须在入口拒绝，且不得产生任何新的下发。
func TestManagerLANExcludeModeGuard(t *testing.T) {
	exec := &fakeExecutor{cap: linuxFakeCap()}
	mgr := NewManager(exec, managerSnapshot()) // RouteMode 为空 → tunnel_only

	for _, mode := range []RouteMode{ModeTunnelOnly, ModeCustom, ModeGlobalExcludeLAN} {
		if mode != ModeTunnelOnly {
			res := mgr.Apply(context.Background(), Policy{Mode: mode, SSHConfirmed: true})
			if res.Status != StatusApplied {
				t.Fatalf("切到 %s 失败: %+v", mode, res)
			}
		}
		plansBefore := len(exec.plans)
		add := mgr.AddLANExclude(context.Background(), "192.168.88.0/24")
		if add.Status != StatusFailed || !strings.Contains(add.Message, "仅「全局路由排除自定义」可编辑局域网例外") {
			t.Errorf("%s: AddLANExclude 应被拒绝, 实际 %+v", mode, add)
		}
		del := mgr.DelLANExclude(context.Background(), "10.0.0.0/8")
		if del.Status != StatusFailed || !strings.Contains(del.Message, "仅「全局路由排除自定义」可编辑局域网例外") {
			t.Errorf("%s: DelLANExclude 应被拒绝, 实际 %+v", mode, del)
		}
		if len(exec.plans) != plansBefore {
			t.Errorf("%s: 被拒绝的 LAN 例外操作不得下发执行器, before=%d after=%d",
				mode, plansBefore, len(exec.plans))
		}
		for _, cidr := range mgr.Current().LANExcludes {
			if cidr == "192.168.88.0/24" {
				t.Errorf("%s: 非 global 策略不得写入 LAN 例外", mode)
			}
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

// TestManagerTunnelAllRulesAreExposed 端到端验证 tunnelall 语义落地：
// 服务端没下发 split-include 时，PolicyManager 的 serverRules 含 0.0.0.0/0
// （/api/routes 的 rules 数据源不再为空），global 策略能正确构造默认路由 + LAN 例外。
func TestManagerTunnelAllRulesAreExposed(t *testing.T) {
	base := managerSnapshot()
	base.TunnelAll = true
	base.ServerRoutes = nil // 模拟服务端配置全局路由：完全没下发 split 路由

	exec := &fakeExecutor{cap: windowsFakeCap()}
	mgr := NewManager(exec, base)

	// 初始视图：tunnelall 默认路由作为 server 规则展示，页面表非空。
	view := mgr.Current()
	if len(view.Rules) != 1 || view.Rules[0].CIDR != "0.0.0.0/0" || view.Rules[0].Origin != OriginServer {
		t.Fatalf("tunnelall 初始规则应含 0.0.0.0/0(server), 实际 %+v", view.Rules)
	}

	// global_exclude_lan 应用保留基础默认路由规则，且执行计划含默认路由 + LAN 例外。
	res := mgr.Apply(context.Background(), Policy{
		Mode:         ModeGlobalExcludeLAN,
		Rules:        mgr.Current().Rules,
		SSHConfirmed: true,
	})
	if res.Status != StatusPartial {
		t.Fatalf("Windows global 降级应 partial, 实际 %+v", res)
	}
	plan := exec.plans[len(exec.plans)-1]
	if plan.DefaultRoute == nil || !platform.PlanHasDefaultV4(plan) {
		t.Fatalf("global 计划必须含默认路由: %+v", plan)
	}
	if len(plan.ExcludeRoutes) == 0 {
		t.Fatalf("global_exclude_lan 必须含 LAN 例外: %+v", plan)
	}
	for _, r := range mgr.Current().Rules {
		if r.CIDR == "0.0.0.0/0" {
			return
		}
	}
	t.Fatalf("global 应用后页面规则应仍含 0.0.0.0/0: %+v", mgr.Current().Rules)
}

// TestManagerTunnelAllSwitchToTunnelOnly 验证 tunnelall 基础规则不影响非 global 策略：
// 从 global 切到 tunnel_only 不应被“非 global 禁止 0.0.0.0/0”校验拒绝，
// 且计划中绝不出现默认路由（H1 红线）。
func TestManagerTunnelAllSwitchToTunnelOnly(t *testing.T) {
	base := managerSnapshot()
	base.TunnelAll = true
	base.ServerRoutes = nil
	exec := &fakeExecutor{cap: linuxFakeCap()}
	mgr := NewManager(exec, base)

	if res := mgr.Apply(context.Background(), Policy{
		Mode:         ModeGlobal,
		Rules:        mgr.Current().Rules,
		SSHConfirmed: true,
	}); res.Status != StatusApplied {
		t.Fatalf("global 应用失败: %+v", res)
	}
	res := mgr.Apply(context.Background(), Policy{Mode: ModeTunnelOnly, Rules: mgr.Current().Rules})
	if res.Status != StatusApplied {
		t.Fatalf("tunnel_only 切换不应被 0.0.0.0/0 校验拒绝: %+v", res)
	}
	if plan := exec.plans[len(exec.plans)-1]; platform.PlanHasDefaultV4(plan) {
		t.Fatalf("非 global 计划不得含默认路由（H1）: %+v", plan)
	}
	for _, r := range mgr.Current().Rules {
		if r.CIDR == "0.0.0.0/0" {
			t.Fatalf("tunnel_only 页面规则不应再含 0.0.0.0/0: %+v", mgr.Current().Rules)
		}
	}
}

// TestManagerTunnelAllNonGlobalRejectsUserDefaultRule 守护 SSH 红线：
// stripTunnelAllDefaultRule 只剔除 OriginServer 的默认路由，用户手工塞入的
// 0.0.0.0/0（模拟直接 POST /api/policy 携带 rules）在非 global 下仍必须被
// ValidatePolicy 拒绝且不得下发执行器。tunnelall 容错不得成为绕过红线的口子。
func TestManagerTunnelAllNonGlobalRejectsUserDefaultRule(t *testing.T) {
	base := managerSnapshot()
	base.TunnelAll = true
	base.ServerRoutes = nil
	exec := &fakeExecutor{cap: linuxFakeCap()}
	mgr := NewManager(exec, base)

	userRules := append([]RouteRule(nil), mgr.Current().Rules...)
	userRules = append(userRules, RouteRule{
		CIDR: "0.0.0.0/0", Via: ViaTunnel, Origin: OriginUser,
	})
	res := mgr.Apply(context.Background(), Policy{Mode: ModeTunnelOnly, Rules: userRules})
	if res.Status != StatusFailed {
		t.Fatalf("非 global 策略含用户默认路由必须被拒绝, 实际 %+v", res)
	}
	if !strings.Contains(res.Message, "默认路由") {
		t.Fatalf("拒绝原因应命中默认路由红线, 实际 %q", res.Message)
	}
	if len(exec.plans) != 0 {
		t.Fatalf("被拒绝的策略不得下发执行器, plans=%d", len(exec.plans))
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
