package policy

import (
	"context"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/platform"
)

// warningExecutor 同时实现 PlatformExecutor 与可选 ApplyWarner，
// 用于验证执行器“部分成功”时策略层的状态机表现。
type warningExecutor struct {
	warnings []string
	caps     platform.PlatformCapability
}

func (e *warningExecutor) ApplyPlan(*platform.RoutePlan) error { return nil }
func (e *warningExecutor) ClearPlan() error                    { return nil }
func (e *warningExecutor) Capability() platform.PlatformCapability {
	return e.caps
}
func (e *warningExecutor) ApplyWarnings() []string { return e.warnings }

var (
	_ platform.PlatformExecutor = (*warningExecutor)(nil)
	_ platform.ApplyWarner      = (*warningExecutor)(nil)
)

// TestManagerPartialOnApplyWarning 验证执行器上报警告时状态为 partial_reconnect，
// message 含具体降级原因，既不谎报 applied，也不把它误判为 failed 全回滚。
// 真机 BugFix 后网关/SSH 对端 /32 钉住已移除，改用仍存在的 LAN 例外 reconcile
// 降级 warning 作为样本，守护 ApplyWarner → partial 的通用状态机（不依赖已删逻辑）。
func TestManagerPartialOnApplyWarning(t *testing.T) {
	exec := &warningExecutor{warnings: []string{"路由 10.0.0.0/8 报“对象已存在”，为避免误删用户路由已跳过该例外"}}
	m := NewManager(exec, ConfigSnapshot{RouteMode: ModeGlobalExcludeLAN})
	res := m.Apply(context.Background(), Policy{Mode: ModeGlobalExcludeLAN, SSHConfirmed: true})
	if res.Status != StatusPartial {
		t.Fatalf("Status = %q, 期望 %q", res.Status, StatusPartial)
	}
	if !strings.Contains(res.Message, "已跳过该例外") {
		t.Fatalf("Message 应含具体降级原因, 实际 %q", res.Message)
	}
	if !res.NeedReconnect {
		t.Fatal("部分保护应提示需重连/复核 SSH 保护")
	}
	if got := m.Current(); got.ApplyStatus != StatusPartial || !strings.Contains(got.Message, "已跳过该例外") {
		t.Fatalf("Current() 未同步 partial 状态与原因: %+v", got)
	}
}

// TestManagerNoWarningKeepsOriginalSemantics 验证执行器未上警告时行为与改动前一致（回归保护）。
func TestManagerNoWarningKeepsOriginalSemantics(t *testing.T) {
	exec := &warningExecutor{}
	m := NewManager(exec, ConfigSnapshot{RouteMode: ModeTunnelOnly})
	res := m.Apply(context.Background(), Policy{Mode: ModeTunnelOnly})
	if res.Status != StatusApplied {
		t.Fatalf("Status = %q, 期望 %q", res.Status, StatusApplied)
	}
	if res.Message != "策略已应用" {
		t.Fatalf("Message = %q, 期望保持原语义", res.Message)
	}
}
