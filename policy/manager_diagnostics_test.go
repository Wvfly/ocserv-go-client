package policy

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/platform"
)

// TestManagerApplyWritesBeforeAfterSnapshots 验证策略切换确实在 ApplyPlan 前后各落一条快照，
// 且 after 记录包含时间戳、模式与计划资源摘要（崩溃后可从磁盘还原）。
func TestManagerApplyWritesBeforeAfterSnapshots(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diagnostics.log")
	t.Setenv("GOVPN_DIAGNOSTICS_PATH", path)
	t.Setenv("GOVPN_DIAGNOSTICS", "1")

	exec := &fakeExecutor{cap: linuxFakeCap()}
	mgr := NewManager(exec, managerSnapshot())
	res := mgr.Apply(context.Background(), Policy{
		Mode: ModeGlobalExcludeLAN, SSHConfirmed: true, LANExcludes: DefaultLANExcludes(),
	})
	if res.Status != StatusApplied {
		t.Fatalf("Apply 状态 = %s, want applied: %s", res.Status, res.Message)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取诊断日志失败: %v", err)
	}
	text := string(data)
	if strings.Count(text, `"phase":"before"`) != 1 || strings.Count(text, `"phase":"after"`) != 1 {
		t.Fatalf("before/after 应各写一条: %s", text)
	}
	rec, err := diagnostics.ReadLastRecord(path)
	if err != nil {
		t.Fatalf("读取最后记录失败: %v", err)
	}
	if rec.Phase != diagnostics.PhaseAfter || rec.Outcome != "ok" || rec.Time == "" {
		t.Fatalf("after 记录内容错误: %+v", rec)
	}
	if rec.Snapshot == nil || rec.Snapshot.Mode != string(ModeGlobalExcludeLAN) {
		t.Fatalf("after 记录缺少计划摘要: %+v", rec)
	}
}

// TestManagerApplySnapshotFailureDoesNotBreakPlan 验证快照写失败（路径是目录）
// 只告警不影响 ApplyPlan 主流程——这是"写失败不影响主流程"的硬要求。
func TestManagerApplySnapshotFailureDoesNotBreakPlan(t *testing.T) {
	blocked := filepath.Join(t.TempDir(), "a-directory")
	if err := os.Mkdir(blocked, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOVPN_DIAGNOSTICS_PATH", blocked)
	t.Setenv("GOVPN_DIAGNOSTICS", "1")

	exec := &fakeExecutor{cap: linuxFakeCap()}
	mgr := NewManager(exec, managerSnapshot())
	res := mgr.Apply(context.Background(), Policy{
		Mode: ModeGlobal, SSHConfirmed: true, LANExcludes: DefaultLANExcludes(),
	})
	if res.Status != StatusApplied {
		t.Fatalf("快照写失败不应影响策略应用: %s", res.Message)
	}
	applied := false
	for _, call := range exec.calls {
		if call == "ApplyPlan" {
			applied = true
		}
	}
	if !applied {
		t.Fatalf("快照写失败时 ApplyPlan 仍应被调用: %v", exec.calls)
	}
}

// rpFilterAwareExecutor 在 fakeExecutor 上叠加 rp_filter 报告能力与已解析上下文。
type rpFilterAwareExecutor struct {
	*fakeExecutor
	adj *diagnostics.RpFilterSnapshot
	ctx platform.PhysicalContext
}

func (e *rpFilterAwareExecutor) EnsureLoose([]string, string) *diagnostics.RpFilterSnapshot {
	return e.adj
}
func (e *rpFilterAwareExecutor) RestoreOriginals() *diagnostics.RpFilterSnapshot { return nil }
func (e *rpFilterAwareExecutor) Adjustment() *diagnostics.RpFilterSnapshot {
	return e.adj
}
func (e *rpFilterAwareExecutor) ResolvedContext() (platform.PhysicalContext, bool) {
	return e.ctx, true
}

// TestManagerSnapshotRecordsRpFilterAndResolvedIPs 验证快照记录 rp_filter 前后值，
// 并用 ApplyPlan 解析出的真实物理 IP 补齐 rule 100（旧版缺它导致 rescue 漏删）。
func TestManagerSnapshotRecordsRpFilterAndResolvedIPs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diagnostics.log")
	t.Setenv("GOVPN_DIAGNOSTICS_PATH", path)
	t.Setenv("GOVPN_DIAGNOSTICS", "1")

	exec := &rpFilterAwareExecutor{
		fakeExecutor: &fakeExecutor{cap: linuxFakeCap()},
		adj: &diagnostics.RpFilterSnapshot{
			Before:  map[string]int{"net.ipv4.conf.all.rp_filter": 1},
			After:   map[string]int{"net.ipv4.conf.all.rp_filter": 2},
			Changed: []string{"net.ipv4.conf.all.rp_filter"},
		},
		ctx: platform.PhysicalContext{
			TunIP:  net.ParseIP("172.25.7.186").To4(),
			PhysIP: net.ParseIP("192.168.146.129").To4(),
			PhysGW: net.ParseIP("192.168.146.2").To4(),
		},
	}
	base := managerSnapshot()
	base.TunnelIP, base.PhysIP, base.PhysGW = nil, nil, nil // 模拟旧版未注入上下文
	mgr := NewManager(exec, base)
	res := mgr.Apply(context.Background(), Policy{
		Mode: ModeGlobalExcludeLAN, SSHConfirmed: true, LANExcludes: DefaultLANExcludes(),
	})
	if res.Status != StatusApplied {
		t.Fatalf("Apply 失败: %s", res.Message)
	}
	rec, err := diagnostics.ReadLastRecord(path)
	if err != nil || rec.Snapshot == nil {
		t.Fatalf("读取快照失败: %v", err)
	}
	snap := rec.Snapshot
	if snap.PhysIP != "192.168.146.129" || snap.TunIP != "172.25.7.186" {
		t.Fatalf("解析出的 IP 未回填快照: %+v", snap)
	}
	if len(snap.Rules) != 2 {
		t.Fatalf("应有 physIP→100 与 tunIP→101 两条 rule 记录: %+v", snap.Rules)
	}
	if snap.RpFilter == nil || snap.RpFilter.Before["net.ipv4.conf.all.rp_filter"] != 1 ||
		snap.RpFilter.After["net.ipv4.conf.all.rp_filter"] != 2 {
		t.Fatalf("rp_filter 前后值未进入诊断快照: %+v", snap.RpFilter)
	}
}
