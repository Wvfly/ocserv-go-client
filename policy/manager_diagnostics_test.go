package policy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/diagnostics"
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
