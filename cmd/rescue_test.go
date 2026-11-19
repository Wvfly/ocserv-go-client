package cmd

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/processalive"
	"github.com/govpn/ocserv-go-client/state"
)

// fakeResidualCleaner 记录 rescue 传入的快照，避免本机 Windows 实跑 Linux 命令。
type fakeResidualCleaner struct {
	calls  int
	snap   *diagnostics.PlanSnapshot
	report diagnostics.CleanReport
}

func (f *fakeResidualCleaner) CleanResidual(snap *diagnostics.PlanSnapshot) diagnostics.CleanReport {
	f.calls++
	f.snap = snap
	return f.report
}

// setupRescueEnv 注入 state/诊断路径与检查器；dead 控制 PID 存活判定。
func setupRescueEnv(t *testing.T, pid int, dead bool, snap *diagnostics.PlanSnapshot) *fakeResidualCleaner {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(dir, "state.json"))
	diagPath := filepath.Join(dir, "diagnostics.log")
	t.Setenv("GOVPN_DIAGNOSTICS_PATH", diagPath)
	if err := state.Save(&state.ConnState{PID: pid, Server: "vpn.example.com:443"}); err != nil {
		t.Fatalf("保存测试状态失败: %v", err)
	}
	if snap != nil {
		rec := diagnostics.NewRecord(diagnostics.PhaseAfter, snap.Mode, "ok")
		rec.Snapshot = snap
		if err := diagnostics.NewRecorder().Append(rec); err != nil {
			t.Fatalf("写诊断快照失败: %v", err)
		}
	}
	fake := &fakeResidualCleaner{report: diagnostics.CleanReport{
		Removed:  []string{"已删除 ip rule: from 192.168.146.30/32 lookup 100 priority 100"},
		Warnings: []string{"主表残留路由 10.0.0.0/8 未找到或已清理（无需处理）"},
	}}
	origCleaner, origCheck, origForce := rescueCleaner, rescueCheckProcess, rescueForce
	rescueForce = false // 防止其它用例的 --force 状态泄漏
	rescueCleaner = func() (platform.ResidualCleaner, bool) { return fake, true }
	rescueCheckProcess = func(int) (processalive.State, error) {
		if dead {
			return processalive.Gone, nil
		}
		return processalive.Alive, nil
	}
	t.Cleanup(func() {
		rescueCleaner = origCleaner
		rescueCheckProcess = origCheck
		rescueForce = origForce
	})
	return fake
}

// TestRescueDeadProcessExactCleanup 验证：读快照 → 精确清理 → 清 state → 中文输出。
func TestRescueDeadProcessExactCleanup(t *testing.T) {
	snap := &diagnostics.PlanSnapshot{
		Mode:  "global_exclude_lan",
		Rules: []diagnostics.RuleSpec{{SrcCIDR: "192.168.146.30/32", Table: 100, Priority: 100}},
		MainRoutes: []diagnostics.MainRouteSpec{
			{DestCIDR: "10.0.0.0/8", Via: "192.168.146.2", Origin: "lan-exclude"},
		},
	}
	fake := setupRescueEnv(t, 71926, true, snap)

	var runErr error
	out := captureCommandStdout(t, func() { runErr = runRescue(&cobra.Command{}, nil) })
	if runErr != nil {
		t.Fatalf("rescue 失败: %v", runErr)
	}
	if fake.calls != 1 || fake.snap == nil || len(fake.snap.Rules) != 1 {
		t.Fatalf("未按快照精确清理: calls=%d snap=%+v", fake.calls, fake.snap)
	}
	if state.Exists() {
		t.Fatal("rescue 后状态文件应被清除")
	}
	for _, token := range []string{"诊断快照", "已清理: 已删除 ip rule", "告警: 主表残留路由", "已清除状态文件"} {
		if !strings.Contains(out, token) {
			t.Errorf("输出缺少 %q: %s", token, out)
		}
	}
}

// TestRescuePrintsEvidenceOnWarning 验证存在未清理项时把崩溃前落盘的现场打印出来，
// 断网用户可据此在本地控制台手工复核（只读展示，不额外删任何东西）。
func TestRescuePrintsEvidenceOnWarning(t *testing.T) {
	setupRescueEnv(t, 71926, true, &diagnostics.PlanSnapshot{Mode: "global"})
	orig := rescueReadSnapshot
	rescueReadSnapshot = func(string) (*diagnostics.Record, error) {
		return &diagnostics.Record{
			Time: "2026-11-19T10:00:00Z", Phase: diagnostics.PhaseAfter, Mode: "global",
			Snapshot: &diagnostics.PlanSnapshot{Mode: "global"},
			System: map[string]string{
				"ip_route_table_main": "10.0.0.0/8 0.0.0.0 255.0.0.0 U 0 0 0 ens33\n",
			},
		}, nil
	}
	t.Cleanup(func() { rescueReadSnapshot = orig })

	out := captureCommandStdout(t, func() {
		if err := runRescue(&cobra.Command{}, nil); err != nil {
			t.Fatalf("rescue 失败: %v", err)
		}
	})
	if !strings.Contains(out, "上次诊断现场") || !strings.Contains(out, "ip_route_table_main") ||
		!strings.Contains(out, "10.0.0.0/8") {
		t.Fatalf("未打印诊断现场供人工复核: %q", out)
	}
}

// TestRescueAliveProcessRefuses 验证连接进程仍存活时拒绝执行（不破坏活跃连接）。
func TestRescueAliveProcessRefuses(t *testing.T) {
	fake := setupRescueEnv(t, 4242, false, &diagnostics.PlanSnapshot{Mode: "global"})
	err := runRescue(&cobra.Command{}, nil)
	if err == nil || !strings.Contains(err.Error(), "仍在运行") {
		t.Fatalf("进程存活时应拒绝执行, 实际 %v", err)
	}
	if fake.calls != 0 {
		t.Fatal("进程存活时不得触发清理")
	}
	if !state.Exists() {
		t.Fatal("拒绝执行时不得清除状态文件")
	}
}

// TestRescueForceAllowsLiveProcessCleanup 验证 --force 的“进程活着但断网”场景：
// 显式强制时按快照清理、清 state，并打印断连风险告警；默认行为仍由上一个测试覆盖。
func TestRescueForceAllowsLiveProcessCleanup(t *testing.T) {
	snap := &diagnostics.PlanSnapshot{
		Mode:  "global_exclude_lan",
		Rules: []diagnostics.RuleSpec{{SrcCIDR: "192.168.146.129/32", Table: 100, Priority: 100}},
	}
	fake := setupRescueEnv(t, 3526, false, snap)
	rescueForce = true

	out := captureCommandStdout(t, func() {
		if err := runRescue(&cobra.Command{}, nil); err != nil {
			t.Fatalf("--force rescue 失败: %v", err)
		}
	})
	if fake.calls != 1 || fake.snap == nil || len(fake.snap.Rules) != 1 {
		t.Fatalf("--force 未按快照清理: calls=%d snap=%+v", fake.calls, fake.snap)
	}
	if state.Exists() {
		t.Error("--force 清理后状态文件应被清除")
	}
	for _, token := range []string{"--force 已指定", "会断开当前连接", "已清理: 已删除 ip rule"} {
		if !strings.Contains(out, token) {
			t.Errorf("--force 输出缺少 %q: %s", token, out)
		}
	}
}

// TestRescueForceFlagRegistered 验证 cobra flag 已注册且帮助文本含使用指引。
func TestRescueForceFlagRegistered(t *testing.T) {
	flag := rescueCmd.Flags().Lookup("force")
	if flag == nil {
		t.Fatal("rescue 必须注册 --force 开关")
	}
	if !strings.Contains(rescueCmd.Long, "--force") || !strings.Contains(flag.Usage, "强制") {
		t.Errorf("帮助文本需说明进程存活但断网时用 --force: long=%q usage=%q", rescueCmd.Long, flag.Usage)
	}
}

// TestRescueIdempotentWithoutSnapshot 验证重复执行幂等：无快照时只告警不猜测，
// 连续执行两次均成功返回。
func TestRescueIdempotentWithoutSnapshot(t *testing.T) {
	fake := setupRescueEnv(t, 71926, true, nil)
	fake.report = diagnostics.CleanReport{} // 模拟已清理干净
	for i := 0; i < 2; i++ {
		out := captureCommandStdout(t, func() {
			if err := runRescue(&cobra.Command{}, nil); err != nil {
				t.Fatalf("第 %d 次 rescue 失败: %v", i+1, err)
			}
		})
		if !strings.Contains(out, "未找到有效诊断快照") || !strings.Contains(out, "无需清理") {
			t.Fatalf("无快照输出不正确: %q", out)
		}
	}
	if fake.calls != 2 {
		t.Fatalf("rescue 调用次数 = %d, want 2", fake.calls)
	}
}

// TestRescuePlatformFallback 验证未实现 ResidualCleaner 的平台安全降级：
// 打印手工处理提示、仍清 state、不返回错误（Windows 行为零回退）。
func TestRescuePlatformFallback(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(dir, "state.json"))
	origCleaner, origCheck := rescueCleaner, rescueCheckProcess
	rescueCleaner = func() (platform.ResidualCleaner, bool) { return nil, false }
	rescueCheckProcess = func(int) (processalive.State, error) { return processalive.Gone, nil }
	t.Cleanup(func() { rescueCleaner, rescueCheckProcess = origCleaner, origCheck })
	if err := state.Save(&state.ConnState{PID: 71926}); err != nil {
		t.Fatal(err)
	}
	// 不写诊断快照：ReadLastRecord 返回错误，rescue 按无快照处理。
	t.Setenv("GOVPN_DIAGNOSTICS_PATH", filepath.Join(dir, "none.log"))
	out := captureCommandStdout(t, func() {
		if err := runRescue(&cobra.Command{}, nil); err != nil {
			t.Fatalf("降级平台不应报错: %v", err)
		}
	})
	if !strings.Contains(out, "当前平台不支持自动残留清理") {
		t.Fatalf("缺少降级提示: %q", out)
	}
	if state.Exists() {
		t.Fatal("降级平台仍应清除 state")
	}
}
