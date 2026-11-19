package session

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/processalive"
	"github.com/govpn/ocserv-go-client/state"
)

// startupCountingCleaner 记录被调用次数与传入的快照，验证"不误触发"。
type startupCountingCleaner struct {
	calls int
	snap  *diagnostics.PlanSnapshot
}

func (c *startupCountingCleaner) CleanResidual(snap *diagnostics.PlanSnapshot) diagnostics.CleanReport {
	c.calls++
	c.snap = snap
	return diagnostics.CleanReport{Removed: []string{"已删除测试残留"}}
}

// setupStartupResidual 写入残留 state 并注入平台清理能力 + PID 判定。
func setupStartupResidual(t *testing.T, pid int, aliveState processalive.State) *startupCountingCleaner {
	t.Helper()
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(t.TempDir(), "state.json"))
	t.Setenv("GOVPN_DIAGNOSTICS_PATH", filepath.Join(t.TempDir(), "none.log"))
	if err := state.Save(&state.ConnState{PID: pid, Server: "vpn.example.com:443"}); err != nil {
		t.Fatalf("保存状态失败: %v", err)
	}
	counter := &startupCountingCleaner{}
	origCleaner, origCheck := startupCleaner, startupProcessCheck
	startupCleaner = func(platform.Platform) (platform.ResidualCleaner, bool) { return counter, true }
	startupProcessCheck = func(int) (processalive.State, error) { return aliveState, nil }
	t.Cleanup(func() {
		startupCleaner, startupProcessCheck = origCleaner, origCheck
	})
	return counter
}

// TestStartupResidualCleanupOnlyWhenDead 验证仅 PID 判定为 Gone 时触发清理；
// 存活与 EPERM（NoAccess）一律跳过，绝不误删活跃连接资源。
func TestStartupResidualCleanupOnlyWhenDead(t *testing.T) {
	cases := []struct {
		name      string
		alive     processalive.State
		wantCalls int
		wantState bool
	}{
		{"进程存活", processalive.Alive, 0, true},
		{"存在但无权限", processalive.NoAccess, 0, true},
		{"进程已退出", processalive.Gone, 1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			counter := setupStartupResidual(t, 71926, tc.alive)
			s := New(&config.Config{})
			s.pf = &restoreErrPlatform{}
			s.cleanResidualOnStartup()
			if counter.calls != tc.wantCalls {
				t.Fatalf("清理调用次数 = %d, want %d", counter.calls, tc.wantCalls)
			}
			if state.Exists() != tc.wantState {
				t.Fatalf("state 存在 = %t, want %t", state.Exists(), tc.wantState)
			}
		})
	}
}

// TestStartupResidualSkipsWhenCheckFails 验证 PID 判定失败时保守跳过（不阻断新连接）。
func TestStartupResidualSkipsWhenCheckFails(t *testing.T) {
	counter := setupStartupResidual(t, 71926, processalive.Gone)
	orig := startupProcessCheck
	startupProcessCheck = func(int) (processalive.State, error) {
		return processalive.Unknown, errors.New("内核查询失败")
	}
	t.Cleanup(func() { startupProcessCheck = orig })
	s := New(&config.Config{})
	s.pf = &restoreErrPlatform{}
	s.cleanResidualOnStartup()
	if counter.calls != 0 {
		t.Fatal("判定失败时不得触发清理")
	}
}

// TestStartupResidualSkipsWithoutCleaner 验证平台未实现 ResidualCleaner（Windows/旧 mock）
// 时静默跳过，保持既有行为零回退。
func TestStartupResidualSkipsWithoutCleaner(t *testing.T) {
	setupStartupResidual(t, 71926, processalive.Gone)
	orig := startupCleaner
	startupCleaner = func(platform.Platform) (platform.ResidualCleaner, bool) { return nil, false }
	t.Cleanup(func() { startupCleaner = orig })
	s := New(&config.Config{})
	s.pf = &restoreErrPlatform{}
	s.cleanResidualOnStartup() // 不 panic 即可
}
