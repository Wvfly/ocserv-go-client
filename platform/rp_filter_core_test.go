package platform

// rp_filter 核心决策的"真实驱动"单测：无 build tag，可在任意 GOOS 运行。
// 全部通过 fake reader/writer 走真实决策逻辑（读值 → 只把 1 改成 2 → 记账 → 恢复），
// 不恒真、不触碰测试机 sysctl。

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/diagnostics"
)

// fakeRpSysctl 内存模拟 /proc/sys 的可注入读写，记录每次写入以断言真实调用。
type fakeRpSysctl struct {
	values   map[string]int
	writes   []string
	readErr  map[string]error
	writeErr map[string]error
}

func newFakeRpSysctl(values map[string]int) *fakeRpSysctl {
	copied := make(map[string]int, len(values))
	for k, v := range values {
		copied[k] = v
	}
	return &fakeRpSysctl{values: copied}
}

func (f *fakeRpSysctl) read(key string) (int, error) {
	if err, ok := f.readErr[key]; ok {
		return 0, err
	}
	value, ok := f.values[key]
	if !ok {
		return 0, fmt.Errorf("sysctl %s 不存在", key)
	}
	return value, nil
}

func (f *fakeRpSysctl) write(key string, value int) error {
	f.writes = append(f.writes, fmt.Sprintf("%s=%d", key, value))
	if err, ok := f.writeErr[key]; ok {
		return err
	}
	f.values[key] = value
	return nil
}

func useTempRpLedger(t *testing.T) {
	t.Helper()
	t.Setenv("GOVPN_RPFILTER_LEDGER_PATH", filepath.Join(t.TempDir(), "rp_filter_ledger.json"))
}

// TestRpFilterEnsureLooseStrictOnly 是核心决策测试：
// strict(1) 改 2 并记账、0/2 不动、作用域外接口不动、重复调用幂等、断开恢复原值。
func TestRpFilterEnsureLooseStrictOnly(t *testing.T) {
	useTempRpLedger(t)
	allKey := rpFilterKey("all")
	physKey := rpFilterKey("ens33")
	tunKey := rpFilterKey("govpn0")
	loKey := rpFilterKey("lo")
	sys := newFakeRpSysctl(map[string]int{allKey: 1, physKey: 1, tunKey: 0, loKey: 1})
	mgr := newSysctlRpFilterManager(sys.read, sys.write)

	adj := mgr.EnsureLoose([]string{"govpn0", "ens33"}, "global_exclude_lan")
	if adj == nil || len(adj.Changed) != 2 {
		t.Fatalf("只应改 all/ens33 两项 strict: %+v", adj)
	}
	if adj.Before[allKey] != 1 || adj.After[allKey] != 2 ||
		adj.Before[physKey] != 1 || adj.After[physKey] != 2 {
		t.Fatalf("前后值记录错误: %+v", adj)
	}
	if sys.values[allKey] != 2 || sys.values[physKey] != 2 {
		t.Fatalf("strict 未改 loose: %+v", sys.values)
	}
	if sys.values[tunKey] != 0 || sys.values[loKey] != 1 {
		t.Fatalf("0/2 与作用域外的值不得改动: %+v", sys.values)
	}
	ledger, err := diagnostics.LoadRpFilterLedger()
	if err != nil {
		t.Fatalf("原值未落盘: %v", err)
	}
	if ledger.Original[allKey] != 1 || ledger.Original[physKey] != 1 || len(ledger.Original) != 2 {
		t.Fatalf("记账原值错误: %+v", ledger)
	}

	writesBefore := len(sys.writes)
	again := mgr.EnsureLoose([]string{"ens33"}, "global")
	if again == nil || len(again.Changed) != 2 {
		t.Fatalf("重复调用应保持首次记账: %+v", again)
	}
	// 幂等必须连"前后值快照"也保持首次结果：若把 loose(2) 重新当 before 记账，
	// 崩溃自愈就会把 2 误当原值写回，永远丢失 strict(1) 原值。
	if again.Before[allKey] != 1 || again.After[allKey] != 2 ||
		again.Before[physKey] != 1 || again.After[physKey] != 2 {
		t.Fatalf("幂等调用不得覆盖首次前后值: %+v", again)
	}
	if len(sys.writes) != writesBefore {
		t.Fatalf("幂等调用不得重复写 sysctl: %v", sys.writes)
	}

	restored := mgr.RestoreOriginals()
	if restored == nil || len(restored.Changed) != 2 {
		t.Fatalf("恢复应写回两项原值: %+v", restored)
	}
	if sys.values[allKey] != 1 || sys.values[physKey] != 1 {
		t.Fatalf("原值未恢复: %+v", sys.values)
	}
	if _, err := diagnostics.LoadRpFilterLedger(); !errors.Is(err, diagnostics.ErrRpFilterLedgerNotFound) {
		t.Fatalf("恢复完成后记账应被清除: %v", err)
	}
	if again := mgr.RestoreOriginals(); again != nil {
		t.Fatalf("重复恢复应幂等无操作: %+v", again)
	}
}

// TestRpFilterLedgerWrittenBeforeSysctl 验证"先落盘原值、后写 sysctl"的时序：
// 进程若在两步之间崩溃，磁盘上必须有可恢复的原值。QA 变异测试证明：把
// SaveRpFilterLedger 移到写 sysctl 之后，其它测试仍全过，只有本测试能抓到。
func TestRpFilterLedgerWrittenBeforeSysctl(t *testing.T) {
	useTempRpLedger(t)
	allKey := rpFilterKey("all")
	sys := newFakeRpSysctl(map[string]int{allKey: 1})
	observed := false
	mgr := newSysctlRpFilterManager(sys.read, func(key string, value int) error {
		observed = true
		ledger, err := diagnostics.LoadRpFilterLedger()
		if err != nil {
			t.Errorf("写 %s=%d 之前原值必须已落盘: %v", key, value, err)
		} else if ledger.Original[key] != 1 {
			t.Errorf("写 %s 时记账原值应为 1, got %d", key, ledger.Original[key])
		}
		return sys.write(key, value)
	})

	adj := mgr.EnsureLoose(nil, "global")
	if !observed || adj == nil || len(adj.Changed) != 1 {
		t.Fatalf("应先记账再写 sysctl: observed=%t adj=%+v", observed, adj)
	}
}

// TestRpFilterNoStrictNoChange 验证本就 0/2 时一个 sysctl 都不写、也不记账。
func TestRpFilterNoStrictNoChange(t *testing.T) {
	useTempRpLedger(t)
	sys := newFakeRpSysctl(map[string]int{rpFilterKey("all"): 0, rpFilterKey("ens33"): 2})
	mgr := newSysctlRpFilterManager(sys.read, sys.write)
	adj := mgr.EnsureLoose([]string{"ens33"}, "global")
	if adj == nil || len(adj.Changed) != 0 {
		t.Fatalf("0/2 不应触发改动: %+v", adj)
	}
	if len(sys.writes) != 0 {
		t.Fatalf("不应写 sysctl: %v", sys.writes)
	}
	if _, err := diagnostics.LoadRpFilterLedger(); !errors.Is(err, diagnostics.ErrRpFilterLedgerNotFound) {
		t.Fatalf("不应留下记账: %v", err)
	}
}

// TestRpFilterWriteFailureWarnOnly 验证写失败只告警不阻断：成功的项照常生效，
// 失败的项不记账（恢复时不碰用户原配置）。
func TestRpFilterWriteFailureWarnOnly(t *testing.T) {
	useTempRpLedger(t)
	allKey, physKey := rpFilterKey("all"), rpFilterKey("ens33")
	sys := newFakeRpSysctl(map[string]int{allKey: 1, physKey: 1})
	sys.writeErr = map[string]error{physKey: errors.New("read-only filesystem")}
	mgr := newSysctlRpFilterManager(sys.read, sys.write)

	adj := mgr.EnsureLoose([]string{"ens33"}, "global")
	if adj == nil || !strings.Contains(adj.Warning, "read-only filesystem") {
		t.Fatalf("写失败必须体现在告警里: %+v", adj)
	}
	if len(adj.Changed) != 1 || adj.Changed[0] != allKey {
		t.Fatalf("只有写成功项应记为已改: %+v", adj)
	}
	if sys.values[allKey] != 2 || sys.values[physKey] != 1 {
		t.Fatalf("写失败项应保持 strict 不变: %+v", sys.values)
	}
	restored := mgr.RestoreOriginals()
	if restored == nil || restored.Changed[0] != allKey {
		t.Fatalf("恢复只应处理真正改过的项: %+v", restored)
	}
	if sys.values[allKey] != 1 || sys.values[physKey] != 1 {
		t.Fatalf("恢复后应全部为原值: %+v", sys.values)
	}
}

// TestRpFilterCrashRecovery 验证进程崩溃（内存状态丢失）后从磁盘记账恢复，
// 以及"无记账但当前 loose"时只告警不猜测。
func TestRpFilterCrashRecovery(t *testing.T) {
	useTempRpLedger(t)
	allKey := rpFilterKey("all")
	sys := newFakeRpSysctl(map[string]int{allKey: 1})
	first := newSysctlRpFilterManager(sys.read, sys.write)
	if adj := first.EnsureLoose(nil, "global"); adj == nil || sys.values[allKey] != 2 {
		t.Fatalf("首次调整失败: %+v %+v", adj, sys.values)
	}

	// 模拟崩溃：新进程、新内存状态，只有磁盘记账存在。
	second := newSysctlRpFilterManager(sys.read, sys.write)
	if adj := second.RestoreOriginals(); adj == nil || len(adj.Changed) != 1 || sys.values[allKey] != 1 {
		t.Fatalf("崩溃后应依据记账恢复 strict: %+v %+v", adj, sys.values)
	}

	// 无记账、当前为 loose：只告警，不改任何值。
	sys.values[allKey] = 2
	third := newSysctlRpFilterManager(sys.read, sys.write)
	adj := third.RestoreOriginals()
	if adj == nil || !strings.Contains(adj.Warning, "无本项目原值记账") {
		t.Fatalf("无记账时应告警: %+v", adj)
	}
	if sys.values[allKey] != 2 || len(sys.writes) != 2 {
		t.Fatalf("无记账时不得写 sysctl: %v", sys.writes)
	}
}
