// Package platform —— rp_filter 决策核心（无 build tag，任意 GOOS 可编译、可单测）。
//
// 内核依据（Documentation/networking/ip-sysctl.rst 原文）：
//
//	"The max value from conf/{all,interface}/rp_filter is used when doing
//	 source validation on the {interface}."
//
// 因此 all 与相关接口只要有一个为 strict(1)，非对称流就可能被丢弃；把所有
// 相关项中值为 1 的改为 loose(2)，即可保证生效值为 loose，同时不碰 0/2。
//
// 本文件只做纯决策 + 落盘记账，sysctl IO 全部经 rpFilterReadFunc/rpFilterWriteFunc
// 注入，便于无 root 环境下用 fake 驱动真实逻辑（非恒真）。
package platform

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/govpn/ocserv-go-client/diagnostics"
)

// rpFilterReadFunc 只读读取一个 sysctl 项的整数值，参数为完整 sysctl 名。
type rpFilterReadFunc func(key string) (int, error)

// rpFilterWriteFunc 写入一个 sysctl 项的整数值，参数为完整 sysctl 名。
type rpFilterWriteFunc func(key string, value int) error

// sysctlRpFilterManager 是 rp_filter 决策管理器，同时承担原值记账与幂等控制。
type sysctlRpFilterManager struct {
	mu     sync.Mutex
	reader rpFilterReadFunc
	writer rpFilterWriteFunc

	// originals 只记录"本进程真正写过"的项；0/2 从不入账，恢复时绝不覆盖用户配置。
	originals map[string]int
	// snapshot 是最近一次调整的前后值，供诊断快照落盘。
	snapshot *diagnostics.RpFilterSnapshot
}

// newSysctlRpFilterManager 构造可注入的 rp_filter 管理器（reader/writer 为空时写操作安全告警失败）。
func newSysctlRpFilterManager(reader rpFilterReadFunc, writer rpFilterWriteFunc) *sysctlRpFilterManager {
	if reader == nil {
		reader = func(key string) (int, error) { return 0, fmt.Errorf("rp_filter: 未注入 sysctl reader: %s", key) }
	}
	if writer == nil {
		writer = func(key string, _ int) error { return fmt.Errorf("rp_filter: 未注入 sysctl writer: %s", key) }
	}
	return &sysctlRpFilterManager{reader: reader, writer: writer}
}

// rpFilterKey 把接口名（如 "all"/"ens33"）转成完整 sysctl 名。
func rpFilterKey(iface string) string {
	return "net.ipv4.conf." + iface + ".rp_filter"
}

// EnsureLoose 实现 RpFilterManager：只把 strict(1) 改为 loose(2)，记账并落盘。
// 决策全程 best-effort：读失败跳过该项、写失败只告警，绝不返回阻断性错误。
func (m *sysctlRpFilterManager) EnsureLoose(ifaces []string, mode string) *diagnostics.RpFilterSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()

	// 幂等：本进程已调整过就不重复记账，避免把 loose(2) 误当"原值"覆盖。
	if len(m.originals) > 0 {
		return cloneRpFilterSnapshot(m.snapshot)
	}

	names := dedupRpFilterNames(append([]string{"all"}, ifaces...))
	before := make(map[string]int, len(names))
	after := make(map[string]int, len(names))
	var warnings []string
	for _, name := range names {
		if name == "" {
			continue
		}
		key := rpFilterKey(name)
		value, err := m.reader(key)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("读取 %s 失败，跳过该项: %v", key, err))
			continue
		}
		if value < 0 || value > 2 {
			warnings = append(warnings, fmt.Sprintf("%s 值 %d 超出 0/1/2，跳过不改", key, value))
			continue
		}
		before[key] = value
		after[key] = value
	}

	var toChange []string
	for key, value := range before {
		if value == 1 { // 仅 strict 需要调整；0/2 一律不动
			toChange = append(toChange, key)
		}
	}
	sort.Strings(toChange)

	if len(toChange) > 0 {
		// 先落盘原值再写 sysctl：进程在两步之间崩溃也不会留下"改了却无原值"的状态。
		ledger := &diagnostics.RpFilterLedger{
			Original: make(map[string]int, len(toChange)),
			Mode:     mode,
			Reason:   "按源选路(PBR)非对称流需 rp_filter=loose(2)",
		}
		for _, key := range toChange {
			ledger.Original[key] = before[key]
		}
		if err := diagnostics.SaveRpFilterLedger(ledger); err != nil {
			warnings = append(warnings, fmt.Sprintf("rp_filter 原值记账失败（崩溃后可能无法自动恢复）: %v", err))
		}

		for _, key := range toChange {
			if err := m.writer(key, 2); err != nil {
				warnings = append(warnings, fmt.Sprintf("将 %s 由 strict(1) 调为 loose(2) 失败: %v", key, err))
				continue // 保持 after[key]=1，如实反映现场
			}
			if m.originals == nil {
				m.originals = make(map[string]int)
			}
			m.originals[key] = before[key]
			after[key] = 2
		}
		if len(m.originals) == 0 {
			// 一次都没写成功：清掉刚落盘的记账，避免残留误导后续自愈。
			if err := diagnostics.ClearRpFilterLedger(); err != nil {
				warnings = append(warnings, fmt.Sprintf("清理空的 rp_filter 记账失败: %v", err))
			}
		}
	}

	m.snapshot = &diagnostics.RpFilterSnapshot{
		Before:  before,
		After:   after,
		Changed: changedKeys(m.originals),
		Warning: strings.Join(warnings, "；"),
	}
	return cloneRpFilterSnapshot(m.snapshot)
}

// RestoreOriginals 实现 RpFilterManager：恢复本进程改动过的值；内存丢失时从磁盘记账恢复。
// 没有记账时不猜：只在当前值为 loose(2) 时给出告警，绝不把用户配置改回 strict。
func (m *sysctlRpFilterManager) RestoreOriginals() *diagnostics.RpFilterSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()

	originals := cloneRpFilterIntMap(m.originals)
	if len(originals) == 0 {
		ledger, err := diagnostics.LoadRpFilterLedger()
		if errors.Is(err, diagnostics.ErrRpFilterLedgerNotFound) {
			// 无记账：只告警不猜。读取是只读的，失败时保持沉默。
			if value, readErr := m.reader(rpFilterKey("all")); readErr == nil && value == 2 {
				return &diagnostics.RpFilterSnapshot{
					Warning: "检测到 net.ipv4.conf.all.rp_filter=2 但无本项目原值记账，" +
						"未自动恢复（避免覆盖用户配置）；如需 strict 请手动 sysctl 设置",
				}
			}
			return nil
		}
		if err != nil {
			return &diagnostics.RpFilterSnapshot{Warning: fmt.Sprintf("读取 rp_filter 记账失败，未自动恢复: %v", err)}
		}
		originals = cloneRpFilterIntMap(ledger.Original)
	}

	before := make(map[string]int, len(originals))
	after := make(map[string]int, len(originals))
	var changed []string
	var warnings []string
	for key, want := range originals {
		current, err := m.reader(key)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("恢复前读取 %s 失败: %v", key, err))
			continue
		}
		before[key] = current
		if current == want {
			after[key] = current // 已被他人/自检恢复，幂等跳过
			continue
		}
		if err := m.writer(key, want); err != nil {
			warnings = append(warnings, fmt.Sprintf("恢复 %s=%d 失败: %v", key, want, err))
			after[key] = current
			continue
		}
		after[key] = want
		changed = append(changed, key)
	}
	sort.Strings(changed)

	if len(warnings) == 0 {
		m.originals = nil
		m.snapshot = nil
		if err := diagnostics.ClearRpFilterLedger(); err != nil {
			warnings = append(warnings, fmt.Sprintf("清除 rp_filter 记账失败（下次会幂等重试）: %v", err))
		}
	} else {
		// 部分失败：只保留未恢复项，下次 Close/rescue 继续尝试。
		remaining := make(map[string]int)
		for key, want := range originals {
			if got, ok := after[key]; !ok || got != want {
				remaining[key] = want
			}
		}
		m.originals = remaining
		m.snapshot = &diagnostics.RpFilterSnapshot{Before: before, After: after, Changed: changed}
	}
	return &diagnostics.RpFilterSnapshot{
		Before:  before,
		After:   after,
		Changed: changed,
		Warning: strings.Join(warnings, "；"),
	}
}

// Adjustment 返回最近一次调整快照的深拷贝。
func (m *sysctlRpFilterManager) Adjustment() *diagnostics.RpFilterSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloneRpFilterSnapshot(m.snapshot)
}

// ---- 小工具 ----

func dedupRpFilterNames(names []string) []string {
	seen := make(map[string]bool, len(names))
	out := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

func changedKeys(originals map[string]int) []string {
	out := make([]string, 0, len(originals))
	for key := range originals {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func cloneRpFilterIntMap(src map[string]int) map[string]int {
	out := make(map[string]int, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func cloneRpFilterSnapshot(s *diagnostics.RpFilterSnapshot) *diagnostics.RpFilterSnapshot {
	if s == nil {
		return nil
	}
	out := *s
	out.Before = cloneRpFilterIntMap(s.Before)
	out.After = cloneRpFilterIntMap(s.After)
	out.Changed = append([]string(nil), s.Changed...)
	return &out
}

// 编译期断言：核心实现满足可选 rp_filter 管理接口。
var _ RpFilterManager = (*sysctlRpFilterManager)(nil)
