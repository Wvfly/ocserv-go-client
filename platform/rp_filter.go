// Package platform —— rp_filter 调整的可选平台能力（无 build tag，任意 GOOS 可编译）。
//
// 为什么是可选接口：主 Platform 接口冻结（200+ 测试与 Windows 行为零回退），
// 只有 Linux 在"启用按源选路"时才实现本接口；其它平台通过 AsRpFilterManager
// 返回 false，由调用方安全降级（不做任何 sysctl 操作）。
//
// 内核权威语义（Documentation/networking/ip-sysctl.rst）：
//
//	rp_filter: 0=不校验；1=RFC3704 Strict Reverse Path（反路径不严匹配即丢包）；
//	2=RFC3704 Loose Reverse Path（只要源地址从任意接口可达即通过）。
//	生效值 = max(conf/all/rp_filter, conf/<iface>/rp_filter)。
//
// 按源选路（ip rule + table 100/101）的往返路径天然不对称，strict(1) 会丢弃
// 非对称流（现场：切 global_exclude_lan 立刻断网、SSH 也断）。策略生效期间
// 把 strict 调为 loose(2)，断开时恢复原值。
package platform

import "github.com/govpn/ocserv-go-client/diagnostics"

// RpFilterManager 是 rp_filter 的可选管理能力（仅 Linux 真实实现）。
// 所有方法都必须是 best-effort：只读/写入失败只返回告警文本，绝不阻断连接。
type RpFilterManager interface {
	// EnsureLoose 读取 all 与 ifaces 的 rp_filter；仅把 strict(1) 改为 loose(2)，
	// 记住原值并原子落盘；值为 0/2 时保持不动（不打扰用户既有配置）。
	// 重复调用幂等：已调整过时不重复记账、不覆盖原值。
	EnsureLoose(ifaces []string, mode string) *diagnostics.RpFilterSnapshot

	// RestoreOriginals 恢复此前由 EnsureLoose 改过的所有值并清除记账；内存状态
	// 丢失时从磁盘记账恢复（崩溃自愈）。无记账且当前为 loose 时只告警、不猜测。
	// 方法名刻意避开 Platform.Restore() error，便于 linuxPlatform 直接实现本接口。
	RestoreOriginals() *diagnostics.RpFilterSnapshot

	// Adjustment 返回当前内存中的调整快照（供诊断记录使用），未调整返回 nil。
	Adjustment() *diagnostics.RpFilterSnapshot
}

// AsRpFilterManager 从主 Platform 值上安全获取 rp_filter 能力。
// 未实现的平台（Windows/darwin/旧 mock）返回 (nil, false)，调用方必须安全降级。
func AsRpFilterManager(pf any) (RpFilterManager, bool) {
	if pf == nil {
		return nil, false
	}
	m, ok := pf.(RpFilterManager)
	return m, ok
}

// noopRpFilterManager 是"未注入真实实现"时的安全降级：什么都不读、什么都不写。
// 单元测试直接构造 &linuxPlatform{} 时命中它，绝不会误改测试机 sysctl。
type noopRpFilterManager struct{}

func (noopRpFilterManager) EnsureLoose([]string, string) *diagnostics.RpFilterSnapshot { return nil }
func (noopRpFilterManager) RestoreOriginals() *diagnostics.RpFilterSnapshot            { return nil }
func (noopRpFilterManager) Adjustment() *diagnostics.RpFilterSnapshot                  { return nil }
