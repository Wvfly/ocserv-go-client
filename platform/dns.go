// Package platform —— DNS 管理能力的可选接口（无 build tag，任意平台可编译）。
//
// 为什么是可选接口：主 Platform 接口冻结（大量既有测试与多平台行为零回退），
// 只有 Linux / Windows 实现 DNS 记账、原子写与主动回退；darwin 桩保持零改动，
// 调用方经 AsDNSManager 安全降级（Web/CLI 显示“平台不支持”）。
//
// 铁律：记账（系统原始 DNS）与生效 DNS 是两个独立通道。任何时刻都不允许把
// “当前生效 DNS”误当作“原始 DNS”写回——这正是 Linux R2 污染的根因。
package platform

import "github.com/govpn/ocserv-go-client/model"

// DNSManager 是平台层 DNS 的可选管理能力。
// 三个方法都可重入：各平台内部用自己的 dnsMu 串行化，避免 Web 即时改与
// 重连/断开并发时互相破坏（R7）。
type DNSManager interface {
	// ApplyDNS 即时改生效 DNS。首次调用先持久化系统原始 DNS（先记账后改）；
	// 记账已存在时跳过备份（首写胜出），绝不把当前生效值当原值。
	ApplyDNS(cfg model.DNSConfig) error

	// RestoreDNS 从持久化记账恢复系统原始 DNS，连接保持不变（主动回退/断开共用）。
	// 无记账返回 diagnostics.ErrDNSNoBackup，且不写不删任何 DNS 配置；
	// 恢复动作全部成功才清记账，失败保留供下次或启动自愈。
	RestoreDNS() error

	// DNSState 只读返回当前系统 DNS 快照，不写配置、不触碰记账。
	DNSState() (model.DNSState, error)
}

// AsDNSManager 从主 Platform 值上安全获取 DNS 管理能力。
// 未实现的平台（darwin 桩、旧 mock）返回 (nil, false)，调用方必须安全降级。
func AsDNSManager(p Platform) (DNSManager, bool) {
	if p == nil {
		return nil, false
	}
	m, ok := p.(DNSManager)
	return m, ok
}
