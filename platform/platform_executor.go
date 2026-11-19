// Package platform —— 可选扩展能力接口（无 build tag）。
//
// 本文件只定义接口与能力描述，不含任何平台相关实现（平台代码只放 *_goos.go）。
// 主 Platform 接口保持不变；linux.go / windows.go 在 T02 额外实现 PlatformExecutor，
// policy.Manager 通过类型断言获取，未实现则安全降级——这是 209 测试零回退的根本保证。
package platform

import "net"

// PlatformCapability 描述当前平台对策略路由能力的上报。
// 由 PlatformExecutor.Capability() 返回，供 PolicyManager 决定热切换或降级重连，
// 并供 Web 页面标注能力差异（Windows 无源选路 → 提示 SSH 回包无法完全保护）。
type PlatformCapability struct {
	// SourceBasedRouting 表示支持按源选路（Linux ip rule + 独立 table = true）。
	// 注意：该位保留供历史判断/测试使用；Linux 新版 global 类已改走主表默认路由方案，
	// 真正决定是否走主表方案的是下面的 PreferMainTableDefault。
	SourceBasedRouting bool
	// CanHotSwitchGlobal 表示 global 类策略可运行时热切换而不重连 CSTP 会话。
	CanHotSwitchGlobal bool
	// PreferMainTableDefault 表示 global 类使用「主表 TUN 默认路由 + 服务端/LAN 钉物理网关」方案
	// （用户在 Linux 上手工验证的稳定方案）。Linux 上报 true；Windows 保持零值 false 走原降级路径。
	// 该位与 SourceBasedRouting 解耦：即使底层仍具备按源选路能力，也不再让 global 走 PBR。
	PreferMainTableDefault bool
	// Note 是面向日志/页面的补充说明（如降级原因），不得包含 token/密码。
	Note string
}

// PlatformExecutor 是主 Platform 接口之外的**可选**能力接口。
// 不修改主接口、不改变 session.Connect 调用顺序、不触碰现有 mock。
// 实现方需保证 ApplyPlan 采用“先加后删 + undo 栈”的原子语义；
// ClearPlan 幂等（可与 Restore 配合）；Capability 返回静态能力快照。
type PlatformExecutor interface {
	// ApplyPlan 原子应用路由计划：先加新 rule/table/routes，校验后再删旧项。
	ApplyPlan(plan *RoutePlan) error
	// ClearPlan 清理由 ApplyPlan 添加的 rule/table/routes；重复调用无副作用。
	ClearPlan() error
	// Capability 上报平台能力，供策略层决定 global 类是热切换还是降级重连。
	Capability() PlatformCapability
}

// AsExecutor 从主 Platform 值上安全获取可选能力接口。
// 未实现时返回 (nil, false)，调用方应降级到 v1.7 的逐条 AddRoutes 路径，
// 不得因缺少该接口而拒绝连接。
func AsExecutor(pf any) (PlatformExecutor, bool) {
	if pf == nil {
		return nil, false
	}
	exec, ok := pf.(PlatformExecutor)
	return exec, ok
}

// ApplyWarner 是 PlatformExecutor 的**可选**扩展接口。
//
// 背景：Windows 降级 global 计划里，物理网关 /32 例外路由属于“额外保护”，
// 加不上不应让整个策略回滚置 failed（否则默认路由也没落地，页面谎报失败）。
// 实现方在 ApplyPlan 部分成功时通过本接口上报降级原因，策略层据此把状态
// 标为 StatusPartial 并把原因展示到页面，如实表达“部分保护”而非谎报成功。
//
// 未实现该接口的执行器维持原有“全成功 / 全失败”语义，零回归。
type ApplyWarner interface {
	// ApplyWarnings 返回最近一次 ApplyPlan 产生的降级原因；空切片表示完全成功。
	// 实现方须在每次 ApplyPlan 开始时清空，避免上一轮警告残留到本轮。
	ApplyWarnings() []string
}

// PhysicalContext 是策略执行器在 ApplyPlan 中解析出的连接上下文（只读诊断信息）。
// 用途：诊断快照记录真实 physIP，修复"快照缺 rule 100 的源 IP"这类清理盲区。
type PhysicalContext struct {
	TunIP  net.IP
	PhysIP net.IP
	PhysGW net.IP
}

// PhysicalContextProvider 是 PlatformExecutor 的**可选**扩展接口。
// 未实现时诊断快照退回配置快照里的 IP（旧 mock / Windows 零回退），
// rescue 仍可通过主表默认路由重新发现物理 IP，不依赖本接口。
type PhysicalContextProvider interface {
	ResolvedContext() (PhysicalContext, bool)
}

// AsPhysicalContextProvider 安全获取已解析连接上下文能力。
func AsPhysicalContextProvider(pf any) (PhysicalContextProvider, bool) {
	if pf == nil {
		return nil, false
	}
	p, ok := pf.(PhysicalContextProvider)
	return p, ok
}
