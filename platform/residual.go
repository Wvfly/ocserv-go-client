// Package platform —— 残留清理可选能力的公共定义（无 build tag）。
//
// 背景：崩溃时 defer 链不执行，内核态 ip rule / table 100/101 / 主表例外路由残留，
// 需要"不依赖连接进程"的本地清理入口（rescue 命令、启动自愈、disconnect 死进程兜底）。
// Linux 提供真实实现（residual_linux.go）；其它平台通过 AsResidualCleaner 返回 false
// 安全降级为"打印手工处理建议"，不改动 Windows 既有行为。
package platform

import "github.com/govpn/ocserv-go-client/diagnostics"

// ResidualCleaner 精确清理本项目残留网络资源的能力。
// 实现必须保证：只删快照中记录且精确匹配的资源；主表默认路由永不删除；
// 重复调用幂等（不存在时视为成功）。
type ResidualCleaner interface {
	CleanResidual(snap *diagnostics.PlanSnapshot) diagnostics.CleanReport
}

// AsResidualCleaner 从主 Platform 值上安全获取残留清理能力。
// 旧 mock / 未实现平台返回 (nil, false)，调用方应降级为告警，不得因此报错。
func AsResidualCleaner(pf any) (ResidualCleaner, bool) {
	if pf == nil {
		return nil, false
	}
	c, ok := pf.(ResidualCleaner)
	return c, ok
}
