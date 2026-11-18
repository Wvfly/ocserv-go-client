//go:build windows
// +build windows

// Package platform —— Windows 只读路由反查实现：netsh show route。
// 复用 windows_netsh.go 已有的 netshRunner / commandRunner 注入点，离线可测。
package platform

// ActiveRouteCIDRs 运行 `netsh interface ipv4 show route` 并提取系统 IPv4 路由表 CIDR 集合。
//
// 只读红线：只执行 show 查询，绝不 add/delete/set，不触碰 SSH 红线与路由增删逻辑。
// 命令经 netshRunnerOrDefault() 执行（可注入），输出先经 decodeConsoleOutput 解码
// 中文系统的 GBK(CP936) 文本，再交给纯解析函数 parseNetshRouteCIDRs。
//
// 返回 nil 表示查询失败（netsh 执行出错），调用方据此降级为乐观展示；
// 返回非 nil 空 map 表示系统确实没有 IPv4 路由。
func (p *windowsPlatform) ActiveRouteCIDRs() map[string]bool {
	out, err := p.netshRunnerOrDefault()("interface", "ipv4", "show", "route")
	if err != nil {
		return nil
	}
	return parseNetshRouteCIDRs(decodeConsoleOutput(out))
}

// 编译期断言：Windows 平台实现只读反查可选接口。
var _ RouteInspector = (*windowsPlatform)(nil)
