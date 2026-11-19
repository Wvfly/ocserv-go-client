//go:build windows
// +build windows

// Package platform —— Windows 诊断采集实现：route print / netsh show route，均只读。
// 复用 windowsPlatform 已有的 cmdRunner 注入点，既有 Windows 行为零回退。
package platform

import "fmt"

// windowsDiagCommands 覆盖 Windows 路由表两种常用视图。
var windowsDiagCommands = []diagCommand{
	{key: "route_print", bin: "route", args: []string{"print"}},
	{key: "netsh_ipv4_show_route", bin: "netsh", args: []string{"interface", "ipv4", "show", "route"}},
}

// CollectNetworkState 只读采集 Windows 路由表快照；单条失败只记文本，不影响主流程。
func (p *windowsPlatform) CollectNetworkState() map[string]string {
	out := make(map[string]string, len(windowsDiagCommands))
	runner := p.commandRunnerOrDefault()
	for _, c := range windowsDiagCommands {
		data, err := runner(c.bin, c.args...)
		if err != nil {
			out[c.key] = fmt.Sprintf("(执行失败: %v)", err)
			continue
		}
		out[c.key] = string(data)
	}
	return out
}

// 编译期断言：Windows 实现诊断采集可选接口。
var _ NetworkDiagnostics = (*windowsPlatform)(nil)
