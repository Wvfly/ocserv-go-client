//go:build linux
// +build linux

// Package platform —— Linux 诊断采集实现：全部走只读命令，绝不修改路由/rule。
package platform

import (
	"fmt"

	"github.com/govpn/ocserv-go-client/diagnostics"
)

// diagCommands 覆盖 ip rule 与 main/100/101 三张表，崩溃后可从磁盘还原现场。
var diagCommands = []diagCommand{
	{key: "ip_rule_show", bin: "ip", args: []string{"rule", "show"}},
	{key: "ip_route_table_main", bin: "ip", args: []string{"route", "show", "table", "main"}},
	{key: "ip_route_table_100", bin: "ip", args: []string{"route", "show", "table", "100"}},
	{key: "ip_route_table_101", bin: "ip", args: []string{"route", "show", "table", "101"}},
}

// runner 返回注入的执行器，未注入时回退真实命令执行。
func (p *linuxPlatform) runner() diagnostics.Runner {
	if p.diagRunner != nil {
		return p.diagRunner
	}
	return diagnostics.DefaultRunner
}

// CollectNetworkState 只读采集 ip rule / 三张路由表的当前状态。
// 单条命令失败只记录错误文本，不影响其余采集，也绝不修改系统状态。
func (p *linuxPlatform) CollectNetworkState() map[string]string {
	out := make(map[string]string, len(diagCommands))
	runner := p.runner()
	for _, c := range diagCommands {
		data, err := runner(c.bin, c.args...)
		if err != nil {
			out[c.key] = fmt.Sprintf("(执行失败: %v)", err)
			continue
		}
		out[c.key] = string(data)
	}
	return out
}

// 编译期断言：Linux 实现诊断采集可选接口。
var _ NetworkDiagnostics = (*linuxPlatform)(nil)
