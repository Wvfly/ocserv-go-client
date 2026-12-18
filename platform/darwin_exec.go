//go:build darwin
// +build darwin

// Package platform —— macOS(darwin) 命令执行器。
//
// diagnostics.DefaultRunner 契约限定只读，不能用于 route/networksetup 写操作；
// 因此 darwin 自带可注入写执行器，默认走 os/exec，测试注入 fake 即可零副作用验证。
package platform

import "os/exec"

// darwinCmdRunner 是 macOS 写命令的统一执行入口。
// 返回值语义与 exec.Cmd.CombinedOutput 一致：out 为 stdout+stderr，err 为命令错误。
type darwinCmdRunner func(name string, args ...string) ([]byte, error)

// defaultDarwinCmdRunner 是生产环境默认执行器：执行命名命令并合并捕获输出。
func defaultDarwinCmdRunner(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// runnerOrDefault 返回可用执行器：注入优先，未注入时回退到 os/exec。
// 允许 p 为 nil，便于纯函数/单测场景安全调用。
func (p *darwinPlatform) runnerOrDefault() darwinCmdRunner {
	if p != nil && p.runner != nil {
		return p.runner
	}
	return defaultDarwinCmdRunner
}
