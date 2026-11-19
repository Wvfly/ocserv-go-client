// Package diagnostics —— 只读系统命令执行器抽象，便于无 root 单测注入 fake。
package diagnostics

import "os/exec"

// Runner 执行一次外部只读命令并返回合并输出。
// 平台层用不同的命令名/参数，命令执行本身与平台无关，故放在公共包。
type Runner func(name string, args ...string) ([]byte, error)

// DefaultRunner 是生产实现：exec.Command(...).CombinedOutput()。
// 传入的命令必须严格是 show/print 类只读命令，禁止用于修改系统状态。
func DefaultRunner(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}
