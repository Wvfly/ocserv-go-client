// Package diagnostics —— 只读系统命令执行器抽象，便于无 root 单测注入 fake。
package diagnostics

// Runner 执行一次外部只读命令并返回合并输出。
// 平台层用不同的命令名/参数，命令执行本身与平台无关，故放在公共包。
//
// DefaultRunner 的生产实现按平台拆分：
//   - Windows（runner_windows.go）：显式 CREATE_NO_WINDOW，避免后台进程
//     （-D）调用只读命令时弹出控制台窗口并快速闪动；
//   - 其它平台（runner_other.go）：保持裸 exec.Command(...).CombinedOutput()。
//
// 无论哪个平台，传入的命令都必须严格是 show/print 类只读命令，
// 禁止用于修改系统状态。
type Runner func(name string, args ...string) ([]byte, error)
