//go:build !windows
// +build !windows

package diagnostics

import "os/exec"

// DefaultRunner 是生产实现：exec.Command(...).CombinedOutput()。
// 非 Windows 平台无需抑制控制台窗口，保持裸 exec 语义不变。
// 传入的命令必须严格是 show/print 类只读命令，禁止用于修改系统状态。
func DefaultRunner(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}
