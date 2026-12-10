//go:build windows
// +build windows

package diagnostics

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// DefaultRunner 是生产实现：在 Windows 上显式设置 CREATE_NO_WINDOW，
// 避免无控制台的后台进程（-D）执行只读命令（route print / netsh show 等）
// 时系统临时分配控制台窗口、命令结束即销毁导致的桌面终端快速闪动。
// CombinedOutput() 语义保持不变；参数以切片传递，绝不使用 sh -c 式拼接。
// 传入的命令必须严格是 show/print 类只读命令，禁止用于修改系统状态。
func DefaultRunner(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd.CombinedOutput()
}
