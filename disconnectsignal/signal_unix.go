//go:build !windows

package disconnectsignal

import (
	"fmt"
	"os"
	"syscall"
)

// Send 向 PID 对应的连接进程发送优雅断开请求。
// Unix 上保持现状：直接向进程发 SIGTERM，由连接进程既有的 watchSignals() 接收，
// 再走原有 Session.Close() → platform.Restore() 清理链路。文案与历史版本一致，
// 确保 Linux 行为零回退。
func Send(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return fmt.Errorf("向进程 %d 查找失败: %w", pid, err)
	}
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		return fmt.Errorf("向进程 %d 发送 SIGTERM 失败（进程可能已退出）: %w", pid, err)
	}
	return nil
}

// Serve 在 Unix 上是空操作：SIGTERM 由连接进程既有的 watchSignals() 负责，
// 无需额外 IPC 监听。返回的 stop 永远安全可重复调用。
func Serve(pid int, onShutdown func(reason string)) (stop func(), err error) {
	return func() {}, nil
}

// TerminationSignals 返回本平台用于优雅退出的信号集合。
// cmd 层通过它注册 signal.NotifyContext，无需出现任何 GOOS 分支。
func TerminationSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}

// Advice 返回 Unix 平台排障建议，供 cmd/disconnect.go 拼接错误文案，
// 使 cmd 层无需任何 GOOS 分支。
func Advice() string {
	return "请确认连接进程是否仍在运行，或在连接窗口按 Ctrl+C"
}
