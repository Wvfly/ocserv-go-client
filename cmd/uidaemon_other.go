//go:build !windows

package cmd

// detachUIDaemonConsole 是非 Windows 平台的空实现：Unix 上常驻后端由 systemd/shell
// 管理，本就没有提权拉起时新建的控制台窗口，日志保持默认输出（os.Stderr/journal）即可。
// 保留同名函数使 cmd/uidaemon.go 无需 build tag 即可编译。
func detachUIDaemonConsole() {
	// 刻意为空：保持与 Windows 版一致的调用点，避免平台分支污染 runUIDaemon。
}
