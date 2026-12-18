//go:build windows

package cmd

import (
	"os"
	"path/filepath"
	"syscall"

	"github.com/govpn/ocserv-go-client/daemon"
	"github.com/govpn/ocserv-go-client/logger"
)

// kernel32 的 FreeConsole 未由 golang.org/x/sys/windows 导出，直接用 LazyDLL 绑定。
var (
	kernel32DLL     = syscall.NewLazyDLL("kernel32.dll")
	freeConsoleProc = kernel32DLL.NewProc("FreeConsole")
)

// detachUIDaemonConsole 在 Windows 上把 ui-daemon 从提权拉起时新建的控制台窗口剥离。
//
// 默认路径已不再依赖本兜底：桌面壳现在优先提权拉起 GUI 子系统的 govpn-ui.exe，
// Windows 不会为它分配控制台，从进程创建起就没有“UAC 后终端一闪而过”的问题。
// 本函数保留给显式用 CUI 的 govpn.exe（例如 GOVPN_DAEMON_EXE 指向它，或命令行
// 直接运行 `govpn.exe ui-daemon`）做 CLI 调试的场景：FreeConsole 要等 Go runtime
// 初始化、main 执行到这里才调用，只能抑窗、不能免窗，不要当作零闪烁方案。
//
// 背景：桌面壳通过 ShellExecuteW("runas", ..., SW_SHOWNORMAL) 拉起 govpn.exe ui-daemon，
// 而 govpn.exe 是控制台子系统程序，Windows 会为它新建一个可见控制台窗口，
// logger 默认写 os.Stderr，日志直接显示在该窗口——这就是用户看到的“cmd 黑窗口”。
//
// 处理顺序（顺序敏感）：
//  1. 先把 logger 输出重定向到 state 目录下的 govpn.log（追加模式），日志不再依赖控制台；
//  2. 再调用 FreeConsole 关闭附加的控制台窗口。
//
// 所有异常都以 logger 记录，不阻断后端启动；FreeConsole 在本进程本就没有控制台时
// 返回错误，可安全忽略。本函数必须在 ui.NewManager 等任何业务初始化之前调用。
func detachUIDaemonConsole() {
	logPath := daemon.LogPath("")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		logger.WithStage(logger.StageCmd).Warnf("ui-daemon: 创建日志目录失败: %v", err)
	} else if logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err != nil {
		logger.WithStage(logger.StageCmd).Warnf("ui-daemon: 打开日志文件 %s 失败: %v", logPath, err)
	} else {
		// 关键：先切到文件，之后（含 FreeConsole 失败）的日志都落盘，不依赖控制台。
		logger.SetOutput(logFile)
	}

	// 关键：关闭 ShellExecuteW(runas) 为控制台程序新建的可见控制台窗口。
	if ret, _, callErr := freeConsoleProc.Call(); ret == 0 {
		logger.WithStage(logger.StageCmd).Warnf("ui-daemon: FreeConsole 失败: %v", callErr)
	}
}
