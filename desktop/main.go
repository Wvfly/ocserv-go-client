// Command desktop 是 govpn 的 Wails v3 桌面壳。
//
// 本程序只负责 GUI 装配：提权拉起 / 附着 ui-daemon、托盘、主窗口与凭据弹窗。
// 所有连接业务都通过 ui-daemon 的 REST API 完成，桌面壳内不存在第二套连接逻辑。
package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

const desktopLogFile = "desktop.log"

// initShellLog 把桌面壳的 slog 输出重定向到 <UserConfigDir>/govpn/desktop.log。
//
// 桌面壳是 Windows GUI 子系统程序（无控制台），Go 默认 slog 写 os.Stderr 会丢失，
// 导致切页等关键诊断（连接态轮询、切页动作）在真机上无处可查。落盘到文件后，
// 用户与排障都可读；写失败则退回 io.Discard，绝不影响 GUI 启动。
// 返回关闭函数供 main 退出时释放句柄。
func initShellLog() func() {
	path, err := shellLogPath()
	if err != nil || strings.TrimSpace(path) == "" {
		slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
		return func() {}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
		return func() {}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
		return func() {}
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(f, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return func() { _ = f.Close() }
}

// shellLogPath 返回桌面壳日志文件路径，可用 GOVPN_DESKTOP_LOG 覆盖（便于测试/自定义）。
func shellLogPath() (string, error) {
	if p := strings.TrimSpace(os.Getenv("GOVPN_DESKTOP_LOG")); p != "" {
		return p, nil
	}
	base, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(base) == "" {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil || strings.TrimSpace(home) == "" {
			home = "."
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "govpn", desktopLogFile), nil
}

func main() {
	closeLog := initShellLog()
	defer closeLog()

	slog.Info("govpn 桌面端启动", "log", "desktop.log")

	app, shell := newDesktopShell()

	// 后端启动（可能触发 UAC / SmartScreen）在后台进行，先让登录页窗口可见；
	// 只有连接成功检测到 connected=true 后，壳才会切换到状态页。
	shell.start()

	if err := app.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "govpn 桌面端启动失败:", err)
		slog.Error("govpn 桌面端运行失败", "err", err)
		os.Exit(1)
	}
}
