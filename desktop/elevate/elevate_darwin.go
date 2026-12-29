//go:build darwin
// +build darwin

package elevate

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/govpn/ocserv-go-client/desktop/credential"
)

// Launch 通过 osascript 的 “with administrator privileges” 弹出系统密码框，
// 以 root 权限拉起 exe。
//
// 内部命令用 trap '' HUP; env ... <exe> ... </dev/null >> <log> 2>&1 &
// （无法落盘日志时退回 >/dev/null 2>&1）让提权进程脱离 osascript 生命周期：
// 不调用 BSD nohup（无控制终端时 TIOCDETACH 会失败退出），而是由 /bin/sh 先忽略
// SIGHUP，后台子进程继承 SIG_IGN(HUP)，同时保留启动失败诊断。
//
// 返回 Started=true、PID=0：PID 由 ui-daemon 写入的标记文件回传。
func (platformLauncher) Launch(exe string, args []string) (LaunchResult, error) {
	exe = strings.TrimSpace(exe)
	if exe == "" {
		return LaunchResult{}, fmt.Errorf("提权启动失败: exe 路径为空")
	}

	// osascript 的提权环境是干净的：root 进程的 HOME/UserConfigDir 不再是 GUI
	// 用户的路径。因此在普通用户 GUI 进程里解析并预建配置目录，把绝对路径与
	// 原用户 uid/gid 作为 env 前缀传给提权后的 ui-daemon。
	configDir, hasConfigDir := userGovpnConfigDir()
	logPath := ""
	if hasConfigDir {
		if err := os.MkdirAll(configDir, 0o700); err != nil {
			// 目录预建失败时降级：不注入路径（退回旧行为），但仍注入 uid/gid。
			configDir, hasConfigDir = "", false
		} else {
			// 预建日志文件，属主为普通用户；root 追加写不会改变属主，GUI 始终可读。
			// 后端启动失败（dyld / Gatekeeper / 端口占用 / credctl）时诊断有处可查。
			candidate := filepath.Join(configDir, "ui-daemon.log")
			if f, err := os.OpenFile(candidate, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
				_ = f.Close()
				logPath = candidate
			}
		}
	}
	if !hasConfigDir {
		configDir = ""
	}
	// GUI 侧推导的 state 路径必须显式传给提权后的 root 后端：
	// osascript 提权环境是干净的，后端读不到 GUI 的 GOVPN_STATE_PATH。
	// 若不一致，GUI 会去 /run/govpn 连 socket，而后端在 /var/run/govpn 建，
	// 表现为 "connect: no such file or directory"。
	envPrefix := buildEnvPrefix(configDir, credential.StatePath(), os.Getuid(), os.Getgid())

	// trap 是 sh 内建命令，必须位于 env 前缀之前；后台子进程继承 SIG_IGN(HUP)。
	shellCmd := buildLaunchShellCommand(envPrefix, exe, args, logPath)
	// do shell script 的参数是 AppleScript 字符串字面量，需转义反斜杠和双引号。
	script := `do shell script "` + appleScriptQuote(shellCmd) + `" with administrator privileges`

	out, err := exec.Command("osascript", "-e", script).CombinedOutput()
	if err != nil {
		return LaunchResult{}, fmt.Errorf(
			"osascript 提权失败: %w: %s（用户可能取消了密码框）",
			err, strings.TrimSpace(string(out)))
	}
	return LaunchResult{Started: true, PID: 0}, nil
}

// userGovpnConfigDir 在普通用户 GUI 进程里解析 <UserConfigDir>/govpn。
// 解析失败返回 ok=false，调用方据此降级为不注入 GOVPN_UI_CONFIG_DIR。
func userGovpnConfigDir() (string, bool) {
	base, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(base) == "" {
		return "", false
	}
	return filepath.Join(base, "govpn"), true
}
