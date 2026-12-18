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
// 内部命令用 nohup ... >/dev/null 2>&1 & 让提权进程脱离 osascript 生命周期，
// 避免授权对话框关闭或 osascript 退出时连带终止后端。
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
	if hasConfigDir {
		if err := os.MkdirAll(configDir, 0o700); err != nil {
			// 目录预建失败时降级：不注入路径（退回旧行为），但仍注入 uid/gid。
			configDir, hasConfigDir = "", false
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

	tokens := append(envPrefix, nohupCommand(exe, args))
	shellCmd := strings.Join(tokens, " ")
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

// nohupCommand 构造脱离 osascript 生命周期的后台 shell 命令。
func nohupCommand(exe string, args []string) string {
	tokens := make([]string, 0, len(args)+1)
	tokens = append(tokens, shellQuote(exe))
	for _, arg := range args {
		tokens = append(tokens, shellQuote(arg))
	}
	return "nohup " + strings.Join(tokens, " ") + " >/dev/null 2>&1 &"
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

// appleScriptQuote 将 s 转义为 AppleScript 双引号字符串字面量的内容（不含外层引号）。
// 顺序很重要：先转义反斜杠，再转义双引号。
func appleScriptQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}
