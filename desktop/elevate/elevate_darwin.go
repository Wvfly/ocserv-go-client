//go:build darwin
// +build darwin

package elevate

import (
	"fmt"
	"os/exec"
	"strings"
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

	shellCmd := nohupCommand(exe, args)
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

// shellQuote 按 POSIX sh 规则给单个 token 加单引号；内嵌单引号用反斜杠转义写法。
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// appleScriptQuote 将 s 转义为 AppleScript 双引号字符串字面量的内容（不含外层引号）。
// 顺序很重要：先转义反斜杠，再转义双引号。
func appleScriptQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}
