package elevate

import (
	"strconv"
	"strings"
)

// buildEnvPrefix 构造提权命令的 env 前缀 token 列表：
//
//	env GOVPN_UI_CONFIG_DIR='<configDir>' GOVPN_STATE_PATH='<statePath>' GOVPN_UI_OWNER_UID='<uid>' GOVPN_UI_OWNER_GID='<gid>'
//
// configDir 为空时不注入 GOVPN_UI_CONFIG_DIR（退回旧行为），但仍注入 uid/gid。
// statePath 非空时显式注入 GOVPN_STATE_PATH：让提权后端的凭据 socket 目录与 GUI
// 完全一致（macOS 必须 /var/run/govpn，不能是 /run/govpn），空值则不注入、沿用后端默认。
// 本文件无 build tag，纯字符串处理，便于在任意平台单测。
func buildEnvPrefix(configDir, statePath string, uid, gid int) []string {
	tokens := []string{"env"}
	if strings.TrimSpace(configDir) != "" {
		tokens = append(tokens, "GOVPN_UI_CONFIG_DIR="+shellQuote(configDir))
	}
	if strings.TrimSpace(statePath) != "" {
		tokens = append(tokens, "GOVPN_STATE_PATH="+shellQuote(statePath))
	}
	tokens = append(tokens,
		"GOVPN_UI_OWNER_UID="+shellQuote(strconv.Itoa(uid)),
		"GOVPN_UI_OWNER_GID="+shellQuote(strconv.Itoa(gid)),
	)
	return tokens
}

// nohupCommand 构造脱离 osascript 生命周期的后台 shell 命令。
// logPath 非空时 stdout/stderr 追写到该日志文件（便于诊断 dyld/quarantine 等
// 后端启动失败），否则退回 /dev/null。整个 token 经 shellQuote 转义，含空格安全。
func nohupCommand(exe string, args []string, logPath string) string {
	tokens := make([]string, 0, len(args)+1)
	tokens = append(tokens, shellQuote(exe))
	for _, arg := range args {
		tokens = append(tokens, shellQuote(arg))
	}
	redirect := ">/dev/null 2>&1"
	if strings.TrimSpace(logPath) != "" {
		redirect = ">> " + shellQuote(logPath) + " 2>&1"
	}
	return "nohup " + strings.Join(tokens, " ") + " " + redirect + " &"
}

// shellQuote 按 POSIX sh 规则给单个 token 加单引号；内嵌单引号用 '\'' 写法转义。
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
