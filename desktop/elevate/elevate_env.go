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

// shellQuote 按 POSIX sh 规则给单个 token 加单引号；内嵌单引号用 '\” 写法转义。
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
