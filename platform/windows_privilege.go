//go:build windows
// +build windows

// Package platform —— Windows 权限预检：检测 UAC 提升令牌（elevated token）。
// 解释：Administrators 组成员但未通过 UAC 提权的进程同样无法建 TUN/改路由，
// 因此必须用 IsElevated()（UAC 视角），而不是判断组成员身份。
package platform

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// isElevated 用官方 Token.IsElevated() 判断当前进程是否已提权。
// 已核实：golang.org/x/sys v0.15.0 的 windows.Token.IsElevated() 存在且为 UAC 语义。
func isElevated() bool {
	// GetCurrentProcessToken 返回当前进程伪句柄，无需 Close。
	return windows.GetCurrentProcessToken().IsElevated()
}

// tokenElevated 可注入：单测覆盖 true/false 两分支，无需真机提权。
var tokenElevated = isElevated

// CheckPrivilege 未提权时返回带 ErrNoPrivilege 的清晰错误（cmd 映射为退出码 3）。
func (p *windowsPlatform) CheckPrivilege() error {
	if !tokenElevated() {
		return fmt.Errorf("%w: 请以管理员身份运行（右键 govpn.exe -> 以管理员身份运行）", ErrNoPrivilege)
	}
	return nil
}
