//go:build windows
// +build windows

// Package processalive —— Windows 进程存活判定：OpenProcess 查询句柄，不依赖任何外部命令。
package processalive

import (
	"errors"

	"golang.org/x/sys/windows"
)

// checkOSDefault 是 Windows 平台实现。
// PROCESS_QUERY_LIMITED_INFORMATION 仅需最小查询权限，配合 ERROR_ACCESS_DENIED
// 区分"进程存在但无权限"与"进程不存在"，与 Unix ESRCH/EPERM 两态一一对应。
func checkOSDefault(pid int) (State, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		switch {
		case errors.Is(err, windows.ERROR_ACCESS_DENIED):
			return NoAccess, nil
		case errors.Is(err, windows.ERROR_INVALID_PARAMETER):
			return Gone, nil
		default:
			return Unknown, err
		}
	}
	_ = windows.CloseHandle(handle)
	return Alive, nil
}
