//go:build !windows
// +build !windows

// Package processalive —— Unix 进程存活判定：syscall.Kill(pid, 0) 只探测不发送真实信号。
package processalive

import (
	"errors"
	"syscall"
)

// checkOSDefault 是 Unix 平台实现。
// kill(pid, 0) 内核只做权限检查、绝不投递信号，是标准的进程存在性探测。
func checkOSDefault(pid int) (State, error) {
	if err := syscall.Kill(pid, 0); err != nil {
		switch {
		case errors.Is(err, syscall.ESRCH):
			return Gone, nil
		case errors.Is(err, syscall.EPERM):
			return NoAccess, nil
		default:
			return Unknown, err
		}
	}
	return Alive, nil
}
