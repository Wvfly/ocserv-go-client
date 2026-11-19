// Package processalive 提供跨平台"连接进程是否存活"的判定，并抽象为可注入检查点。
//
// 设计背景（真机事故）：state.Load() 只读磁盘文件、不校验 PID，进程崩溃后
// status 仍谎报"已连接"。本包把"进程存活"判定收敛于此，cmd/session 层
// 只依赖本包的纯接口，不出现任何 GOOS / syscall 硬编码，便于单测注入三态。
//
// 三态语义（EPERM 单独成态，因为它证明进程存在，只是无权限查询）：
//   - Alive   ：进程存在
//   - Gone    ：进程确实不存在（Unix ESRCH）
//   - NoAccess：进程存在但当前用户无权限查询（Unix EPERM / Windows ACCESS_DENIED）
//   - Unknown ：判定过程出现其它错误，调用方应保守当作存活，不做清理
package processalive

import (
	"errors"
	"strings"
)

// State 是进程存活判定的结果枚举。
type State int

const (
	// Unknown 表示判定失败（非 ESRCH/EPERM 的系统错误），保守视为存活。
	Unknown State = iota
	// Alive 表示进程存在。
	Alive
	// Gone 表示进程不存在。
	Gone
	// NoAccess 表示进程存在但当前用户无权查询。
	NoAccess
)

// String 返回便于日志/提示使用的中文描述。
func (s State) String() string {
	switch s {
	case Alive:
		return "存活"
	case Gone:
		return "已退出"
	case NoAccess:
		return "存在但无权限查询"
	default:
		return "未知"
	}
}

// IsAlive 判断判定结果是否应视为"进程仍在"。
// NoAccess 证明进程存在，因此按存活处理：绝不因权限不足误判为崩溃残留而触发清理。
func IsAlive(s State) bool {
	return s == Alive || s == NoAccess
}

// Checker 是可注入的进程存活检查函数签名。
type Checker func(pid int) (State, error)

// checkOS 由 build tag 文件提供真实平台实现（alive_unix.go / alive_windows.go）。
var checkOS Checker = checkOSDefault

// Check 返回 PID 对应进程的存活状态。
// 非法 PID（<=0）直接返回 Unknown，不向内核发送任何信号。
func Check(pid int) (State, error) {
	if pid <= 0 {
		return Unknown, errors.New("processalive: 非法 PID")
	}
	if checkOS == nil {
		return Unknown, errors.New("processalive: 未初始化平台检查器")
	}
	return checkOS(pid)
}

// SetCheckerForTest 替换包级检查器并返回原检查器，测试用 defer 恢复。
// 生产代码永不调用；允许传入 nil，此时 Check 返回 Unknown。
func SetCheckerForTest(fn Checker) Checker {
	old := checkOS
	checkOS = fn
	return old
}

// LooksLikeDeadProcess 判断断开信号发送错误是否属于"进程已退出"。
//
// 只按错误文本做保守判定，不额外查询 PID：
//   - Unix 真实报文为 "os: process already finished"（SIGTERM 发往已退出进程）；
//   - 不能把 Windows 的 ErrNoListener / "连接进程未响应" 误判为此类，
//     否则会破坏既有 disconnect 的错误链与 Advice 文案（零回退要求）。
//
// 文本匹配纯函数，任意 GOOS 均可单测。
func LooksLikeDeadProcess(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, token := range []string{
		"process already finished", // os.Process.Signal 对已退出进程的标准文案
		"no such process",          // 部分 Unix 实现的 ESRCH 文案
		"esrch",                    // 显式 syscall 错误文本
	} {
		if strings.Contains(msg, token) {
			return true
		}
	}
	return false
}
