//go:build windows
// +build windows

package elevate

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

// 仅用标准库 syscall 动态加载 shell32.dll，避免引入 golang.org/x/sys 依赖。
var (
	shell32DLL       = syscall.NewLazyDLL("shell32.dll")
	procShellExecute = shell32DLL.NewProc("ShellExecuteW")
)

const (
	verbRunas    = "runas"
	swShowNormal = 1  // SW_SHOWNORMAL
	seErrMin     = 32 // ShellExecuteW 返回值 <= 32 表示失败
)

// Launch 通过 ShellExecuteW 的 runas 动词触发 UAC 提权并拉起 exe。
//
// 参数被拼成一条 Windows 命令行（按 Microsoft CRT 规则转义）；未签名二进制
// 触发 SmartScreen 提示属预期行为，用户确认后即可继续。
//
// 返回 Started=true、PID=0：跨 UAC 边界无法得到调用方可用的 PID，
// 后端就绪由 attach.ReadMarker + attach.WaitReady 判定。
func (platformLauncher) Launch(exe string, args []string) (LaunchResult, error) {
	exe = strings.TrimSpace(exe)
	if exe == "" {
		return LaunchResult{}, fmt.Errorf("提权启动失败: exe 路径为空")
	}

	op, err := syscall.UTF16PtrFromString(verbRunas)
	if err != nil {
		return LaunchResult{}, fmt.Errorf("提权启动失败: 动词转换失败: %w", err)
	}
	file, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return LaunchResult{}, fmt.Errorf("提权启动失败: exe 路径转换失败: %w", err)
	}

	paramText := quoteWindowsArgs(args)
	var params *uint16
	if paramText != "" {
		params, err = syscall.UTF16PtrFromString(paramText)
		if err != nil {
			return LaunchResult{}, fmt.Errorf("提权启动失败: 参数转换失败: %w", err)
		}
	}

	ret, _, callErr := procShellExecute.Call(
		0, // hwnd
		uintptr(unsafe.Pointer(op)),
		uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)),
		0,            // lpDirectory：继承调用方工作目录
		swShowNormal, // nShowCmd
	)
	if ret <= seErrMin {
		return LaunchResult{}, fmt.Errorf(
			"ShellExecuteW(runas) 失败: 返回值 %d (用户可能取消了 UAC 或 SmartScreen 提示), syscall=%v",
			ret, callErr)
	}

	return LaunchResult{Started: true, PID: 0}, nil
}

// quoteWindowsArgs 把参数切片拼成一条 Windows 命令行，空参数返回空串。
func quoteWindowsArgs(args []string) string {
	if len(args) == 0 {
		return ""
	}
	parts := make([]string, 0, len(args))
	for _, arg := range args {
		parts = append(parts, quoteWindowsArg(arg))
	}
	return strings.Join(parts, " ")
}

// quoteWindowsArg 按 Microsoft CRT 的 CommandLineToArgvW 规则给单个参数加引号：
//   - 不含空白与引号的参数原样输出；
//   - 否则包裹双引号，并对内部反斜杠/引号做 2n 与 2n+1 规则转义。
func quoteWindowsArg(arg string) string {
	if arg == "" {
		return `""`
	}
	if !strings.ContainsAny(arg, " \t\n\r\"") {
		return arg
	}

	var b strings.Builder
	b.WriteByte('"')
	backslashes := 0
	for i := 0; i < len(arg); i++ {
		switch c := arg[i]; c {
		case '\\':
			backslashes++
		case '"':
			// 内部引号：先输出 2n+1 个反斜杠，再输出引号本身。
			for j := 0; j < backslashes*2+1; j++ {
				b.WriteByte('\\')
			}
			b.WriteByte('"')
			backslashes = 0
		default:
			for j := 0; j < backslashes; j++ {
				b.WriteByte('\\')
			}
			backslashes = 0
			b.WriteByte(c)
		}
	}
	// 结尾反斜杠需加倍，否则会吞掉结束引号。
	for j := 0; j < backslashes*2; j++ {
		b.WriteByte('\\')
	}
	b.WriteByte('"')
	return b.String()
}
