//go:build windows

package credential

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

// 仅用标准库 syscall 动态加载 kernel32.dll，避免引入 golang.org/x/sys 依赖。
var (
	kernel32DLL     = syscall.NewLazyDLL("kernel32.dll")
	procCreateFileW = kernel32DLL.NewProc("CreateFileW")
	procWriteFile   = kernel32DLL.NewProc("WriteFile")
	procReadFile    = kernel32DLL.NewProc("ReadFile")
	procCloseHandle = kernel32DLL.NewProc("CloseHandle")
)

const (
	genericRead        = uintptr(0x80000000)
	genericWrite       = uintptr(0x40000000)
	openExisting       = uintptr(3)
	invalidHandleValue = ^uintptr(0)
)

// pipeName 与主模块 credctl.PipeName 完全一致。
func pipeName(pid int) string {
	return fmt.Sprintf(`\\.\pipe\govpn-cred_%d`, pid)
}

// sendCredentialPlatform 通过 Windows 命名管道写一帧凭据并等待 ACK。
func sendCredentialPlatform(pid int, frame []byte) error {
	name, err := syscall.UTF16PtrFromString(pipeName(pid))
	if err != nil {
		return fmt.Errorf("凭据管道名转换失败: %w", err)
	}

	handle, _, callErr := procCreateFileW.Call(
		uintptr(unsafe.Pointer(name)),
		genericRead|genericWrite,
		0, // 不共享
		0, // 默认安全属性：服务端 SDDL 已限当前用户
		openExisting,
		0, // 同步 I/O
		0,
	)
	if handle == invalidHandleValue || handle == 0 {
		return fmt.Errorf("打开凭据管道 %s 失败: %v", pipeName(pid), callErr)
	}
	defer procCloseHandle.Call(handle)

	var written uint32
	ok, _, callErr := procWriteFile.Call(
		handle,
		uintptr(unsafe.Pointer(&frame[0])),
		uintptr(len(frame)),
		uintptr(unsafe.Pointer(&written)),
		0,
	)
	if ok == 0 {
		return fmt.Errorf("写凭据管道失败: %v", callErr)
	}
	if int(written) != len(frame) {
		return fmt.Errorf("凭据管道短写: 期望 %d 字节，实际 %d 字节", len(frame), written)
	}

	ack := make([]byte, 16)
	var read uint32
	ok, _, callErr = procReadFile.Call(
		handle,
		uintptr(unsafe.Pointer(&ack[0])),
		uintptr(len(ack)),
		uintptr(unsafe.Pointer(&read)),
		0,
	)
	if ok == 0 {
		return fmt.Errorf("读取凭据确认失败: %v", callErr)
	}
	if !strings.HasPrefix(string(ack[:read]), strings.TrimSpace(ackOK)) {
		return fmt.Errorf("凭据确认非法: %q", string(ack[:read]))
	}
	return nil
}
