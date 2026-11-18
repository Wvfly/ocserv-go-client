//go:build windows
// +build windows

// Package platform —— wintun.dll 定位、PE 位数校验、LoadLibraryEx 预检与 panic 兜底。
// 设计要点：golang.zx2c4.com/wintun 内部 lazy DLL 的 Addr() 在 DLL/符号缺失时会 panic，
// 因此本文件用“预检（显式加载 + 关键符号校验）+ recover 兜底”两层防护，
// 确保“DLL 缺失不 panic、错误映射退出码 6”的硬约束成立。
package platform

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

const (
	imageFileMachineAMD64 = 0x8664

	// 加载标志用数值常量，避免依赖 golang.org/x/sys 的常量命名版本差异。
	loadLibrarySearchDLLLoadDir = 0x100 // 从 DLL 所在目录解析其依赖
	loadLibrarySearchAppDir     = 0x200 // 应用程序目录
	loadLibrarySearchSystem32   = 0x800 // System32
	loadLibraryFlags            = loadLibrarySearchDLLLoadDir | loadLibrarySearchAppDir | loadLibrarySearchSystem32
)

// 可注入变量：默认使用真实系统调用；单测替换即可离线覆盖缺失/位数错误/符号缺失分支。
var (
	osExecutable   = os.Executable
	loadLibraryEx  = windows.LoadLibraryEx
	getProcAddress = windows.GetProcAddress

	// wintunModule 保存预检加载的模块句柄，故意不 FreeLibrary：
	// wintun 库内部按基名 lazy-load 同一模块（Windows 按基名缓存），需其常驻至进程结束。
	wintunModule windows.Handle
)

// requiredWintunSymbols 是 wintun 官方 Go 绑定实际使用/依赖的导出符号。
// 预检逐个用 GetProcAddress 校验，避免其 lazyProc.Addr() 在符号缺失时 panic。
var requiredWintunSymbols = []string{
	"WintunCreateAdapter",
	"WintunOpenAdapter",
	"WintunCloseAdapter",
	"WintunStartSession",
	"WintunEndSession",
	"WintunGetReadWaitEvent",
	"WintunReceivePacket",
	"WintunReleaseReceivePacket",
	"WintunAllocateSendPacket",
	"WintunSendPacket",
	"WintunSetLogger",
}

// recoverWintunPanic 把第三方 lazy DLL 的 panic 转成 ErrTunnelSetup 错误链。
// 用法：在可能触发 wintun 调用的函数入口 defer recoverWintunPanic(&err)（需命名返回值）。
func recoverWintunPanic(errp *error) {
	if r := recover(); r != nil {
		*errp = fmt.Errorf("%w: wintun 调用异常（DLL 版本不匹配或缺失导出）: %v", ErrTunnelSetup, r)
	}
}

// locateWintunDLL 先查 exe 同目录，再查 PATH，返回 DLL 绝对路径。
func locateWintunDLL() (string, error) {
	if exe, err := osExecutable(); err == nil {
		candidate := filepath.Join(filepath.Dir(exe), "wintun.dll")
		if fi, statErr := os.Stat(candidate); statErr == nil && !fi.IsDir() {
			return candidate, nil
		}
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(dir, "wintun.dll")
		if fi, statErr := os.Stat(candidate); statErr == nil && !fi.IsDir() {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("程序目录与 PATH 中均未找到 wintun.dll")
}

// checkPE64 读取 PE 头并校验 Machine == IMAGE_FILE_MACHINE_AMD64。
// 位数不符时给出明确提示，避免 LoadLibraryEx 抛出晦涩的“%1 不是有效的 Win32 应用程序”。
func checkPE64(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("打开 %s 失败: %v", path, err)
	}
	defer f.Close()

	hdr := make([]byte, 64)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return fmt.Errorf("%s 不是有效的 PE 文件: %v", path, err)
	}
	if hdr[0] != 'M' || hdr[1] != 'Z' {
		return fmt.Errorf("%s 不是有效的 PE/DLL 文件（缺少 MZ 头）", path)
	}
	peOffset := int64(binary.LittleEndian.Uint32(hdr[0x3c:0x40]))
	if peOffset <= 0 || peOffset > 1<<30 {
		return fmt.Errorf("%s 的 PE 头偏移非法（0x%x）", path, peOffset)
	}
	if _, err := f.Seek(peOffset, io.SeekStart); err != nil {
		return fmt.Errorf("%s 定位 PE 头失败: %v", path, err)
	}
	peHdr := make([]byte, 24)
	if _, err := io.ReadFull(f, peHdr); err != nil {
		return fmt.Errorf("%s 的 PE 头不完整: %v", path, err)
	}
	if peHdr[0] != 'P' || peHdr[1] != 'E' || peHdr[2] != 0 || peHdr[3] != 0 {
		return fmt.Errorf("%s 缺少 PE 签名", path)
	}
	machine := binary.LittleEndian.Uint16(peHdr[4:6])
	if machine != imageFileMachineAMD64 {
		return fmt.Errorf("%s 位数不匹配：Machine=0x%04x，需要 amd64(0x8664)", path, machine)
	}
	return nil
}

// preflightWintunDLL 完成 定位 → PE 位数校验 → 显式加载 → 关键导出符号校验。
// 返回值 exeDir 供日志与错误提示使用；任何失败均包裹 ErrTunnelSetup（退出码 6）。
func preflightWintunDLL() (exeDir string, err error) {
	path, locateErr := locateWintunDLL()
	if locateErr != nil {
		return "", fmt.Errorf("%w: 未找到或无法加载 wintun.dll（请将官方 amd64 版 wintun.dll 放在 govpn.exe 同目录；下载地址 https://www.wintun.net/）: %v", ErrTunnelSetup, locateErr)
	}
	exeDir = filepath.Dir(path)
	if peErr := checkPE64(path); peErr != nil {
		return exeDir, fmt.Errorf("%w: wintun.dll 位数校验失败（需要官方 amd64 版，下载地址 https://www.wintun.net/）: %v", ErrTunnelSetup, peErr)
	}
	handle, loadErr := loadLibraryEx(path, 0, loadLibraryFlags)
	if loadErr != nil {
		return exeDir, fmt.Errorf("%w: 无法加载 wintun.dll（请确认是官方签名 amd64 版且未被安全软件拦截；下载地址 https://www.wintun.net/）: %v", ErrTunnelSetup, loadErr)
	}
	for _, symbol := range requiredWintunSymbols {
		if _, symErr := getProcAddress(handle, symbol); symErr != nil {
			return exeDir, fmt.Errorf("%w: wintun.dll 缺少导出符号 %s（版本过低或损坏，请从 https://www.wintun.net/ 下载 0.14.1 amd64 版）: %v", ErrTunnelSetup, symbol, symErr)
		}
	}
	wintunModule = handle
	return exeDir, nil
}
