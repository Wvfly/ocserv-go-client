//go:build windows

package credctl

import (
	"fmt"
	"sync"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// pipeNameFmt 是凭据管道名格式：PID 绑定保证多实例互不串扰。
// 前缀 govpn-cred 与断开管道 govpn_、DNS 管道 govpn-dns 明确区分。
const pipeNameFmt = `\\.\pipe\govpn-cred_%d`

// PipeName 返回 PID 对应的 Windows 命名管道名（纯字符串函数，便于断言）。
func PipeName(pid int) string { return fmt.Sprintf(pipeNameFmt, pid) }

// currentUserSDDL 基于当前进程 token 的 TokenUser SID 动态生成 SDDL。
//
// 常驻后端以管理员身份运行，GUI 通常是同一用户的未提权进程：仅给 SY/BA 会导致
// GUI 写入被 ACL 拒绝，因此必须追加当前交互用户的 SID（而非 Everyone）。
func currentUserSDDL() (string, error) {
	token := windows.GetCurrentProcessToken()
	var needed uint32
	err := windows.GetTokenInformation(token, windows.TokenUser, nil, 0, &needed)
	if err != nil && err != windows.ERROR_INSUFFICIENT_BUFFER {
		return "", fmt.Errorf("credctl: 查询 TokenUser 长度失败: %w", err)
	}
	if needed == 0 {
		return "", fmt.Errorf("credctl: TokenUser 长度为 0")
	}
	buf := make([]byte, needed)
	if err := windows.GetTokenInformation(token, windows.TokenUser, &buf[0], uint32(len(buf)), &needed); err != nil {
		return "", fmt.Errorf("credctl: 查询 TokenUser 失败: %w", err)
	}
	if uint32(len(buf)) < needed || needed < uint32(unsafe.Sizeof(windows.Tokenuser{})) {
		return "", fmt.Errorf("credctl: TokenUser 缓冲区非法")
	}
	tu := (*windows.Tokenuser)(unsafe.Pointer(&buf[0]))
	if tu.User.Sid == nil {
		return "", fmt.Errorf("credctl: TokenUser SID 为空")
	}
	sid := tu.User.Sid.String()
	if sid == "" {
		return "", fmt.Errorf("credctl: 转换 TokenUser SID 失败")
	}
	return fmt.Sprintf("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;%s)", sid), nil
}

// sendPlatform 是 Windows 侧 Send：打开命名管道写一帧并等待 ACK。
func sendPlatform(pid int, frame []byte) error {
	timeout := dialTimeout // winio.DialPipe 需要可寻址的 timeout 变量
	conn, err := winio.DialPipe(PipeName(pid), &timeout)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoListener, err)
	}
	return writeFrameAndWaitAck(conn, frame)
}

// servePlatform 建立命名管道监听。消息模式保证一次 Write 对应一次 Read，
// 与 Encode 的"头部 + 单行 JSON"帧严格对齐；stop 用 sync.Once 保证幂等。
func servePlatform(pid int, onCredential func(CredentialPayload)) (func(), error) {
	sddl, err := currentUserSDDL()
	if err != nil {
		return nil, err
	}
	ln, err := winio.ListenPipe(PipeName(pid), &winio.PipeConfig{
		SecurityDescriptor: sddl,
		MessageMode:        true,
		InputBufferSize:    maxFrameBytes,
		OutputBufferSize:   64,
	})
	if err != nil {
		return nil, fmt.Errorf("credctl: 创建凭据管道失败: %w", err)
	}
	var once sync.Once
	stop := func() { once.Do(func() { _ = ln.Close() }) }

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // stop() 关闭监听 → 正常退出
			}
			go handleConnection(conn, onCredential)
		}
	}()
	return stop, nil
}

// dialTimeout 显式声明为变量，避免常量无法取地址传给 winio.DialPipe。
var dialTimeout = 1500 * time.Millisecond
