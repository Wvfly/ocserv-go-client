//go:build windows

package dnsctl

import (
	"fmt"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
)

// pipeSDDL 与 disconnectsignal 同构：仅 SYSTEM 与管理员组可完全控制，
// 防止普通用户伪造 DNS 控制命令（仍要求以管理员运行连接与 CLI）。
const pipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"

// PipeName 返回 PID 对应的 DNS 控制管道名。前缀 govpn-dns 与断开管道
// govpn_ 明确区分，避免两类命令串扰；PID 绑定保证多实例互不干扰。
func PipeName(pid int) string { return fmt.Sprintf(`\\.\pipe\govpn-dns_%d`, pid) }

// sendPlatform 是 Windows 侧 Send 实现：打开命名管道，写一问一答 JSON 帧。
func sendPlatform(pid int, cmd Command) (Reply, error) {
	timeout := dialTimeout // winio.DialPipe 需要可寻址的 timeout 变量
	conn, err := winio.DialPipe(PipeName(pid), &timeout)
	if err != nil {
		return Reply{}, fmt.Errorf("%w: %v", ErrNoListener, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	if err := encodeFrame(conn, cmd); err != nil {
		return Reply{}, fmt.Errorf("dnsctl: 写命令失败: %w", err)
	}
	var reply Reply
	if err := decodeFrame(conn, &reply); err != nil {
		return Reply{}, fmt.Errorf("%w: 未收到合法应答: %v", ErrNoListener, err)
	}
	return reply, nil
}

// servePlatform 建立命名管道监听。命名管道随最后一个句柄关闭自动消失，
// 不存在 Unix socket 那样的文件残留问题；仍用 sync.Once 保证 stop 幂等。
func servePlatform(pid int, onCommand func(Command) Reply) (func(), error) {
	ln, err := winio.ListenPipe(PipeName(pid), &winio.PipeConfig{
		SecurityDescriptor: pipeSDDL,
		MessageMode:        true, // 一次 Write 对应一次 Read，JSON 帧不粘包
		InputBufferSize:    4096,
		OutputBufferSize:   512,
	})
	if err != nil {
		return nil, fmt.Errorf("dnsctl: 创建 DNS 控制管道失败: %w", err)
	}

	var once sync.Once
	stop := func() { once.Do(func() { _ = ln.Close() }) }

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // stop() 关闭监听 → 正常退出
			}
			go handleConnection(conn, onCommand)
		}
	}()
	return stop, nil
}
