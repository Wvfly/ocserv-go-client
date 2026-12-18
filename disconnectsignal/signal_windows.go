//go:build windows

package disconnectsignal

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
)

// Send 通过命名管道向 PID 对应的连接进程发优雅断开命令，并等待 ACK。
// 打开失败（进程已退出 / 旧版本无监听 / 非管理员被 ACL 拒绝）统一包裹 ErrNoListener，
// 由 cmd 层拼 Advice 给明确提示。绝不降级为强杀。
func Send(pid int) error {
	// dialTimeout 是常量，不可取地址；复制到局部变量再传给 DialPipe。
	timeout := dialTimeout
	conn, err := winio.DialPipe(PipeName(pid), &timeout)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoListener, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(readTimeout))
	if _, err := io.WriteString(conn, CmdShutdown); err != nil {
		return fmt.Errorf("disconnectsignal: 写断开命令失败: %w", err)
	}

	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	if err != nil {
		return fmt.Errorf("%w: 未收到断开确认: %v", ErrNoListener, err)
	}
	if string(bytes.TrimSpace(buf[:n])) != strings.TrimSpace(AckOK) {
		return fmt.Errorf("%w: 断开确认非法", ErrNoListener)
	}
	return nil
}

// Serve 在当前连接进程启动命名管道监听，收到合法 shutdown 时回调 onShutdown(reason)。
// 返回的 stop 关闭监听并回收 goroutine，内部 sync.Once 保证幂等，
// 可与 Session.Close() 的多次调用安全共存。
func Serve(pid int, onShutdown func(reason string)) (stop func(), err error) {
	ln, err := winio.ListenPipe(PipeName(pid), &winio.PipeConfig{
		SecurityDescriptor: pipeSDDL,
		MessageMode:        true, // 消息模式：一次 Write 对应一次 Read，避免粘包
		InputBufferSize:    4096,
		OutputBufferSize:   64,
	})
	if err != nil {
		return nil, fmt.Errorf("disconnectsignal: 创建断开管道失败: %w", err)
	}

	var once sync.Once
	stop = func() { once.Do(func() { _ = ln.Close() }) }

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return // 监听已关闭 → 正常退出
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(readTimeout))
				buf := make([]byte, 128)
				n, err := c.Read(buf)
				if err != nil || !validateCommand(buf[:n]) {
					return // 命令非法/超时：直接丢弃，绝不触发 cancel
				}
				if onShutdown != nil {
					onShutdown("named-pipe") // -> s.cancel()
				}
				_ = c.SetWriteDeadline(time.Now().Add(time.Second))
				_, _ = io.WriteString(c, AckOK)
			}(c)
		}
	}()
	return stop, nil
}

// TerminationSignals 返回本平台用于优雅退出的信号集合。
// Windows 控制台只有 Ctrl+C 对应 os.Interrupt，SIGTERM 在此平台没有原生语义。
func TerminationSignals() []os.Signal {
	return []os.Signal{os.Interrupt}
}

// Advice 返回 Windows 平台排障建议：明确管理员身份与 Ctrl+C 兜底，
// 引导旧版本用户升级，避免 cmd 层出现任何 GOOS 分支。
func Advice() string {
	return "连接进程可能已退出或不支持优雅断开（旧版本客户端请升级），请在连接窗口按 Ctrl+C，" +
		"并确认在“以管理员身份运行”的终端执行 disconnect"
}
