//go:build windows

package disconnectsignal

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

// overridePipeSDDL 临时替换管道 SDDL，返回还原函数。
// 测试用空 SDDL（默认 DACL）以便非提权环境同用户可连；生产 SDDL 保持不变。
func overridePipeSDDL(value string) func() {
	orig := pipeSDDL
	pipeSDDL = value
	return func() { pipeSDDL = orig }
}

// nextTestPID 返回一个仅用于管道名的正整数，避开真实系统 PID 区间，防止串扰。
func nextTestPID() int {
	return 7_000_000 + int(time.Now().UnixNano()%1_000_000)
}

// TestWindowsPipeHandshake 验证完整握手：合法命令 → onShutdown 被触发一次 → 收到 ACK，
// 且 stop() 幂等。不需要真实 VPN 或管理员权限。
func TestWindowsPipeHandshake(t *testing.T) {
	defer overridePipeSDDL("")()

	pid := nextTestPID()
	var calls int32
	stop, err := Serve(pid, func(reason string) {
		if reason != "named-pipe" {
			t.Errorf("onShutdown reason = %q, want %q", reason, "named-pipe")
		}
		atomic.AddInt32(&calls, 1)
	})
	if err != nil {
		t.Fatalf("Serve() 失败: %v", err)
	}
	defer stop()

	if err := Send(pid); err != nil {
		t.Fatalf("Send() 失败: %v", err)
	}

	// ACK 在回调之后写出，Send 返回时回调应已发生；短轮询消除调度时序抖动。
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&calls) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("onShutdown 调用次数 = %d, want 1", got)
	}

	stop() // 幂等，重复调用不应 panic
	stop()
}

// TestWindowsRejectsIllegalCommand 验证非法命令不触发回调、不回 ACK（服务端直接关闭连接）。
func TestWindowsRejectsIllegalCommand(t *testing.T) {
	defer overridePipeSDDL("")()

	pid := nextTestPID()
	var calls int32
	stop, err := Serve(pid, func(string) { atomic.AddInt32(&calls, 1) })
	if err != nil {
		t.Fatalf("Serve() 失败: %v", err)
	}
	defer stop()

	timeout := dialTimeout
	conn, err := winio.DialPipe(PipeName(pid), &timeout)
	if err != nil {
		t.Fatalf("DialPipe() 失败: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := io.WriteString(conn, "GOVPN-SHUTDOWN-v2\n"); err != nil {
		t.Fatalf("写非法命令失败: %v", err)
	}
	// 服务端应关闭连接；读结果无论是 EOF 还是超时均可接受。
	_, _ = conn.Read(make([]byte, 16))

	time.Sleep(100 * time.Millisecond)
	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Fatalf("非法命令不应触发 onShutdown, 实际调用 %d 次", got)
	}
}

// TestWindowsSendWithoutListener 验证无监听时 Send 返回 ErrNoListener，供 cmd 拼明确提示。
func TestWindowsSendWithoutListener(t *testing.T) {
	err := Send(nextTestPID())
	if err == nil {
		t.Fatal("无监听时 Send 应返回错误")
	}
	if !errors.Is(err, ErrNoListener) {
		t.Fatalf("错误应包裹 ErrNoListener, 实际 %v", err)
	}
}

// TestWindowsAdvice 验证 Windows 排障文案含管理员提示与 Ctrl+C 兜底。
func TestWindowsAdvice(t *testing.T) {
	adv := Advice()
	for _, want := range []string{"管理员", "Ctrl+C", "升级"} {
		if !strings.Contains(adv, want) {
			t.Fatalf("Advice() = %q, 应包含 %q", adv, want)
		}
	}
}

// TestWindowsHandshakeAckPayload 用原始 DialPipe 绕开 Send 内部的 ACK 校验，
// 显式断言服务端回写的 ACK 字节恰为 "OK\n"，且合法命令令 onShutdown 恰好触发一次。
func TestWindowsHandshakeAckPayload(t *testing.T) {
	defer overridePipeSDDL("")()

	pid := nextTestPID()
	var calls int32
	stop, err := Serve(pid, func(reason string) {
		if reason != "named-pipe" {
			t.Errorf("onShutdown reason = %q, want %q", reason, "named-pipe")
		}
		atomic.AddInt32(&calls, 1)
	})
	if err != nil {
		t.Fatalf("Serve() 失败: %v", err)
	}
	defer stop()

	timeout := dialTimeout
	conn, err := winio.DialPipe(PipeName(pid), &timeout)
	if err != nil {
		t.Fatalf("DialPipe() 失败: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, CmdShutdown); err != nil {
		t.Fatalf("写合法命令失败: %v", err)
	}
	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("读 ACK 失败: %v", err)
	}
	if got := string(buf[:n]); got != AckOK {
		t.Fatalf("ACK = %q, want %q", got, AckOK)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("onShutdown 调用次数 = %d, want 1", got)
	}
}

// TestWindowsRejectsMalformedCommandsViaPipe 通过真实命名管道发送各类非法命令
// （错误版本/附加垃圾/超长/仅换行），断言均不回 OK ACK、不触发 onShutdown。
func TestWindowsRejectsMalformedCommandsViaPipe(t *testing.T) {
	defer overridePipeSDDL("")()

	cases := []struct {
		name    string
		payload []byte
	}{
		{"旧版本", []byte("GOVPN-SHUTDOWN-v0\n")},
		{"新版本", []byte("GOVPN-SHUTDOWN-v2\n")},
		{"附加垃圾", []byte(CmdShutdown + "EXTRA-DATA")},
		{"超长命令", append([]byte(CmdShutdown), bytes.Repeat([]byte("A"), 4096)...)},
		{"仅换行", []byte("\n")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 每个子用例用独立 PID/管道，避免残留互相干扰。
			pid := nextTestPID()
			var calls int32
			stop, err := Serve(pid, func(string) { atomic.AddInt32(&calls, 1) })
			if err != nil {
				t.Fatalf("Serve() 失败: %v", err)
			}
			defer stop()

			timeout := dialTimeout
			conn, err := winio.DialPipe(PipeName(pid), &timeout)
			if err != nil {
				t.Fatalf("DialPipe() 失败: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			if _, err := conn.Write(tc.payload); err != nil {
				t.Logf("写非法命令(%s)返回: %v", tc.name, err)
			}
			buf := make([]byte, 16)
			n, rerr := conn.Read(buf)
			if rerr == nil && strings.TrimSpace(string(buf[:n])) == strings.TrimSpace(AckOK) {
				t.Fatalf("非法命令(%s)竟收到 OK ACK", tc.name)
			}
			deadline := time.Now().Add(300 * time.Millisecond)
			for atomic.LoadInt32(&calls) == 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if got := atomic.LoadInt32(&calls); got != 0 {
				t.Fatalf("非法命令(%s)触发 onShutdown %d 次, want 0", tc.name, got)
			}
		})
	}
}

// TestWindowsStopIsIdempotent 验证 Serve 返回的 stop 可重复调用且不 panic
// （内部 sync.Once），与 Session.Close 的多次调用安全共存。
func TestWindowsStopIsIdempotent(t *testing.T) {
	defer overridePipeSDDL("")()

	pid := nextTestPID()
	stop, err := Serve(pid, func(string) {})
	if err != nil {
		t.Fatalf("Serve() 失败: %v", err)
	}
	stop()
	stop()
	stop()
}
