//go:build windows
// +build windows

// daemon Windows 侧 ready 信号单测：在真实命名管道上验证 childSignalPlatform
// 的帧格式、env 一次性清理语义，以及前台（env 未设）时的 no-op 行为。
package daemon

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

// listenReadyPipeForTest 建立真实命名管道，并在 goroutine 中接受一次连接，
// 把读到的首行（或错误标记）送回 resultCh。
// 测试用管道不设 SDDL，避免非提权测试进程被生产用的 SYSTEM/BA ACL 拒绝。
func listenReadyPipeForTest(t *testing.T) (pipeName string, resultCh chan string, ln net.Listener) {
	t.Helper()
	pipeName = fmt.Sprintf(`\\.\pipe\govpn-ready-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	l, err := winio.ListenPipe(pipeName, &winio.PipeConfig{MessageMode: true})
	if err != nil {
		t.Fatalf("ListenPipe 失败: %v", err)
	}
	resultCh = make(chan string, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			resultCh <- "<accept-error:" + err.Error() + ">"
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			resultCh <- "<read-error:" + err.Error() + ">"
			return
		}
		resultCh <- line
	}()
	return pipeName, resultCh, l
}

// readReadyResult 等待管道读取结果，带超时防止测试永久挂死。
func readReadyResult(t *testing.T, ch chan string) string {
	t.Helper()
	select {
	case line := <-ch:
		return line
	case <-time.After(5 * time.Second):
		t.Fatal("等待 ready 管道消息超时")
		return ""
	}
}

// withReadyPipeEnv 设置一次性 env，测试结束时恢复原值，避免污染其他用例。
func withReadyPipeEnv(t *testing.T, pipeName string) {
	t.Helper()
	old, had := os.LookupEnv(readyPipeEnvName)
	if err := os.Setenv(readyPipeEnvName, pipeName); err != nil {
		t.Fatalf("Setenv 失败: %v", err)
	}
	t.Cleanup(func() {
		if had {
			_ = os.Setenv(readyPipeEnvName, old)
		} else {
			_ = os.Unsetenv(readyPipeEnvName)
		}
	})
}

// withChildFlag 临时把 os.Args 伪装成 daemon 子进程（Spawn 会追加该 flag），
// 使直接调用 childSignalPlatform 的单测能通过 IsChild 前台守卫。
func withChildFlag(t *testing.T) {
	t.Helper()
	old := os.Args
	os.Args = append([]string{old[0]}, "--"+ChildFlagName+"="+ChildEnvFlagValue)
	t.Cleanup(func() { os.Args = old })
}

// TestChildSignalPlatformReady 验证 ready 帧为 "ready \n"（与 Unix 侧同协议：
// kind + 空格 + reason，ready 时 reason 为空）。
func TestChildSignalPlatformReady(t *testing.T) {
	pipeName, resultCh, ln := listenReadyPipeForTest(t)
	defer ln.Close()
	withChildFlag(t)
	withReadyPipeEnv(t, pipeName)

	childSignalPlatform("ready", "")
	if got := readReadyResult(t, resultCh); got != "ready \n" {
		t.Errorf("ready 帧 = %q, 期望 %q", got, "ready \n")
	}
}

// TestChildSignalPlatformFailed 验证 failed 帧格式，以及 reason 中的换行被压平为单行。
func TestChildSignalPlatformFailed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reason string
		want   string
	}{
		{name: "简单原因", reason: "dial tcp: connection refused", want: "failed dial tcp: connection refused\n"},
		{name: "含换行", reason: "line1\nline2", want: "failed line1 line2\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pipeName, resultCh, ln := listenReadyPipeForTest(t)
			defer ln.Close()
			withChildFlag(t)
			withReadyPipeEnv(t, pipeName)

			childSignalPlatform("failed", tc.reason)
			if got := readReadyResult(t, resultCh); got != tc.want {
				t.Errorf("failed 帧 = %q, 期望 %q", got, tc.want)
			}
		})
	}
}

// TestChildSignalPlatformUnsetsEnv 验证 env 一次性语义：读后立即清除，
// 即便随后 Dial 失败（此处无监听端）也不留下管道名。
func TestChildSignalPlatformUnsetsEnv(t *testing.T) {
	withChildFlag(t)
	withReadyPipeEnv(t, fmt.Sprintf(`\\.\pipe\govpn-ready-nonexistent-%d-%d`, os.Getpid(), time.Now().UnixNano()))
	childSignalPlatform("ready", "")
	if got := os.Getenv(readyPipeEnvName); got != "" {
		t.Errorf("childSignalPlatform 未清除一次性 env: %q", got)
	}
}

// TestChildSignalPlatformNoEnvNoop 验证两种 no-op 场景：前台进程（IsChild 守卫）
// 与子进程但无管道 env（env 守卫），均不 panic、不阻塞。
func TestChildSignalPlatformNoEnvNoop(t *testing.T) {
	for _, tc := range []struct {
		name    string
		asChild bool
	}{
		{name: "前台进程无flag", asChild: false},
		{name: "子进程无管道env", asChild: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, had := os.LookupEnv(readyPipeEnvName)
			if had {
				if err := os.Unsetenv(readyPipeEnvName); err != nil {
					t.Fatalf("Unsetenv 失败: %v", err)
				}
				t.Cleanup(func() { _ = os.Setenv(readyPipeEnvName, old) })
			}
			if tc.asChild {
				withChildFlag(t)
			}

			done := make(chan struct{})
			go func() {
				childSignalPlatform("ready", "")
				childSignalPlatform("failed", "any reason")
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("childSignalPlatform 在无管道 env 时发生阻塞")
			}
		})
	}
}
