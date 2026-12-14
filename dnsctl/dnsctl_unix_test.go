//go:build !windows

package dnsctl

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/govpn/ocserv-go-client/processalive"
)

// TestUnixSocketPathFollowsStateDir 验证 socket 路径取自 daemon.StateDir()（受 GOVPN_STATE_PATH 控制）。
func TestUnixSocketPathFollowsStateDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(dir, "state.json"))
	want := filepath.Join(dir, "dns-1234.sock")
	if got := SocketPath(1234); got != want {
		t.Fatalf("SocketPath = %q, want %q", got, want)
	}
}

// TestUnixServeSendRoundTrip 在临时 state 目录做真实 socket 的 Serve → Send → Reply 往返，
// 并验证 stop 后 socket 文件被清理（R10）。
func TestUnixServeSendRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(dir, "state.json"))
	pid := os.Getpid()

	stop, err := Serve(pid, func(cmd Command) Reply {
		if cmd.Op != OpSet || len(cmd.Servers) != 1 || cmd.Servers[0] != "8.8.8.8" {
			t.Errorf("回调收到错误命令: %+v", cmd)
		}
		return Reply{Status: "ok", Message: "已设置"}
	})
	if err != nil {
		t.Fatalf("Serve 失败: %v", err)
	}
	if stop == nil {
		t.Fatal("Serve 必须返回非空 stop")
	}
	path := SocketPath(pid)
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("socket 文件未创建: %v", err)
	}

	reply, err := Send(pid, Command{Op: OpSet, Servers: []string{"8.8.8.8"}})
	if err != nil {
		t.Fatalf("Send 失败: %v", err)
	}
	if reply.Status != "ok" || reply.Message != "已设置" {
		t.Fatalf("应答错误: %+v", reply)
	}

	stop()
	stop() // 幂等
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("stop 后 socket 应被清理, 实际 err=%v", err)
	}
	if _, err := Send(pid, Command{Op: OpReset}); err == nil {
		t.Fatal("stop 后 Send 应失败")
	}
}

// TestUnixStaleSocketCleanup 验证判定为 Gone 的残留 socket 会被 Unlink，新监听可建立。
func TestUnixStaleSocketCleanup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(dir, "state.json"))
	const stalePID = 987654
	path := SocketPath(stalePID)

	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("准备残留 socket 失败: %v", err)
	}
	_ = ln.Close() // 关闭监听但保留 socket 文件

	old := processalive.SetCheckerForTest(func(int) (processalive.State, error) { return processalive.Gone, nil })
	defer processalive.SetCheckerForTest(old)

	stop, err := Serve(stalePID, func(Command) Reply { return Reply{Status: "ok"} })
	if err != nil {
		t.Fatalf("残留 socket 应被清理并成功监听: %v", err)
	}
	stop()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("stop 后 socket 应被清理, 实际 err=%v", err)
	}
}

// TestUnixRefusesLiveSocket 验证 PID 存活时绝不删除已有 socket，防止抢占活跃监听。
func TestUnixRefusesLiveSocket(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(dir, "state.json"))
	const livePID = 987655
	path := SocketPath(livePID)

	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("准备活跃 socket 失败: %v", err)
	}
	defer ln.Close()
	defer os.Remove(path)

	old := processalive.SetCheckerForTest(func(int) (processalive.State, error) { return processalive.Alive, nil })
	defer processalive.SetCheckerForTest(old)

	if _, err := Serve(livePID, func(Command) Reply { return Reply{Status: "ok"} }); err == nil {
		t.Fatal("PID 存活时必须拒绝清理已有 socket")
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("活跃 socket 不应被删除: %v", err)
	}
}
