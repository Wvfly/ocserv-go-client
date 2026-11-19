package cmd

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/processalive"
	"github.com/govpn/ocserv-go-client/state"
)

// captureCommandStdout 捕获命令的 stdout 输出，供输出文案断言（测试串行执行）。
func captureCommandStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("创建管道失败: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()
	fn()
	_ = w.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("读取 stdout 失败: %v", err)
	}
	_ = r.Close()
	return string(data)
}

// setupStatusState 在临时目录写入状态文件。
func setupStatusState(t *testing.T, pid int) {
	t.Helper()
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(t.TempDir(), "state.json"))
	if err := state.Save(&state.ConnState{PID: pid, Server: "vpn.example.com:443", LocalIP: "10.99.0.2"}); err != nil {
		t.Fatalf("保存测试状态失败: %v", err)
	}
}

// injectProcessCheck 注入 PID 存活判定。
func injectProcessCheck(t *testing.T, fn processalive.Checker) {
	t.Helper()
	old := checkProcess
	checkProcess = fn
	t.Cleanup(func() { checkProcess = old })
}

// TestStatusReportsStaleState 覆盖真机谎报事故：PID 已退出时必须打印残留提示与
// rescue 处置建议，绝不再无条件打印"已连接"。
func TestStatusReportsStaleState(t *testing.T) {
	setupStatusState(t, 71926)
	injectProcessCheck(t, func(int) (processalive.State, error) { return processalive.Gone, nil })

	out := captureCommandStdout(t, func() {
		if err := runStatus(nil, nil); err != nil {
			t.Fatalf("runStatus 失败: %v", err)
		}
	})
	if strings.Contains(out, "状态:        已连接") {
		t.Fatal("进程已退出时不得谎报已连接")
	}
	if !strings.Contains(out, "状态文件残留") || !strings.Contains(out, "71926 已退出") {
		t.Fatalf("未明确提示残留状态: %q", out)
	}
	if !strings.Contains(out, "govpn rescue") {
		t.Fatalf("缺少可执行的处置建议: %q", out)
	}
}

// TestStatusAlive 验证进程存活时维持原有输出。
func TestStatusAlive(t *testing.T) {
	setupStatusState(t, 4242)
	injectProcessCheck(t, func(int) (processalive.State, error) { return processalive.Alive, nil })
	out := captureCommandStdout(t, func() {
		if err := runStatus(nil, nil); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "状态:        已连接") || !strings.Contains(out, "进程 PID:    4242") {
		t.Fatalf("存活时应显示已连接与 PID: %q", out)
	}
}

// TestStatusNoAccess 验证 EPERM 态：按存活处理（不误判残留），同时如实标注无权限。
func TestStatusNoAccess(t *testing.T) {
	setupStatusState(t, 4242)
	injectProcessCheck(t, func(int) (processalive.State, error) { return processalive.NoAccess, nil })
	out := captureCommandStdout(t, func() {
		if err := runStatus(nil, nil); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "已连接") || !strings.Contains(out, "无权限查询") {
		t.Fatalf("EPERM 态输出错误: %q", out)
	}
	if strings.Contains(out, "状态文件残留") {
		t.Fatal("EPERM 证明进程存在，不得提示残留")
	}
}
