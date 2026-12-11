package cmd

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/disconnectsignal"
	"github.com/govpn/ocserv-go-client/state"
)

// setupDisconnectState 在临时目录写入一个测试状态文件，并让 state 包指向它。
func setupDisconnectState(t *testing.T, pid int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	t.Setenv("GOVPN_STATE_PATH", path)
	if err := state.Save(&state.ConnState{PID: pid, Server: "vpn.example.com:443"}); err != nil {
		t.Fatalf("保存测试状态失败: %v", err)
	}
}

// injectSend 注入 fake 断开函数，测试结束后自动还原全局注入点。
func injectSend(t *testing.T, fn func(int) error) {
	t.Helper()
	orig := sendDisconnect
	sendDisconnect = fn
	t.Cleanup(func() { sendDisconnect = orig })
}

// newDisconnectTestCmd 构造带 context 的测试命令，避免依赖 Cobra 默认 ctx。
func newDisconnectTestCmd(ctx context.Context) *cobra.Command {
	c := &cobra.Command{}
	c.SetContext(ctx)
	return c
}

// TestDisconnectSuccess 覆盖发送成功 → 连接进程清理状态 → 轮询到状态消失 → 返回 nil。
func TestDisconnectSuccess(t *testing.T) {
	setupDisconnectState(t, 4242)
	injectSend(t, func(pid int) error {
		if pid != 4242 {
			t.Errorf("sendDisconnect pid = %d, want 4242", pid)
		}
		return state.Clear() // 模拟连接进程完成优雅清理
	})

	if err := runDisconnect(newDisconnectTestCmd(context.Background()), nil); err != nil {
		t.Fatalf("runDisconnect() 失败: %v", err)
	}
}

// TestDisconnectSendFailureIncludesAdvice 覆盖发送失败时错误包含 Advice()，
// 且 ErrNoListener 仍在错误链中可被 errors.Is 识别。
func TestDisconnectSendFailureIncludesAdvice(t *testing.T) {
	setupDisconnectState(t, 4242)
	injectSend(t, func(int) error {
		return fmt.Errorf("%w: pipe not found", disconnectsignal.ErrNoListener)
	})

	err := runDisconnect(newDisconnectTestCmd(context.Background()), nil)
	if err == nil {
		t.Fatal("发送失败时应返回错误")
	}
	if !errors.Is(err, disconnectsignal.ErrNoListener) {
		t.Fatalf("错误应保留 ErrNoListener 错误链, 实际 %v", err)
	}
	if !strings.Contains(err.Error(), disconnectsignal.Advice()) {
		t.Fatalf("错误文案应包含平台化 Advice(), 实际 %q", err.Error())
	}
}

// TestDisconnectInvalidPID 覆盖状态中 PID 非法时不发送任何断开请求。
func TestDisconnectInvalidPID(t *testing.T) {
	setupDisconnectState(t, 0)
	injectSend(t, func(int) error {
		t.Fatal("PID 非法时不应调用 sendDisconnect")
		return nil
	})

	err := runDisconnect(newDisconnectTestCmd(context.Background()), nil)
	if err == nil || !strings.Contains(err.Error(), "PID 非法") {
		t.Fatalf("期望 PID 非法错误, 实际 %v", err)
	}
}

// TestDisconnectStateMissing 覆盖状态文件不存在（当前未连接）的错误分支。
func TestDisconnectStateMissing(t *testing.T) {
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(t.TempDir(), "missing.json"))
	injectSend(t, func(int) error {
		t.Fatal("状态缺失时不应调用 sendDisconnect")
		return nil
	})

	err := runDisconnect(newDisconnectTestCmd(context.Background()), nil)
	if err == nil || !strings.Contains(err.Error(), "无法读取连接状态") {
		t.Fatalf("期望状态缺失错误, 实际 %v", err)
	}
}

// TestDisconnectContextCancel 覆盖轮询期间 context 被取消 → 返回「已取消」。
func TestDisconnectContextCancel(t *testing.T) {
	setupDisconnectState(t, 4242)
	injectSend(t, func(int) error { return nil }) // 不清状态，进入轮询

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	err := runDisconnect(newDisconnectTestCmd(ctx), nil)
	if err == nil || !strings.Contains(err.Error(), "已取消") {
		t.Fatalf("期望已取消错误, 实际 %v", err)
	}
}

// TestDisconnectTimeout 覆盖轮询超时路径：状态始终存在，等待 config.DisconnectTimeout 秒后
// 返回平台中立文案（不含 Windows 上不存在的 ps 命令）。-short 模式跳过以免拖慢 CI。
func TestDisconnectTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("超时用例需等待 config.DisconnectTimeout 秒")
	}
	setupDisconnectState(t, 4242)
	injectSend(t, func(int) error { return nil })

	start := time.Now()
	err := runDisconnect(newDisconnectTestCmd(context.Background()), nil)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "等待清理超时") {
		t.Fatalf("期望超时错误, 实际 %v", err)
	}
	if !strings.Contains(err.Error(), "请在连接窗口按 Ctrl+C") {
		t.Fatalf("超时文案应为平台中立, 实际 %q", err.Error())
	}
	if strings.Contains(err.Error(), "ps -p") {
		t.Fatalf("超时文案不应包含 Linux 专有 ps 命令, 实际 %q", err.Error())
	}
	if elapsed < config.DisconnectTimeout*time.Second {
		t.Fatalf("超时过早返回: 耗时 %v", elapsed)
	}
}

// ---- Q4：重连态下的 disconnect 语义 ----

// setupDisconnectReconnectingState 写入处于重连中的 state，模拟 Runner 在退避间隙维持的 state。
func setupDisconnectReconnectingState(t *testing.T, pid int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	t.Setenv("GOVPN_STATE_PATH", path)
	if err := state.Save(&state.ConnState{
		PID: pid, Server: "vpn.example.com:443",
		LinkStatus: state.LinkReconnecting, ReconnectAttempt: 1, ReconnectMaxAttempts: 5,
	}); err != nil {
		t.Fatalf("保存重连态测试状态失败: %v", err)
	}
}

// TestDisconnectReconnectingSuccess 覆盖重连间隙期：发信号成功 → Runner 终止整轮循环并清 state
// → !Exists() 轮询结束 → 返回 0；同时断言补加了重连态日志文案。
func TestDisconnectReconnectingSuccess(t *testing.T) {
	setupDisconnectReconnectingState(t, 4242)
	injectSend(t, func(pid int) error {
		if pid != 4242 {
			t.Errorf("sendDisconnect pid = %d, want 4242", pid)
		}
		return state.Clear() // 模拟 Runner 收到信号后终止整轮重连并清 state
	})

	logs := captureLogger(t)
	if err := runDisconnect(newDisconnectTestCmd(context.Background()), nil); err != nil {
		t.Fatalf("重连态 runDisconnect 应返回成功: %v", err)
	}
	if state.Exists() {
		t.Fatal("断开后 state 应被清除")
	}
	if !strings.Contains(logs(), "自动重连中") {
		t.Errorf("重连态应补充断开日志文案, 实际日志: %s", logs())
	}
}

// TestDisconnectReconnectingDeadProcess 覆盖重连态下发信号遇到"进程已死"：
// 仍走既有死进程兜底清理分支，返回 0（进程已死分支零回归）。
func TestDisconnectReconnectingDeadProcess(t *testing.T) {
	setupDisconnectReconnectingState(t, 71926)
	injectSend(t, func(int) error { return errors.New("disconnect: os: process already finished") })

	cleanedPID := 0
	orig := cleanupAfterDeadProcess
	cleanupAfterDeadProcess = func(st *state.ConnState) {
		cleanedPID = st.PID
		_ = state.Clear()
	}
	t.Cleanup(func() { cleanupAfterDeadProcess = orig })

	if err := runDisconnect(newDisconnectTestCmd(context.Background()), nil); err != nil {
		t.Fatalf("重连态进程已死应返回成功: %v", err)
	}
	if cleanedPID != 71926 {
		t.Fatalf("死进程兜底清理未执行, cleanedPID=%d", cleanedPID)
	}
	if state.Exists() {
		t.Fatal("死进程清理后 state 应被清除")
	}
}
