package cmd

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/disconnectsignal"
	"github.com/govpn/ocserv-go-client/state"
)

// TestDisconnectDeadProcessCleansResidual 覆盖真机现场：sendDisconnect 报
// "process already finished" 时转为残留清理 + 清 state，并返回成功（退出码 0）。
func TestDisconnectDeadProcessCleansResidual(t *testing.T) {
	setupDisconnectState(t, 71926)
	injectSend(t, func(int) error {
		return errors.New("disconnect: os: process already finished: stage=cmd")
	})

	cleanedPID := 0
	orig := cleanupAfterDeadProcess
	cleanupAfterDeadProcess = func(st *state.ConnState) {
		cleanedPID = st.PID
		_ = state.Clear() // fake 清理：模拟清 state
	}
	t.Cleanup(func() { cleanupAfterDeadProcess = orig })

	out := captureCommandStdout(t, func() {
		if err := runDisconnect(newDisconnectTestCmd(context.Background()), nil); err != nil {
			t.Fatalf("进程已死应返回成功, 实际 %v", err)
		}
	})
	if cleanedPID != 71926 {
		t.Fatalf("残留清理未被执行, cleanedPID=%d", cleanedPID)
	}
	if state.Exists() {
		t.Fatal("状态文件未被清除")
	}
	if !strings.Contains(out, "连接进程已退出") || !strings.Contains(out, "已清理残留网络配置") {
		t.Fatalf("缺少中文处置反馈: %q", out)
	}
}

// TestDisconnectOtherErrorStillFails 验证真正的其它错误（如 ErrNoListener）
// 仍按原逻辑报错、保留错误链与 Advice，且不触发残留清理（既有测试零回退）。
func TestDisconnectOtherErrorStillFails(t *testing.T) {
	setupDisconnectState(t, 71926)
	injectSend(t, func(int) error {
		return fmt.Errorf("%w: pipe not found", disconnectsignal.ErrNoListener)
	})
	called := false
	orig := cleanupAfterDeadProcess
	cleanupAfterDeadProcess = func(*state.ConnState) { called = true }
	t.Cleanup(func() { cleanupAfterDeadProcess = orig })

	err := runDisconnect(newDisconnectTestCmd(context.Background()), nil)
	if err == nil {
		t.Fatal("真错误应返回失败")
	}
	if !errors.Is(err, disconnectsignal.ErrNoListener) {
		t.Fatalf("错误链应保留 ErrNoListener: %v", err)
	}
	if !strings.Contains(err.Error(), disconnectsignal.Advice()) {
		t.Fatalf("错误应包含 Advice: %v", err)
	}
	if called {
		t.Fatal("非死进程错误不应触发残留清理")
	}
}

// TestDisconnectDeadProcessIgnorePIDProbe 验证判定只依据错误文本：
// 即使 fake 检查器认为 PID 不存在，ErrNoListener 也不被误判为"进程已死"。
func TestDisconnectDeadProcessIgnorePIDProbe(t *testing.T) {
	setupDisconnectState(t, 71926)
	injectSend(t, func(int) error { return errors.New("连接进程未响应断开请求: pipe not found") })
	called := false
	orig := cleanupAfterDeadProcess
	cleanupAfterDeadProcess = func(*state.ConnState) { called = true }
	t.Cleanup(func() { cleanupAfterDeadProcess = orig })

	if err := runDisconnect(newDisconnectTestCmd(context.Background()), nil); err == nil {
		t.Fatal("管道未响应不是死进程信号，应报错")
	}
	if called {
		t.Fatal("不应触发残留清理")
	}
}
