//go:build !windows

package disconnectsignal

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestUnixServeIsNoOp 验证 Unix 上 Serve 为空操作，stop 可重复调用且不触发回调。
func TestUnixServeIsNoOp(t *testing.T) {
	called := false
	stop, err := Serve(12345, func(string) { called = true })
	if err != nil {
		t.Fatalf("Serve() 应无错误, 实际 %v", err)
	}
	if stop == nil {
		t.Fatal("Serve() 应返回非空 stop")
	}
	stop()
	stop() // 幂等
	if called {
		t.Fatal("Unix Serve 不应触发 onShutdown")
	}
}

// TestUnixAdvice 验证 Unix 排障文案存在且包含 Ctrl+C 兜底指引。
func TestUnixAdvice(t *testing.T) {
	adv := Advice()
	if strings.TrimSpace(adv) == "" {
		t.Fatal("Advice() 不应为空")
	}
	if !strings.Contains(adv, "Ctrl+C") {
		t.Fatalf("Advice() 应包含 Ctrl+C 指引, 实际 %q", adv)
	}
}

// TestUnixSendToMissingProcess 验证向一个极大（不存在的）PID 发 SIGTERM 会返回错误。
// 选用的 PID 远超常见 pid_max，绝不会误伤任何真实进程。
func TestUnixSendToMissingProcess(t *testing.T) {
	err := Send(2_000_000_000)
	if err == nil {
		t.Fatal("向不存在的进程发 SIGTERM 应返回错误")
	}
	if !strings.Contains(err.Error(), "SIGTERM") {
		t.Fatalf("错误文案应保持历史 SIGTERM 表述, 实际 %q", err.Error())
	}
}

// TestUnixSendErrorTextStable 锁定 Unix Send 的错误文案前缀，确保 Linux 零回退：
// 与改造前 disconnect.go 的逐字表述 "向进程 %d 发送 SIGTERM 失败（进程可能已退出）" 一致。
func TestUnixSendErrorTextStable(t *testing.T) {
	const missingPID = 2_000_000_000
	err := Send(missingPID)
	if err == nil {
		t.Fatal("向不存在的进程发 SIGTERM 应返回错误")
	}
	wantPrefix := fmt.Sprintf("向进程 %d 发送 SIGTERM 失败（进程可能已退出）", missingPID)
	if !strings.HasPrefix(err.Error(), wantPrefix) {
		t.Fatalf("Unix 错误文案不应变化: got %q, want prefix %q", err.Error(), wantPrefix)
	}
}

// TestUnixSendErrorNotErrNoListener 验证 Unix 的 SIGTERM 失败不是 Windows 专属的
// ErrNoListener 语义——确保 cmd 层在 Unix 不会误把普通信号失败当成"管道无监听"。
// 注意：不对 PID 0/-1 调 Send，Unix 下那会向整个进程组/用户所有进程广播 SIGTERM。
func TestUnixSendErrorNotErrNoListener(t *testing.T) {
	err := Send(2_000_000_000)
	if err == nil {
		t.Fatal("向不存在的进程发 SIGTERM 应返回错误")
	}
	if errors.Is(err, ErrNoListener) {
		t.Fatalf("Unix SIGTERM 失败不应包裹 ErrNoListener: %v", err)
	}
}
