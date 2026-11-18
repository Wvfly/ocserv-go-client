package session

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/config"
)

// TestQACloseAlreadyClosedWithDevicePath 模拟真实 water 设备错误文本
// （带 /dev/net/tun 路径前缀）——只要含 "already closed" 就归一为成功，
// 避免 forwarder 提前关 TUN 后 session.Close 误报「清理时发生错误」。
func TestQACloseAlreadyClosedWithDevicePath(t *testing.T) {
	pf := &restoreErrPlatform{restoreErr: errors.New("close /dev/net/tun: file already closed")}
	s := New(&config.Config{})
	s.pf = pf

	if err := s.Close(); err != nil {
		t.Fatalf("Close() 应归一带路径前缀的 already closed, 实际 %v", err)
	}
	if pf.restoreN != 1 {
		t.Fatalf("Restore 调用次数 = %d, 期望 1", pf.restoreN)
	}
	// Close 幂等：第二次调用不再执行 Restore，也不报错。
	if err := s.Close(); err != nil {
		t.Fatalf("第二次 Close() 应幂等返回 nil, 实际 %v", err)
	}
	if pf.restoreN != 1 {
		t.Fatalf("第二次 Close 不应重复 Restore, 实际 %d", pf.restoreN)
	}
}

// TestQAOnShutdownAndCloseCleanupOnce 验证新断开回调与既有 Close()/watchSignals()
// 并存时，多次 cancel 触发与多次 Close 调用仍只执行一次平台清理（幂等三件套）。
func TestQAOnShutdownAndCloseCleanupOnce(t *testing.T) {
	orig := startDisconnectListener
	defer func() { startDisconnectListener = orig }()

	var captured func(string)
	startDisconnectListener = func(pid int, onShutdown func(string)) (func(), error) {
		captured = onShutdown
		return func() {}, nil
	}

	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pf := &restoreErrPlatform{}
	s := New(&config.Config{})
	s.cancel = cancel
	s.pf = pf

	if _, err := s.startDisconnectMonitor(); err != nil {
		t.Fatalf("startDisconnectMonitor() 失败: %v", err)
	}
	if captured == nil {
		t.Fatal("onShutdown 未注入")
	}

	// 模拟 Windows shutdown 命令 + Unix SIGTERM + Windows Ctrl+C 同时/重复到达。
	for _, reason := range []string{"named-pipe", "signal", "named-pipe"} {
		captured(reason)
	}
	select {
	case <-runCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("回调未触发 cancel")
	}

	// 多次 Close（模拟 defer Close + 外部显式 Close）只应清理一次。
	for i := 0; i < 3; i++ {
		if err := s.Close(); err != nil {
			t.Fatalf("第 %d 次 Close() 失败: %v", i+1, err)
		}
	}
	if pf.restoreN != 1 {
		t.Fatalf("Restore 调用次数 = %d, 期望 1", pf.restoreN)
	}
}
