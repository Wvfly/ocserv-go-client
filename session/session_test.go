package session

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/platform"
)

// restoreErrPlatform 是只关注 Restore 返回错误的 mock Platform，
// 其余方法返回零值，仅用于验证 Close 的错误归一逻辑。
type restoreErrPlatform struct {
	restoreErr error
	restoreN   int
}

func (p *restoreErrPlatform) Name() string                                      { return "mock" }
func (p *restoreErrPlatform) CheckPrivilege() error                             { return nil }
func (p *restoreErrPlatform) CreateTUN(string, int) (platform.TUNDevice, error) { return nil, nil }
func (p *restoreErrPlatform) ConfigureAddress(platform.TUNDevice, net.IP, net.IPMask) error {
	return nil
}
func (p *restoreErrPlatform) SetMTU(platform.TUNDevice, int) error              { return nil }
func (p *restoreErrPlatform) AddRoutes(platform.TUNDevice, []model.Route) error { return nil }
func (p *restoreErrPlatform) SetDNS(model.DNSConfig) error                      { return nil }
func (p *restoreErrPlatform) Restore() error {
	p.restoreN++
	return p.restoreErr
}

var _ platform.Platform = (*restoreErrPlatform)(nil)

// TestCloseIgnoresAlreadyClosed 验证 forwarder 提前关 TUN 后，
// Restore 返回 os.ErrClosed / "file already closed" 被幂等归一，不再产生清理错误。
func TestCloseIgnoresAlreadyClosed(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"os.ErrClosed", os.ErrClosed},
		{"wrapped os.ErrClosed", fmt.Errorf("close tun: %w", os.ErrClosed)},
		{"literal already closed", errors.New("close tun: file already closed")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pf := &restoreErrPlatform{restoreErr: tc.err}
			s := New(&config.Config{})
			s.pf = pf
			// 不设置 stateOK/data/control，聚焦 pf.Restore 分支。
			if err := s.Close(); err != nil {
				t.Fatalf("Close() 应归一重复关闭错误, 实际 %v", err)
			}
			if pf.restoreN != 1 {
				t.Fatalf("Restore 调用次数 = %d, 期望 1", pf.restoreN)
			}
			// Close 幂等：第二次调用不再执行 Restore。
			if err := s.Close(); err != nil {
				t.Fatalf("第二次 Close() 应幂等返回 nil, 实际 %v", err)
			}
			if pf.restoreN != 1 {
				t.Fatalf("第二次 Close 不应再调 Restore, 实际 %d", pf.restoreN)
			}
		})
	}
}

// TestClosePropagatesRealRestoreError 验证非「已关闭」类错误仍照常上抛，不被误吞。
func TestClosePropagatesRealRestoreError(t *testing.T) {
	realErr := errors.New("netsh: permission denied")
	pf := &restoreErrPlatform{restoreErr: realErr}
	s := New(&config.Config{})
	s.pf = pf

	err := s.Close()
	if err == nil {
		t.Fatal("真实平台错误应上抛, 实际 nil")
	}
	if !errors.Is(err, realErr) {
		t.Fatalf("Close() err = %v, 期望包含 %v", err, realErr)
	}
}

// TestStartDisconnectMonitorWiresCancel 验证注入的 fake listener 拿到的 onShutdown
// 回调会触发 s.cancel()，多次触发安全，且返回的 stop 由调用方按需关闭。
func TestStartDisconnectMonitorWiresCancel(t *testing.T) {
	orig := startDisconnectListener
	defer func() { startDisconnectListener = orig }()

	var captured func(string)
	stopCalls := 0
	startDisconnectListener = func(pid int, onShutdown func(string)) (func(), error) {
		if pid <= 0 {
			t.Errorf("pid = %d, 期望正整数", pid)
		}
		captured = onShutdown
		return func() { stopCalls++ }, nil
	}

	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(&config.Config{})
	s.cancel = cancel

	stop, err := s.startDisconnectMonitor()
	if err != nil {
		t.Fatalf("startDisconnectMonitor() 失败: %v", err)
	}
	if stop == nil {
		t.Fatal("应返回非空 stop")
	}
	if captured == nil {
		t.Fatal("onShutdown 回调未传给 fake listener")
	}

	captured("named-pipe")
	select {
	case <-runCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("onShutdown 未触发 s.cancel()")
	}

	// 多次/并发到达时 context.CancelFunc 幂等，不应 panic。
	captured("named-pipe")
	captured("signal")
	captured("named-pipe")

	stop()
	if stopCalls != 1 {
		t.Fatalf("stop 调用次数 = %d, 期望 1", stopCalls)
	}
}

// TestStartDisconnectMonitorConcurrentShutdown 验证多个 shutdown 回调并发到达
// （模拟 Windows 多条管道连接 + Ctrl+C 同时触发）时 context 取消幂等、不 panic。
func TestStartDisconnectMonitorConcurrentShutdown(t *testing.T) {
	orig := startDisconnectListener
	defer func() { startDisconnectListener = orig }()

	var captured func(string)
	startDisconnectListener = func(_ int, onShutdown func(string)) (func(), error) {
		captured = onShutdown
		return func() {}, nil
	}

	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(&config.Config{})
	s.cancel = cancel
	if _, err := s.startDisconnectMonitor(); err != nil {
		t.Fatalf("startDisconnectMonitor() 失败: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				captured("named-pipe")
			} else {
				captured("signal")
			}
		}(i)
	}
	wg.Wait()
	select {
	case <-runCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("并发回调未触发 cancel")
	}
}

// TestStartDisconnectMonitorPropagatesError 验证监听启动失败时错误被包裹上报，
// 且保留原错误链（errors.Is 可判定）。
func TestStartDisconnectMonitorPropagatesError(t *testing.T) {
	orig := startDisconnectListener
	defer func() { startDisconnectListener = orig }()

	wantErr := errors.New("create pipe failed")
	startDisconnectListener = func(int, func(string)) (func(), error) { return nil, wantErr }

	s := New(&config.Config{})
	stop, err := s.startDisconnectMonitor()
	if stop != nil {
		t.Fatal("失败时不应返回 stop")
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, 期望包含 %v", err, wantErr)
	}
}

// TestStartDisconnectMonitorNilStop 验证注入实现返回 nil stop 时被归一为 no-op，
// 避免 Connect 的 defer 调用 panic。
func TestStartDisconnectMonitorNilStop(t *testing.T) {
	orig := startDisconnectListener
	defer func() { startDisconnectListener = orig }()

	startDisconnectListener = func(int, func(string)) (func(), error) { return nil, nil }
	s := New(&config.Config{})
	stop, err := s.startDisconnectMonitor()
	if err != nil {
		t.Fatalf("startDisconnectMonitor() 失败: %v", err)
	}
	if stop == nil {
		t.Fatal("nil stop 应被归一为 no-op")
	}
	stop() // 不应 panic
}
