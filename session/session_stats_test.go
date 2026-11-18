package session

import (
	"context"
	"io"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/cstp"
	"github.com/govpn/ocserv-go-client/tunnel"
)

// statsTUN / statsData 是最小 TUN 与隧道替身：各预置一包数据，
// 用真实 Forwarder.Run 产生可断言的流量，不触碰任何真实系统资源。
type statsTUN struct {
	mu     sync.Mutex
	readQ  [][]byte
	closed bool
}

func (t *statsTUN) Read(p []byte) (int, error) {
	t.mu.Lock()
	if len(t.readQ) > 0 {
		d := t.readQ[0]
		t.readQ = t.readQ[1:]
		t.mu.Unlock()
		return copy(p, d), nil
	}
	closed := t.closed
	t.mu.Unlock()
	if closed {
		return 0, io.EOF
	}
	time.Sleep(time.Millisecond)
	return 0, nil
}
func (t *statsTUN) Write(p []byte) (int, error) { return len(p), nil }
func (t *statsTUN) Close() error {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	return nil
}
func (t *statsTUN) Name() string { return "stats-tun" }

type statsData struct {
	mu     sync.Mutex
	readQ  []*cstp.Frame
	closed bool
}

func (d *statsData) ReadFrame() (*cstp.Frame, error) {
	d.mu.Lock()
	if len(d.readQ) > 0 {
		f := d.readQ[0]
		d.readQ = d.readQ[1:]
		d.mu.Unlock()
		return f, nil
	}
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return nil, io.EOF
	}
	time.Sleep(time.Millisecond)
	return nil, nil
}
func (d *statsData) WriteFrame(*cstp.Frame) error { return nil }
func (d *statsData) Close() error {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	return nil
}
func (d *statsData) MTU() int     { return 1500 }
func (d *statsData) Kind() string { return "cstp" }

// TestSnapshotExposesLiveForwarderStats 验证 Snapshot 每次读取都从 forwarder 取最新累计值：
// 未接入时为 0；转发产生流量后 rx=下载、tx=上传 精确透传到 WebStatus。
// 这正是 GET /api/status 能显示真实字节数的端到端保障。
func TestSnapshotExposesLiveForwarderStats(t *testing.T) {
	s := New(&config.Config{})
	s.connStart = time.Now()
	s.publishSnapshot(true)

	if got := s.Snapshot(); got.RXBytes != 0 || got.TXBytes != 0 {
		t.Fatalf("未接入 forwarder 时计数应为 0, 实际 rx=%d tx=%d", got.RXBytes, got.TXBytes)
	}

	tun := &statsTUN{readQ: [][]byte{{0x45, 0x00, 0x01}}}                           // 上行 3 字节
	data := &statsData{readQ: []*cstp.Frame{cstp.NewDataFrame([]byte{0x45, 0x02})}} // 下行 2 字节
	fw := tunnel.NewForwarder(tun, data, data, time.Hour)
	s.forwarder.Store(fw)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- fw.Run(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := s.Snapshot()
		if snap.RXBytes == 2 && snap.TXBytes == 3 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	snap := s.Snapshot()
	if !snap.Connected || snap.RXBytes != 2 || snap.TXBytes != 3 {
		t.Fatalf("Snapshot = (connected=%v rx=%d tx=%d), 期望 (true, 2, 3)",
			snap.Connected, snap.RXBytes, snap.TXBytes)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Forwarder.Run 未按时退出，疑似 goroutine 泄漏")
	}
}

// TestSnapshotTrafficResetAfterClose 验证「断线归零」：先用真实 Forwarder.Run 产生流量，
// 再 Close() 断开，Snapshot 的 rx_bytes/tx_bytes 必须归零且 connected=false。
// 覆盖 QA 观察项：旧实现只 publishSnapshot(false) 不清 forwarder，
// Snapshot 仍从存活的 forwarder 读到上次会话累计流量，页面断线后不归零。
func TestSnapshotTrafficResetAfterClose(t *testing.T) {
	// 隔离 PID/状态路径，避免 Close 里的 daemon.RemovePID 触碰真实文件。
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(t.TempDir(), "state.json"))

	s := New(&config.Config{})
	s.connStart = time.Now()
	s.publishSnapshot(true)

	tun := &statsTUN{readQ: [][]byte{{0x45, 0x00, 0x01}}}                           // 上行 3 字节
	data := &statsData{readQ: []*cstp.Frame{cstp.NewDataFrame([]byte{0x45, 0x02})}} // 下行 2 字节
	fw := tunnel.NewForwarder(tun, data, data, time.Hour)
	s.forwarder.Store(fw)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- fw.Run(ctx) }()

	// 等待真实流量产生并确认 Snapshot 已透传（rx=2 下载 / tx=3 上传）。
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := s.Snapshot()
		if snap.RXBytes == 2 && snap.TXBytes == 3 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	before := s.Snapshot()
	if before.RXBytes != 2 || before.TXBytes != 3 {
		t.Fatalf("Close 前应已产生流量 (rx=2, tx=3), 实际 rx=%d tx=%d", before.RXBytes, before.TXBytes)
	}

	// 断开：Close 内部先 s.forwarder.Store(nil) 再 publishSnapshot(false)。
	if err := s.Close(); err != nil {
		t.Fatalf("Close() 失败: %v", err)
	}

	// 关键断言：断线后流量归零、状态为 disconnected。
	after := s.Snapshot()
	if after.Connected {
		t.Error("Close() 后快照应为断开态")
	}
	if after.RXBytes != 0 || after.TXBytes != 0 {
		t.Fatalf("Close() 后流量应归零, 实际 rx=%d tx=%d", after.RXBytes, after.TXBytes)
	}

	// 收敛转发 goroutine，避免泄漏（Close 只清指针，不直接停 Run）。
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Forwarder.Run 未按时退出，疑似 goroutine 泄漏")
	}
}
