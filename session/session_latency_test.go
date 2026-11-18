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

// rttTunnel 在收到我们发出的 DPD_OUT 后延迟一小段时间回填一个 DPD_RESP。
// 用它驱动真实 Forwarder 的心跳 + 响应处理路径产生 RTT，不改任何生产代码。
type rttTunnel struct {
	mu        sync.Mutex
	readQ     []*cstp.Frame
	closed    bool
	respDelay time.Duration
}

func (d *rttTunnel) ReadFrame() (*cstp.Frame, error) {
	for {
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
	}
}
func (d *rttTunnel) WriteFrame(f *cstp.Frame) error {
	if f.Type == cstp.PktDPDOut {
		go func() {
			// 留出足够时间让 heartbeat 在 WriteFrame 成功后落定 dpdSentAt。
			time.Sleep(d.respDelay)
			d.mu.Lock()
			d.readQ = append(d.readQ, cstp.NewDPDResponseFrame())
			d.mu.Unlock()
		}()
	}
	return nil
}
func (d *rttTunnel) Close() error {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	return nil
}
func (d *rttTunnel) MTU() int     { return 1500 }
func (d *rttTunnel) Kind() string { return "cstp" }

// TestSnapshotExposesLiveLatencyAndResetsOnClose 验证端到端链路：
// 真实 Forwarder 测出 DPD RTT → Snapshot 透传 latency_ms → Close 后归零。
func TestSnapshotExposesLiveLatencyAndResetsOnClose(t *testing.T) {
	// 隔离 PID/状态路径，避免 Close 里的 daemon.RemovePID 触碰真实文件。
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(t.TempDir(), "state.json"))

	s := New(&config.Config{})
	s.connStart = time.Now()
	s.publishSnapshot(true)
	if got := s.Snapshot().LatencyMS; got != 0 {
		t.Fatalf("未接入 forwarder 时 latency_ms 应为 0, 实际 %d", got)
	}

	tun := &statsTUN{} // 无流量：仅让 uploop 空转
	data := &rttTunnel{respDelay: 15 * time.Millisecond}
	fw := tunnel.NewForwarder(tun, data, data, 30*time.Millisecond)
	s.forwarder.Store(fw)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- fw.Run(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s.Snapshot().LatencyMS > 0 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	snap := s.Snapshot()
	if !snap.Connected || snap.LatencyMS == 0 {
		t.Fatalf("Snapshot = (connected=%v latency_ms=%d), 期望 (true, >0)",
			snap.Connected, snap.LatencyMS)
	}

	// Close 先 Store(nil) 再 publish(false)：延迟与流量一样天然归零。
	if err := s.Close(); err != nil {
		t.Fatalf("Close() 失败: %v", err)
	}
	after := s.Snapshot()
	if after.Connected {
		t.Error("Close() 后快照应为断开态")
	}
	if after.LatencyMS != 0 {
		t.Fatalf("Close() 后 latency_ms 应归零, 实际 %d", after.LatencyMS)
	}

	// 收敛转发 goroutine，避免泄漏（Close 只清指针，不直接停 Run）。
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Forwarder.Run 未按时退出，疑似 goroutine 泄漏")
	}
}
