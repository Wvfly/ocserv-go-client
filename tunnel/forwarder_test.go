package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/cstp"
)

// ---- mock TUNDevice：记录写入、可读队列、可注入关闭错误 ----

type mockTUN struct {
	mu       sync.Mutex
	writes   [][]byte
	readQ    [][]byte
	closed   bool
	closeErr error
}

func (m *mockTUN) Read(p []byte) (int, error) {
	m.mu.Lock()
	if len(m.readQ) > 0 {
		d := m.readQ[0]
		m.readQ = m.readQ[1:]
		m.mu.Unlock()
		return copy(p, d), nil
	}
	m.mu.Unlock()
	// 模拟阻塞读：直到被 Close 唤醒。
	for {
		m.mu.Lock()
		closed := m.closed
		m.mu.Unlock()
		if closed {
			return 0, errors.New("tun closed")
		}
		time.Sleep(2 * time.Millisecond)
	}
}
func (m *mockTUN) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writes = append(m.writes, append([]byte(nil), p...))
	return len(p), nil
}
func (m *mockTUN) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closeErr != nil {
		return m.closeErr
	}
	m.closed = true
	return nil
}
func (m *mockTUN) Name() string { return "mock-tun" }
func (m *mockTUN) writeCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.writes)
}
func (m *mockTUN) allWrites() [][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([][]byte, len(m.writes))
	copy(out, m.writes)
	return out
}

// ---- mock Tunnel：预置读队列，记录写帧 ----

type mockTunnel struct {
	mu        sync.Mutex
	readQ     []*cstp.Frame
	written   []*cstp.Frame
	closed    bool
	kind      string
	mtu       int
	blockRead bool
}

func (m *mockTunnel) ReadFrame() (*cstp.Frame, error) {
	for {
		m.mu.Lock()
		if len(m.readQ) > 0 {
			f := m.readQ[0]
			m.readQ = m.readQ[1:]
			m.mu.Unlock()
			return f, nil
		}
		closed := m.closed
		block := m.blockRead
		m.mu.Unlock()
		if closed {
			return nil, errors.New("tunnel closed")
		}
		if !block {
			return nil, io.EOF
		}
		time.Sleep(2 * time.Millisecond)
	}
}
func (m *mockTunnel) WriteFrame(f *cstp.Frame) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.written = append(m.written, &cstp.Frame{Type: f.Type, Payload: append([]byte(nil), f.Payload...)})
	return nil
}
func (m *mockTunnel) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}
func (m *mockTunnel) MTU() int     { return m.mtu }
func (m *mockTunnel) Kind() string { return m.kind }
func (m *mockTunnel) writtenFrames() []*cstp.Frame {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*cstp.Frame, len(m.written))
	copy(out, m.written)
	return out
}
func (m *mockTunnel) isClosed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closed
}

// ---- handleControl 分发矩阵 ----

func TestHandleControlDispatchMatrix(t *testing.T) {
	cases := []struct {
		name      string
		frame     *cstp.Frame
		wantFatal bool
		wantResp  bool
		errIs     error
	}{
		{"dpd out replies resp", &cstp.Frame{Type: cstp.PktDPDOut}, false, true, nil},
		{"dpd resp ignored", &cstp.Frame{Type: cstp.PktDPDResp}, false, false, nil},
		{"keepalive ignored", &cstp.Frame{Type: cstp.PktKeepalive}, false, false, nil},
		{"compressed fatal", &cstp.Frame{Type: cstp.PktCompressed}, true, false, cstp.ErrCompressed},
		{"disconn fatal", &cstp.Frame{Type: cstp.PktDisconn, Payload: []byte{0xb0}}, true, false, nil},
		{"term server fatal", &cstp.Frame{Type: cstp.PktTermServer}, true, false, nil},
		{"unknown ignored", &cstp.Frame{Type: 0x63}, false, false, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tun := &mockTUN{}
			data := &mockTunnel{kind: "cstp", mtu: 1500}
			f := NewForwarder(tun, data, data, time.Hour)

			var gotFatal error
			got := f.handleControl(tc.frame, func(err error) { gotFatal = err })

			if got != tc.wantFatal {
				t.Fatalf("fatal 返回 = %v, 期望 %v", got, tc.wantFatal)
			}
			if tc.wantFatal {
				if gotFatal == nil {
					t.Fatal("期望 fatal 回调，实际 nil")
				}
				if tc.errIs != nil && !errors.Is(gotFatal, tc.errIs) {
					t.Fatalf("fatal err = %v, 期望 errors.Is(_, %v)", gotFatal, tc.errIs)
				}
			} else if gotFatal != nil {
				t.Fatalf("不应 fatal, 实际 %v", gotFatal)
			}

			frames := data.writtenFrames()
			if tc.wantResp {
				if len(frames) != 1 || frames[0].Type != cstp.PktDPDResp || len(frames[0].Payload) != 0 {
					t.Fatalf("期望 1 个空 payload 的 DPD_RESP, 实际 %+v", frames)
				}
			} else if len(frames) != 0 {
				t.Fatalf("不应写帧, 实际 %+v", frames)
			}
			if tun.writeCount() != 0 {
				t.Fatalf("控制帧绝不能写 TUN, 实际 %d 次", tun.writeCount())
			}
		})
	}
}

// ---- downloop：仅 DATA 写 TUN ----

func TestDownloopWritesOnlyDataToTUN(t *testing.T) {
	ipPacket := []byte{0x45, 0x00, 0x00, 0x54}
	frames := []*cstp.Frame{
		cstp.NewDataFrame(ipPacket),
		cstp.NewDPDFrame(),
		cstp.NewDPDResponseFrame(),
		cstp.NewKeepaliveFrame(),
		cstp.NewDataFrame([]byte{0x45, 0x01}),
	}
	tun := &mockTUN{}
	data := &mockTunnel{kind: "cstp", mtu: 1500, readQ: frames}
	f := NewForwarder(tun, data, data, time.Hour)

	// 队列读空后返回 io.EOF 会触发 fatal；用 cancel 使其走「正常退出」分支并忽略。
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.downloop(ctx, func(error) {})

	writes := tun.allWrites()
	if len(writes) != 2 {
		t.Fatalf("TUN 写入次数 = %d, 期望 2（仅 DATA）", len(writes))
	}
	if !bytes.Equal(writes[0], ipPacket) || !bytes.Equal(writes[1], []byte{0x45, 0x01}) {
		t.Fatalf("TUN 写入内容不符: % x", writes)
	}
}

func TestDownloopCompressedTriggersFatal(t *testing.T) {
	tun := &mockTUN{}
	data := &mockTunnel{kind: "cstp", mtu: 1500, readQ: []*cstp.Frame{
		{Type: cstp.PktCompressed, Payload: []byte{0x01}},
	}}
	f := NewForwarder(tun, data, data, time.Hour)

	var gotFatal error
	f.downloop(context.Background(), func(err error) { gotFatal = err })

	if gotFatal == nil || !errors.Is(gotFatal, cstp.ErrCompressed) {
		t.Fatalf("压缩帧应触发 ErrCompressed, 实际 %v", gotFatal)
	}
	if tun.writeCount() != 0 {
		t.Fatalf("压缩帧绝不能写 TUN, 实际 %d", tun.writeCount())
	}
}

// ---- Run：ctx 取消后正常退出并关闭资源 ----

func TestRunContextCancelCleansUp(t *testing.T) {
	tun := &mockTUN{}
	data := &mockTunnel{kind: "cstp", mtu: 1500, blockRead: true}
	f := NewForwarder(tun, data, data, time.Hour)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx) }()
	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("正常取消不应返回错误, 实际 %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run 未在 2s 内退出, 疑似 goroutine 泄漏")
	}
	if !tun.closed {
		t.Error("Run 应关闭 tun 以唤醒阻塞读")
	}
	if !data.isClosed() {
		t.Error("Run 应关闭 data 通道")
	}
}

func TestForwarderDefaults(t *testing.T) {
	f := NewForwarder(&mockTUN{}, &mockTunnel{kind: "cstp"}, &mockTunnel{kind: "cstp"}, 0)
	if f.dpd != 30*time.Second {
		t.Fatalf("dpd 默认值 = %v, 期望 30s", f.dpd)
	}
}
