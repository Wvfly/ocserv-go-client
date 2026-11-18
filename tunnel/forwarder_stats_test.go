package tunnel

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/cstp"
)

// TestForwarderStatsDirection 验证字节计数方向与数值：
// TUN → 隧道是上行(tx，上传)，隧道 → TUN 是下行(rx，下载)；
// DPD 等控制帧被 downloop 分流，绝不能计入 rx。
func TestForwarderStatsDirection(t *testing.T) {
	tun := &mockTUN{readQ: [][]byte{
		{0x45, 0x00, 0x00, 0x1c},       // 上行 4 字节
		{0x45, 0x00, 0x00, 0x1c, 0x01}, // 上行 5 字节
	}}
	data := &mockTunnel{kind: "cstp", mtu: 1500, readQ: []*cstp.Frame{
		cstp.NewDataFrame([]byte{0x45, 0x00, 0x00, 0x28, 0x01}), // 下行 5 字节
		cstp.NewDPDFrame(),                          // 控制帧：不计
		cstp.NewDataFrame([]byte{0x45, 0x01, 0x02}), // 下行 3 字节
	}}
	f := NewForwarder(tun, data, data, time.Hour)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); f.uploop(ctx, func(error) {}) }()
	go func() { defer wg.Done(); f.downloop(ctx, func(error) {}) }()

	// downloop 读空队列后会退出；uploop 则阻塞在 tun.Read，
	// 因此先轮询等计数稳定，再 cancel 并 Close TUN 唤醒它。
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rx, tx := f.Stats()
		if rx == 8 && tx == 9 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	_ = tun.Close()
	wg.Wait()

	rx, tx := f.Stats()
	if rx != 8 || tx != 9 {
		t.Fatalf("Stats() = (rx=%d, tx=%d), 期望 (8, 9)：rx=下载、tx=上传", rx, tx)
	}
	// data 与 control 是同一 mock：DPD_OUT 会额外回一帧 DPD_RESP 到该通道，
	// 它不经过 uploop、不计入 tx，因此这里只统计 PktData 数据帧。
	dataFrames := 0
	for _, fr := range data.writtenFrames() {
		if fr.Type == cstp.PktData {
			dataFrames++
		}
	}
	if dataFrames != 2 {
		t.Fatalf("上行数据帧数 = %d, 期望 2", dataFrames)
	}
	if got := tun.writeCount(); got != 2 {
		t.Fatalf("下行写 TUN 次数 = %d, 期望 2（DPD 不得写 TUN）", got)
	}
}

// TestForwarderStatsConcurrent 验证真实 uploop/downloop 并发转发、Web handler 并发读
// Stats 时计数精确、无 panic、无丢失。此前版本直接调 f.txBytes.Add/rxBytes.Add，
// 只覆盖原子计数器本身而绕开了转发路径，无法发现“计数器挂在错误的循环里”这类
// 回归；这里改为用预置队列驱动两个真实循环。
func TestForwarderStatsConcurrent(t *testing.T) {
	const (
		packets    = 8 * 200
		payloadLen = 16
	)
	payload := bytes.Repeat([]byte{0x45}, payloadLen)
	tun := &mockTUN{readQ: make([][]byte, packets)}
	data := &mockTunnel{kind: "cstp", mtu: 1500, readQ: make([]*cstp.Frame, packets)}
	for i := 0; i < packets; i++ {
		tun.readQ[i] = append([]byte(nil), payload...)
		data.readQ[i] = cstp.NewDataFrame(payload)
	}
	f := NewForwarder(tun, data, data, time.Hour)

	stop := make(chan struct{})
	var readers sync.WaitGroup
	for i := 0; i < 4; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = f.Stats() // 并发读不应 panic 或读到撕裂值
				}
			}
		}()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var loops sync.WaitGroup
	loops.Add(2)
	go func() { defer loops.Done(); f.uploop(ctx, func(error) {}) }()
	go func() { defer loops.Done(); f.downloop(ctx, func(error) {}) }()

	want := uint64(packets * payloadLen)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rx, tx := f.Stats()
		if rx == want && tx == want {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	_ = tun.Close() // 唤醒 uploop 阻塞的 Read
	loops.Wait()
	close(stop)
	readers.Wait()

	rx, tx := f.Stats()
	if rx != want || tx != want {
		t.Fatalf("真实转发循环并发计数 rx=%d tx=%d, 期望各 %d", rx, tx, want)
	}
	if got := tun.writeCount(); got != packets {
		t.Fatalf("下行写 TUN 次数 = %d, 期望 %d", got, packets)
	}
	if got := len(data.writtenFrames()); got != packets {
		t.Fatalf("上行写数据帧数 = %d, 期望 %d", got, packets)
	}
}

// TestForwarderStatsNilSafe 验证 nil Forwarder 的 Stats 安全返回零值，
// 便于 Session 在转发器尚未创建时直接调用而不必判空。
func TestForwarderStatsNilSafe(t *testing.T) {
	var f *Forwarder
	rx, tx := f.Stats()
	if rx != 0 || tx != 0 {
		t.Fatalf("nil Forwarder 应返回 (0,0)，实际 (%d,%d)", rx, tx)
	}
}
