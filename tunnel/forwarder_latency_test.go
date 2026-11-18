package tunnel

import (
	"context"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/cstp"
)

// dpdNotifyTunnel 在 mockTunnel 基础上，于写出 DPD_OUT 时通过 channel 通知测试。
// 这样能确定性地驱动「心跳真正发出 → 收到服务端响应」的完整真实路径，
// 而不必在测试里直接篡改转发器的私有字段。
type dpdNotifyTunnel struct {
	*mockTunnel
	onOut chan struct{}
}

func (d *dpdNotifyTunnel) WriteFrame(f *cstp.Frame) error {
	if err := d.mockTunnel.WriteFrame(f); err != nil {
		return err
	}
	if f.Type == cstp.PktDPDOut {
		select {
		case d.onOut <- struct{}{}:
		default:
		}
	}
	return nil
}

// fireOneHeartbeat 启动一个短周期心跳，等首个 DPD_OUT 真正写出后立即停止心跳，
// 返回已记录的请求时刻。停心跳是为了后续注入响应时不会被下一拍覆盖 dpdSentAt。
func fireOneHeartbeat(t *testing.T, f *Forwarder, out <-chan struct{}) int64 {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.heartbeat(ctx, func(error) {})
	}()
	t.Cleanup(func() { cancel(); <-done })

	select {
	case <-out:
	case <-time.After(2 * time.Second):
		cancel()
		<-done
		t.Fatal("2s 内未见 DPD_OUT 写出")
	}
	cancel()
	<-done
	sentAt := f.dpdSentAt.Load()
	if sentAt == 0 {
		t.Fatal("DPD_OUT 写成功后应记录 dpdSentAt")
	}
	return sentAt
}

// TestLatencyFromDPDRTT 验证真实心跳路径：发出的 DPD_OUT 记录时刻，
// 收到服务端回送的 DPD_RESP 后算出合理 RTT，且控制帧不写 TUN、响应被消费。
func TestLatencyFromDPDRTT(t *testing.T) {
	tun := &mockTUN{}
	ctrl := &dpdNotifyTunnel{
		mockTunnel: &mockTunnel{kind: "cstp", mtu: 1500, blockRead: true},
		onOut:      make(chan struct{}, 1),
	}
	f := NewForwarder(tun, ctrl, ctrl, 30*time.Millisecond)
	if got := f.LatencyMS(); got != 0 {
		t.Fatalf("初始 LatencyMS 应为 0, 实际 %d", got)
	}
	fireOneHeartbeat(t, f, ctrl.onOut)

	frames := ctrl.writtenFrames()
	if len(frames) == 0 || frames[0].Type != cstp.PktDPDOut {
		t.Fatalf("期望写出 PktDPDOut, 实际 %+v", frames)
	}

	// 模拟链路往返耗时后收到服务端回送的响应。
	const rttWait = 25 * time.Millisecond
	time.Sleep(rttWait)
	if fatal := f.handleControl(cstp.NewDPDResponseFrame(), func(error) {}); fatal {
		t.Fatal("DPD_RESP 不应触发致命断开")
	}
	got := f.LatencyMS()
	if got < 20 || got > 500 {
		t.Fatalf("DPD RTT = %dms, 期望约 %dms（允许调度误差）", got, rttWait/time.Millisecond)
	}
	if f.dpdSentAt.Load() != 0 {
		t.Fatal("收到响应后应清空 dpdSentAt，避免一次发送被重复计数")
	}
	if tun.writeCount() != 0 {
		t.Fatalf("DPD 控制帧绝不能写 TUN, 实际 %d 次", tun.writeCount())
	}
}

// TestLatencyIgnoresServerDPDOutAndDuplicateResp 验证只认 PktDPDResp：
// 服务端主动发来的 PktDPDOut 只回响应、不计时，也不消费在途请求；
// 重复到达的第二个响应不得改写已测得的值。
func TestLatencyIgnoresServerDPDOutAndDuplicateResp(t *testing.T) {
	tun := &mockTUN{}
	ctrl := &dpdNotifyTunnel{
		mockTunnel: &mockTunnel{kind: "cstp", mtu: 1500},
		onOut:      make(chan struct{}, 1),
	}
	f := NewForwarder(tun, ctrl, ctrl, 30*time.Millisecond)
	sentAt := fireOneHeartbeat(t, f, ctrl.onOut)

	f.handleControl(cstp.NewDPDFrame(), func(error) {}) // 服务端发来的 DPD_OUT
	if got := f.LatencyMS(); got != 0 {
		t.Fatalf("收到服务端 DPD_OUT 不应产生 RTT, 实际 %dms", got)
	}
	if f.dpdSentAt.Load() != sentAt {
		t.Fatal("服务端 DPD_OUT 不得消费我们在途的请求时刻")
	}
	frames := ctrl.writtenFrames()
	if last := frames[len(frames)-1]; last.Type != cstp.PktDPDResp {
		t.Fatalf("服务端 DPD_OUT 应回 DPD_RESP, 实际 type=%d", last.Type)
	}

	// 首个响应正常计时。
	time.Sleep(10 * time.Millisecond)
	f.handleControl(cstp.NewDPDResponseFrame(), func(error) {})
	first := f.LatencyMS()
	if first == 0 {
		t.Fatal("DPD_RESP 应产生有效 RTT")
	}

	// 重复/迟到的第二个响应已被消费，不得改写读数。
	time.Sleep(30 * time.Millisecond)
	f.handleControl(cstp.NewDPDResponseFrame(), func(error) {})
	if got := f.LatencyMS(); got != first {
		t.Fatalf("重复响应不得改写 RTT: 期望 %dms, 实际 %dms", first, got)
	}
}

// TestLatencyNoInFlightRequest 验证没有发送记录时收到响应不产生读数。
func TestLatencyNoInFlightRequest(t *testing.T) {
	f := NewForwarder(&mockTUN{}, &mockTunnel{kind: "cstp"}, &mockTunnel{kind: "cstp"}, time.Hour)
	for i := 0; i < 3; i++ {
		f.handleControl(cstp.NewDPDResponseFrame(), func(error) {})
	}
	if got := f.LatencyMS(); got != 0 {
		t.Fatalf("无在途请求时 LatencyMS 应为 0, 实际 %d", got)
	}
}

// TestLatencyFiltersAbnormalRTT 验证异常样本（超大 RTT、时钟回拨）被过滤，
// 且不会把上一次有效读数清掉。
func TestLatencyFiltersAbnormalRTT(t *testing.T) {
	cases := []struct {
		name   string
		sentAt int64
	}{
		{"超时样本", time.Now().Add(-2 * time.Hour).UnixNano()},
		{"时钟回拨", time.Now().Add(time.Hour).UnixNano()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := NewForwarder(&mockTUN{}, &mockTunnel{kind: "cstp"}, &mockTunnel{kind: "cstp"}, time.Hour)
			f.latencyMS.Store(42) // 上一次有效读数，异常样本不应改变它
			f.dpdSentAt.Store(tc.sentAt)
			f.handleControl(cstp.NewDPDResponseFrame(), func(error) {})
			if got := f.LatencyMS(); got != 42 {
				t.Fatalf("异常 RTT 应被过滤并保留旧值 42, 实际 %d", got)
			}
			if f.dpdSentAt.Load() != 0 {
				t.Fatal("异常样本同样应消费在途时刻，避免污染后续测量")
			}
		})
	}
}

// TestLatencyNilSafe 验证 nil Forwarder 的 LatencyMS 安全返回 0。
func TestLatencyNilSafe(t *testing.T) {
	var f *Forwarder
	if got := f.LatencyMS(); got != 0 {
		t.Fatalf("nil Forwarder 应返回 0, 实际 %d", got)
	}
}
