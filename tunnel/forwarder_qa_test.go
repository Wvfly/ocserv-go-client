package tunnel

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/cstp"
)

// TestQADownloopDPDOutRepliesOnControl 验证 downloop 收到 DPD_OUT 时：
// 回空 payload 的 DPD_RESP 到 control 通道（DTLS 模式下 data != control），
// 且不写 TUN、不写 data 通道。
func TestQADownloopDPDOutRepliesOnControl(t *testing.T) {
	tun := &mockTUN{}
	data := &mockTunnel{kind: "dtls", mtu: 1500, readQ: []*cstp.Frame{{Type: cstp.PktDPDOut}}}
	control := &mockTunnel{kind: "cstp", mtu: 1500}
	f := NewForwarder(tun, data, control, time.Hour)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.downloop(ctx, func(error) {})

	if tun.writeCount() != 0 {
		t.Fatalf("DPD_OUT 不应写 TUN, 实际 %d 次", tun.writeCount())
	}
	frames := control.writtenFrames()
	if len(frames) != 1 || frames[0].Type != cstp.PktDPDResp || len(frames[0].Payload) != 0 {
		t.Fatalf("期望 control 收到 1 个空 payload DPD_RESP, 实际 %+v", frames)
	}
	if len(data.writtenFrames()) != 0 {
		t.Fatalf("不应写 data 通道, 实际 %+v", data.writtenFrames())
	}
}

// TestQAControlLoopDispatchMatrix 验证 DTLS 模式下 controlLoop 的分发矩阵：
// DPD_OUT 回 DPD_RESP；DPD_RESP/KEEPALIVE/未知忽略；COMPRESSED/DISCONN/TERM 触发业务 fatal；
// 全程不写 TUN、不写 data 通道。读空队列后的 io.EOF 是测试夹具信号，不算业务 fatal。
func TestQAControlLoopDispatchMatrix(t *testing.T) {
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
		{"unknown 0x7f ignored", &cstp.Frame{Type: 0x7f}, false, false, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tun := &mockTUN{}
			control := &mockTunnel{kind: "cstp", mtu: 1500, readQ: []*cstp.Frame{tc.frame}}
			data := &mockTunnel{kind: "dtls", mtu: 1500}
			f := NewForwarder(tun, data, control, time.Hour)

			var fatalErr error
			f.controlLoop(context.Background(), func(err error) { fatalErr = err })

			isEOF := errors.Is(fatalErr, io.EOF)
			if tc.wantFatal {
				if fatalErr == nil || isEOF {
					t.Fatalf("期望业务 fatal, 实际 %v", fatalErr)
				}
				if tc.errIs != nil && !errors.Is(fatalErr, tc.errIs) {
					t.Fatalf("fatal err = %v, 期望包含 %v", fatalErr, tc.errIs)
				}
			} else if fatalErr != nil && !isEOF {
				t.Fatalf("不应业务 fatal, 实际 %v", fatalErr)
			}

			if tun.writeCount() != 0 {
				t.Fatalf("控制帧绝不能写 TUN, 实际 %d 次", tun.writeCount())
			}
			if len(data.writtenFrames()) != 0 {
				t.Fatalf("控制帧不应写 data 通道, 实际 %+v", data.writtenFrames())
			}
			frames := control.writtenFrames()
			if tc.wantResp {
				if len(frames) != 1 || frames[0].Type != cstp.PktDPDResp || len(frames[0].Payload) != 0 {
					t.Fatalf("期望 1 个空 payload DPD_RESP, 实际 %+v", frames)
				}
			} else if len(frames) != 0 {
				t.Fatalf("不应写 control 帧, 实际 %+v", frames)
			}
		})
	}
}
