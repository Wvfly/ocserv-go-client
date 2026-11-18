package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/cstp"
)

// l3PacketTUN 模拟 wintun 这类 L3 TUN：一次 Read 对应一个完整 IP 包；
// 若调用方 buffer 小于整包则缓存剩余、下次 Read 继续返回（与修复前的
// windows_tun.go 行为一致）。用它驱动 uploop 才能真实复现“大包被拆成两帧”。
type l3PacketTUN struct {
	packets [][]byte
	pending []byte
}

func (m *l3PacketTUN) Read(p []byte) (int, error) {
	if len(m.pending) > 0 {
		n := copy(p, m.pending)
		m.pending = m.pending[n:]
		return n, nil
	}
	if len(m.packets) == 0 {
		return 0, io.EOF // 无更多包：让 uploop 退出，便于断言已写帧
	}
	pkt := m.packets[0]
	m.packets = m.packets[1:]
	n := copy(p, pkt)
	if n < len(pkt) {
		m.pending = append(m.pending[:0], pkt[n:]...)
	}
	return n, nil
}

func (m *l3PacketTUN) Write(p []byte) (int, error) { return len(p), nil }
func (m *l3PacketTUN) Close() error                { return nil }
func (m *l3PacketTUN) Name() string                { return "l3-packet-tun" }

// TestUploopSendsWholeIPPacketInOneFrame 是本次协议 bug 的回归测试：
// 构造大于隧道 MTU（1472）的完整 IPv4 包（IP 头 Total Length 字段正确），
// 驱动真实 uploop，断言只写出一帧、payload 长度与内容都等于原包。
//
// 修复前 buffer = MTU = 1472，mock 会把 1600 字节包拆成 1472 + 128 两帧，
// 服务端对第一帧写 TUN 报 "Invalid argument"、对第二帧报 "error parsing CSTP data"
// 并踢线；该用例因此在旧代码下必然失败，具备捕获力。
func TestUploopSendsWholeIPPacketInOneFrame(t *testing.T) {
	cases := []struct {
		name string
		size int
	}{
		{"jumbo 1600 > MTU 1472", 1600},
		{"IPv4 Total Length 上限 65535", 65535},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkt := make([]byte, tc.size)
			pkt[0] = 0x45 // IPv4, IHL=5
			binary.BigEndian.PutUint16(pkt[2:4], uint16(tc.size))
			for i := 4; i < len(pkt); i++ {
				pkt[i] = byte(i * 7)
			}

			tun := &l3PacketTUN{packets: [][]byte{pkt}}
			// MTU 故意设为 1472：修复前 buffer 取自 MTU，正是事故配置。
			data := &mockTunnel{kind: "cstp", mtu: 1472}
			f := NewForwarder(tun, data, data, time.Hour)
			f.uploop(context.Background(), func(error) {})

			frames := data.writtenFrames()
			if len(frames) != 1 {
				t.Fatalf("一个完整 IP 包必须只封一帧，实际写出 %d 帧：%v",
					len(frames), frameSizes(frames))
			}
			if frames[0].Type != cstp.PktData {
				t.Fatalf("帧类型 = 0x%02x, 期望 PktData(0)", frames[0].Type)
			}
			if len(frames[0].Payload) != tc.size {
				t.Fatalf("payload 长度 = %d, 期望完整包长 %d", len(frames[0].Payload), tc.size)
			}
			if !bytes.Equal(frames[0].Payload, pkt) {
				t.Fatal("WriteFrame 收到的 payload 与 TUN 返回的 IP 包不一致")
			}
			// 直接对应服务端失败点：IP 头声明的 Total Length 必须等于实际负载长度。
			declared := int(binary.BigEndian.Uint16(frames[0].Payload[2:4]))
			if declared != len(frames[0].Payload) {
				t.Fatalf("IP 头 Total Length=%d != 实际 payload=%d（服务端写 TUN 会报 Invalid argument）",
					declared, len(frames[0].Payload))
			}
		})
	}
}

// frameSizes 仅用于失败信息，列出各帧 payload 长度。
func frameSizes(frames []*cstp.Frame) []int {
	sizes := make([]int, len(frames))
	for i, fr := range frames {
		sizes[i] = len(fr.Payload)
	}
	return sizes
}
