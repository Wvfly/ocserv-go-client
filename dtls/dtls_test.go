package dtls

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/cstp"
	"github.com/govpn/ocserv-go-client/tunnel"
)

// fakeConn 是模拟 UDP 数据报边界的 net.Conn：每次 Write 记为一帧，
// 每次 Read 恰好返回一帧，避免 bytes.Buffer 把多帧粘连导致误判。
type fakeConn struct {
	readQueue [][]byte
	written   []byte
	closed    bool
}

func (c *fakeConn) Read(p []byte) (int, error) {
	if len(c.readQueue) == 0 {
		return 0, io.EOF
	}
	dgram := c.readQueue[0]
	c.readQueue = c.readQueue[1:]
	return copy(p, dgram), nil
}

func (c *fakeConn) Write(p []byte) (int, error) {
	c.written = append(c.written, p...)
	return len(p), nil
}
func (c *fakeConn) Close() error                       { c.closed = true; return nil }
func (c *fakeConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (c *fakeConn) RemoteAddr() net.Addr               { return &net.UDPAddr{} }
func (c *fakeConn) SetDeadline(time.Time) error        { return nil }
func (c *fakeConn) SetReadDeadline(time.Time) error    { return nil }
func (c *fakeConn) SetWriteDeadline(time.Time) error   { return nil }

var _ net.Conn = (*fakeConn)(nil)
var _ tunnel.Tunnel = (*DTLSTunnel)(nil)

func TestDTLSFrameFirstByteIsType(t *testing.T) {
	ipPacket := []byte{0x45, 0x00, 0x00, 0x54, 0x00, 0x00, 0x40, 0x00}
	buf, err := encodeFrame(&tunnel.Frame{Type: cstp.PktData, Payload: ipPacket})
	if err != nil {
		t.Fatalf("encodeFrame 失败: %v", err)
	}
	// DTLS 首字节即 type，第二字节起即 payload；无 magic、无长度字段。
	if len(buf) != 1+len(ipPacket) {
		t.Fatalf("编码长度 = %d, 期望 %d", len(buf), 1+len(ipPacket))
	}
	if buf[0] != cstp.PktData {
		t.Fatalf("首字节 = 0x%02x, 期望 PktData(0x00)", buf[0])
	}
	if !bytes.Equal(buf[1:], ipPacket) {
		t.Fatalf("payload = % x, 期望 % x", buf[1:], ipPacket)
	}
	// 明确断言没有 CSTP magic 前缀。
	if bytes.HasPrefix(buf, []byte{0x53, 0x54, 0x46, 0x01}) {
		t.Fatalf("DTLS 帧不应含 CSTP magic: % x", buf)
	}
}

func TestDTLSFrameRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		frame *tunnel.Frame
	}{
		{"data frame", &tunnel.Frame{Type: cstp.PktData, Payload: []byte{0x45, 0x00, 0x01}}},
		{"ip packet inside", &tunnel.Frame{Type: cstp.PktData, Payload: bytes.Repeat([]byte{0x7f}, 900)}},
		{"dpd out empty", &tunnel.Frame{Type: cstp.PktDPDOut}},
		{"dpd resp empty", &tunnel.Frame{Type: cstp.PktDPDResp}},
		{"keepalive empty", &tunnel.Frame{Type: cstp.PktKeepalive}},
		{"disconn", &tunnel.Frame{Type: cstp.PktDisconn, Payload: []byte{0xb0}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := encodeFrame(tc.frame)
			if err != nil {
				t.Fatalf("encodeFrame 失败: %v", err)
			}
			conn := &fakeConn{readQueue: [][]byte{raw}}
			got, err := readFrame(conn, 1500)
			if err != nil {
				t.Fatalf("readFrame 失败: %v", err)
			}
			if got.Type != tc.frame.Type || !bytes.Equal(got.Payload, tc.frame.Payload) {
				t.Fatalf("往返不符: got{0x%02x,% x}, want{0x%02x,% x}",
					got.Type, got.Payload, tc.frame.Type, tc.frame.Payload)
			}
		})
	}
}

func TestDTLSPayloadWithMagicBytesNotMisparsed(t *testing.T) {
	// payload 首字节恰为 0x53（CSTP magic 首字节），DTLS 不得误判。
	payload := []byte{0x53, 0x54, 0x46, 0x01, 0x00, 0x2a, 0x00, 0x00, 0x45}
	raw, err := encodeFrame(&tunnel.Frame{Type: cstp.PktData, Payload: payload})
	if err != nil {
		t.Fatalf("encodeFrame 失败: %v", err)
	}
	got, err := readFrame(&fakeConn{readQueue: [][]byte{raw}}, 1500)
	if err != nil {
		t.Fatalf("readFrame 不应因 payload 含 magic 字节而失败: %v", err)
	}
	if !bytes.Equal(got.Payload, payload) {
		t.Fatalf("payload = % x, 期望 % x", got.Payload, payload)
	}
}

func TestDTLSInvalidTypes(t *testing.T) {
	// 写端严出：压缩帧、服务端踢、未知类型都不可发送。
	for _, typ := range []byte{cstp.PktCompressed, cstp.PktTermServer, 0x53, 0x63} {
		if _, err := encodeFrame(&tunnel.Frame{Type: typ}); err == nil {
			t.Errorf("encodeFrame(type=0x%02x) 期望错误，实际 nil", typ)
		}
	}
	// 读端：非法类型（如首字节 0x53）报错，但仍接受 7 值合法集合。
	for _, typ := range []byte{0x53, 0x63, 0x01, 0x02} {
		raw := append([]byte{typ}, []byte{0x00, 0xff}...)
		if _, err := readFrame(&fakeConn{readQueue: [][]byte{raw}}, 1500); err == nil {
			t.Errorf("readFrame(type=0x%02x) 期望错误，实际 nil", typ)
		}
	}
	if !isKnownType(cstp.PktCompressed) || !isKnownType(cstp.PktTermServer) {
		t.Error("读端应接受压缩帧与服务端踢类型，交由 forwarder fatal 处理")
	}
}

func TestDTLSEmptyDatagram(t *testing.T) {
	if _, err := readFrame(&fakeConn{readQueue: [][]byte{{}}}, 1500); err == nil {
		t.Fatal("空数据报期望错误，实际 nil")
	}
}

func TestDTLSTunnelWriteRead(t *testing.T) {
	conn := &fakeConn{}
	tt := &DTLSTunnel{conn: conn, mtu: 1500}
	frame := &tunnel.Frame{Type: cstp.PktData, Payload: []byte{0x45, 0x00, 0xaa, 0xbb}}
	if err := tt.WriteFrame(frame); err != nil {
		t.Fatalf("WriteFrame 失败: %v", err)
	}
	if conn.written[0] != cstp.PktData {
		t.Fatalf("写入首字节 = 0x%02x, 期望 PktData", conn.written[0])
	}
	// 把刚写出的字节作为收到的数据报回灌。
	conn.readQueue = [][]byte{conn.written}
	got, err := tt.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame 失败: %v", err)
	}
	if got.Type != frame.Type || !bytes.Equal(got.Payload, frame.Payload) {
		t.Fatalf("往返不符: got=%+v, want=%+v", got, frame)
	}
	if tt.Kind() != "dtls" || tt.MTU() != 1500 {
		t.Fatalf("Kind/MTU 不符: %s / %d", tt.Kind(), tt.MTU())
	}
	if err := tt.Close(); err != nil || !conn.closed {
		t.Fatalf("Close 失败: err=%v closed=%v", err, conn.closed)
	}
	if err := tt.Close(); err != nil {
		t.Fatalf("Close 应幂等，实际 %v", err)
	}
}

func TestDTLSNilFrame(t *testing.T) {
	if _, err := encodeFrame(nil); err == nil {
		t.Fatal("encodeFrame(nil) 期望错误")
	}
	if err := (&DTLSTunnel{conn: &fakeConn{}, mtu: 1500}).WriteFrame(nil); err == nil {
		t.Fatal("WriteFrame(nil) 期望错误")
	}
}
