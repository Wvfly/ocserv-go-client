package cstp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

// TestWireRealServerFirstFrame 复现用户日志里的首帧：首字节 0x53 是 magic
// 而不是类型，必须被正确解析为 PktData 数据帧，不再触发「非法帧类型 0x53」。
func TestWireRealServerFirstFrame(t *testing.T) {
	// 模拟服务端下发的第一个真实 IP 包（IPv4 头前若干字节）。
	ipPacket := []byte{0x45, 0x00, 0x00, 0x54, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06}
	raw := []byte{
		0x53, 0x54, 0x46, 0x01, // magic "STF\x1"
		0x00, 0x0a, // length = 10（大端）
		0x00,       // type = PktData
		0x00,       // reserved
	}
	raw = append(raw, ipPacket...)

	f, err := ReadFrame(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("解析服务端首帧失败: %v", err)
	}
	if f.Type != PktData {
		t.Fatalf("首帧类型 = 0x%02x, 期望 PktData(0x00)", f.Type)
	}
	if !bytes.Equal(f.Payload, ipPacket) {
		t.Fatalf("首帧 payload = % x, 期望 % x", f.Payload, ipPacket)
	}
}

// TestWireAllPacketTypes 逐个验证 7 个合法类型的线格式字节布局与解析。
func TestWireAllPacketTypes(t *testing.T) {
	types := []byte{PktData, PktDPDOut, PktDPDResp, PktDisconn, PktKeepalive, PktCompressed, PktTermServer}
	for _, typ := range types {
		payload := []byte{0xde, 0xad}
		raw := realFrame(typ, payload)

		// 独立核对字节布局，避免与被测函数同源。
		if !bytes.Equal(raw[0:4], []byte{0x53, 0x54, 0x46, 0x01}) {
			t.Fatalf("type=0x%02x magic 错误: % x", typ, raw[0:4])
		}
		if binary.BigEndian.Uint16(raw[4:6]) != uint16(len(payload)) {
			t.Fatalf("type=0x%02x 长度字段错误: % x", typ, raw[4:6])
		}
		if raw[6] != typ || raw[7] != 0 {
			t.Fatalf("type=0x%02x 头尾部错误: % x", typ, raw[6:8])
		}

		f, err := ReadFrame(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("type=0x%02x ReadFrame 失败(读端应宽进): %v", typ, err)
		}
		if f.Type != typ || !bytes.Equal(f.Payload, payload) {
			t.Fatalf("type=0x%02x 解析不符: got{0x%02x,% x}", typ, f.Type, f.Payload)
		}
	}
}

func TestWireBadMagic(t *testing.T) {
	bad := []byte{0x00, 0x54, 0x46, 0x01, 0x00, 0x00, PktData, 0x00}
	_, err := ReadFrame(bytes.NewReader(bad))
	if !errors.Is(err, ErrBadMagic) {
		t.Fatalf("err = %v, 期望 ErrBadMagic", err)
	}
}

func TestWireBadReserved(t *testing.T) {
	bad := []byte{0x53, 0x54, 0x46, 0x01, 0x00, 0x00, PktData, 0x01}
	_, err := ReadFrame(bytes.NewReader(bad))
	if !errors.Is(err, ErrBadReserved) {
		t.Fatalf("err = %v, 期望 ErrBadReserved", err)
	}
}

func TestWireLengthMismatch(t *testing.T) {
	// 头声明 payload=5，但流里只给 2 字节 → io.ErrUnexpectedEOF。
	raw := []byte{0x53, 0x54, 0x46, 0x01, 0x00, 0x05, PktData, 0x00, 0xaa, 0xbb}
	_, err := ReadFrame(bytes.NewReader(raw))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("err = %v, 期望 io.ErrUnexpectedEOF", err)
	}
}

// TestWireMixedStream 构造混合帧流：DATA + DPD_OUT + DPD_RESP + KEEPALIVE，
// 端到端验证顺序解析不错位（尤其空 payload 的控制帧不会吞掉下一帧头）。
func TestWireMixedStream(t *testing.T) {
	frames := []*Frame{
		NewDataFrame([]byte{0x45, 0x00, 0x01}),
		NewDPDFrame(),
		NewDPDResponseFrame(),
		NewKeepaliveFrame(),
		NewDataFrame([]byte{0x45, 0x00, 0x02}),
	}
	var stream bytes.Buffer
	for _, f := range frames {
		raw, err := EncodeFrame(f)
		if err != nil {
			t.Fatalf("编码失败: %v", err)
		}
		stream.Write(raw)
	}
	for i, want := range frames {
		got, err := ReadFrame(&stream)
		if err != nil {
			t.Fatalf("第 %d 帧解析失败: %v", i, err)
		}
		if got.Type != want.Type || !bytes.Equal(got.Payload, want.Payload) {
			t.Fatalf("第 %d 帧不符: got{0x%02x,% x}, want{0x%02x,% x}",
				i, got.Type, got.Payload, want.Type, want.Payload)
		}
	}
	if _, err := ReadFrame(&stream); !errors.Is(err, io.EOF) {
		t.Fatalf("读尽后期望 EOF，实际 %v", err)
	}
}
