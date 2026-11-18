package cstp

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// realFrame 构造一帧真实 CSTP 字节流（测试辅助，独立于 EncodeFrame），
// 避免用被测函数生成输入导致测试失去意义。
func realFrame(typ byte, payload []byte) []byte {
	buf := make([]byte, CSTPHeaderLen+len(payload))
	copy(buf[0:4], cstpMagic[:])
	buf[4] = byte(len(payload) >> 8)
	buf[5] = byte(len(payload))
	buf[6] = typ
	buf[7] = 0
	copy(buf[CSTPHeaderLen:], payload)
	return buf
}

func TestEncodeFrame(t *testing.T) {
	dataWithHello := realFrame(PktData, []byte("hello"))
	dataWithZeroBytes := realFrame(PktData, []byte{0x00, 0xff, 0x10, 0x00})

	tests := []struct {
		name       string
		frame      *Frame
		want       []byte
		wantErr    error
		wantAnyErr bool
	}{
		{
			name:  "data frame with ascii payload",
			frame: &Frame{Type: PktData, Payload: []byte("hello")},
			want:  dataWithHello,
		},
		{
			name:  "dpd frame has empty payload and 8 byte header",
			frame: NewDPDFrame(),
			want:  realFrame(PktDPDOut, nil),
		},
		{
			name:  "payload containing zero bytes",
			frame: &Frame{Type: PktData, Payload: []byte{0x00, 0xff, 0x10, 0x00}},
			want:  dataWithZeroBytes,
		},
		{name: "nil frame", frame: nil, wantAnyErr: true},
		{name: "invalid type", frame: &Frame{Type: 0x02, Payload: []byte("x")}, wantErr: ErrInvalidType},
		{name: "compressed type not sendable", frame: &Frame{Type: PktCompressed}, wantErr: ErrInvalidType},
		{
			name:    "payload too long",
			frame:   &Frame{Type: PktData, Payload: bytes.Repeat([]byte{0x41}, MaxPayload+1)},
			wantErr: ErrPayloadTooLong,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := EncodeFrame(tt.frame)
			if tt.wantErr != nil || tt.wantAnyErr {
				if err == nil {
					t.Fatalf("EncodeFrame() 期望错误(%v)，实际返回 nil，got=%v", tt.wantErr, got)
				}
				if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
					t.Fatalf("EncodeFrame() err = %v, 期望 errors.Is(_, %v)", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("EncodeFrame() 非预期错误: %v", err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Fatalf("EncodeFrame() = % x, 期望 % x", got, tt.want)
			}
		})
	}
}

func TestEncodeFrameRealHeader(t *testing.T) {
	got, err := EncodeFrame(&Frame{Type: PktData, Payload: []byte("hello")})
	if err != nil {
		t.Fatalf("编码失败: %v", err)
	}
	if !bytes.Equal(got[0:4], []byte{0x53, 0x54, 0x46, 0x01}) {
		t.Fatalf("magic = % x, 期望 53 54 46 01", got[0:4])
	}
	if got[4] != 0x00 || got[5] != 0x05 {
		t.Fatalf("长度字段 = % x, 期望 00 05（大端）", got[4:6])
	}
	if got[6] != PktData {
		t.Fatalf("类型 = 0x%02x, 期望 0x%02x", got[6], PktData)
	}
	if got[7] != 0x00 {
		t.Fatalf("保留字节 = 0x%02x, 期望 0x00", got[7])
	}
}

func TestEncodeFrameMaxPayloadBoundary(t *testing.T) {
	payload := bytes.Repeat([]byte{0x7f}, MaxPayload)
	got, err := EncodeFrame(&Frame{Type: PktData, Payload: payload})
	if err != nil {
		t.Fatalf("满长度 payload 编码失败: %v", err)
	}
	if len(got) != CSTPHeaderLen+MaxPayload {
		t.Fatalf("编码长度 = %d, 期望 %d", len(got), CSTPHeaderLen+MaxPayload)
	}
	if got[4] != 0xff || got[5] != 0xff {
		t.Fatalf("长度字段 = % x, 期望 ff ff", got[4:6])
	}
}

func TestReadFrame(t *testing.T) {
	tests := []struct {
		name        string
		raw         []byte
		wantType    byte
		wantPayload []byte
		wantErr     error
	}{
		{
			name:        "first real frame starts with 0x53 magic",
			raw:         realFrame(PktData, []byte("hello")),
			wantType:    PktData,
			wantPayload: []byte("hello"),
		},
		{
			name:        "control type DPD_OUT parses without error",
			raw:         realFrame(PktDPDOut, nil),
			wantType:    PktDPDOut,
			wantPayload: []byte{},
		},
		{
			name:        "zero length payload",
			raw:         realFrame(PktData, nil),
			wantType:    PktData,
			wantPayload: []byte{},
		},
		{
			// 0x0100 = 256，若误用小端会解成 1，据此验证大端字节序。
			name:        "big endian length field",
			raw:         realFrame(PktData, bytes.Repeat([]byte{0xab}, 256)),
			wantType:    PktData,
			wantPayload: bytes.Repeat([]byte{0xab}, 256),
		},
		{
			// 读端宽进：unknown type（0x63）不阻断，原样返回。
			name:        "unknown type passes through lenient read",
			raw:         realFrame(0x63, []byte("x")),
			wantType:    0x63,
			wantPayload: []byte("x"),
		},
		{name: "truncated header one byte", raw: []byte{0x53}, wantErr: io.ErrUnexpectedEOF},
		{name: "truncated header seven bytes", raw: realFrame(PktData, nil)[:7], wantErr: io.ErrUnexpectedEOF},
		{
			name:    "truncated payload",
			raw:     append(realFrame(PktData, []byte("hello"))[:CSTPHeaderLen], []byte("he")...),
			wantErr: io.ErrUnexpectedEOF,
		},
		{name: "empty reader", raw: []byte{}, wantErr: io.EOF},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReadFrame(bytes.NewReader(tt.raw))
			if tt.wantErr != nil {
				if err == nil {
					t.Fatalf("ReadFrame() 期望错误(%v)，实际返回 nil，got=%+v", tt.wantErr, got)
				}
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("ReadFrame() err = %v, 期望 errors.Is(_, %v)", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ReadFrame() 非预期错误: %v", err)
			}
			if got.Type != tt.wantType {
				t.Errorf("Type = 0x%02x, 期望 0x%02x", got.Type, tt.wantType)
			}
			if !bytes.Equal(got.Payload, tt.wantPayload) {
				t.Errorf("Payload = % x, 期望 % x", got.Payload, tt.wantPayload)
			}
		})
	}
}

func TestFrameRoundTrip(t *testing.T) {
	payloads := [][]byte{
		nil,
		[]byte("X-CSTP-DPD:\r\n\r\n"),
		{0x45, 0x00, 0x00, 0x54, 0x00, 0x00, 0x40, 0x00}, // IP 头片段
		bytes.Repeat([]byte{0x5a}, 4096),
		bytes.Repeat([]byte{0x11}, MaxPayload),
	}
	types := []byte{PktDPDOut, PktData, PktData, PktData, PktData}

	for i, payload := range payloads {
		orig := &Frame{Type: types[i], Payload: payload}
		raw, err := EncodeFrame(orig)
		if err != nil {
			t.Fatalf("case %d EncodeFrame 失败: %v", i, err)
		}
		decoded, err := ReadFrame(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("case %d ReadFrame 失败: %v", i, err)
		}
		if decoded.Type != orig.Type || !bytes.Equal(decoded.Payload, orig.Payload) {
			t.Fatalf("case %d 往返不一致: got{type=0x%02x,len=%d}, want{type=0x%02x,len=%d}",
				i, decoded.Type, len(decoded.Payload), orig.Type, len(orig.Payload))
		}
	}
}

func TestFrameStreamRoundTrip(t *testing.T) {
	frames := []*Frame{
		NewDataFrame([]byte("first")),
		NewDataFrame([]byte{0x01, 0x02, 0x03}),
		NewDPDFrame(),
		NewDPDResponseFrame(),
		NewKeepaliveFrame(),
	}
	var stream bytes.Buffer
	for _, f := range frames {
		raw, err := EncodeFrame(f)
		if err != nil {
			t.Fatalf("编码失败: %v", err)
		}
		stream.Write(raw)
	}

	r := &stream // bytes.Buffer 实现了 io.Reader
	for i, want := range frames {
		got, err := ReadFrame(r)
		if err != nil {
			t.Fatalf("读取第 %d 帧失败: %v", i, err)
		}
		if got.Type != want.Type || !bytes.Equal(got.Payload, want.Payload) {
			t.Fatalf("第 %d 帧不一致: got=%+v, want=%+v", i, got, want)
		}
	}
	if _, err := ReadFrame(r); !errors.Is(err, io.EOF) {
		t.Fatalf("读尽后期望 EOF，实际 err=%v", err)
	}
}

func TestNewDPDFrame(t *testing.T) {
	f := NewDPDFrame()
	if f.Type != PktDPDOut {
		t.Errorf("DPD 帧类型 = 0x%02x, 期望 0x%02x", f.Type, PktDPDOut)
	}
	if len(f.Payload) != 0 {
		t.Errorf("DPD payload 应为空，实际 = %q", f.Payload)
	}
	raw, err := EncodeFrame(f)
	if err != nil {
		t.Fatalf("DPD 编码失败: %v", err)
	}
	if len(raw) != CSTPHeaderLen {
		t.Errorf("DPD 帧编码长度 = %d, 期望 %d（空 payload 8 字节头）", len(raw), CSTPHeaderLen)
	}
}

func TestControlFramesEmptyPayload(t *testing.T) {
	cases := []struct {
		name string
		f    *Frame
		typ  byte
	}{
		{"dpd response", NewDPDResponseFrame(), PktDPDResp},
		{"keepalive", NewKeepaliveFrame(), PktKeepalive},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.f.Type != tc.typ {
				t.Errorf("type = 0x%02x, 期望 0x%02x", tc.f.Type, tc.typ)
			}
			if len(tc.f.Payload) != 0 {
				t.Errorf("控制帧 payload 应为空，实际 %q", tc.f.Payload)
			}
			raw, err := EncodeFrame(tc.f)
			if err != nil {
				t.Fatalf("编码失败: %v", err)
			}
			if len(raw) != CSTPHeaderLen {
				t.Errorf("编码长度 = %d, 期望 %d", len(raw), CSTPHeaderLen)
			}
		})
	}
}

func TestNewDisconnectFrame(t *testing.T) {
	f := NewDisconnectFrame()
	if f.Type != PktDisconn {
		t.Errorf("Disconnect 帧类型 = 0x%02x, 期望 0x%02x", f.Type, PktDisconn)
	}
	if !bytes.Equal(f.Payload, []byte{0xb0}) {
		t.Errorf("Disconnect payload = % x, 期望 b0", f.Payload)
	}
}

func TestPacketTypeValues(t *testing.T) {
	// 显式数值是协议权威常量，防止被误改成 0..6 连续值。
	want := map[string]byte{
		"PktData": PktData, "PktDPDOut": PktDPDOut, "PktDPDResp": PktDPDResp,
		"PktDisconn": PktDisconn, "PktKeepalive": PktKeepalive,
		"PktCompressed": PktCompressed, "PktTermServer": PktTermServer,
	}
	expect := []byte{0, 3, 4, 5, 7, 8, 9}
	got := []byte{PktData, PktDPDOut, PktDPDResp, PktDisconn, PktKeepalive, PktCompressed, PktTermServer}
	if !bytes.Equal(got, expect) {
		t.Fatalf("包类型数值 = %v, 期望 %v（%v）", got, expect, want)
	}
	if FrameData != PktData {
		t.Errorf("FrameData 别名应等于 PktData")
	}
	if !isKnownType(PktTermServer) || isKnownType(0x63) {
		t.Errorf("isKnownType 判定不符：TermServer 应已知，0x63 应未知")
	}
}

func TestReadFrameBadMagicNamesFirstByte(t *testing.T) {
	// 首字节仍是 0x53，但后续 magic 被破坏 → 必须报 ErrBadMagic，
	// 且错误文本点名首字节，绝不再误报「非法帧类型 0x53」。
	raw := []byte{0x53, 0x00, 0x46, 0x01, 0x00, 0x00, PktData, 0x00}
	_, err := ReadFrame(bytes.NewReader(raw))
	if !errors.Is(err, ErrBadMagic) {
		t.Fatalf("err = %v, 期望 errors.Is(_, ErrBadMagic)", err)
	}
	if !strings.Contains(err.Error(), "0x53") {
		t.Fatalf("错误文本未点名首字节 0x53: %v", err)
	}
	if strings.Contains(err.Error(), "非法帧类型") {
		t.Fatalf("错误文本不应再出现「非法帧类型」: %v", err)
	}
}
