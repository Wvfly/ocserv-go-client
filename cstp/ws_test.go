package cstp

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"testing"
)

// TestComputeWSAcceptRFC6455 使用 RFC6455 官方标准向量验证 Accept 计算。
func TestComputeWSAcceptRFC6455(t *testing.T) {
	const key = "dGhlIHNhbXBsZSBub25jZQ=="
	const want = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	if got := computeWSAccept(key); got != want {
		t.Fatalf("computeWSAccept(%q) = %q, 期望 %q", key, got, want)
	}
}

// TestEncodeWSFrameMasked 验证客户端帧 MASK=1、4 字节 masking key 与逐字节 XOR。
func TestEncodeWSFrameMasked(t *testing.T) {
	payload := []byte{0x00, 0x01, 0x53, 0x54, 0x46, 0x01, 0xff, 0x7f}
	frame, err := encodeWSFrame(wsOpcodeBinary, payload, true)
	if err != nil {
		t.Fatalf("encodeWSFrame 失败: %v", err)
	}
	if frame[0] != 0x82 {
		t.Errorf("首字节 = 0x%02x, 期望 0x82（FIN=1 + binary）", frame[0])
	}
	if frame[1]&0x80 == 0 {
		t.Error("MASK 位应为 1")
	}
	if got := frame[1] & 0x7f; got != byte(len(payload)) {
		t.Fatalf("payload len = %d, 期望 %d", got, len(payload))
	}
	if len(frame) != 2+4+len(payload) {
		t.Fatalf("帧长 = %d, 期望 %d", len(frame), 2+4+len(payload))
	}
	maskKey := frame[2:6]
	for i, b := range frame[6:] {
		if want := payload[i] ^ maskKey[i%4]; b != want {
			t.Fatalf("payload[%d] = 0x%02x, 期望 XOR 后 0x%02x", i, b, want)
		}
	}
	// masking key 必须来自 CSPRNG：连续两次生成不应恒定相同。
	frame2, err := encodeWSFrame(wsOpcodeBinary, payload, true)
	if err != nil {
		t.Fatalf("第二次 encodeWSFrame 失败: %v", err)
	}
	if bytes.Equal(frame[2:6], frame2[2:6]) {
		t.Error("两次 masking key 相同，疑似非 CSPRNG")
	}
}

// TestEncodeWSFrameServerUnmasked 验证服务端帧 MASK=0 且无 masking key。
func TestEncodeWSFrameServerUnmasked(t *testing.T) {
	payload := []byte("server-to-client")
	frame, err := encodeWSFrame(wsOpcodeBinary, payload, false)
	if err != nil {
		t.Fatalf("encodeWSFrame 失败: %v", err)
	}
	if frame[1]&0x80 != 0 {
		t.Error("服务端帧 MASK 位应为 0")
	}
	if !bytes.Equal(frame[2:], payload) {
		t.Errorf("payload = %q, 期望 %q", frame[2:], payload)
	}
}

// TestReadWSMessageUnmasked 覆盖 payload 长度 125/126/127 三类边界（服务端方向）。
func TestReadWSMessageUnmasked(t *testing.T) {
	for _, n := range []int{0, 125, 126, 127, 65535, 65543} {
		payload := make([]byte, n)
		for i := range payload {
			payload[i] = byte(i % 251)
		}
		frame, err := encodeWSFrame(wsOpcodeBinary, payload, false)
		if err != nil {
			t.Fatalf("n=%d encode 失败: %v", n, err)
		}
		op, got, err := readWSMessage(bytes.NewReader(frame))
		if err != nil {
			t.Fatalf("n=%d readWSMessage 失败: %v", n, err)
		}
		if op != wsOpcodeBinary || !bytes.Equal(got, payload) {
			t.Errorf("n=%d 解码不一致: op=0x%02x len=%d", n, op, len(got))
		}
	}
}

// TestReadWSMessageMasked 验证客户端帧解 mask，以及 MASK=0 的客户端帧被拒。
func TestReadWSMessageMasked(t *testing.T) {
	payload := []byte("masked-client-frame")
	frame, err := encodeWSFrame(wsOpcodeBinary, payload, true)
	if err != nil {
		t.Fatalf("encode 失败: %v", err)
	}
	op, got, err := readWSMessageWithMask(bytes.NewReader(frame))
	if err != nil || op != wsOpcodeBinary || !bytes.Equal(got, payload) {
		t.Fatalf("解 mask 失败: op=0x%02x got=%q err=%v", op, got, err)
	}

	unmasked, err := encodeWSFrame(wsOpcodeBinary, payload, false)
	if err != nil {
		t.Fatalf("encode unmasked 失败: %v", err)
	}
	if _, _, err := readWSMessageWithMask(bytes.NewReader(unmasked)); err == nil {
		t.Error("MASK=0 的客户端帧应被拒绝")
	}
	if _, _, err := readWSMessageWithPolicy(bytes.NewReader(frame), wsMaskServer); err == nil {
		t.Error("MASK=1 的服务端帧应被拒绝")
	}
}

// TestCSTPInWSBinaryRoundTrip 验证 1:1 映射字节级一致（type 0/3/4/5/7）。
func TestCSTPInWSBinaryRoundTrip(t *testing.T) {
	cases := []struct {
		name    string
		typeID  byte
		payload []byte
	}{
		{name: "data-empty", typeID: PktData, payload: nil},
		{name: "data-full", typeID: PktData, payload: bytes.Repeat([]byte{0xa5}, 1024)},
		{name: "dpd-out", typeID: PktDPDOut, payload: []byte{}},
		{name: "dpd-resp", typeID: PktDPDResp, payload: []byte{0x01}},
		{name: "disconn", typeID: PktDisconn, payload: []byte{0xb0}},
		{name: "keepalive", typeID: PktKeepalive, payload: []byte{0xde, 0xad, 0xbe, 0xef}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cstpBytes, err := EncodeFrame(&Frame{Type: tc.typeID, Payload: tc.payload})
			if err != nil {
				t.Fatalf("EncodeFrame 失败: %v", err)
			}
			wsBytes, err := encodeWSFrame(wsOpcodeBinary, cstpBytes, true)
			if err != nil {
				t.Fatalf("encodeWSFrame 失败: %v", err)
			}
			op, payload, err := readWSMessageWithMask(bytes.NewReader(wsBytes))
			if err != nil || op != wsOpcodeBinary {
				t.Fatalf("readWSMessage 失败: op=0x%02x err=%v", op, err)
			}
			if !bytes.Equal(payload, cstpBytes) {
				t.Fatalf("WS payload 与 CSTP 帧不一致: % x vs % x", payload, cstpBytes)
			}
			got, err := ReadFrame(bytes.NewReader(payload))
			if err != nil {
				t.Fatalf("ReadFrame 失败: %v", err)
			}
			if got.Type != tc.typeID || !bytes.Equal(got.Payload, tc.payload) {
				t.Errorf("round-trip 不一致: type=0x%02x payload=% x", got.Type, got.Payload)
			}
		})
	}
}

// TestWSFrameRejectsControlPayloadTooLong 控制帧 payload 必须 ≤125。
func TestWSFrameRejectsControlPayloadTooLong(t *testing.T) {
	if _, err := encodeWSFrame(wsOpcodePing, make([]byte, 126), true); err == nil {
		t.Error("ping payload=126 应报错")
	}
	if _, err := encodeWSFrame(wsOpcodeClose, make([]byte, 126), false); err == nil {
		t.Error("close payload=126 应报错")
	}
}

// TestFrameLenBoundary CSTP payload 65535 → WS message 65543，使用 127 + 8B 扩展长度。
func TestFrameLenBoundary(t *testing.T) {
	cstpFrame, err := EncodeFrame(&Frame{Type: PktData, Payload: make([]byte, MaxPayload)})
	if err != nil {
		t.Fatalf("EncodeFrame 失败: %v", err)
	}
	if len(cstpFrame) != maxWSMessagePayload {
		t.Fatalf("CSTP 帧长 = %d, 期望 %d", len(cstpFrame), maxWSMessagePayload)
	}
	wsFrame, err := encodeWSFrame(wsOpcodeBinary, cstpFrame, true)
	if err != nil {
		t.Fatalf("encodeWSFrame 失败: %v", err)
	}
	if wsFrame[1]&0x7f != 127 {
		t.Fatalf("长度指示 = %d, 期望 127（8 字节扩展）", wsFrame[1]&0x7f)
	}
	n := binary.BigEndian.Uint64(wsFrame[2:10])
	if n != uint64(maxWSMessagePayload) {
		t.Fatalf("扩展长度 = %d, 期望 %d", n, maxWSMessagePayload)
	}
	op, payload, err := readWSMessageWithMask(bytes.NewReader(wsFrame))
	if err != nil || op != wsOpcodeBinary || len(payload) != maxWSMessagePayload {
		t.Fatalf("读回失败: op=0x%02x len=%d err=%v", op, len(payload), err)
	}
	if !bytes.Equal(payload, cstpFrame) {
		t.Error("65543 字节边界 round-trip 不一致")
	}
	// base64 解码校验握手 key 长度（16B → 24 字符，末尾 ==）。
	key := base64.StdEncoding.EncodeToString(make([]byte, 16))
	if len(key) != 24 || key[len(key)-2:] != "==" {
		t.Errorf("16 字节 key base64 = %q，长度/填充异常", key)
	}
}
