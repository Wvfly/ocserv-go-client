package cstp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

// TestQAEncodeFrameByteExactViaBuffer 用 bytes.Buffer + binary.Write 独立于被测函数
// 手工构造一帧（len=258，覆盖大端高低字节 0x01 0x02），逐字节核对 EncodeFrame 输出
// 与线格式字节流，再用 ReadFrame 解析回原值。三段互证，杜绝「用被测函数生成输入」
// 的自证循环。
func TestQAEncodeFrameByteExactViaBuffer(t *testing.T) {
	payload := bytes.Repeat([]byte{0xAB}, 258)
	var want bytes.Buffer
	want.Write([]byte{0x53, 0x54, 0x46, 0x01}) // magic "STF\x1"
	if err := binary.Write(&want, binary.BigEndian, uint16(len(payload))); err != nil {
		t.Fatalf("binary.Write 长度失败: %v", err)
	}
	want.WriteByte(PktData) // type
	want.WriteByte(0x00)    // reserved
	want.Write(payload)

	got, err := EncodeFrame(NewDataFrame(payload))
	if err != nil {
		t.Fatalf("EncodeFrame 失败: %v", err)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatalf("EncodeFrame 输出与手工线格式不符:\n got=% x\nwant=% x", got, want.Bytes())
	}
	// 逐字节断言关键偏移（大端长度、type、reserved）。
	if got[4] != 0x01 || got[5] != 0x02 {
		t.Fatalf("大端长度 = % x, 期望 01 02", got[4:6])
	}
	if got[6] != PktData || got[7] != 0x00 {
		t.Fatalf("type/reserved = % x, 期望 00 00", got[6:8])
	}

	f, err := ReadFrame(bytes.NewReader(got))
	if err != nil {
		t.Fatalf("ReadFrame 失败: %v", err)
	}
	if f.Type != PktData || !bytes.Equal(f.Payload, payload) {
		t.Fatalf("解析不符: type=0x%02x len=%d", f.Type, len(f.Payload))
	}
}

// TestQAReadFrameUnknownTypeLenient 读端对未登记的 0x7f 类型宽进：原样返回不报错。
func TestQAReadFrameUnknownTypeLenient(t *testing.T) {
	raw := realFrame(0x7f, []byte{0x01, 0x02})
	f, err := ReadFrame(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("读端不应拒绝未知类型: %v", err)
	}
	if f.Type != 0x7f || !bytes.Equal(f.Payload, []byte{0x01, 0x02}) {
		t.Fatalf("未知类型应原样返回, 实际 %+v", f)
	}
}

// TestQAEncodeFrameRejectsUnknownType 写端严出：未知类型及只收不发的类型一律拒绝。
func TestQAEncodeFrameRejectsUnknownType(t *testing.T) {
	for _, typ := range []byte{0x02, 0x7f, PktCompressed, PktTermServer} {
		_, err := EncodeFrame(&Frame{Type: typ, Payload: []byte{0x01}})
		if !errors.Is(err, ErrInvalidType) {
			t.Errorf("EncodeFrame(type=0x%02x) err = %v, 期望 ErrInvalidType", typ, err)
		}
	}
}

// TestQAReadFrameDeclaredLenShorterThanStream 头声明长度小于实际提供的字节：
// ReadFrame 必须只读声明长度，剩余字节留给下一帧（证明长度字段被真正尊重，不吞帧）。
func TestQAReadFrameDeclaredLenShorterThanStream(t *testing.T) {
	stream := append(realFrame(PktData, []byte{0xAA, 0xBB}), []byte{0xCC, 0xDD, 0xEE}...)
	r := bytes.NewReader(stream)
	first, err := ReadFrame(r)
	if err != nil {
		t.Fatalf("读第一帧失败: %v", err)
	}
	if !bytes.Equal(first.Payload, []byte{0xAA, 0xBB}) {
		t.Fatalf("第一帧 payload = % x, 期望 aa bb", first.Payload)
	}
	rest, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("读剩余失败: %v", err)
	}
	if !bytes.Equal(rest, []byte{0xCC, 0xDD, 0xEE}) {
		t.Fatalf("剩余字节 = % x, 期望 cc dd ee（不应被第一帧吞掉）", rest)
	}
}
