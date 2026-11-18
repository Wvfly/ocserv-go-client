package dtls

import (
	"bytes"
	"errors"
	"testing"

	"github.com/govpn/ocserv-go-client/cstp"
	"github.com/govpn/ocserv-go-client/tunnel"
)

// TestQACSTPCodecIsolation 证明 CSTP 与 DTLS 两套编解码互不相认、互不污染：
// CSTP 帧（首字节 0x53）喂给 DTLS 读端 → 非法类型报错；
// DTLS 帧（首字节即 type）喂给 CSTP 读端 → ErrBadMagic。
func TestQACSTPCodecIsolation(t *testing.T) {
	cstpRaw, err := cstp.EncodeFrame(cstp.NewDataFrame([]byte{0x45, 0x00}))
	if err != nil {
		t.Fatalf("cstp.EncodeFrame 失败: %v", err)
	}
	if _, err := readFrame(&fakeConn{readQueue: [][]byte{cstpRaw}}, 1500); err == nil {
		t.Fatal("DTLS 读端不应把 CSTP 帧（含 magic/len）当作合法 DTLS 帧")
	}

	// DTLS 帧需 >=8B，CSTP ReadFrame 才能读满头并走到 magic 校验；
	// 首字节是 type(0x00) 而非 0x53，应精确报 ErrBadMagic。
	dtlsRaw, err := encodeFrame(&tunnel.Frame{Type: cstp.PktData, Payload: bytes.Repeat([]byte{0x45}, 10)})
	if err != nil {
		t.Fatalf("encodeFrame 失败: %v", err)
	}
	if _, err := cstp.ReadFrame(bytes.NewReader(dtlsRaw)); !errors.Is(err, cstp.ErrBadMagic) {
		t.Fatalf("CSTP 读端处理 DTLS 帧 err = %v, 期望 ErrBadMagic", err)
	}
}

// TestQADTLSLegalTypeSets 正向枚举两端合法类型集合，防止合法类型被误拒：
// 写端 {0,3,4,5,7}；读端在此基础上再加 {8,9}（交由 forwarder fatal）。
func TestQADTLSLegalTypeSets(t *testing.T) {
	sendable := []byte{cstp.PktData, cstp.PktDPDOut, cstp.PktDPDResp, cstp.PktDisconn, cstp.PktKeepalive}
	for _, typ := range sendable {
		if _, err := encodeFrame(&tunnel.Frame{Type: typ}); err != nil {
			t.Errorf("写端合法类型 0x%02x 被拒: %v", typ, err)
		}
	}
	readable := append(append([]byte{}, sendable...), cstp.PktCompressed, cstp.PktTermServer)
	for _, typ := range readable {
		raw := append([]byte{typ}, 0x00)
		if _, err := readFrame(&fakeConn{readQueue: [][]byte{raw}}, 1500); err != nil {
			t.Errorf("读端合法类型 0x%02x 被拒: %v", typ, err)
		}
	}
}
