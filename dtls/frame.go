package dtls

import (
	"fmt"
	"net"

	"github.com/govpn/ocserv-go-client/cstp"
	"github.com/govpn/ocserv-go-client/tunnel"
)

// dtlsHeaderLen 是 DTLS 帧头长度：仅 1 字节包类型。
// UDP 数据报自带边界，故无长度字段；也不含 CSTP 的 "STF\x1" magic。
const dtlsHeaderLen = 1

// isSendType 判断 DTLS 写端允许发送的类型（写端严出）。
// 与 cstp.isSendType 语义一致，但在本包独立实现，绝不复用 CSTP 编解码。
func isSendType(t byte) bool {
	switch t {
	case cstp.PktData, cstp.PktDPDOut, cstp.PktDPDResp, cstp.PktDisconn, cstp.PktKeepalive:
		return true
	default:
		return false
	}
}

// isKnownType 判断类型是否在 7 值合法集合内（读端校验用）。
func isKnownType(t byte) bool {
	switch t {
	case cstp.PktData, cstp.PktDPDOut, cstp.PktDPDResp, cstp.PktDisconn,
		cstp.PktKeepalive, cstp.PktCompressed, cstp.PktTermServer:
		return true
	default:
		return false
	}
}

// encodeFrame 把 f 编码为 DTLS 帧：1B type + payload（无 magic、无长度）。
// 写端严出：仅允许 isSendType 定义的合法发送类型。
func encodeFrame(f *tunnel.Frame) ([]byte, error) {
	if f == nil {
		return nil, fmt.Errorf("dtls: 帧为空")
	}
	if !isSendType(f.Type) {
		return nil, fmt.Errorf("dtls: 非法帧类型 0x%02x", f.Type)
	}
	buf := make([]byte, dtlsHeaderLen+len(f.Payload))
	buf[0] = f.Type
	copy(buf[dtlsHeaderLen:], f.Payload)
	return buf, nil
}

// readFrame 从 conn 读一个 UDP 数据报并解码：首字节即 type，其余为 payload。
// 不解析 magic、不解析长度字段——这是 DTLS 与 CSTP 帧层的根本区别。
// 空数据报或非法类型报错；payload 中原样允许出现 0x53 等字节（不被误判为 magic）。
func readFrame(conn net.Conn, mtu int) (*tunnel.Frame, error) {
	buf := make([]byte, mtu+1)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("dtls: 读帧失败: %w", err)
	}
	if n < dtlsHeaderLen {
		return nil, fmt.Errorf("dtls: 读到空数据报")
	}
	typ := buf[0]
	if !isKnownType(typ) {
		return nil, fmt.Errorf("dtls: 非法帧类型 0x%02x", typ)
	}
	payload := make([]byte, n-dtlsHeaderLen)
	copy(payload, buf[dtlsHeaderLen:n])
	return &tunnel.Frame{Type: typ, Payload: payload}, nil
}
