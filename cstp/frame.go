// Package cstp 实现 Cisco Secure Transport Protocol 的帧编解码、CONNECT 协商与隧道读写。
package cstp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// CSTPHeaderLen 是 CSTP 固定帧头长度：magic(4) + 长度(2) + 类型(1) + 保留(1)。
	CSTPHeaderLen = 8
	// MaxPayload 是 CSTP 单帧 payload 上限（2 字节长度字段）。
	MaxPayload = 65535
	// cstpReserved 是帧头保留字节，恒为 0（openconnect 接收时强制校验）。
	cstpReserved = byte(0x00)
)

// cstpMagic 是 CSTP 帧固定魔数 "STF\x1"，即 [0x53, 0x54, 0x46, 0x01]。
var cstpMagic = [4]byte{0x53, 0x54, 0x46, 0x01}

// AnyConnect 包类型（openconnect-internal.h 显式定义，数值非连续）。
// 禁止按 0..N 顺序推断；这些值是协议权威常量。
const (
	PktData       byte = 0 // AC_PKT_DATA          未压缩数据
	PktDPDOut     byte = 3 // AC_PKT_DPD_OUT       DPD 请求（心跳/探测）
	PktDPDResp    byte = 4 // AC_PKT_DPD_RESP      DPD 响应
	PktDisconn    byte = 5 // AC_PKT_DISCONN       断开通知
	PktKeepalive  byte = 7 // AC_PKT_KEEPALIVE     保活
	PktCompressed byte = 8 // AC_PKT_COMPRESSED   压缩数据（本期不协商，收到即报错）
	PktTermServer byte = 9 // AC_PKT_TERM_SERVER  服务端踢线
)

// FrameData 是为平滑迁移保留的历史别名，语义已变为 PktData（0），
// 不再代表旧实现的「控制帧」。新代码应直接使用 PktXxx 常量。
const FrameData = PktData

// ErrTunnel 标记 CSTP 隧道层错误，供 cmd 映射为退出码 6。
var ErrTunnel = errors.New("cstp tunnel error")

// 帧结构错误哨兵，供 errors.Is 判定；错误文本携带细节便于对账日志。
var (
	ErrBadMagic       = errors.New("cstp: 非法帧 magic")
	ErrBadReserved    = errors.New("cstp: 保留字节非零")
	ErrInvalidType    = errors.New("cstp: 非法包类型")
	ErrPayloadTooLong = errors.New("cstp: payload 超长")
	ErrCompressed     = errors.New("cstp: 收到压缩帧但未协商压缩")
)

// Frame 是一帧 CSTP 数据。Type 语义为 AnyConnect 包类型（见 PktXxx 常量）。
type Frame struct {
	Type    byte
	Payload []byte
}

// EncodeFrame 把 f 编码为真实 CSTP 帧：
//
//	offset 0: magic "STF\x1"  (4B = 53 54 46 01)
//	offset 4: payload 长度     (2B 大端，不含 8B 头)
//	offset 6: 包类型          (1B)
//	offset 7: 保留字节        (1B，恒为 0)
//	offset 8: payload         (nB)
//
// 写端严出：仅允许 isSendType 定义的合法发送类型。
func EncodeFrame(f *Frame) ([]byte, error) {
	if f == nil {
		return nil, fmt.Errorf("cstp: 帧为空")
	}
	if !isSendType(f.Type) {
		return nil, fmt.Errorf("%w: 0x%02x", ErrInvalidType, f.Type)
	}
	if len(f.Payload) > MaxPayload {
		return nil, fmt.Errorf("%w: %d > %d", ErrPayloadTooLong, len(f.Payload), MaxPayload)
	}
	buf := make([]byte, CSTPHeaderLen+len(f.Payload))
	copy(buf[0:4], cstpMagic[:])
	binary.BigEndian.PutUint16(buf[4:6], uint16(len(f.Payload)))
	buf[6] = f.Type
	buf[7] = cstpReserved
	copy(buf[CSTPHeaderLen:], f.Payload)
	return buf, nil
}

// ReadFrame 从 r 读取并解码一帧，使用 io.ReadFull 保证读取完整。
//
// 读端宽进：强校验结构（magic / reserved / 长度），但类型原样返回、不阻断，
// 未知类型交由 forwarder 的 switch default 忽略（对齐 openconnect 的
// unknown_pkt 丢弃语义），避免因未来新增类型误杀连接。
//
// EOF / io.ErrUnexpectedEOF 经 %w 透传，errors.Is 判定可用。
func ReadFrame(r io.Reader) (*Frame, error) {
	hdr := make([]byte, CSTPHeaderLen)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, fmt.Errorf("cstp: 读取帧头失败: %w", err)
	}
	if !bytes.Equal(hdr[0:4], cstpMagic[:]) {
		// 关键：错误点名 magic 与首字节，杜绝再误报「非法帧类型 0x53」。
		return nil, fmt.Errorf("%w: 首字节 0x%02x, 实际 magic=% x（期望 % x）",
			ErrBadMagic, hdr[0], hdr[0:4], cstpMagic[:])
	}
	if hdr[7] != cstpReserved {
		return nil, fmt.Errorf("%w: 0x%02x", ErrBadReserved, hdr[7])
	}
	n := int(binary.BigEndian.Uint16(hdr[4:6]))
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, fmt.Errorf("cstp: 读取 payload(%d) 失败: %w", n, err)
		}
	}
	// 未知类型原样返回，交由上层分发决定忽略或处理。
	return &Frame{Type: hdr[6], Payload: payload}, nil
}

// NewDataFrame 构造未压缩数据帧（PktData），payload 为完整 IP 包。
func NewDataFrame(payload []byte) *Frame {
	return &Frame{Type: PktData, Payload: payload}
}

// NewDPDFrame 构造 DPD 请求帧（PktDPDOut）：空 payload 的 8 字节头帧，
// 用于定时心跳与主动探测。
func NewDPDFrame() *Frame {
	return &Frame{Type: PktDPDOut}
}

// NewDPDResponseFrame 构造 DPD 响应帧（PktDPDResp）：空 payload 的 8 字节头帧。
func NewDPDResponseFrame() *Frame {
	return &Frame{Type: PktDPDResp}
}

// NewKeepaliveFrame 构造保活帧（PktKeepalive）：空 payload 的 8 字节头帧（预留）。
func NewKeepaliveFrame() *Frame {
	return &Frame{Type: PktKeepalive}
}

// NewDisconnectFrame 构造主动断开帧（PktDisconn）：payload 首字节为原因码 0xb0。
// 协议完整但不在本期主路径使用（客户端主动断开仍以关闭 TLS 连接为主）。
func NewDisconnectFrame() *Frame {
	return &Frame{Type: PktDisconn, Payload: []byte{0xb0}}
}

// isSendType 判断类型是否是客户端允许发送的合法类型（写端严出）。
func isSendType(t byte) bool {
	switch t {
	case PktData, PktDPDOut, PktDPDResp, PktDisconn, PktKeepalive:
		return true
	default:
		return false
	}
}

// isKnownType 判断类型是否在 7 值已知全集内（供日志/测试使用；读端不强校验）。
func isKnownType(t byte) bool {
	switch t {
	case PktData, PktDPDOut, PktDPDResp, PktDisconn, PktKeepalive, PktCompressed, PktTermServer:
		return true
	default:
		return false
	}
}
