// Package tunnel 定义统一数据面接口与三 goroutine 转发器。
// Tunnel 是 CSTP 与 DTLS 的共同抽象，转发层无感知底层差异。
package tunnel

import "github.com/govpn/ocserv-go-client/cstp"

// Frame 是统一帧类型，转发层不感知 CSTP/DTLS 差异。
//
// 这是 cstp.Frame 的类型别名（不是新类型）：底层结构为 {Type, Payload}，
// 恰好是 CSTP 与 DTLS 两种协议的公共最小结构。用别名而非在此重新定义，
// 是为了避免 tunnel ↔ cstp 的循环依赖（cstp 需实现 tunnel.Tunnel）。
// 注意：两协议的「线格式」完全不同——CSTP = 8B 头(magic+len+type+reserved)+payload，
// DTLS = 1B type+payload；Frame 只是内存中的中间表示，编解码各包自治。
type Frame = cstp.Frame

// Tunnel 是数据通道的统一接口，由 CSTPTunnel 与 DTLSTunnel 实现。
type Tunnel interface {
	ReadFrame() (*Frame, error)
	WriteFrame(*Frame) error
	Close() error
	MTU() int
	Kind() string // "cstp" | "dtls"
}

// 帧类型常量转发，便于转发层与 DTLS 包使用统一的 AnyConnect 包类型。
// 唯一真相在 cstp.PktXxx（0/3/4/5/7/8/9，显式数值），禁止再用 0/1 二元语义。
const (
	PktData       = cstp.PktData
	PktDPDOut     = cstp.PktDPDOut
	PktDPDResp    = cstp.PktDPDResp
	PktDisconn    = cstp.PktDisconn
	PktKeepalive  = cstp.PktKeepalive
	PktCompressed = cstp.PktCompressed
	PktTermServer = cstp.PktTermServer

	// FrameData 是历史兼容别名，语义等于 PktData；新代码请用 PktXxx。
	FrameData = cstp.FrameData
)
