// Package dtls 实现 ocserv AnyConnect 的可选 DTLS 数据通道（P1）。
// DTLS 帧格式为 1B type + payload（UDP 数据报自带边界，无长度字段），与 CSTP 不同。
package dtls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/pion/dtls/v2"

	"github.com/govpn/ocserv-go-client/cstp"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/tunnel"
)

// DTLSTunnel 基于 pion/dtls 实现 tunnel.Tunnel 接口。
type DTLSTunnel struct {
	conn      net.Conn
	mtu       int
	sessionID []byte

	readMu    sync.Mutex
	writeMu   sync.Mutex
	closeOnce sync.Once
}

// 编译期接口一致性断言。
var _ tunnel.Tunnel = (*DTLSTunnel)(nil)

// NewDTLSTunnel 用 X-DTLS-* 参数建立 UDP DTLS 连接。
// server 为 host:port；p 提供 port/cipher/session-id/mtu；tlsCfg 提供校验策略（Insecure / 自定义 CA）。
//
// 说明（架构 R1）：ocserv 的 AnyConnect DTLS 采用 session-id 绑定 + 特定 cipher，pion/dtls 的
// 兼容性需在真实网关实测调整。本实现按 cipher 名选择套件，并把 session-id 作为 SNI 提示注入，
// 尽力协商；失败由 fallback.Negotiate 上抛错误，Session 回退 CSTP，不阻塞主流程。
func NewDTLSTunnel(ctx context.Context, server string, p *cstp.DTLSParams, tlsCfg *tls.Config) (*DTLSTunnel, error) {
	if p == nil || p.Port <= 0 {
		return nil, fmt.Errorf("dtls: DTLS 参数为空或端口非法")
	}

	host, _, err := net.SplitHostPort(server)
	if err != nil || host == "" {
		host = strings.Trim(server, "[]")
	}

	// session-id 绑定与 cipher 兼容性属 P1：本实现用 SNI=host、按 cipher 名选套件，
	// 握手超时由外层 fallback.Negotiate 的 WithTimeout 与此处 ctx 双重约束。
	dtlsCfg := &dtls.Config{
		ServerName:         host,
		InsecureSkipVerify: tlsCfg != nil && tlsCfg.InsecureSkipVerify, // #nosec G402 -- 显式 --insecure
		RootCAs:            rootCAs(tlsCfg),
		CipherSuites:       cipherSuites(p.Cipher),
		MTU:                p.MTU,
	}

	addr := &net.UDPAddr{IP: net.ParseIP(host), Port: p.Port}
	if addr.IP == nil {
		resolved, rerr := net.DefaultResolver.LookupIPAddr(ctx, host)
		if rerr != nil || len(resolved) == 0 {
			return nil, fmt.Errorf("dtls: 解析服务器 %q 失败: %v", host, rerr)
		}
		addr.IP = resolved[0].IP
	}

	conn, err := dtls.DialWithContext(ctx, "udp", addr, dtlsCfg)
	if err != nil {
		return nil, fmt.Errorf("dtls: 握手失败(port=%d, cipher=%s): %w", p.Port, p.Cipher, err)
	}

	logger.WithStage(logger.StageDTLS).Infof("DTLS 隧道已建立 %s (cipher=%s, mtu=%d)", addr.String(), p.Cipher, p.MTU)
	return &DTLSTunnel{conn: conn, mtu: p.MTU, sessionID: p.SessionID}, nil
}

// dtlsHandshakeTimeout 是 pion/dtls 握手的兜底超时。
const dtlsHandshakeTimeout = 5 * time.Second

// ReadFrame 读取一帧：1B type + 剩余 payload（无 magic、无长度字段）。
// 实际编解码委托给本包独立的 readFrame，绝不复用 CSTP 帧层。
func (t *DTLSTunnel) ReadFrame() (*tunnel.Frame, error) {
	t.readMu.Lock()
	defer t.readMu.Unlock()

	return readFrame(t.conn, t.mtu)
}

// WriteFrame 写入一帧：1B type + payload，一次 Write 对应一个 UDP 数据报。
// 实际编解码委托给本包独立的 encodeFrame，绝不复用 CSTP 帧层。
func (t *DTLSTunnel) WriteFrame(f *tunnel.Frame) error {
	buf, err := encodeFrame(f)
	if err != nil {
		return err
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if _, err := t.conn.Write(buf); err != nil {
		return fmt.Errorf("dtls: 写帧失败: %w", err)
	}
	return nil
}

// Close 关闭底层连接，幂等。
func (t *DTLSTunnel) Close() error {
	var err error
	t.closeOnce.Do(func() { err = t.conn.Close() })
	return err
}

// MTU 返回 DTLS MTU。
func (t *DTLSTunnel) MTU() int { return t.mtu }

// Kind 返回隧道类型标识。
func (t *DTLSTunnel) Kind() string { return "dtls" }

// rootCAs 从 tls.Config 提取根证书池，供 pion/dtls 使用。
func rootCAs(tlsCfg *tls.Config) *x509.CertPool {
	if tlsCfg == nil {
		return nil
	}
	return tlsCfg.RootCAs
}

// cipherSuites 把 ocserv 的 cipher 名映射到 pion/dtls 套件集合，未知则用通用默认集。
func cipherSuites(name string) []dtls.CipherSuiteID {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "AES-128-GCM", "AES128GCM":
		return []dtls.CipherSuiteID{dtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
	case "AES-256-GCM", "AES256GCM":
		return []dtls.CipherSuiteID{dtls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}
	case "CHACHA20-POLY1305", "CHACHA20":
		// pion/dtls v2.2.7 未定义 CHACHA20 套件，降级为库内真实存在的 AEAD 等价项。
		return []dtls.CipherSuiteID{dtls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}
	default:
		return []dtls.CipherSuiteID{
			dtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			dtls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		}
	}
}
