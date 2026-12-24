// Package tlsutil —— uTLS 连接工厂。
// Dial 是全局唯一 TLS 连接入口：认证与 CSTP 都必须经由本函数，保证 ClientHello 指纹一致。
package tlsutil

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/govpn/ocserv-go-client/config"
)

// ErrNetwork 标记网络/连接类错误，供 cmd 层映射为退出码 5。
var ErrNetwork = errors.New("network error")

// dialTimeout 是建立 TCP 连接的超时。
const dialTimeout = 15 * time.Second

// BuildTLSConfig 依据 CLI 配置构造标准 tls.Config，处理 Insecure 与 CAFile。
// 证书校验默认开启；仅当 --insecure 时跳过；--ca-file 优先加载自定义根证书（PEM）。
//
// ALPN 由 cfg.ALPNMode 控制：
//   - config.ALPNModeHTTP1：设置 NextProtos=["http/1.1"]，供 Dial 识别并收敛 ALPN/ALPS；
//   - config.ALPNModeBrowser / ""：不设 NextProtos，uTLS preset 原版 ALPN/ALPS 生效。
func BuildTLSConfig(cfg *config.Config) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		InsecureSkipVerify: cfg.Insecure, // #nosec G402 -- 由 --insecure 显式开启
		MinVersion:         tls.VersionTLS12,
		ServerName:         cfg.ServerName(),
	}
	if cfg.ALPNMode == config.ALPNModeHTTP1 {
		// 服务端套 CDN（如 Cloudflare 边缘选 h2）时，http.Transport 因自定义
		// DialTLSContext 返回 *utls.UConn 只能说 HTTP/1.1，必须收敛 ALPN/ALPS。
		tlsCfg.NextProtos = []string{"http/1.1"}
	}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("tls: 读取 CA 文件 %q 失败: %w", cfg.CAFile, err)
		}
		pool := x509.NewCertPool()
		if ok := pool.AppendCertsFromPEM(pem); !ok {
			return nil, fmt.Errorf("tls: CA 文件 %q 不含有效 PEM 证书", cfg.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	return tlsCfg, nil
}

// toUTLSConfig 把标准 tls.Config 映射为 utls.Config，保留校验/SNI/证书/ALPN 设置。
func toUTLSConfig(tlsCfg *tls.Config, serverName string) *utls.Config {
	// crypto/tls.Certificate 与 utls.Certificate 是不同具名类型，需逐字段转换。
	// SupportedSignatureAlgorithms 为 []utls.SignatureScheme，与标准库类型不同，客户端证书无需限制，故不映射。
	certs := make([]utls.Certificate, 0, len(tlsCfg.Certificates))
	for _, c := range tlsCfg.Certificates {
		certs = append(certs, utls.Certificate{
			Certificate:                 c.Certificate,
			PrivateKey:                  c.PrivateKey,
			OCSPStaple:                  c.OCSPStaple,
			SignedCertificateTimestamps: c.SignedCertificateTimestamps,
			Leaf:                        c.Leaf,
		})
	}

	u := &utls.Config{
		InsecureSkipVerify: tlsCfg.InsecureSkipVerify,
		RootCAs:            tlsCfg.RootCAs,
		Certificates:       certs,
		NextProtos:         tlsCfg.NextProtos,
		MinVersion:         tlsCfg.MinVersion,
		MaxVersion:         tlsCfg.MaxVersion,
		ServerName:         tlsCfg.ServerName,
	}
	if serverName != "" {
		u.ServerName = serverName
	}
	return u
}

// isHTTP1ALPNConvergence 判断 tlsCfg 是否来自 ALPNMode=http1。
// BuildTLSConfig 仅在 http1 模式设置单元素 NextProtos=["http/1.1"]，
// 因此 Dial 无需修改签名即可沿用该模式标记（browser/"" 模式下 NextProtos 为 nil）。
func isHTTP1ALPNConvergence(tlsCfg *tls.Config) bool {
	return tlsCfg != nil && len(tlsCfg.NextProtos) == 1 && tlsCfg.NextProtos[0] == "http/1.1"
}

// Dial 建立一条带 uTLS 指纹的 TLS 连接。
// addr 为 host:port；serverName 用于 SNI 与证书校验；profile 不能为 nil；tlsCfg 不能为 nil。
func Dial(ctx context.Context, addr, serverName string, profile *FingerprintProfile, tlsCfg *tls.Config) (*utls.UConn, error) {
	if profile == nil {
		return nil, fmt.Errorf("%w: TLS: 指纹 profile 为空", ErrNetwork)
	}
	if tlsCfg == nil {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	dialer := &net.Dialer{Timeout: dialTimeout}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%w: 连接 %s 失败: %v", ErrNetwork, addr, err)
	}

	uconn := utls.UClient(raw, toUTLSConfig(tlsCfg, serverName), profile.ID)
	// 仅在显式选择 ALPNMode=http1 时收敛 ALPN/ALPS：
	// 浏览器指纹 preset 的 ALPNExtension 默认声明 ["h2","http/1.1"]（Chrome 120 等），
	// 其 writeToUConn 会覆盖 ucfg.NextProtos；若服务端（如 Cloudflare 边缘）选中 h2，
	// 而 http.Transport 因自定义 DialTLSContext 返回 *utls.UConn 只能说 HTTP/1.1，
	// 就会报 "malformed HTTP response"。这里在构建握手状态后把 ALPN 与 ALPS 统一收敛到
	// http/1.1，随后 HandshakeContext 内部再次 BuildHandshakeState 会重新应用扩展并
	// 重编 ClientHello；不调用 ApplyPreset()，以免覆盖此处的修改。
	// HelloGolang 无 ALPN/ALPS 扩展，遍历时安全跳过。
	// browser / "" 模式跳过整段，直接 HandshakeContext：uTLS 内部自动 BuildHandshakeState
	// 应用 preset 原版 ALPN/ALPS，恢复浏览器原版指纹（JA4 h2）。
	if isHTTP1ALPNConvergence(tlsCfg) {
		if err := uconn.BuildHandshakeState(); err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("%w: 构建 TLS 握手状态失败(profile=%s, sni=%s): %v", ErrNetwork, profile.Name, serverName, err)
		}
		for _, ext := range uconn.Extensions {
			switch e := ext.(type) {
			case *utls.ALPNExtension:
				e.AlpnProtocols = []string{"http/1.1"}
			case *utls.ApplicationSettingsExtension:
				e.SupportedProtocols = []string{"http/1.1"}
			}
		}
	}
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("%w: TLS 握手失败(profile=%s, sni=%s): %v", ErrNetwork, profile.Name, serverName, err)
	}
	return uconn, nil
}
