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
func BuildTLSConfig(cfg *config.Config) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		InsecureSkipVerify: cfg.Insecure, // #nosec G402 -- 由 --insecure 显式开启
		MinVersion:         tls.VersionTLS12,
		ServerName:         cfg.ServerName(),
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
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("%w: TLS 握手失败(profile=%s, sni=%s): %v", ErrNetwork, profile.Name, serverName, err)
	}
	return uconn, nil
}
