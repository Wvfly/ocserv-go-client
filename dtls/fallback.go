// Package dtls —— DTLS 协商、超时控制与回退决策。
package dtls

import (
	"context"
	"crypto/tls"
	"fmt"
	"time"

	"github.com/govpn/ocserv-go-client/cstp"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/tunnel"
)

// Negotiate 尝试建立 DTLS 数据通道，受 timeout 约束。
// 失败时返回错误，由 Session 决定回退到 CSTP（本包不假定回退目标）。
// 成功返回 tunnel.Tunnel 统一接口，转发层无感知。
func Negotiate(ctx context.Context, server string, p *cstp.DTLSParams,
	tlsCfg *tls.Config, timeout time.Duration) (tunnel.Tunnel, error) {

	if p == nil {
		return nil, fmt.Errorf("dtls: 服务端未提供 DTLS 参数，无法协商")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	negotiateCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	logger.WithStage(logger.StageDTLS).Debugf("开始 DTLS 协商 server=%s port=%d cipher=%s timeout=%s",
		server, p.Port, p.Cipher, timeout)

	t, err := NewDTLSTunnel(negotiateCtx, server, p, tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("dtls: 协商失败: %w", err)
	}
	return t, nil
}
