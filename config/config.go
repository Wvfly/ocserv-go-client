// Package config 定义客户端的全局配置结构、默认值、校验与脱敏逻辑。
// 本包属于架构底座，不依赖任何业务包。
package config

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

const (
	// DefaultPort 是省略端口时使用的默认网关端口。
	DefaultPort = 443
	// DefaultMTU 是隧道默认 MTU。
	DefaultMTU = 1406
	// DefaultDPD 是默认心跳（Dead Peer Detection）周期。
	DefaultDPD = 30
	// DTLSHandshakeTimeout 是 DTLS 握手默认超时（秒）。
	DTLSHandshakeTimeout = 5
	// DisconnectTimeout 是 disconnect 等待清理的默认超时（秒）。
	DisconnectTimeout = 10
	// DefaultTUNName 是默认 TUN 设备名。
	DefaultTUNName = "govpn0"
	// StatePath 是连接状态文件路径。
	StatePath = "/run/govpn/state.json"
	// DefaultUserAgent 是 HTTP 请求默认伪装的 User-Agent（AnyConnect 客户端）。
	// 与 tlsutil 层的 uTLS ClientHello 指纹伪装配套，避免 HTTP 头层暴露 Go 默认 UA。
	DefaultUserAgent = "Cisco AnyConnect VPN Agent"
)

// Config 保存连接所需的全部参数。
// Password 由 --password-stdin 读入，禁止落盘或进入日志。
type Config struct {
	Server      string
	Auth        string
	Username    string
	Password    string
	CertFile    string
	KeyFile     string
	Fingerprint string
	DTLS        bool
	CAFile      string
	Insecure    bool
	Debug       bool
	ConfigFile  string // P2 预留
	MTU         int
	UserAgent   string
}

// Default 返回一个带合理默认值的 Config。
func Default() *Config {
	return &Config{
		Auth:        "userpass",
		Fingerprint: "chrome",
		MTU:         DefaultMTU,
		UserAgent:   DefaultUserAgent,
	}
}

// EffectiveUserAgent 返回实际应写入 HTTP 请求的 User-Agent。
// 当 c 为 nil 或 UserAgent 为空（含纯空白）时回退到 DefaultUserAgent，
// 保证直接构造零值 Config{}（未走 Default()）的调用方也能发出正确 UA；
// 否则原样返回已显式设置的值。所有 UA 注入点统一调用本方法。
func (c *Config) EffectiveUserAgent() string {
	if c == nil || strings.TrimSpace(c.UserAgent) == "" {
		return DefaultUserAgent
	}
	return c.UserAgent
}

// Validate 校验配置的必填项与取值范围，返回明确的中文错误。
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Server) == "" {
		return fmt.Errorf("参数校验: --server 不能为空")
	}
	switch c.Auth {
	case "userpass":
		if strings.TrimSpace(c.Username) == "" {
			return fmt.Errorf("参数校验: userpass 认证必须提供 --username")
		}
	case "cert":
		if strings.TrimSpace(c.CertFile) == "" {
			return fmt.Errorf("参数校验: cert 认证必须提供 --cert")
		}
		if strings.TrimSpace(c.KeyFile) == "" {
			return fmt.Errorf("参数校验: cert 认证必须提供 --key")
		}
	default:
		return fmt.Errorf("参数校验: 不支持的认证方式 %q（仅支持 userpass/cert）", c.Auth)
	}
	switch c.Fingerprint {
	case "chrome", "firefox":
	default:
		return fmt.Errorf("参数校验: 不支持的指纹 profile %q（仅支持 chrome/firefox）", c.Fingerprint)
	}
	if c.MTU <= 0 || c.MTU > 65535 {
		return fmt.Errorf("参数校验: --mtu 必须在 1..65535 之间，当前为 %d", c.MTU)
	}
	if c.Insecure && c.CAFile != "" {
		// 两者同时给出并非错误，但 --insecure 会令 CAFile 失效，这里仅做提示性放行。
	}
	return nil
}

// ServerAddr 返回带端口的 host:port 地址，缺省端口补 443。
// 兼容裸主机名、host:port、IPv4、IPv6（含/不含端口）。
func (c *Config) ServerAddr() string {
	server := strings.TrimSpace(c.Server)
	if host, port, err := net.SplitHostPort(server); err == nil && host != "" && port != "" {
		// 已经是 host:port 或 [ipv6]:port 形式。
		if _, convErr := strconv.Atoi(port); convErr == nil {
			return net.JoinHostPort(host, port)
		}
	}
	// 未带合法端口，视为纯主机名/IP，补默认端口。
	return net.JoinHostPort(server, strconv.Itoa(DefaultPort))
}

// ServerName 返回用于 SNI 与证书校验的主机名（不含端口）。
func (c *Config) ServerName() string {
	server := strings.TrimSpace(c.Server)
	if host, _, err := net.SplitHostPort(server); err == nil && host != "" {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(server, "[]")
}

// Redacted 返回脱敏后的配置摘要，供日志使用。密码字段永不输出明文。
func (c *Config) Redacted() string {
	pwd := ""
	if c.Password != "" {
		pwd = "***"
	}
	return fmt.Sprintf("server=%s auth=%s username=%s password=%s cert=%s key=%s fingerprint=%s dtls=%t insecure=%t ca=%s mtu=%d ua=%s",
		c.ServerAddr(), c.Auth, c.Username, pwd, c.CertFile, c.KeyFile, c.Fingerprint, c.DTLS, c.Insecure, c.CAFile, c.MTU, c.EffectiveUserAgent())
}
