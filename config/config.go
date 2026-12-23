// Package config 定义客户端的全局配置结构、默认值、校验与脱敏逻辑。
// 本包属于架构底座，不依赖任何业务包。
package config

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode"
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

	// DefaultWebListen 是内置 Web 服务默认监听地址（仅回环，安全默认值）。
	DefaultWebListen = "127.0.0.1"
	// DefaultWebPort 是内置 Web 服务默认监听端口。
	DefaultWebPort = 8300
	// DefaultRouteMode 是默认路由策略；与 v1.7 行为一致（只走服务端下发网段）。
	DefaultRouteMode = RouteModeTunnelOnly

	// ---- 自动重连默认值（用户 Q1/Q3 裁决：默认开启，5 次 / 1s / 30s）----
	// DefaultReconnectEnabled 为 true 表示默认走托管重连路径；
	// 关闭路径由 CLI 的 --no-auto-reconnect 显式设置 cfg.Reconnect.Enabled=false。
	DefaultReconnectEnabled        = true
	DefaultReconnectInitialBackoff = 1  // 秒
	DefaultReconnectMaxBackoff     = 30 // 秒
	DefaultReconnectMaxAttempts    = 5
	// MaxReconnectAttempts 是 --reconnect-max-attempts 允许的上限，防止重连风暴。
	MaxReconnectAttempts = 100

	// MaxDNSServers 是自定义 DNS 服务器数量上限（配置护栏 + 生效值截断共用）。
	MaxDNSServers = 16

	// ---- WebSocket 承载 CSTP 默认值（契约 §5.2）----
	// DefaultWSPath 是 WS 升级端点默认路径；服务端按 URL path 匹配，忽略 query。
	DefaultWSPath = "/socket.io/"
	// DefaultWSQuery 是默认查询串，仅用于 DPI 伪装。
	DefaultWSQuery = "EIO=4&transport=websocket"
	// DefaultWSSubprotocol 是线协议版本标识（chat.v1），同时是服务端第二门控。
	DefaultWSSubprotocol = "chat.v1"
	// DefaultWSPingInterval 是 WS 层 ping 默认间隔（秒）；0 表示禁用。
	DefaultWSPingInterval = 25
	// MaxWSPingInterval 是 --ws-ping-interval 的允许上限（秒）。
	MaxWSPingInterval = 300

	// ---- TLS ALPN/ALPS 模式（可配置，默认 browser 原版指纹）----
	// DefaultALPNMode 是默认的 ALPN/ALPS 模式：保留 uTLS 浏览器 preset 原版指纹。
	DefaultALPNMode = ALPNModeBrowser
	// ALPNModeBrowser 保留浏览器 preset 原版 ALPN/ALPS（Chrome 120: ALPN=[h2,http/1.1] + ALPS=[h2]）。
	ALPNModeBrowser = "browser"
	// ALPNModeHTTP1 把 ALPN/ALPS 统一收敛到 ["http/1.1"]，用于服务端套 CDN（如 Cloudflare 边缘选 h2）场景。
	ALPNModeHTTP1 = "http1"
)

// 路由策略字符串常量。config 层不 import policy（保持底座依赖方向单向），
// 这里的值与 policy.RouteMode 的常量值严格一致，cmd 绑定 flag 时可直接比较/转换。
const (
	RouteModeGlobal              = "global"
	RouteModeGlobalExcludeLAN    = "global_exclude_lan"
	RouteModeGlobalExcludeCustom = "global_exclude_custom"
	RouteModeTunnelOnly          = "tunnel_only"
	RouteModeCustom              = "custom"
)

// Config 保存连接所需的全部参数。
// Password 由 --password-stdin 读入，禁止落盘或进入日志。
// Token 是 Web 管理页的长期凭据，同样禁止落盘或进入日志；需要传递副本时用 RedactedClone。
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

	// ---- v1.8 WebUI 底座新增字段（零值保持 v1.7 行为不变）----
	// Daemon 表示以 self re-exec 方式后台化（Windows 本期降级为 DETACHED 自重启）。
	Daemon bool
	// Web 表示启用内置 Web 管理页；daemon 模式下由 cmd 层默认置 true。
	Web bool
	// Listen 是 Web 监听地址，默认回环 127.0.0.1。
	Listen string
	// Port 是 Web 监听端口，默认 8300。
	Port int
	// Token 是 Web Bearer token（明文 flag 保留兼容，但日志/落盘必须脱敏）。
	Token string
	// TokenFile 是 0600 权限的 token 文件；与 Token 同时给出属于用法错误。
	TokenFile string
	// LogFile 是 daemon 日志文件路径；空值由 daemon 层决定落点。
	LogFile string
	// RouteMode 是初始路由策略，取值为 RouteMode* 常量之一。
	RouteMode string

	// Reconnect 是自动重连参数。零值表示"未显式配置"，
	// 数值字段由 ReconnectCfg() 回退到默认值；Enabled 的零值 false 表示显式关闭，
	// 需要开启时由 Default() 或 CLI 填充 DefaultReconnectEnabled。
	Reconnect ReconnectConfig

	// DNS 是用户自定义 DNS 服务器（IPv4 字符串）。非空且合法时全局覆盖服务端下发值；
	// 留空用服务端下发值；非法项被过滤，全部非法时回退服务端下发值（裁决①②）。
	// 非敏感信息，允许进入 Redacted / daemon JSON；零值 nil 完全兼容旧配置。
	DNS []string `json:"dns,omitempty"`

	// ---- WebSocket 承载 CSTP（方案 C，契约 §5.2）----
	// 全部字段零值保持旧行为：WebSocket=false 时其余字段不参与任何校验与连接决策。
	WebSocket      bool
	WSPath         string
	WSQuery        string
	WSSubprotocol  string
	WSPingInterval int
	WSFallback     bool

	// ALPNMode 控制 uTLS ClientHello 的 ALPN/ALPS 行为：
	// "" / "browser" 保留浏览器 preset 原版指纹；"http1" 统一收敛到 ["http/1.1"]（服务端套 CDN 场景）。
	// 零值 "" 视为默认 browser，保证直接构造 Config{} 的历史调用方零回归。
	ALPNMode string
}

// WSEffectiveConfig 是 WebSocket 配置的有效值视图（已应用默认回退）。
type WSEffectiveConfig struct {
	Path         string
	Query        string
	Subprotocol  string
	PingInterval int
	Fallback     bool
}

// WSEffective 返回 WS 配置的有效值。零值字段（含 Config{}）回退到契约默认值，
// 使历史调用方直接构造 Config{} 时也能得到一致的 WS 视图；WebSocket 开关本身不回退。
func (c *Config) WSEffective() WSEffectiveConfig {
	cfg := WSEffectiveConfig{
		Path:         DefaultWSPath,
		Query:        DefaultWSQuery,
		Subprotocol:  DefaultWSSubprotocol,
		PingInterval: DefaultWSPingInterval,
		Fallback:     true,
	}
	if c == nil {
		return cfg
	}
	if strings.TrimSpace(c.WSPath) != "" {
		cfg.Path = c.WSPath
	}
	// query 允许显式置空（契约 §5.2）；WS 关闭时零值仍回退默认，保证 Config{} 兼容。
	if c.WSQuery != "" || c.WebSocket {
		cfg.Query = c.WSQuery
	}
	if strings.TrimSpace(c.WSSubprotocol) != "" {
		cfg.Subprotocol = c.WSSubprotocol
	}
	if c.WSPingInterval != 0 || c.WebSocket {
		cfg.PingInterval = c.WSPingInterval
	}
	if c.WebSocket {
		cfg.Fallback = c.WSFallback
	}
	return cfg
}

// ReconnectConfig 是自动重连的运行参数；字段全部为非敏感值，允许进入日志与 state。
// 退避公式 d(n)=min(initial_backoff*2^(n-1), max_backoff)，无 jitter。
type ReconnectConfig struct {
	Enabled        bool `json:"enabled"`
	InitialBackoff int  `json:"initial_backoff"`
	MaxBackoff     int  `json:"max_backoff"`
	MaxAttempts    int  `json:"max_attempts"`
}

// WebConfig 是 Web/daemon 相关配置的有效值视图（已应用默认回退与规范化）。
// 供 cmd 绑定 flag 与 web/session 启动时读取，避免各层重复写默认值。
type WebConfig struct {
	Enabled   bool
	Listen    string
	Port      int
	Token     string
	TokenFile string
	LogFile   string
	RouteMode string
}

// Default 返回一个带合理默认值的 Config。
func Default() *Config {
	return &Config{
		Auth:        "userpass",
		Fingerprint: "chrome",
		MTU:         DefaultMTU,
		UserAgent:   DefaultUserAgent,
		Listen:      DefaultWebListen,
		Port:        DefaultWebPort,
		RouteMode:   DefaultRouteMode,
		Reconnect:   DefaultReconnectConfig(),
		// WebSocket 默认关闭；其余 WS 字段填入契约默认值，便于 CLI 直接覆盖。
		WebSocket:      false,
		WSPath:         DefaultWSPath,
		WSQuery:        DefaultWSQuery,
		WSSubprotocol:  DefaultWSSubprotocol,
		WSPingInterval: DefaultWSPingInterval,
		WSFallback:     true,
		ALPNMode:       DefaultALPNMode,
	}
}

// DefaultReconnectConfig 返回重连配置的默认值副本。
// 单独导出便于 CLI / Runner / 测试复用同一组常量，避免各处硬编码。
func DefaultReconnectConfig() ReconnectConfig {
	return ReconnectConfig{
		Enabled:        DefaultReconnectEnabled,
		InitialBackoff: DefaultReconnectInitialBackoff,
		MaxBackoff:     DefaultReconnectMaxBackoff,
		MaxAttempts:    DefaultReconnectMaxAttempts,
	}
}

// ReconnectCfg 返回自动重连的有效值视图：零值按架构约定回退到默认值，
// 保证历史调用方直接构造 Config{}（未走 Default()）时 Validate 依然通过。
// Enabled 不做回退：零值 false 明确表示未显式启用，避免悄悄打开重连改变旧行为。
func (c *Config) ReconnectCfg() ReconnectConfig {
	if c == nil {
		return DefaultReconnectConfig()
	}
	rc := c.Reconnect
	if rc.InitialBackoff == 0 {
		rc.InitialBackoff = DefaultReconnectInitialBackoff
	}
	if rc.MaxBackoff == 0 {
		rc.MaxBackoff = DefaultReconnectMaxBackoff
	}
	if rc.MaxAttempts == 0 {
		rc.MaxAttempts = DefaultReconnectMaxAttempts
	}
	return rc
}

// DNSEffective 返回应写入系统的 DNS。决策优先级：
//
//	自定义合法项 > 服务端下发值；自定义非法项被过滤并汇总 warning。
//
// 返回的 ips 为 nil/空表示"不改动 DNS"（沿用 platform.SetDNS 的 len==0 早退语义）。
// config 包不 import model（底座单向依赖）：这里收基础类型，由 session 层组装为 model.DNSConfig。
// search 一律沿用服务端下发的 serverSearch（自定义 DNS 只覆盖 servers，不涉及搜索域）。
// 零值/空 DNS 是"未配置"的正常路径（设计 §8：source=server），直接回退服务端值且
// 不产生 warning，避免不配 DNS 的用户每次连接都收到噪音告警。
// 只有"部分项非法""全部非法回退""超 16 项截断"三类情况才产生 warning。
func (c *Config) DNSEffective(serverIPs []net.IP, serverSearch []string) (ips []net.IP, search []string, warnings []string) {
	warnings = make([]string, 0)
	if c == nil || len(c.DNS) == 0 {
		return serverIPs, serverSearch, warnings
	}

	valid := make([]net.IP, 0, len(c.DNS))
	truncated := false
	for _, raw := range c.DNS {
		if len(valid) >= MaxDNSServers {
			truncated = true
			break
		}
		candidate := strings.TrimSpace(raw)
		parsed := net.ParseIP(candidate)
		// 只接受 IPv4：Windows netsh ipv4 与 Linux 双平台对称（Q2 裁决）。
		if parsed == nil || parsed.To4() == nil {
			warnings = append(warnings, fmt.Sprintf("忽略非法 IPv4 DNS 项 %q", raw))
			continue
		}
		valid = append(valid, parsed.To4())
	}
	if truncated {
		warnings = append(warnings, fmt.Sprintf("自定义 DNS 超过 %d 项上限，多余项已截断", MaxDNSServers))
	}
	if len(valid) == 0 {
		warnings = append(warnings, "自定义 DNS 全部非法，回退服务端下发 DNS")
		return serverIPs, serverSearch, warnings
	}
	return valid, serverSearch, warnings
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

// WebCfg 返回 Web/daemon 配置的有效值视图。
// 零值字段按架构约定回退：空 Listen→127.0.0.1、0 Port→8300、空 RouteMode→tunnel_only；
// RouteMode 大小写与首尾空白在此统一规范化。nil 接收者返回全默认值。
func (c *Config) WebCfg() WebConfig {
	if c == nil {
		return WebConfig{
			Listen:    DefaultWebListen,
			Port:      DefaultWebPort,
			RouteMode: DefaultRouteMode,
		}
	}
	listen := c.Listen
	if strings.TrimSpace(listen) == "" {
		listen = DefaultWebListen
	}
	port := c.Port
	if port == 0 {
		port = DefaultWebPort
	}
	mode := strings.ToLower(strings.TrimSpace(c.RouteMode))
	if mode == "" {
		mode = DefaultRouteMode
	}
	return WebConfig{
		Enabled:   c.Web,
		Listen:    listen,
		Port:      port,
		Token:     c.Token,
		TokenFile: c.TokenFile,
		LogFile:   c.LogFile,
		RouteMode: mode,
	}
}

// Validate 校验配置的必填项与取值范围，返回明确的中文错误。
// v1.8 新增：route-mode、token 双来源、启用 Web 时的端口/监听地址校验。
// 所有新增校验对零值字段做默认回退，确保历史调用方（未走 Default()）不受影响。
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

	// ---- Web/daemon 新增校验（零值走默认，不影响历史配置）----
	wc := c.WebCfg()
	switch wc.RouteMode {
	case RouteModeGlobal, RouteModeGlobalExcludeLAN, RouteModeGlobalExcludeCustom, RouteModeTunnelOnly, RouteModeCustom:
	default:
		return fmt.Errorf("参数校验: 不支持的 --route-mode %q（仅支持 global/global_exclude_lan/global_exclude_custom/tunnel_only/custom）", wc.RouteMode)
	}
	if strings.TrimSpace(c.Token) != "" && strings.TrimSpace(c.TokenFile) != "" {
		return fmt.Errorf("参数校验: --token 与 --token-file 不能同时给出")
	}
	if c.Web {
		if wc.Port < 1 || wc.Port > 65535 {
			return fmt.Errorf("参数校验: --port 必须在 1..65535 之间，当前为 %d", wc.Port)
		}
		if !validWebListen(wc.Listen) {
			return fmt.Errorf("参数校验: --listen %q 不是合法的监听地址（应为 IP 或主机名，端口请用 --port 单独指定）", wc.Listen)
		}
	}

	// ---- 自动重连参数校验（零值已由 ReconnectCfg 回退，不影响历史配置）----
	rc := c.ReconnectCfg()
	if rc.InitialBackoff < 1 || rc.InitialBackoff > MaxReconnectAttempts*10 {
		return fmt.Errorf("参数校验: --reconnect-initial-backoff 必须在 1..%d 之间，当前为 %d", MaxReconnectAttempts*10, rc.InitialBackoff)
	}
	if rc.MaxBackoff < 1 || rc.MaxBackoff > 3600 {
		return fmt.Errorf("参数校验: --reconnect-max-backoff 必须在 1..3600 之间，当前为 %d", rc.MaxBackoff)
	}
	if rc.InitialBackoff > rc.MaxBackoff {
		return fmt.Errorf("参数校验: --reconnect-initial-backoff (%d) 不能大于 --reconnect-max-backoff (%d)", rc.InitialBackoff, rc.MaxBackoff)
	}
	if rc.MaxAttempts < 1 || rc.MaxAttempts > MaxReconnectAttempts {
		return fmt.Errorf("参数校验: --reconnect-max-attempts 必须在 1..%d 之间，当前为 %d", MaxReconnectAttempts, rc.MaxAttempts)
	}

	// ---- DNS 数量护栏（裁决①：非法 IP 交由 DNSEffective 过滤回退，不在 Validate 报错）----
	if len(c.DNS) > MaxDNSServers {
		return fmt.Errorf("参数校验: 自定义 DNS 最多 %d 项，当前为 %d", MaxDNSServers, len(c.DNS))
	}

	// ---- WebSocket 参数校验：关闭时完全跳过，保证零回归 ----
	if c.WebSocket {
		we := c.WSEffective()
		if !strings.HasPrefix(we.Path, "/") || strings.IndexFunc(we.Path, unicode.IsSpace) >= 0 {
			return fmt.Errorf("参数校验: --ws-path 必须以 / 开头且不含空白，当前为 %q", we.Path)
		}
		// 子协议必须显式给出（空值不回退），否则无法做版本门控。
		if strings.TrimSpace(c.WSSubprotocol) == "" {
			return fmt.Errorf("参数校验: --ws-subprotocol 不能为空")
		}
		if we.PingInterval < 0 || we.PingInterval > MaxWSPingInterval {
			return fmt.Errorf("参数校验: --ws-ping-interval 必须在 0..%d 之间，当前为 %d", MaxWSPingInterval, we.PingInterval)
		}
	}

	// ---- ALPN/ALPS 模式校验（严格小写，与 tlsutil 判定一致；空串视为默认 browser）----
	switch c.ALPNMode {
	case "", ALPNModeBrowser, ALPNModeHTTP1:
	default:
		return fmt.Errorf("参数校验: 不支持的 --alpn %q（仅支持 browser/http1）", c.ALPNMode)
	}
	return nil
}

// validWebListen 校验 --listen：接受 IP（含 IPv6）与主机名，拒绝空串以外的
// 非法字符、带端口的 host:port 形式（端口应由 --port 单独给出）。
func validWebListen(listen string) bool {
	s := strings.TrimSpace(listen)
	if s == "" {
		return false
	}
	if net.ParseIP(s) != nil {
		return true
	}
	// host:port 形式不属于 --listen 的取值。
	if _, _, err := net.SplitHostPort(s); err == nil {
		return false
	}
	if strings.ContainsAny(s, "/\\ \t\r\n:[]%") {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.':
			continue
		default:
			return false
		}
	}
	return true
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

// Redacted 返回脱敏后的配置摘要，供日志使用。密码与 token 只输出占位符，
// 永不输出明文；新增 Web 字段仅输出非敏感的运行参数。
func (c *Config) Redacted() string {
	pwd := ""
	if c.Password != "" {
		pwd = "***"
	}
	token := ""
	if strings.TrimSpace(c.Token) != "" {
		token = "***"
	}
	wc := c.WebCfg()
	rc := c.ReconnectCfg()
	we := c.WSEffective()
	// DNS 为 IP 地址，非敏感信息，允许进入脱敏摘要（密码/token 仍只输出占位符）。
	dnsList := "[" + strings.Join(c.DNS, ",") + "]"
	return fmt.Sprintf("server=%s auth=%s username=%s password=%s cert=%s key=%s fingerprint=%s dtls=%t insecure=%t ca=%s mtu=%d ua=%s daemon=%t web=%t listen=%s port=%d route_mode=%s token=%s token_file=%s log_file=%s reconnect_enabled=%t reconnect_initial_backoff=%d reconnect_max_backoff=%d reconnect_max_attempts=%d dns=%s websocket=%t ws_path=%s ws_query=%s ws_subprotocol=%s ws_ping_interval=%d ws_fallback=%t alpn_mode=%s",
		c.ServerAddr(), c.Auth, c.Username, pwd, c.CertFile, c.KeyFile, c.Fingerprint, c.DTLS, c.Insecure, c.CAFile, c.MTU, c.EffectiveUserAgent(),
		c.Daemon, c.Web, wc.Listen, wc.Port, wc.RouteMode, token, c.TokenFile, c.LogFile,
		rc.Enabled, rc.InitialBackoff, rc.MaxBackoff, rc.MaxAttempts, dnsList,
		c.WebSocket, we.Path, we.Query, we.Subprotocol, we.PingInterval, we.Fallback, c.ALPNMode)
}

// RedactedClone 返回配置的深拷贝（值语义），其中 Password 与 Token 已清空，
// 供 daemon self re-exec 序列化到匿名管道时使用：凭据由独立的 Secret 通道传递，
// argv / 环境变量 / state 文件均不出现明文。TokenFile 仅含路径，不是凭据本身，予以保留。
func (c *Config) RedactedClone() Config {
	if c == nil {
		return Config{}
	}
	clone := *c
	clone.Password = ""
	clone.Token = ""
	return clone
}
