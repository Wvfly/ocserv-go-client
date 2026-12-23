// Package cstp —— CONNECT 请求构造与 X-CSTP-*/X-DTLS-* 响应头解析。
package cstp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
)

const (
	// ConnectPath 是 openconnect / Cisco AnyConnect 协议规定的 CSTP 隧道 CONNECT 路径。
	// 真实请求行形如：CONNECT /CSCOSSLC/tunnel HTTP/1.1
	ConnectPath = "/CSCOSSLC/tunnel"
	// FallbackConnectPath 是少数只接受根路径的服务端的兼容回退路径。
	FallbackConnectPath = "/"
	// DefaultBaseMTU 是上报给服务端的底层链路 MTU（openconnect 用 --basemtu 设置）。
	DefaultBaseMTU = 1500
	// DefaultAddressType 通告客户端同时支持 IPv6 与 IPv4。
	DefaultAddressType = "IPv6,IPv4"
	// DefaultWSPath 是 WS 升级端点默认路径。
	DefaultWSPath = config.DefaultWSPath
	// DefaultWSQuery 是默认查询串（DPI 伪装用，服务端忽略）。
	DefaultWSQuery = config.DefaultWSQuery
	// WSSubprotocolV1 是线协议版本标识，旧名已废弃，零残留。
	WSSubprotocolV1 = config.DefaultWSSubprotocol
)

// BuildWSHandshakeRequest 按契约 §4.1 构造 GET + Upgrade 握手请求。
// cookieHeader 必须是认证阶段 AuthResult.CookieHeader 原值，逐字节写入 Cookie 头；
// 请求中不出现 CSTP / X-CSTP-* 等 AnyConnect 标识头（它们只出现在 101 响应方向）。
func BuildWSHandshakeRequest(cfg *config.Config, cookieHeader string) (*http.Request, error) {
	effectiveCfg := config.Default()
	if cfg != nil {
		effectiveCfg = cfg
	}
	we := effectiveCfg.WSEffective()

	target := "https://" + effectiveCfg.ServerAddr() + we.Path
	u, err := url.Parse(target)
	if err != nil {
		return nil, fmt.Errorf("cstp: 解析 WS 升级地址 %q 失败: %w", target, err)
	}
	u.RawQuery = we.Query

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("cstp: 构造 WS 握手请求失败: %w", err)
	}
	req.Header.Set("User-Agent", effectiveCfg.EffectiveUserAgent())
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Protocol", we.Subprotocol)
	req.Header.Set("Origin", "https://"+effectiveCfg.ServerName())

	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		return nil, fmt.Errorf("cstp: 生成 Sec-WebSocket-Key 失败: %w", err)
	}
	req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(keyBytes))
	if cookieHeader != "" {
		req.Header.Set("Cookie", cookieHeader)
	}
	return req, nil
}

// DTLSParams 是服务端下发的 DTLS 协商参数。
type DTLSParams struct {
	Port      int
	SessionID []byte
	Cipher    string
	MTU       int
	DPD       time.Duration
	DTLS12    bool
}

// TunnelConfig 是 CONNECT 响应解析后的完整隧道配置。
type TunnelConfig struct {
	Info        model.TunnelInfo
	DNS         model.DNSConfig
	Routes      []model.Route
	Excluded    []model.Route // split tunnel 预留，本期填充但不生效
	SessionID   []byte
	DPDInterval time.Duration
	Lease       time.Duration
	DTLS        *DTLSParams // nil 表示服务端未提供
	// TunnelAll 表示服务端要求全局路由（默认路由指向隧道）。
	// 协议依据（OpenConnect 协议规范 1.2）：若响应中没有任何 X-CSTP-Split-Include /
	// X-CSTP-Route（split 网段为空），客户端应把默认路由通过 VPN 下发；
	// 仅有 X-CSTP-Split-Exclude 时同样是 tunnelall 语义（排除网段是全局路由的例外）。
	// 交由 session/policy 层据此构造 0.0.0.0/0 基础规则，页面规则表不再空白。
	TunnelAll bool
}

// buildConnectRequest 构造 CONNECT 请求的公共部分（请求行路径与所有协议头）。
// path 为 ConnectPath 或 FallbackConnectPath；调用方负责注入 Cookie 头。
func buildConnectRequest(baseURL string, cfg *config.Config, path string) *http.Request {
	target := strings.TrimRight(baseURL, "/") + path
	req, _ := http.NewRequest(http.MethodConnect, target, nil)

	req.Header.Set("CSTP", "1.0")
	req.Header.Set("X-CSTP-Version", "1")
	// X-CSTP-Hostname：本机名，取不到时留空（不 panic、不阻断连接）。
	hostname, _ := os.Hostname()
	req.Header.Set("X-CSTP-Hostname", hostname)
	req.Header.Set("X-CSTP-Base-MTU", strconv.Itoa(DefaultBaseMTU))
	req.Header.Set("X-CSTP-MTU", strconv.Itoa(cfg.MTU))
	// 通告双栈能力；旧版仅报 IPv4，与 openconnect 默认行为不符。
	req.Header.Set("X-CSTP-Address-Type", DefaultAddressType)
	req.Header.Set("X-CSTP-Full-Tunnel", "true") // 默认 full tunnel
	req.Header.Set("X-CSTP-Lease-Duration", "86400")
	req.Header.Set("X-CSTP-Session-ID", "")
	req.Header.Set("X-AnyConnect-Platform", "linux")
	req.Header.Set("User-Agent", cfg.EffectiveUserAgent())
	return req
}

// BuildConnectRequest 构造 CSTP 隧道升级 CONNECT 请求。
// baseURL 形如 https://host:port；cookies 为认证阶段取得的 cookie 映射
// （同名 webvpn 分块应已由 auth.ExtractCookies 拼接为完整值）。
func BuildConnectRequest(baseURL string, cfg *config.Config, cookies map[string]string) *http.Request {
	req := buildConnectRequest(baseURL, cfg, ConnectPath)
	if len(cookies) == 0 {
		return req
	}
	keys := make([]string, 0, len(cookies))
	for k := range cookies {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%s", k, cookies[k]))
	}
	req.Header.Set("Cookie", strings.Join(parts, "; "))
	return req
}

// BuildConnectRequestWithCookieHeader 构造 CONNECT 请求并直接使用认证阶段
// 生成的完整 Cookie 头字符串，避免分块 webvpn 值在传递中丢失或被覆盖。
func BuildConnectRequestWithCookieHeader(baseURL string, cfg *config.Config, cookieHeader string) *http.Request {
	req := buildConnectRequest(baseURL, cfg, ConnectPath)
	if strings.TrimSpace(cookieHeader) != "" {
		req.Header.Set("Cookie", cookieHeader)
	}
	return req
}

// ParseConnectResponse 解析 CONNECT 的 200 响应头为 TunnelConfig。
// 对缺失字段做容错：MTU 用默认、DPD 用默认、DNS/Route 允许为空。
func ParseConnectResponse(h http.Header) (*TunnelConfig, error) {
	tc := &TunnelConfig{
		DPDInterval: config.DefaultDPD * time.Second,
		Lease:       86400 * time.Second,
	}

	// 地址与掩码。
	if addr := firstValue(h, "X-CSTP-Address"); addr != "" {
		tc.Info.Address = net.ParseIP(strings.TrimSpace(addr))
	}
	if mask := firstValue(h, "X-CSTP-Netmask"); mask != "" {
		tc.Info.Netmask = parseMask(strings.TrimSpace(mask))
	}
	tc.Info.Full = true

	if v := firstValue(h, "X-CSTP-MTU"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			tc.Info.MTU = n
		}
	}
	if tc.Info.MTU <= 0 {
		tc.Info.MTU = config.DefaultMTU
	}
	if v := firstValue(h, "X-CSTP-DPD"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			tc.DPDInterval = time.Duration(n) * time.Second
		}
	}
	if v := firstValue(h, "X-CSTP-Lease-Duration"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			tc.Lease = time.Duration(n) * time.Second
		}
	}
	if v := firstValue(h, "X-CSTP-Session-ID"); v != "" {
		tc.SessionID = decodeID(v)
	}

	// DNS：多个 X-CSTP-DNS 头，或逗号分隔。
	for _, raw := range allValues(h, "X-CSTP-DNS") {
		for _, item := range strings.Split(raw, ",") {
			if ip := net.ParseIP(strings.TrimSpace(item)); ip != nil {
				tc.DNS.Servers = append(tc.DNS.Servers, ip)
			}
		}
	}
	for _, raw := range allValues(h, "X-CSTP-DNS-Suffix") {
		for _, item := range strings.Split(raw, ",") {
			if s := strings.TrimSpace(item); s != "" {
				tc.DNS.Search = append(tc.DNS.Search, s)
			}
		}
	}

	// 路由：X-CSTP-Route / X-CSTP-Split-Include / X-CSTP-Split-Exclude，格式 ip/mask[/gw]。
	for _, raw := range allValues(h, "X-CSTP-Route") {
		if r, ok := parseRoute(raw); ok {
			tc.Routes = append(tc.Routes, r)
		}
	}
	for _, raw := range allValues(h, "X-CSTP-Split-Include") {
		if r, ok := parseRoute(raw); ok {
			tc.Routes = append(tc.Routes, r)
		}
	}
	for _, raw := range allValues(h, "X-CSTP-Split-Exclude") {
		if r, ok := parseRoute(raw); ok {
			tc.Excluded = append(tc.Excluded, r)
		}
	}
	// TunnelAll 判定：没有任何可用的 split-include 路由即为全局路由语义。
	// 依据 OpenConnect 协议规范 1.2：“If no X-CSTP-Split-Include headers are present,
	// the client is expected to assign its default route through the VPN.”
	// 注意只统计解析成功的有效路由：头存在但内容全非法的异常响应也降级为 tunnelall，
	// 宁可多走隧道也不漏掉本应全局代理的流量。Split-Exclude 单独存在或共存均不改变判定，
	// 它只是全局路由的例外网段（openconnect cstp.c 的处理逻辑同理）。
	tc.TunnelAll = len(tc.Routes) == 0

	// DTLS 参数：仅在提供了端口时视为可用。
	if v := firstValue(h, "X-DTLS-Port"); v != "" {
		if port, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && port > 0 && port <= 65535 {
			p := &DTLSParams{Port: port, MTU: tc.Info.MTU, DPD: tc.DPDInterval}
			p.SessionID = decodeID(firstValue(h, "X-DTLS-Session-ID"))
			if cipher := firstValue(h, "X-DTLS-CipherSuite"); cipher != "" {
				p.Cipher = strings.TrimSpace(cipher)
			} else {
				p.Cipher = firstValue(h, "X-DTLS12-CipherSuite")
				p.DTLS12 = p.Cipher != ""
			}
			if v := firstValue(h, "X-DTLS-MTU"); v != "" {
				if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
					p.MTU = n
				}
			}
			if v := firstValue(h, "X-DTLS-DPD"); v != "" {
				if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
					p.DPD = time.Duration(n) * time.Second
				}
			}
			tc.DTLS = p
		}
	}

	if tc.Info.Address == nil {
		return nil, fmt.Errorf("cstp: 响应缺少 X-CSTP-Address")
	}
	return tc, nil
}

// firstValue 返回头的第一值（大小写由 http.Header 规范化处理）。
func firstValue(h http.Header, key string) string {
	vals := h.Values(key)
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

// allValues 返回头的全部值，并展开逗号分隔项。
func allValues(h http.Header, key string) []string {
	vals := h.Values(key)
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		for _, item := range strings.Split(v, ",") {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// parseMask 兼容点分十进制掩码与前缀长度。
func parseMask(s string) net.IPMask {
	if ip := net.ParseIP(s); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return net.IPMask(v4)
		}
		return net.IPMask(ip)
	}
	if bits, err := strconv.Atoi(s); err == nil && bits >= 0 && bits <= 32 {
		return net.CIDRMask(bits, 32)
	}
	return nil
}

// parseRoute 解析 "ip/mask[/gateway]" 形式的路由。mask 可为点分掩码或前缀长度。
func parseRoute(s string) (model.Route, bool) {
	parts := strings.Split(strings.TrimSpace(s), "/")
	if len(parts) < 2 {
		return model.Route{}, false
	}
	ip := net.ParseIP(strings.TrimSpace(parts[0]))
	mask := parseMask(strings.TrimSpace(parts[1]))
	if ip == nil || mask == nil {
		return model.Route{}, false
	}
	r := model.Route{Dest: net.IPNet{IP: ip, Mask: mask}}
	if len(parts) >= 3 {
		r.Via = net.ParseIP(strings.TrimSpace(parts[2]))
	}
	return r, true
}

// decodeID 解析 hex 字符串（允许带冒号/空格分隔）为字节序列。
func decodeID(s string) []byte {
	s = strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(s))
	if s == "" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}
