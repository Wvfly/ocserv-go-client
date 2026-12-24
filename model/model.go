// Package model 定义跨层共享的公共数据结构，用于解耦 cstp 协议层与 platform 平台层。
// 本包只依赖标准库，处于依赖环的最底层。
package model

import "net"

// Route 表示一条需要写入系统路由表的路由。
type Route struct {
	Dest net.IPNet // 目的网段
	Via  net.IP    // 网关（通常为空，表示走 TUN 设备）
}

// DNSConfig 表示网关下发的 DNS 配置。
type DNSConfig struct {
	Servers []net.IP
	Search  []string
}

// DNSState 是一次 DNS 读取/备份的不可变快照，跨平台内部使用（无 json tag）。
// Linux 关注 Existed/IsLink/LinkTo/Content；Windows 关注 DHCP/Servers。
type DNSState struct {
	Existed bool
	IsLink  bool     // Linux 符号链接
	LinkTo  string   // Linux 符号链接原目标
	Content []byte   // Linux 原始内容
	DHCP    bool     // Windows 是否 DHCP 自动获取
	Servers []string // Windows 静态 DNS 地址列表
}

// TunnelInfo 表示网关为客户端分配的隧道参数。
type TunnelInfo struct {
	Address net.IP
	Netmask net.IPMask
	MTU     int
	Full    bool // full tunnel 标志；split tunnel 预留
}

// ---- v1.8 WebUI 公共 DTO（底座，web / session / policy 均可依赖）----
// 这些结构只做数据传输，不含行为；依赖方向保持 model 在最底层。

// RouteView 是管理页展示/增删的一条路由规则。
// Via 取值："tun"（走隧道）| "physical"（钉住原物理网卡）。
// Origin 取值："server"（服务端下发）| "user"（用户增删）| "lan-exclude" | "ssh-pin"。
// Deleted 表示服务端下发路由被用户标记删除：本连接移除，下次连接不再继承。
// Active 表示反查系统路由表后确认这条路由真实存在（展示层逐条生效状态）。
// 注意与策略整体 ApplyStatus 区分：Windows 降级 global 的 partial_reconnect
// 只说明 SSH 回包保护不完整，路由本身可能已落地并能转发，此时 Active 仍应为 true。
type RouteView struct {
	CIDR    string `json:"cidr"`
	Via     string `json:"via,omitempty"`
	Origin  string `json:"origin,omitempty"`
	Deleted bool   `json:"deleted,omitempty"`
	Active  bool   `json:"active"`
}

// 链路状态字符串常量。WebStatus.Status、state.ConnState.LinkStatus 共用同一组取值，
// 便于把页面状态与落盘状态直接对照；ApplyStatus 与之正交，互不影响。
const (
	LinkStatusConnected    = "connected"
	LinkStatusReconnecting = "reconnecting"
	LinkStatusFailed       = "failed"
)

// DNS 生效来源常量，供 DNSViewDTO.Source 与 session 内部状态共用（全 snake_case 值）。
// 另保留 "unknown" 字面量表示无源可用（服务端与自定义均为空），不作为导出常量。
const (
	DNSSourceServer   = "server"
	DNSSourceCustom   = "custom"
	DNSSourceFallback = "fallback"
	DNSSourceSystem   = "system"
)

// WebStatus 是 GET /api/status 的状态快照 DTO。
// 由 Session 写入进程内 atomic.Value（单写多读），Web handler 只读；
// 自动重连模式下由 reconnect.StatusProvider 稳定持有并覆盖链路元数据。
//
// Status 表示"链路态"（connected/reconnecting/failed），ApplyStatus 表示"策略态"
// （applied/dirty/partial_reconnect/failed），两者正交：链路断开不代表策略失效。
// Connected 一律由 Status==LinkStatusConnected 派生，避免两个布尔量相互矛盾。
type WebStatus struct {
	Connected   bool        `json:"connected"`
	Server      string      `json:"server"`
	LocalIP     string      `json:"local_ip"`
	Tunnel      string      `json:"tunnel"`
	MTU         int         `json:"mtu"`
	UptimeSec   int64       `json:"uptime_sec"`
	RXBytes     uint64      `json:"rx_bytes"`
	TXBytes     uint64      `json:"tx_bytes"`
	LatencyMS   uint64      `json:"latency_ms"` // 链路延迟：最近一次 DPD 往返时间（毫秒），0 表示暂无测量值
	Mode        string      `json:"mode"`
	ApplyStatus string      `json:"apply_status"`
	Routes      []RouteView `json:"routes"`

	// ---- 自动重连链路元数据（v1.1，字段全 snake_case）----
	// Status 取 LinkStatus* 常量；空串表示尚未建立连接/已正常断开。
	Status               string `json:"status"`
	ReconnectAttempt     int    `json:"reconnect_attempt"`
	ReconnectMaxAttempts int    `json:"reconnect_max_attempts"`
	// NextRetryInSec 是读取时刻距下次重试的剩余秒数（现算，不写盘）。
	NextRetryInSec int    `json:"next_retry_in_sec"`
	LastError      string `json:"last_error"` // 已经 SanitizeReason 脱敏，绝不含密码/token/cookie
}

// ApplyResultDTO 是策略切换/路由增删端点的结果 DTO。
// 与 policy.ApplyResult 字段一一对应，web 层负责转换，避免 policy 依赖 web。
type ApplyResultDTO struct {
	Status        string `json:"status"`
	Message       string `json:"message"`
	NeedReconnect bool   `json:"need_reconnect"`
}

// DNSViewDTO 是 GET /api/dns 响应 DTO（字段全 snake_case）。
type DNSViewDTO struct {
	Servers       []string `json:"servers"`                   // 当前生效 DNS
	Source        string   `json:"source"`                    // "server"|"custom"|"fallback"|"system"|"unknown"
	Custom        []string `json:"custom"`                    // 用户配置的自定义 DNS
	Server        []string `json:"server"`                    // 服务端下发的 DNS（回退源）
	BackupExists  bool     `json:"backup_exists"`             // 原始 DNS 记账是否存在
	BackupSavedAt string   `json:"backup_saved_at,omitempty"` // 记账保存时间（RFC3339Nano）
}

// DNSApplyResultDTO 是 POST /api/dns 与 /api/dns/reset 的结果。
type DNSApplyResultDTO struct {
	Status  string `json:"status"` // "ok" | "fallback" | "failed"
	Message string `json:"message"`
}

// PolicyViewDTO 是 GET /api/routes 的响应 DTO：当前策略模式 + 应用状态 + 规则表。
type PolicyViewDTO struct {
	Mode        string      `json:"mode"`
	ApplyStatus string      `json:"apply_status"`
	Rules       []RouteView `json:"rules"`
	// LANExcludes 是 global 类两版（固定版 global_exclude_lan / 自定义版
	// global_exclude_custom）下走物理网关的局域网例外网段。
	LANExcludes []string `json:"lan_excludes"`
}

// ConnectRequestDTO 是 POST /api/connect 的请求体（刻意不含任何凭据字段）。
// 密码只经本机凭据 IPC 投递，任何情况下都不得进入本结构或 REST body。
type ConnectRequestDTO struct {
	// 核心必填字段保持 string 值类型；空值沿用基础配置，不涉及清空场景。
	RouteMode   string `json:"route_mode,omitempty"`
	Server      string `json:"server,omitempty"`
	Username    string `json:"username,omitempty"`
	Auth        string `json:"auth,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`

	// ---- 登录页高级参数（三态指针：nil=未指定沿用基础配置；非 nil=用户明确值）----
	// 非 nil 允许承载空串/空列表/0/false，用于把上一轮的自定义值显式清空或关闭，
	// 避免 bool/int/string/slice 的零值被 omitempty 吞掉后粘住旧配置。
	DTLS                    *bool     `json:"dtls,omitempty"`
	CertFile                *string   `json:"cert_file,omitempty"`
	KeyFile                 *string   `json:"key_file,omitempty"`
	UserAgent               *string   `json:"user_agent,omitempty"`
	CAFile                  *string   `json:"ca_file,omitempty"`
	Insecure                *bool     `json:"insecure,omitempty"`
	MTU                     *int      `json:"mtu,omitempty"`
	NoAutoReconnect         *bool     `json:"no_auto_reconnect,omitempty"`
	ReconnectInitialBackoff *int      `json:"reconnect_initial_backoff,omitempty"`
	ReconnectMaxBackoff     *int      `json:"reconnect_max_backoff,omitempty"`
	ReconnectMaxAttempts    *int      `json:"reconnect_max_attempts,omitempty"`
	DNS                     *[]string `json:"dns,omitempty"` // &[]string{} 表示显式清空

	// ---- WebSocket 承载 CSTP（全部三态指针；无凭据字段）----
	// nil=未指定（沿用基础配置）；&true=显式启用；&false=显式关闭。
	WebSocket      *bool   `json:"websocket,omitempty"`
	WSPath         *string `json:"ws_path,omitempty"`
	WSQuery        *string `json:"ws_query,omitempty"`
	WSSubprotocol  *string `json:"ws_subprotocol,omitempty"`
	WSPingInterval *int    `json:"ws_ping_interval,omitempty"` // &0=显式禁用心跳
	WSFallback     *bool   `json:"ws_fallback,omitempty"`      // &false=显式关闭降级

	// ALPNMode 三态指针：nil=沿用基础配置；&"browser"/&""=浏览器原版指纹；&"http1"=收敛 http/1.1。
	ALPNMode *string `json:"alpn_mode,omitempty"`
}

// ThemeDTO 是 GET/POST /api/theme 的请求/响应 data（四套主题之一）。
type ThemeDTO struct {
	Theme string `json:"theme"`
}

// ConnectResultDTO 是 POST /api/connect 的响应 data。
type ConnectResultDTO struct {
	Status  string `json:"status"`
	Message string `json:"message"`
	PID     int    `json:"pid,omitempty"`
}

// DisconnectResultDTO 是 POST /api/disconnect 的响应 data。
type DisconnectResultDTO struct {
	Status  string `json:"status"`
	Message string `json:"message"`
}

// APIEnvelope 是统一 API 响应包装：{code, data, message}，code=0 成功、非 0 失败，
// HTTP 状态码由 handler 同步设置。Data 可为上述任一 DTO 或 nil。
type APIEnvelope struct {
	Code    int    `json:"code"`
	Data    any    `json:"data,omitempty"`
	Message string `json:"message,omitempty"`
}
