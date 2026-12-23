// Package credential 实现桌面壳的凭据弹窗与本地 IPC 投递。
//
// 密码只在弹窗 JS → Go RawMessageHandler → 本地 IPC → ui-daemon 内存中流转，
// 绝不进入 argv / state / 日志 / REST body / 任何磁盘文件。
package credential

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// 协议常量，与主模块 credctl 完全对齐。
const (
	credHeader       = "GOVPN-CRED-v1\n"
	ackOK            = "OK\n"
	maxFrameBytes    = 64 << 10
	maxPasswordRunes = 4096
	maxFieldRunes    = 4096
	ioTimeout        = 2 * time.Second
	dialTimeout      = 1500 * time.Millisecond
)

// Credentials 是登录首屏提交的一次凭据与连接参数。
//
// 密码只经本地 IPC 写入 ui-daemon 内存；其它字段是非敏感连接参数，
// 由壳侧在密码投递成功后经 POST /api/connect 转给后端。
type Credentials struct {
	Password string `json:"password"`
	Server   string `json:"server,omitempty"`
	Username string `json:"username,omitempty"`

	Auth        string   `json:"auth,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	RouteMode   string   `json:"route_mode,omitempty"`
	UserAgent   string   `json:"user_agent,omitempty"`
	CertFile    string   `json:"cert_file,omitempty"`
	KeyFile     string   `json:"key_file,omitempty"`
	CAFile      string   `json:"ca_file,omitempty"`
	Insecure    bool     `json:"insecure,omitempty"`
	MTU         int      `json:"mtu,omitempty"`
	DTLS        bool     `json:"dtls,omitempty"`
	DNS         []string `json:"dns,omitempty"`

	NoAutoReconnect         bool `json:"no_auto_reconnect,omitempty"`
	ReconnectInitialBackoff int  `json:"reconnect_initial_backoff,omitempty"`
	ReconnectMaxBackoff     int  `json:"reconnect_max_backoff,omitempty"`
	ReconnectMaxAttempts    int  `json:"reconnect_max_attempts,omitempty"`

	// ---- WebSocket 承载 CSTP（GUI 高级参数）----
	// 这里用普通值类型以便复用「记住凭据」的零值删除机制；唯一改名点是
	// WSNoFallback（勾选=禁用降级），构造 REST body 时取反为 WSFallback。
	WebSocket      bool   `json:"websocket,omitempty"`
	WSPath         string `json:"ws_path,omitempty"`
	WSQuery        string `json:"ws_query,omitempty"`
	WSSubprotocol  string `json:"ws_subprotocol,omitempty"`
	WSPingInterval int    `json:"ws_ping_interval,omitempty"`
	WSNoFallback   bool   `json:"ws_no_fallback,omitempty"`

	// ALPNMode 是 TLS ALPN/ALPS 模式（browser 原版指纹 / http1 强制收敛）。
	ALPNMode string `json:"alpn_mode,omitempty"`

	// Theme 是用户本次选中的主题，仅供壳侧写入偏好，不参与连接请求。
	Theme string `json:"theme,omitempty"`
	// Remember 是「记住凭据（地址、用户名与密码）」勾选状态，仅供壳侧偏好持久化。
	Remember bool `json:"remember,omitempty"`
}

// encodeCredentialFrame 生成“版本头 + 一行 JSON + \n”帧。
func encodeCredentialFrame(c Credentials) ([]byte, error) {
	if err := validateCredentials(c); err != nil {
		return nil, err
	}
	body, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("凭据 JSON 编码失败: %w", err)
	}
	header := []byte(credHeader)
	if len(header)+len(body)+1 > maxFrameBytes {
		return nil, fmt.Errorf("凭据载荷超过 %d 字节", maxFrameBytes)
	}
	frame := make([]byte, 0, len(header)+len(body)+1)
	frame = append(frame, header...)
	frame = append(frame, body...)
	frame = append(frame, '\n')
	return frame, nil
}

// validateCredentials 只强制密码必填；其它字段做长度与 NUL 字符校验。
func validateCredentials(c Credentials) error {
	if strings.TrimSpace(c.Password) == "" {
		return fmt.Errorf("凭据投递失败: 密码为空")
	}
	if len([]rune(c.Password)) > maxPasswordRunes {
		return fmt.Errorf("凭据投递失败: 密码超过 %d 字符", maxPasswordRunes)
	}

	fields := []string{
		c.Password, c.Server, c.Username,
		c.Auth, c.Fingerprint, c.RouteMode, c.UserAgent, c.ALPNMode,
		c.CertFile, c.KeyFile, c.CAFile, c.Theme,
		// WS 路径/查询串/子协议会进入 HTTP 升级请求，施加既有的长度与 NUL 校验。
		c.WSPath, c.WSQuery, c.WSSubprotocol,
	}
	fields = append(fields, c.DNS...)
	for _, field := range fields {
		if len([]rune(field)) > maxFieldRunes {
			return fmt.Errorf("凭据投递失败: 字段超过 %d 字符", maxFieldRunes)
		}
		if strings.ContainsRune(field, 0) {
			return fmt.Errorf("凭据投递失败: 字段含 NUL 字符")
		}
	}
	return nil
}

// sendCredential 把凭据经平台本地 IPC 写入 ui-daemon 内存。
// pid 仅用于 Windows 管道名；Unix socket 固定路径由平台文件推导。
func sendCredential(pid int, c Credentials) error {
	if pid <= 0 {
		return fmt.Errorf("凭据投递失败: ui-daemon PID 非法 (%d)", pid)
	}
	frame, err := encodeCredentialFrame(c)
	if err != nil {
		return err
	}
	return sendCredentialPlatform(pid, frame)
}
