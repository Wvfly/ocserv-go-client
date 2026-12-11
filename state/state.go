// Package state 管理连接状态文件的保存/读取/清理。
// 仅依赖标准库，由 session 与 cmd 引用。
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/govpn/ocserv-go-client/logger"
)

// defaultStatePath 是默认状态文件路径。
const defaultStatePath = "/run/govpn/state.json"

// ErrNotFound 表示状态文件不存在（未连接）。
var ErrNotFound = errors.New("未找到连接状态文件（当前未连接）")

// 链路状态字符串常量，与 model.LinkStatus* / WebStatus.Status 共用同一组取值。
const (
	LinkConnected    = "connected"
	LinkReconnecting = "reconnecting"
	LinkFailed       = "failed"
)

// WebInfo 记录内置 Web 管理页的运行信息（零值表示未启用）。
// 注意：token 等敏感信息永不写入 state 文件，这里只记录监听参数。
type WebInfo struct {
	Enabled bool   `json:"enabled"`
	Listen  string `json:"listen,omitempty"`
	Port    int    `json:"port,omitempty"`
}

// ConnState 是落盘的连接状态。
//
// 向后兼容约定：v1.8 新增的 Web/Mode/ApplyStatus 字段对旧状态文件缺省容忍——
// json.Unmarshal 对缺失字段赋零值，Load 不报错；旧版 CLI 读取新文件也会忽略多余字段。
type ConnState struct {
	PID       int       `json:"pid"`
	Server    string    `json:"server"`
	LocalIP   string    `json:"local_ip"`
	Tunnel    string    `json:"tunnel"` // "cstp" | "dtls"
	StartedAt time.Time `json:"started_at"`
	MTU       int       `json:"mtu"`

	// ---- v1.8 WebUI 新增字段（零值不影响 v1.7 行为）----
	// Web 是内置 Web 服务运行信息；未启用时为零值。
	Web WebInfo `json:"web"`
	// Mode 是当前路由策略（policy.RouteMode 的字符串值，如 tunnel_only/global）。
	Mode string `json:"mode,omitempty"`
	// ApplyStatus 是最近一次策略应用状态（applied/dirty/partial_reconnect/failed）。
	ApplyStatus string `json:"apply_status,omitempty"`

	// ---- 自动重连链路字段（v1.1，全部零值兼容旧状态文件）----
	// LinkStatus 取值见 Link* 常量；空串表示旧版 state 或正常已连接（兼容读取）。
	LinkStatus string `json:"link_status,omitempty"`
	// ReconnectAttempt / ReconnectMaxAttempts 描述当前重连轮次，成功连接后清零。
	ReconnectAttempt     int `json:"reconnect_attempt,omitempty"`
	ReconnectMaxAttempts int `json:"reconnect_max_attempts,omitempty"`
	// NextRetryAt 是下次重试的绝对时刻（time.RFC3339）；空串表示不在退避等待中。
	// 用绝对时刻而非倒计时整数：status 读取时 time.Until 现算，无需 Runner 每秒写盘。
	NextRetryAt string `json:"next_retry_at,omitempty"`
	// LastError 已经 SanitizeReason 脱敏并截断至 200 字符，绝不含密码/token/cookie。
	LastError string `json:"last_error,omitempty"`
	// UpdatedAt 是本状态最后写入时刻（time.RFC3339），排障与陈旧判定用。
	UpdatedAt string `json:"updated_at,omitempty"`
}

// IsReconnectingState 判定该 state 是否处于重连中（纯函数，nil 安全）。
// 仅 LinkStatus 精确等于 LinkReconnecting 才返回 true，空串视为旧文件/正常态。
func (s *ConnState) IsReconnectingState() bool {
	return s != nil && s.LinkStatus == LinkReconnecting
}

// Path 返回状态文件路径。可用 GOVPN_STATE_PATH 覆盖以便测试/非标准环境。
func Path() string {
	if p := os.Getenv("GOVPN_STATE_PATH"); p != "" {
		return p
	}
	return defaultStatePath
}

// lockPath 返回配套锁文件路径。
func lockPath() string { return Path() + ".lock" }

// acquireLock 以 O_CREATE|O_EXCL 创建锁文件，纯标准库且跨平台；带短轮询与超时。
func acquireLock(timeout time.Duration) (*os.File, error) {
	deadline := time.Now().Add(timeout)
	for {
		f, err := os.OpenFile(lockPath(), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			return f, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("state: 获取锁文件超时: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// releaseLock 删除锁文件并关闭句柄。
func releaseLock(f *os.File) {
	if f == nil {
		return
	}
	_ = f.Close()
	_ = os.Remove(lockPath())
}

// Save 原子保存连接状态：先写临时文件再 rename，避免多实例/中途崩溃产生的半截文件。
func Save(s *ConnState) error {
	if s == nil {
		return fmt.Errorf("state: 状态为空")
	}
	// 锁文件与状态文件同目录，必须先建父目录再获取锁，否则全新环境下
	// acquireLock 的 OpenFile 会因目录不存在而重试至超时（架构 R8 首次连接场景）。
	if err := os.MkdirAll(filepath.Dir(Path()), 0o755); err != nil {
		return fmt.Errorf("state: 创建状态目录失败: %w", err)
	}
	lock, err := acquireLock(2 * time.Second)
	if err != nil {
		return err
	}
	defer releaseLock(lock)

	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("state: 序列化失败: %w", err)
	}
	path := Path()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("state: 写临时文件失败: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("state: 提交状态文件失败: %w", err)
	}
	logger.WithStage(logger.StageState).Debugf("状态已保存 pid=%d server=%s tunnel=%s", s.PID, s.Server, s.Tunnel)
	return nil
}

// Load 读取连接状态。
func Load() (*ConnState, error) {
	data, err := os.ReadFile(Path())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("state: 读取状态文件失败: %w", err)
	}
	var s ConnState
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("state: 解析状态文件失败: %w", err)
	}
	return &s, nil
}

// Clear 删除状态文件（不存在时视为成功）。
func Clear() error {
	err := os.Remove(Path())
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("state: 清除状态文件失败: %w", err)
	}
	logger.WithStage(logger.StageState).Debugf("状态文件已清除")
	return nil
}

// Exists 判断状态文件是否存在。
func Exists() bool {
	_, err := os.Stat(Path())
	return err == nil
}
