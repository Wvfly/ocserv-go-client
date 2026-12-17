// Package attach 负责“附着”到已经提权启动的 ui-daemon 后端：
// 读取后端写入的标记文件、通过本地 HTTP /api/status 判活、等待就绪以及清理标记。
//
// 判活本期只做 HTTP GET 确认，不做 PID 交叉验证：跨 UAC / 权限边界时 PID 判活
// 不可靠。但 ReadMarker 仍校验 PID>0，以保证标记文件本身结构有效。
package attach

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// BackendInfo 描述 ui-daemon 通过标记文件回传的后端信息。
// 字段与主模块 ui/marker.go 写入的 JSON 约定一致（snake_case）。
type BackendInfo struct {
	PID       int    `json:"pid"`
	Listen    string `json:"listen"`
	Port      int    `json:"port"`
	StartedAt string `json:"started_at"`
}

// markerPathFn 是可替换的标记文件路径提供者，便于测试注入临时目录。
var markerPathFn = defaultMarkerPath

// defaultMarkerPath 返回 <UserConfigDir>/govpn/ui-daemon.json。
func defaultMarkerPath() string {
	base, err := os.UserConfigDir()
	if err != nil {
		// 极端环境下兜底到 ~/.config，保证函数总能返回可用路径。
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			home = "."
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "govpn", "ui-daemon.json")
}

// MarkerPath 返回标记文件路径：<UserConfigDir>/govpn/ui-daemon.json。
func MarkerPath() string { return markerPathFn() }

// ReadMarker 读取标记文件、JSON 反序列化并校验必填字段合法性。
func ReadMarker() (*BackendInfo, error) {
	return readMarkerFrom(MarkerPath())
}

// readMarkerFrom 从指定路径读取并校验标记文件，供测试直接调用。
func readMarkerFrom(path string) (*BackendInfo, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取 ui-daemon 标记文件 %s 失败: %w", path, err)
	}

	var info BackendInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, fmt.Errorf("解析 ui-daemon 标记文件 %s 失败: %w", path, err)
	}
	if info.PID <= 0 {
		return nil, fmt.Errorf("ui-daemon 标记文件 %s 非法: pid=%d 必须为正数", path, info.PID)
	}
	if info.Port < 1 || info.Port > 65535 {
		return nil, fmt.Errorf("ui-daemon 标记文件 %s 非法: port=%d 不在 1..65535", path, info.Port)
	}
	return &info, nil
}

// Alive 通过 GET http://127.0.0.1:<port>/api/status 判断后端是否存活，
// HTTP 200 即视为存活；连接失败、非 200、端口非法一律返回 false。
func Alive(ctx context.Context, port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("http://127.0.0.1:%d/api/status", port), nil)
	if err != nil {
		return false
	}

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	// 排空并关闭响应体，避免连接泄漏。
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode == http.StatusOK
}

// WaitReady 每 200ms 轮询 Alive，后端就绪返回 nil；超时或 ctx 取消返回 error。
func WaitReady(ctx context.Context, timeout time.Duration, port int) error {
	if ctx == nil {
		ctx = context.Background()
	}
	pollCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for {
		if Alive(pollCtx, port) {
			return nil
		}
		select {
		case <-pollCtx.Done():
			return fmt.Errorf("等待 ui-daemon 就绪超时（端口 %d）: %w", port, pollCtx.Err())
		case <-ticker.C:
		}
	}
}

// RemoveMarker 删除标记文件；文件不存在视为成功（幂等）。
func RemoveMarker() error {
	if err := os.Remove(MarkerPath()); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("删除 ui-daemon 标记文件失败: %w", err)
	}
	return nil
}
