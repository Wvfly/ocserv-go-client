package ui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// markerFile 是用户态标记文件名，GUI 通过它发现提权常驻后端的 PID 与 Web 端点。
// ★ 必须与 desktop/attach/attach.go 的 defaultMarkerPath 完全一致，否则 GUI 永远 attach 不上。
// 两侧对称守护见 ui/marker_contract_test.go。
const markerFile = "ui-daemon.json"

// Marker 是供桌面壳 attach 的用户态标记。全部字段均为非敏感运行参数，
// 绝不包含密码或 token。
type Marker struct {
	PID       int       `json:"pid"`
	Listen    string    `json:"listen"`
	Port      int       `json:"port"`
	StartedAt time.Time `json:"started_at"`
}

// MarkerPath 返回标记文件路径，与偏好文件共用 <UserConfigDir>/govpn 目录。
func MarkerPath() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, markerFile)
}

// WriteMarker 写入当前进程的标记：PID 固定取 os.Getpid()，StartedAt 取当前时刻。
func WriteMarker(listen string, port int) (string, error) {
	path := MarkerPath()
	if path == "" {
		return "", fmt.Errorf("ui: 无法解析用户配置目录")
	}
	marker := Marker{
		PID:       os.Getpid(),
		Listen:    listen,
		Port:      port,
		StartedAt: time.Now(),
	}
	data, err := json.Marshal(marker)
	if err != nil {
		return "", fmt.Errorf("ui: 序列化标记失败: %w", err)
	}
	if err := writeAtomic0600(path, append(data, '\n')); err != nil {
		return "", fmt.Errorf("ui: 写标记失败: %w", err)
	}
	return path, nil
}

// ReadMarker 读取标记；文件不存在或内容非法均返回错误，由调用方决定降级策略。
func ReadMarker() (Marker, error) {
	var marker Marker
	path := MarkerPath()
	if path == "" {
		return marker, fmt.Errorf("ui: 无法解析用户配置目录")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return marker, fmt.Errorf("ui: 读取标记失败: %w", err)
	}
	if err := json.Unmarshal(data, &marker); err != nil {
		return marker, fmt.Errorf("ui: 标记内容非法: %w", err)
	}
	if marker.PID <= 0 || marker.Port <= 0 {
		return Marker{}, fmt.Errorf("ui: 标记字段非法")
	}
	return marker, nil
}

// RemoveMarker 删除标记文件；不存在视为成功，供退出时幂等调用。
func RemoveMarker() error {
	path := MarkerPath()
	if path == "" {
		return nil
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("ui: 删除标记失败: %w", err)
	}
	return nil
}
