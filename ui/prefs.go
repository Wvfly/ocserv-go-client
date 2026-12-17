package ui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/govpn/ocserv-go-client/config"
)

// userConfigDir 是可注入的用户配置目录来源；生产恒为 os.UserConfigDir。
// 单测替换为临时目录，保证不触碰真实用户配置，也无需任何网络/提权。
var userConfigDir = os.UserConfigDir

// Prefs 是桌面壳保存的连接偏好。铁律：本结构绝不出现 password 字段。
// Server/Username 为非敏感配置；Token 是可选的 Web 鉴权开关，桌面壳默认不写，
// 只在用户显式配置时才会由 ui-daemon 启用鉴权（0600 文件保护）。
type Prefs struct {
	Server      string `json:"server,omitempty"`
	Username    string `json:"username,omitempty"`
	RouteMode   string `json:"route_mode,omitempty"`
	Auth        string `json:"auth,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Listen      string `json:"listen,omitempty"`
	Port        int    `json:"port,omitempty"`
	Token       string `json:"token,omitempty"`
	Theme       string `json:"theme,omitempty"`
}

// DefaultPrefs 返回偏好默认值；与 config.Default 的安全默认值保持一致。
func DefaultPrefs() Prefs {
	return Prefs{
		Auth:        "userpass",
		Fingerprint: "chrome",
		RouteMode:   config.DefaultRouteMode,
		Listen:      config.DefaultWebListen,
		Port:        config.DefaultWebPort,
		Theme:       DefaultTheme,
	}
}

// configDir 返回 <UserConfigDir>/govpn，失败时返回空串。
func configDir() string {
	if userConfigDir == nil {
		return ""
	}
	base, err := userConfigDir()
	if err != nil || strings.TrimSpace(base) == "" {
		return ""
	}
	return filepath.Join(base, "govpn")
}

// PrefsPath 返回偏好文件路径。
func PrefsPath() string {
	dir := configDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "prefs.json")
}

// LoadPrefs 读取偏好文件；不存在、解析失败、字段非法一律回退默认值，
// 绝不因为用户配置损坏而阻断提权常驻后端启动。
func LoadPrefs() Prefs {
	prefs := DefaultPrefs()
	path := PrefsPath()
	if path == "" {
		return prefs
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return prefs
	}
	var stored Prefs
	if err := json.Unmarshal(data, &stored); err != nil {
		return prefs
	}
	if strings.TrimSpace(stored.Server) != "" {
		prefs.Server = strings.TrimSpace(stored.Server)
	}
	if strings.TrimSpace(stored.Username) != "" {
		prefs.Username = strings.TrimSpace(stored.Username)
	}
	switch strings.ToLower(strings.TrimSpace(stored.RouteMode)) {
	case config.RouteModeGlobal, config.RouteModeGlobalExcludeLAN,
		config.RouteModeGlobalExcludeCustom, config.RouteModeTunnelOnly, config.RouteModeCustom:
		prefs.RouteMode = strings.ToLower(strings.TrimSpace(stored.RouteMode))
	}
	switch strings.ToLower(strings.TrimSpace(stored.Auth)) {
	case "userpass", "cert":
		prefs.Auth = strings.ToLower(strings.TrimSpace(stored.Auth))
	}
	switch strings.ToLower(strings.TrimSpace(stored.Fingerprint)) {
	case "chrome", "firefox":
		prefs.Fingerprint = strings.ToLower(strings.TrimSpace(stored.Fingerprint))
	}
	// Theme 四值白名单：非法/空值保持默认深墨蓝，绝不让坏配置污染桌面壳主题。
	if v := strings.ToLower(strings.TrimSpace(stored.Theme)); ValidTheme(v) {
		prefs.Theme = v
	}
	if strings.TrimSpace(stored.Listen) != "" {
		prefs.Listen = strings.TrimSpace(stored.Listen)
	}
	if stored.Port >= 1 && stored.Port <= 65535 {
		prefs.Port = stored.Port
	}
	// Token 默认留空；只有显式配置才启用 Web 鉴权。
	if strings.TrimSpace(stored.Token) != "" {
		prefs.Token = strings.TrimSpace(stored.Token)
	}
	return prefs
}

// SavePrefs 以 0600 原子写偏好文件（tmp + rename）。
func SavePrefs(prefs Prefs) error {
	path := PrefsPath()
	if path == "" {
		return fmt.Errorf("ui: 无法解析用户配置目录")
	}
	data, err := json.MarshalIndent(prefs, "", "  ")
	if err != nil {
		return fmt.Errorf("ui: 序列化偏好失败: %w", err)
	}
	if err := writeAtomic0600(path, append(data, '\n')); err != nil {
		return fmt.Errorf("ui: 保存偏好失败: %w", err)
	}
	return nil
}

// writeAtomic0600 在目标目录内写临时文件后 rename，保证读者只看到完整内容。
// 权限固定 0600，偏好与标记文件都不得被同机其他用户读取。
func writeAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("创建目录 %s 失败: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".govpn-*.tmp")
	if err != nil {
		return fmt.Errorf("创建临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		_ = tmp.Close()
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("设置临时文件权限失败: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("写临时文件失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("刷盘临时文件失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭临时文件失败: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("提交文件 %s 失败: %w", path, err)
	}
	ok = true
	return nil
}
