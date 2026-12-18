package ui

import (
	"strings"

	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/web"
)

// 四套主题色集中定义，供偏好校验、UI 与契约测试复用。
// DefaultTheme 为默认深墨蓝，登录页与状态页均允许切换。
const (
	DefaultTheme    = "ink_blue"
	ThemeInkBlue    = "ink_blue"
	ThemeTerracotta = "terracotta"
	ThemeSage       = "sage"
	ThemeCharcoal   = "charcoal"
)

// ValidTheme 报告 s 是否为四套合法主题之一（大小写与首尾空白容忍）。
func ValidTheme(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case ThemeInkBlue, ThemeTerracotta, ThemeSage, ThemeCharcoal:
		return true
	default:
		return false
	}
}

// NormalizeTheme 返回规范主题值；空值或非法值一律回退 DefaultTheme。
func NormalizeTheme(s string) string {
	v := strings.ToLower(strings.TrimSpace(s))
	if !ValidTheme(v) {
		return DefaultTheme
	}
	return v
}

// 编译期契约：Manager 同时实现 Web 的主题控制器接口。
var _ web.ThemeController = (*Manager)(nil)

// GetTheme 返回当前主题。每次从磁盘读取偏好，保证与桌面壳写入的值最终一致。
func (m *Manager) GetTheme() model.ThemeDTO {
	return model.ThemeDTO{Theme: NormalizeTheme(LoadPrefs().Theme)}
}

// SetTheme 把主题原子写回偏好文件，并返回落盘后的规范值。
// 写盘失败时记录告警并返回磁盘上的真实值，避免向 UI 谎报写入成功。
func (m *Manager) SetTheme(theme string) model.ThemeDTO {
	prefs := LoadPrefs()
	prefs.Theme = NormalizeTheme(theme)
	if err := SavePrefs(prefs); err != nil {
		logger.WithStage(logger.StageCmd).Warnf("ui: 保存主题偏好失败: %v", err)
		return m.GetTheme()
	}
	return model.ThemeDTO{Theme: prefs.Theme}
}
