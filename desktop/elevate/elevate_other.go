//go:build !windows && !darwin
// +build !windows,!darwin

package elevate

import "errors"

// Launch 在既非 Windows 也非 macOS 的平台上不支持自动提权，返回明确错误，
// 保证 Linux 等其他平台也能正常编译本包。
func (platformLauncher) Launch(_ string, _ []string) (LaunchResult, error) {
	return LaunchResult{Started: false},
		errors.New("当前平台不支持自动提权，请手动以管理员/root 运行 ui-daemon")
}
