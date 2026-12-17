// Package elevate 提供跨平台的“提权拉起 ui-daemon”抽象。
//
// 本包只定义公共契约与分发入口，平台差异由 elevate_windows.go /
// elevate_darwin.go / elevate_other.go 按构建标签分别实现。
//
// 设计说明：提权进程跨 UAC / 授权对话框边界后，调用方无法可靠拿到 PID，
// 因此 LaunchResult.PID 仅用于日志；真正的存活判定由 attach 包的标记文件
// + HTTP /api/status 探活完成。
package elevate

// LaunchResult 描述一次提权拉起的结果。
type LaunchResult struct {
	Started bool
	PID     int // 尽力而为；跨 UAC 边界以标记文件为准，此字段仅日志用
}

// Launcher 是提权启动器的公共契约。
type Launcher interface {
	Launch(exe string, args []string) (LaunchResult, error)
}

// platformLauncher 是各平台具体实现所挂载的类型；其 Launch 方法由带构建标签的文件提供。
type platformLauncher struct{}

// Default 是包级默认启动器。调用方可在测试中替换为 mock 实现。
var Default Launcher = platformLauncher{}

// Launch 使用默认启动器提权拉起 exe，等价于 Default.Launch。
func Launch(exe string, args []string) (LaunchResult, error) {
	return Default.Launch(exe, args)
}
