// Package disconnectsignal 提供跨平台"优雅断开"信号：
// Unix(!windows) 复用 SIGTERM；Windows 使用命名管道向连接进程发 shutdown 命令。
// 平台实现分布在 signal_unix.go / signal_windows.go（build tag 分流），
// 本文件只放全平台共享的协议常量与纯逻辑，便于任意 GOOS 单测。
//
// 设计要点：
//   - 命令协议固定且带版本自描述，服务端严格校验后才触发回调，杜绝误发。
//   - 不提供任何强杀接口；断开只能走"通知连接进程 → 其自身 cancel → 既有 Close/Restore"链路。
//   - cmd/session 层禁止出现 runtime.GOOS / syscall.SIGTERM，所有平台差异在本包内消化。
package disconnectsignal

import (
	"bytes"
	"errors"
	"fmt"
	"time"
)

// ---- 协议常量 ----

const (
	// CmdShutdown 是客户端写入命名管道的固定 shutdown 命令。
	// 结尾 \n 是自描述协议的一部分；带版本号便于未来不兼容升级时识别。
	CmdShutdown = "GOVPN-SHUTDOWN-v1\n"
	// AckOK 是服务端受理 shutdown 后回写的确认。
	AckOK = "OK\n"
	// dialTimeout 是客户端连接命名管道的超时。
	dialTimeout = 1500 * time.Millisecond
	// readTimeout 是服务端读命令 / 客户端读 ACK 的超时。
	readTimeout = 2 * time.Second
)

// pipeSDDL 是断开管道使用的安全描述符：DACL 受保护，仅 SYSTEM(SY) 与
// 内建管理员组(BA) 可完全控制。两端均按 README-Windows.txt 以管理员运行，
// 非提权 disconnect 会被 ACL 拒绝并得到明确提示。
//
// 声明为变量而非常量，仅为让 Windows 单测可在不提权环境下临时放宽（同包可见）；
// 生产代码永远不会修改它。
var pipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"

// ErrNoListener 表示目标进程未在监听断开通道（已退出 / 旧版本不支持 / 权限不足）。
// 用 %w 包裹以便 cmd 层用 errors.Is 判定错误链。
var ErrNoListener = errors.New("连接进程未响应断开请求")

// PipeName 返回 PID 对应的 Windows 命名管道名；纯字符串函数，全平台可单测。
// PID 绑定保证不同连接实例互不串扰； \\.\pipe\ 前缀表示本机管道命名空间。
func PipeName(pid int) string { return fmt.Sprintf(`\\.\pipe\govpn_%d`, pid) }

// validateCommand 严格校验读到的命令。仅当去除首尾空白后与 CmdShutdown
// 完全一致才返回 true；空串、错误版本、额外内容、二进制垃圾一律拒绝。
func validateCommand(b []byte) bool {
	return string(bytes.TrimSpace(b)) == string(bytes.TrimSpace([]byte(CmdShutdown)))
}
