// Package cmd —— status 子命令：读状态文件展示连接状态，并校验记录中的 PID 是否仍存活。
package cmd

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/govpn/ocserv-go-client/processalive"
	"github.com/govpn/ocserv-go-client/reconnect"
	"github.com/govpn/ocserv-go-client/state"
)

// checkProcess 可注入，便于单测覆盖存活/已退出/EPERM 三态（不依赖真实 PID）。
var checkProcess = processalive.Check

// statusCmd 是 status 子命令。
var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "显示当前连接状态",
	RunE:  runStatus,
}

// runStatus 从状态文件读取并打印连接摘要。
// 关键修复（真机谎报事故）：state.Load() 只读磁盘文件，进程崩溃后文件仍在；
// 这里必须校验 PID 存活，进程已退出时明确报"状态文件残留"并给出可执行指引，
// 绝不无条件打印"已连接"。
func runStatus(cmd *cobra.Command, args []string) error {
	st, err := state.Load()
	if err != nil {
		return fmt.Errorf("status: %w", err)
	}
	duration := time.Since(st.StartedAt).Round(time.Second)

	aliveState, checkErr := checkProcess(st.PID)
	if checkErr == nil && aliveState == processalive.Gone {
		fmt.Printf("状态:        状态文件残留（连接进程 PID %d 已退出）\n", st.PID)
		fmt.Printf("服务端:      %s\n", st.Server)
		fmt.Printf("本地 IP:     %s\n", st.LocalIP)
		fmt.Printf("隧道类型:    %s\n", st.Tunnel)
		fmt.Printf("MTU:         %d\n", st.MTU)
		fmt.Printf("记录时长:    %s\n", duration)
		fmt.Println("提示:        连接进程已退出，系统中可能残留 VPN 路由规则（可能导致 SSH 断网）。")
		fmt.Println("处理:        请在本机执行 govpn rescue 一键清理残留并恢复网络。")
		return nil
	}

	// Q4：进程存活态（Alive/NoAccess/Unknown）按 link_status 分支展示重连/失败中间态。
	// 进程 Gone 的优先级已在上方 Gone 分支处理；旧 state 文件（link_status=""）与
	// connected 走下方原有逻辑，输出逐字保持不变。
	switch st.LinkStatus {
	case state.LinkReconnecting:
		printReconnectingStatus(st, duration)
		return nil
	case state.LinkFailed:
		printFailedStatus(st, duration)
		return nil
	}

	// EPERM 证明进程存在（保守按已连接处理）；未知态如实标"状态未知"，都不谎报为确定已连接。
	statusText := "已连接"
	if checkErr != nil {
		statusText = fmt.Sprintf("状态未知（PID 状态无法确认: %v）", checkErr)
	} else if aliveState == processalive.NoAccess {
		statusText = "已连接（进程存在，但当前用户无权限查询）"
	}
	fmt.Printf("状态:        %s\n", statusText)
	fmt.Printf("服务端:      %s\n", st.Server)
	fmt.Printf("本地 IP:     %s\n", st.LocalIP)
	fmt.Printf("隧道类型:    %s\n", st.Tunnel)
	fmt.Printf("MTU:         %d\n", st.MTU)
	fmt.Printf("进程 PID:    %d\n", st.PID)
	fmt.Printf("连接时长:    %s\n", duration)
	return nil
}

// printReconnectingStatus 输出自动重连中间态。倒计时用 state 中的绝对时刻现算
// （reconnect.RemainingSeconds），Runner 退避期间不写盘；状态文件只存绝对时刻。
// last_error 已由 Runner 经 SanitizeReason 脱敏截断，这里只做读取展示，不二次加工。
func printReconnectingStatus(st *state.ConnState, duration time.Duration) {
	fmt.Printf("状态:        重连中(第 %d/%d 次)\n", st.ReconnectAttempt, st.ReconnectMaxAttempts)
	remaining := reconnect.RemainingSeconds(st.NextRetryAt, time.Now())
	if remaining > 0 {
		fmt.Printf("下次重试:    %ds 后\n", remaining)
	} else {
		fmt.Println("下次重试:    即将重试")
	}
	if st.LastError != "" {
		fmt.Printf("上次原因:    %s\n", st.LastError)
	}
	fmt.Printf("服务端:      %s\n", st.Server)
	fmt.Printf("本地 IP:     %s\n", st.LocalIP)
	fmt.Printf("隧道类型:    %s\n", st.Tunnel)
	fmt.Printf("MTU:         %d\n", st.MTU)
	fmt.Printf("进程 PID:    %d\n", st.PID)
	fmt.Printf("上次连接时长: %s\n", duration)
}

// printFailedStatus 输出重连耗尽后的失败终态（进程即将退出，页面可能看不到 failed，
// 由本命令与日志/退出码承载）。失败瞬间的进程态按存活处理，不再区分 NoAccess。
func printFailedStatus(st *state.ConnState, _ time.Duration) {
	fmt.Println("状态:        重连失败（已放弃，进程即将退出）")
	if st.LastError != "" {
		fmt.Printf("上次原因:    %s\n", st.LastError)
	}
}
