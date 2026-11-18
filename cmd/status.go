// Package cmd —— status 子命令：读状态文件展示连接状态。
package cmd

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/govpn/ocserv-go-client/state"
)

// statusCmd 是 status 子命令。
var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "显示当前连接状态",
	RunE:  runStatus,
}

// runStatus 从状态文件读取并打印连接摘要。
func runStatus(cmd *cobra.Command, args []string) error {
	st, err := state.Load()
	if err != nil {
		return fmt.Errorf("status: %w", err)
	}
	duration := time.Since(st.StartedAt).Round(time.Second)
	fmt.Printf("状态:        已连接\n")
	fmt.Printf("服务端:      %s\n", st.Server)
	fmt.Printf("本地 IP:     %s\n", st.LocalIP)
	fmt.Printf("隧道类型:    %s\n", st.Tunnel)
	fmt.Printf("MTU:         %d\n", st.MTU)
	fmt.Printf("进程 PID:    %d\n", st.PID)
	fmt.Printf("连接时长:    %s\n", duration)
	return nil
}
