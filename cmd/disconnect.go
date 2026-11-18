// Package cmd —— disconnect 子命令：读状态取 PID，经平台无关的断开信号通知连接进程，
// 再轮询等待其完成清理。GOOS 分流封装在 disconnectsignal 包内，本文件无平台分支。
package cmd

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/disconnectsignal"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/state"
)

// sendDisconnect 可注入，便于单测替换 fake。
// Unix 实际发 SIGTERM，Windows 实际走命名管道，差异全部封装在 disconnectsignal 内。
var sendDisconnect = disconnectsignal.Send

// disconnectCmd 是 disconnect 子命令。
var disconnectCmd = &cobra.Command{
	Use:   "disconnect",
	Short: "断开当前连接并清理 TUN/路由/DNS",
	RunE:  runDisconnect,
}

// runDisconnect 读取状态文件，通知连接进程优雅断开，并轮询直到状态文件消失或超时。
// 平台差异只体现在 sendDisconnect 与 Advice() 两处，轮询逻辑保持原样。
func runDisconnect(cmd *cobra.Command, args []string) error {
	st, err := state.Load()
	if err != nil {
		return fmt.Errorf("disconnect: 无法读取连接状态: %w", err)
	}
	if st.PID <= 0 {
		return fmt.Errorf("disconnect: 状态中 PID 非法")
	}

	// 通知连接进程走既有 cancel → Close → Restore 清理链路；绝不自行强杀。
	if err := sendDisconnect(st.PID); err != nil {
		return fmt.Errorf("disconnect: %w（%s）", err, disconnectsignal.Advice())
	}
	logger.WithStage(logger.StageCmd).Infof("已向连接进程 %d 发送断开请求，等待清理", st.PID)

	// ↓↓↓ 以下轮询逻辑逐字保留，不做任何改动 ↓↓↓
	deadline := time.Now().Add(config.DisconnectTimeout * time.Second)
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		if !state.Exists() {
			logger.WithStage(logger.StageCmd).Infof("连接已断开，系统已清理")
			return nil
		}
		select {
		case <-cmd.Context().Done():
			return fmt.Errorf("disconnect: 已取消")
		case <-ticker.C:
			if time.Now().After(deadline) {
				return fmt.Errorf("disconnect: 等待清理超时（%ds），进程 %d 可能未响应；请在连接窗口按 Ctrl+C",
					config.DisconnectTimeout, st.PID)
			}
		}
	}
}
