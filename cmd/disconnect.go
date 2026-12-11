// Package cmd —— disconnect 子命令：读状态取 PID，经平台无关的断开信号通知连接进程，
// 再轮询等待其完成清理。GOOS 分流封装在 disconnectsignal 包内，本文件无平台分支。
package cmd

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/disconnectsignal"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/processalive"
	"github.com/govpn/ocserv-go-client/state"
)

// sendDisconnect 可注入，便于单测替换 fake。
// Unix 实际发 SIGTERM，Windows 实际走命名管道，差异全部封装在 disconnectsignal 内。
var sendDisconnect = disconnectsignal.Send

// cleanupAfterDeadProcess 可注入，便于单测断言"进程已死 → 转为清理"路径确实执行。
var cleanupAfterDeadProcess = cleanResidualAfterDeadProcess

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

	// Q4：重连间隙期断开——state 持续存在且 PID 指向活进程，现有发信号路径照常工作。
	// Runner 的进程级监听器会终止整轮重连循环并在退出时清 state，下方 !Exists() 轮询
	// 自然结束；这里仅补充日志文案，主体轮询与死进程分支逐字不动。
	if st.IsReconnectingState() {
		logger.WithStage(logger.StageCmd).Infof(
			"连接进程处于自动重连中（第 %d/%d 次），断开请求将终止整轮重连；等待状态清理",
			st.ReconnectAttempt, st.ReconnectMaxAttempts)
	}

	// 通知连接进程走既有 cancel → Close → Restore 清理链路；绝不自行强杀。
	if err := sendDisconnect(st.PID); err != nil {
		// 真机事故修复：SIGTERM 发给已退出进程返回 "os: process already finished"。
		// 这**不是**断开失败，而是"进程早死了、残留还在"的信号：转为清理残留 + 清 state，
		// 正常返回 0，避免用户卡在既连不上又断不开的死循环。
		if processalive.LooksLikeDeadProcess(err) {
			cleanupAfterDeadProcess(st)
			fmt.Println("连接进程已退出，已清理残留网络配置（如仍有异常，可执行 govpn rescue 复核）")
			return nil
		}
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

// cleanResidualAfterDeadProcess 在连接进程已死时执行兜底清理：
// 平台残留清理（精确匹配快照）+ 清除 state 文件。任何一步失败只告警，保证 state 必被清理。
func cleanResidualAfterDeadProcess(st *state.ConnState) {
	if cleaner, ok := platform.AsResidualCleaner(platform.New()); ok {
		snap := &diagnostics.PlanSnapshot{}
		if rec, err := diagnostics.ReadLastRecord(diagnostics.DefaultPath()); err == nil && rec.Snapshot != nil {
			snap = rec.Snapshot
		}
		report := cleaner.CleanResidual(snap)
		for _, line := range report.Removed {
			logger.WithStage(logger.StageCmd).Infof("残留清理: %s", line)
		}
		for _, line := range report.Warnings {
			logger.WithStage(logger.StageCmd).Warnf("残留清理: %s", line)
		}
	}
	if err := state.Clear(); err != nil {
		logger.WithStage(logger.StageCmd).Warnf("清除残留状态文件失败: %v", err)
	}
}
