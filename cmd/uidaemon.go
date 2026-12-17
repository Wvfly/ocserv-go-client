// Package cmd —— ui-daemon 子命令：桌面壳的提权常驻后端。
//
// 生命周期：加载偏好 → 构造稳定 Manager/Web → 启动凭据 IPC → 写 attach 标记 →
// 启动 Web → 等待 ctx 取消 → 停止 IPC / 删标记 / 清内存凭据。
//
// 安全边界：本命令只接收来自凭据 IPC 的密码，argv 与所有磁盘文件均无密码；
// Web 请求体按 T01 契约也不含任何凭据字段。
package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/spf13/cobra"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/credctl"
	"github.com/govpn/ocserv-go-client/disconnectsignal"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/ui"
	"github.com/govpn/ocserv-go-client/web"
)

// uiDaemonCmd 是桌面壳使用的提权常驻后端命令，不由终端用户直接交互。
var uiDaemonCmd = &cobra.Command{
	Use:   "ui-daemon",
	Short: "桌面壳的提权常驻后端（提供 Web 连接控制与凭据 IPC）",
	Long: "govpn ui-daemon 是桌面 GUI 的提权常驻后端：它以管理员权限常驻，" +
		"在本机监听 Web 管理接口与凭据投递通道，由 GUI 发起连接/断开、投递密码，" +
		"并负责断线后的完整重连与重新认证。\n" +
		"密码只经本机 IPC 进入本进程内存，不进入命令行参数、状态文件、日志或 REST 请求体。\n" +
		"普通命令行用户请使用 `govpn connect`；本命令由桌面壳以隐藏方式启动。",
	SilenceUsage:  true,
	SilenceErrors: true,
	RunE:          runUIDaemon,
}

// buildUIDaemonConfig 从偏好构造常驻后端基础配置。
//
// 监听与鉴权契约（desktop/attach.Alive 依赖）：
//   - Listen 固定回环 127.0.0.1，GUI 与后端是同机本地进程，无跨网络暴露面；
//   - Token 默认留空 => web 鉴权关闭 => 裸 GET /api/status 返回 200，判活可用；
//   - 仅当 prefs 显式配置 token 时才启用鉴权（此时 GUI 需随请求携带 token）。
//
// 不读取 GOVPN_WEB_TOKEN 等环境变量：GUI 进程若继承了这类变量会导致判活意外 401。
// Server/Username 允许为空：GUI 会在 /api/connect 请求体中补齐后再校验。
func buildUIDaemonConfig(prefs ui.Prefs) *config.Config {
	base := config.Default()
	base.Server = prefs.Server
	base.Username = prefs.Username
	base.Auth = prefs.Auth
	base.Fingerprint = prefs.Fingerprint
	base.RouteMode = prefs.RouteMode
	base.Listen = config.DefaultWebListen // 固定回环，忽略 prefs.Listen 的非回环取值
	base.Port = prefs.Port
	base.Token = strings.TrimSpace(prefs.Token) // 默认空 => 鉴权关闭
	base.Web = true
	base.Password = "" // 铁律：常驻后端配置永不持有密码
	base.Reconnect = config.DefaultReconnectConfig()
	return base
}

// runUIDaemon 执行常驻后端主循环，ctx 取消（SIGINT/SIGTERM）时优雅收尾。
func runUIDaemon(cmd *cobra.Command, args []string) error {
	// Windows: 先把 logger 重定向到 state 目录文件并关闭提权拉起时新建的控制台窗口，
	// 必须在 ui.NewManager 等任何业务初始化之前执行，越早关闭黑窗口越好。
	detachUIDaemonConsole()

	_ = args
	prefs := ui.LoadPrefs()
	base := buildUIDaemonConfig(prefs)

	parent := cmd.Context()
	if parent == nil {
		parent = context.Background()
	}
	ctx, stopSignals := signal.NotifyContext(parent, disconnectsignal.TerminationSignals()...)
	defer stopSignals()

	m := ui.NewManager(*base, os.Getpid())
	stopCred, err := credctl.Serve(os.Getpid(), func(p credctl.CredentialPayload) {
		m.SetCredential(p.Password)
	})
	if err != nil {
		return fmt.Errorf("ui-daemon: 启动凭据通道失败: %w", err)
	}
	defer stopCred()

	markerPath, err := ui.WriteMarker(base.Listen, base.Port)
	if err != nil {
		logger.WithStage(logger.StageCmd).Warnf("ui-daemon: 写 attach 标记失败（Web 仍可用）: %v", err)
	} else {
		logger.WithStage(logger.StageCmd).Infof("ui-daemon: attach 标记 %s", markerPath)
	}
	defer func() {
		if err := ui.RemoveMarker(); err != nil {
			logger.WithStage(logger.StageCmd).Warnf("ui-daemon: 删除 attach 标记失败: %v", err)
		}
		m.SetCredential("") // 清掉进程内最后一份密码副本
	}()

	srv, err := web.NewWithConnect(base.WebCfg(), m, m, m)
	if err != nil {
		return err
	}
	srv.SetThemeController(m) // 主题偏好走 ui.Manager（每次从磁盘读，与桌面壳写入最终一致）
	logger.WithStage(logger.StageCmd).Infof("ui-daemon: Web 管理接口 %s 已准备启动", srv.Addr())
	return srv.Start(ctx)
}
