// Package cmd —— service 子命令骨架（P0：CLI 与优雅降级；P1：真机完整生命周期）。
//
// 平台纪律：本文件不含平台判断，也不含服务生命周期实现；Windows 的 svc.Run/Execute
// 全部在 daemon/svc_windows.go（build tag windows）。当前阶段所有平台统一返回
// “尚未启用”的中文提示，避免任何 GOOS 分流散落到业务包。
package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

var serviceCmd = &cobra.Command{
	Use:   "service",
	Short: "Windows 服务化管理（P1 骨架，当前仅提供命令入口）",
	Long: "Windows 服务化管理（P1 骨架）。\n" +
		"Linux 请使用 --daemon 或随交付的 govpn.service（systemd Type=simple）。",
}

func init() {
	serviceCmd.AddCommand(&cobra.Command{
		Use:   "install",
		Short: "安装 Windows 服务（P1，尚未启用）",
		RunE:  func(cmd *cobra.Command, args []string) error { return serviceSkeleton("install") },
	})
	serviceCmd.AddCommand(&cobra.Command{
		Use:   "start",
		Short: "启动 Windows 服务（P1，尚未启用）",
		RunE:  func(cmd *cobra.Command, args []string) error { return serviceSkeleton("start") },
	})
	serviceCmd.AddCommand(&cobra.Command{
		Use:   "stop",
		Short: "停止 Windows 服务（P1，尚未启用）",
		RunE:  func(cmd *cobra.Command, args []string) error { return serviceSkeleton("stop") },
	})
	serviceCmd.AddCommand(&cobra.Command{
		Use:   "run",
		Short: "以服务模式运行（由 SCM 调用，P1，尚未启用）",
		RunE:  func(cmd *cobra.Command, args []string) error { return serviceSkeleton("run") },
	})
}

// serviceSkeleton 给出阶段提示；不修改系统状态、不做平台判断、不 panic。
// Linux 用户可直接使用 --daemon 或 systemd（govpn.service）。
func serviceSkeleton(action string) error {
	return fmt.Errorf("service %q 为 P1 骨架，本期未启用；"+
		"Windows 的 svc.Run/Execute 已在 daemon/svc_windows.go 编译通过，"+
		"Linux 请使用 --daemon 或 systemd", action)
}
