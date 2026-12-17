// Package cmd 实现 govpn 的 Cobra 命令行入口：根命令、全局 flag、子命令注册与退出码映射。
package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/govpn/ocserv-go-client/auth"
	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/cstp"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/reconnect"
	"github.com/govpn/ocserv-go-client/tlsutil"
)

// 进程退出码（与架构第 8.2 节一致）。
const (
	ExitOK          = 0 // 成功
	ExitGeneral     = 1 // 通用/未知错误
	ExitUsage       = 2 // 参数校验失败
	ExitPrivilege   = 3 // 权限不足
	ExitAuth        = 4 // 认证失败
	ExitNetwork     = 5 // 网络/连接错误
	ExitTunnel      = 6 // 隧道/TUN 建立失败
	ExitUnsupported = 7 // 平台不支持
)

// errUsage 用于标记参数校验错误，映射为退出码 2。
var errUsage = errors.New("参数错误")

// 全局 flag 变量。
var (
	debugFlag      bool
	configFileFlag string
)

// rootCmd 是 Cobra 根命令。
var rootCmd = &cobra.Command{
	Use:           "govpn",
	Short:         "兼容 ocserv（Cisco AnyConnect）的 SSL VPN 客户端，集成 uTLS 指纹伪装",
	Long:          "govpn 是一个纯 Go 实现的 ocserv/AnyConnect SSL VPN 命令行客户端，\n支持 Chrome/Firefox 的 TLS ClientHello 指纹伪装、CSTP 隧道与可选 DTLS 数据通道。",
	SilenceUsage:  true,
	SilenceErrors: true,
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		logger.SetDebug(debugFlag)
	},
}

func init() {
	rootCmd.PersistentFlags().BoolVarP(&debugFlag, "debug", "d", false, "输出 Debug 级日志（覆盖认证/CSTP/DTLS/转发各阶段）")
	rootCmd.PersistentFlags().StringVar(&configFileFlag, "config", "", "配置文件路径（P2 预留，当前忽略）")

	rootCmd.AddCommand(connectCmd)
	rootCmd.AddCommand(disconnectCmd)
	rootCmd.AddCommand(statusCmd)
	rootCmd.AddCommand(rescueCmd)
	rootCmd.AddCommand(serviceCmd)
	rootCmd.AddCommand(dnsCmd)
	rootCmd.AddCommand(uiDaemonCmd)
}

// Execute 是程序入口：执行根命令，并按错误类别映射为进程退出码。
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		logger.WithStage(logger.StageCmd).Errorf("执行失败: %v", err)
		os.Exit(exitCode(err))
	}
}

// usageError 将参数校验错误包装为可识别的用法错误。
func usageError(err error) error {
	return fmt.Errorf("%w: %v", errUsage, err)
}

// exitCode 集中把错误映射到进程退出码，保留 errors.Is 错误链判断。
func exitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	switch {
	case errors.Is(err, reconnect.ErrReconnectExhausted):
		// 自动重连耗尽：复用既有网络错误退出码，不新增码值（架构 A7 裁决）。
		// 置于最前，确保即使底层 Cause 是 auth/tunnel 等错误也统一映射 ExitNetwork。
		return ExitNetwork
	case errors.Is(err, errUsage):
		return ExitUsage
	case errors.Is(err, platform.ErrNoPrivilege):
		return ExitPrivilege
	case errors.Is(err, platform.ErrUnsupportedPlatform):
		return ExitUnsupported
	case errors.Is(err, auth.ErrAuthFailed), errors.Is(err, auth.ErrMFAUnsupported):
		return ExitAuth
	case errors.Is(err, tlsutil.ErrNetwork):
		return ExitNetwork
	case errors.Is(err, platform.ErrTunnelSetup), errors.Is(err, cstp.ErrTunnel):
		return ExitTunnel
	default:
		// daemon 启动失败、Web 端口占用等无专用退出码，统一落 ExitGeneral=1。
		return ExitGeneral
	}
}

// ensure config 包被引用，避免在某些构建标签组合下被 go vet 误判为未使用。
var _ = config.Default
