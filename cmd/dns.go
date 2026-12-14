// Package cmd —— DNS 子命令与 connect 启动自愈。
//
// 三条命令：
//   - govpn dns show  ：纯本地读 ledger + 系统 DNS 只读快照，不依赖连接进程；
//   - govpn dns set   ：经 dnsctl IPC 让连接进程即时改生效 DNS（连接保持）；
//   - govpn dns reset ：经 dnsctl IPC 让连接进程恢复系统原始 DNS（连接保持）。
//
// 本文件不含任何平台分支或强杀信号调用：平台差异全部封装在 dnsctl / platform
// 内，延续 disconnectsignal/discipline_qa_test.go 的纪律。
package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/dnsctl"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/processalive"
	"github.com/govpn/ocserv-go-client/state"
)

// 可注入点：便于单测 fake 化 IPC、记账读取、进程判活与平台能力，不改 dnsctl 包私有变量。
var (
	dnsSend         = dnsctl.Send
	dnsLedgerLoad   = diagnostics.LoadDNSLedger
	dnsProcessCheck = processalive.Check
	dnsPlatformNew  = platform.New
	dnsAsManager    = platform.AsDNSManager
)

// dnsCmd 是 DNS 查看与即时控制的父命令。
var dnsCmd = &cobra.Command{
	Use:   "dns",
	Short: "查看 DNS 与备份状态，即时设置自定义 DNS 或回退系统原始 DNS",
}

var dnsShowCmd = &cobra.Command{
	Use:   "show",
	Short: "查看 DNS 备份记录、当前系统 DNS 与连接进程生效 DNS（离线可用）",
	RunE:  runDNSShow,
}

var dnsSetCmd = &cobra.Command{
	Use:   "set <ip> [ip...]",
	Short: "通过连接进程即时设置生效 DNS（连接保持，需 VPN 已连接）",
	RunE:  runDNSSet,
}

var dnsResetCmd = &cobra.Command{
	Use:   "reset",
	Short: "回退到系统原始 DNS（连接保持，需 VPN 已连接）",
	RunE:  runDNSReset,
}

func init() {
	dnsCmd.AddCommand(dnsShowCmd)
	dnsCmd.AddCommand(dnsSetCmd)
	dnsCmd.AddCommand(dnsResetCmd)
}

// ShouldRestoreDNSOnStartup 是启动自愈的纯判据：只有记账存在、PID 合法、
// 且进程判定**明确为 Gone**（无 error）时才允许恢复系统原始 DNS。
//
// Alive / NoAccess / Unknown / 判定出错一律返回 false：误恢复会破坏仍在运行的
// 连接并导致断网（与 rp_filter 启动自愈同一铁律）。
func ShouldRestoreDNSOnStartup(ledger *diagnostics.DNSLedger, alive processalive.State, checkErr error) bool {
	if ledger == nil || ledger.PID <= 0 || checkErr != nil {
		return false
	}
	return alive == processalive.Gone
}

// recoverDNSOnStartup 在 connect 启动时检查上次崩溃遗留的 DNS 记账。
// 本函数永不返回错误：无记账、平台不支持或恢复失败都只告警、绝不阻断新连接。
func recoverDNSOnStartup() {
	ledger, err := dnsLedgerLoad()
	if err != nil || ledger == nil {
		return // 无记账：nothing to do；读盘失败也不阻断连接
	}

	alive, checkErr := dnsProcessCheck(ledger.PID)
	if !ShouldRestoreDNSOnStartup(ledger, alive, checkErr) {
		return
	}

	manager, ok := dnsAsManager(dnsPlatformNew())
	if !ok || manager == nil {
		return // darwin 桩 / 旧 mock：安全降级
	}
	if err := manager.RestoreDNS(); err != nil {
		logger.WithStage(logger.StageCmd).Warnf(
			"DNS 启动自愈失败（记账 PID %d，进程已退出）: %v；备份保留待下次重试", ledger.PID, err)
		return
	}
	logger.WithStage(logger.StageCmd).Warnf(
		"DNS 启动自愈：记账 PID %d 已退出，已恢复系统原始 DNS", ledger.PID)
}

// runDNSShow 纯本地读：先展示持久化记账，再尽力读取系统 DNS 快照与连接进程视图。
// 任何 IPC / 平台侧失败都不使命令失败（设计 Q1：无连接进程也必须可用）。
func runDNSShow(cmd *cobra.Command, args []string) error {
	ledger, err := dnsLedgerLoad()
	if err != nil || ledger == nil {
		fmt.Println("无 DNS 备份记录")
	} else {
		fmt.Printf("DNS 备份: 存在（保存时间: %s，记账 PID: %d，类型: %s）\n",
			ledger.SavedAt, ledger.PID, ledger.Kind)
	}

	if manager, ok := dnsAsManager(dnsPlatformNew()); ok && manager != nil {
		if snap, stateErr := manager.DNSState(); stateErr == nil {
			fmt.Printf("当前系统 DNS: %s\n", formatDNSSystemState(snap))
		} else {
			logger.WithStage(logger.StageCmd).Debugf("读取系统 DNS 状态失败: %v", stateErr)
		}
	}

	// 连接进程存在时补充展示真正生效的 DNS 与来源；无连接则静默跳过。
	st, stateErr := state.Load()
	if stateErr != nil || st == nil || st.PID <= 0 {
		return nil
	}
	reply, sendErr := dnsSend(st.PID, dnsctl.Command{Op: dnsctl.OpShow})
	if sendErr != nil || reply.Status != "ok" {
		return nil
	}
	var view model.DNSViewDTO
	if err := json.Unmarshal([]byte(reply.Message), &view); err != nil {
		return nil
	}
	fmt.Printf("当前生效 DNS（连接进程）: %s（来源: %s）\n",
		strings.Join(view.Servers, ", "), view.Source)
	return nil
}

// formatDNSSystemState 把跨平台 DNSState 转成一行用户可读文案。
func formatDNSSystemState(snap model.DNSState) string {
	if len(snap.Servers) > 0 {
		return strings.Join(snap.Servers, ", ")
	}
	if snap.DHCP {
		return "DHCP 自动获取"
	}
	if snap.IsLink && snap.LinkTo != "" {
		return fmt.Sprintf("符号链接 -> %s", snap.LinkTo)
	}
	if len(snap.Content) > 0 {
		return fmt.Sprintf("配置文件内容 %d 字节", len(snap.Content))
	}
	return "未读取到服务器列表"
}

// runDNSSet 把位置参数作为自定义 DNS 发给连接进程；空参数属于用法错误。
func runDNSSet(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return usageError(errors.New("dns set 需要至少一个 DNS 服务器 IP"))
	}
	if len(args) > config.MaxDNSServers {
		return usageError(fmt.Errorf("dns set 最多支持 %d 个 DNS 服务器，当前 %d 个",
			config.MaxDNSServers, len(args)))
	}
	pid, err := dnsConnectedPID()
	if err != nil {
		return fmt.Errorf("dns set: %w", err)
	}
	reply, err := dnsSend(pid, dnsctl.Command{Op: dnsctl.OpSet, Servers: args})
	if err != nil {
		if errors.Is(err, dnsctl.ErrNoListener) {
			// 保留 %w 错误链：调用方仍可用 errors.Is 判定 ErrNoListener。
			return fmt.Errorf("dns set: 连接进程未响应，请确认 VPN 已连接: %w", err)
		}
		return fmt.Errorf("dns set: %w", err)
	}
	fmt.Println(reply.Message)
	if reply.Status == "failed" {
		return fmt.Errorf("dns set: 连接进程返回失败状态")
	}
	return nil
}

// runDNSReset 让连接进程恢复系统原始 DNS；连接本身保持不变。
func runDNSReset(cmd *cobra.Command, args []string) error {
	if len(args) > 0 {
		return usageError(errors.New("dns reset 不接受参数"))
	}
	pid, err := dnsConnectedPID()
	if err != nil {
		return fmt.Errorf("dns reset: %w", err)
	}
	reply, err := dnsSend(pid, dnsctl.Command{Op: dnsctl.OpReset})
	if err != nil {
		if errors.Is(err, dnsctl.ErrNoListener) {
			return fmt.Errorf("dns reset: 连接进程未响应，请确认 VPN 已连接: %w", err)
		}
		return fmt.Errorf("dns reset: %w", err)
	}
	fmt.Println(reply.Message)
	if reply.Status == "failed" {
		return fmt.Errorf("dns reset: 连接进程返回失败状态")
	}
	return nil
}

// dnsConnectedPID 从 state 文件读取当前连接进程 PID（与 disconnect 同模式）。
func dnsConnectedPID() (int, error) {
	st, err := state.Load()
	if err != nil {
		return 0, fmt.Errorf("无法读取连接状态（请确认 VPN 已连接）: %w", err)
	}
	if st == nil || st.PID <= 0 {
		return 0, errors.New("连接状态中 PID 非法（请确认 VPN 已连接）")
	}
	return st.PID, nil
}
