// Package cmd —— rescue 子命令：断网后在本机控制台执行的一键回滚工具。
//
// 使用场景：切换到 global/global_exclude_lan 后 SSH 断网、连接进程已崩溃，
// 此时无法靠 disconnect 通知进程优雅退出；rescue 不依赖连接进程存活，
// 直接按诊断快照精确删除本项目残留的 ip rule / table 100/101 / 主表例外路由并清 state。
//
// 安全原则：只读优先、精确匹配、幂等；主表默认路由永不删除；无快照时只告警不猜测。
package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/processalive"
	"github.com/govpn/ocserv-go-client/state"
)

// 可注入点：单测用 fake 覆盖，避免在生产 Windows 机器上实跑 Linux 命令。
var (
	rescueCleaner      = func() (platform.ResidualCleaner, bool) { return platform.AsResidualCleaner(platform.New()) }
	rescueStateLoad    = state.Load
	rescueStateClear   = state.Clear
	rescueCheckProcess = processalive.Check
	rescueReadSnapshot = diagnostics.ReadLastRecord
)

// rescueForce 是 --force 开关：进程存活但网络已断时，允许按快照强制清理。
// 由 cobra flag 绑定；直接调用 runRescue 的单测可显式设置（见 rescue_test.go）。
var rescueForce bool

// rescueCmd 是断网一键回滚子命令。
var rescueCmd = &cobra.Command{
	Use:   "rescue",
	Short: "断网急救：清理上次异常退出残留的 VPN 路由并恢复网络",
	Long: "切到 global/global_exclude_lan 后若整个网络（含 SSH）断掉、连接进程已崩溃，\n" +
		"请在本机控制台（不需要连接进程存活）执行 `govpn rescue`：\n" +
		"  1) 按诊断快照精确删除本项目 ip rule（priority/table 精确匹配）；\n" +
		"  2) 清理本项目专用 table 100/101 的路由；\n" +
		"  3) 按快照记录的 CIDR+网关删除主表残留例外路由（默认路由永不删除）；\n" +
		"  4) 清除残留 state 文件。\n" +
		"进程存活但断网（SSH 已连不上、控制台仍可操作）时用 `govpn rescue --force`：\n" +
		"强制模式会按快照精确清理并断开当前连接，风险由使用者自行承担；\n" +
		"默认行为仍然是拒绝执行以保护活跃连接，请先尝试 `govpn disconnect`。\n" +
		"命令幂等，可重复执行；删不到的项目只告警，绝不误删他人路由。\n" +
		"不依赖新二进制的现场恢复命令（只删本项目专用 rule/table，不动 main 默认路由）：\n" +
		"  ip rule del from <物理IP>/32 table 100 priority 100\n" +
		"  ip rule del from <TUN IP>/32 table 101 priority 101\n" +
		"  ip route flush table 100\n" +
		"  ip route flush table 101",
	RunE: runRescue,
}

func init() {
	rescueCmd.Flags().BoolVar(&rescueForce, "force", false,
		"进程存活但已断网时强制按快照清理残留（会断开当前连接，风险自负）；进程存活但网络正常时请先用 disconnect")
}

// runRescue 执行一键回滚，逐步打印中文结果。
func runRescue(cmd *cobra.Command, args []string) error {
	fmt.Println("== govpn rescue：开始清理异常退出残留 ==")

	// 1) 读取状态并确认连接进程确实不在运行；存活时拒绝清理，避免破坏活跃连接。
	//    显式 --force 时放开：用户已确认“进程活着但网断了”，自行承担断连风险。
	st, err := rescueStateLoad()
	if err != nil {
		fmt.Println("状态文件不可用（当前可能未连接）；继续按诊断快照尝试清理。")
	} else {
		aliveState, checkErr := rescueCheckProcess(st.PID)
		if checkErr == nil && processalive.IsAlive(aliveState) {
			// Q4：重连态 + PID 存活时给更强警告。默认行为不变（仍拒绝、提示先 disconnect）；
			// --force 明确告知会中断正在进行的自动重连并清除状态文件。
			if st.IsReconnectingState() {
				if !rescueForce {
					return fmt.Errorf("rescue: 连接进程 PID %d 仍在自动重连中（第 %d/%d 次，%s），"+
						"请先执行 govpn disconnect 终止重连；rescue 不会破坏活跃连接"+
						"（进程活着但已断网时用 govpn rescue --force，会中断自动重连并清 state）",
						st.PID, st.ReconnectAttempt, st.ReconnectMaxAttempts, aliveState.String())
				}
				fmt.Printf("警告: 连接进程 PID %d 正在自动重连中（第 %d/%d 次），--force 已指定："+
					"强制清理会中断正在进行的自动重连并清除状态文件！\n",
					st.PID, st.ReconnectAttempt, st.ReconnectMaxAttempts)
			} else {
				if !rescueForce {
					return fmt.Errorf("rescue: 连接进程 PID %d 仍在运行（%s），请先执行 govpn disconnect；"+
						"rescue 不会破坏活跃连接（进程活着但已断网时用 govpn rescue --force）", st.PID, aliveState.String())
				}
				fmt.Printf("警告: 连接进程 PID %d 仍在运行（%s），--force 已指定：强制清理会断开当前连接！\n",
					st.PID, aliveState.String())
			}
		}
		fmt.Printf("状态文件记录 PID %d：%s\n", st.PID, aliveState.String())
	}

	// 2) 读取最近一次策略切换的诊断快照，作为精确清理依据。
	snap := &diagnostics.PlanSnapshot{}
	var systemState map[string]string
	if rec, readErr := rescueReadSnapshot(diagnostics.DefaultPath()); readErr == nil && rec.Snapshot != nil {
		snap = rec.Snapshot
		systemState = rec.System
		fmt.Printf("已读取诊断快照: 时间=%s 阶段=%s 模式=%s\n", rec.Time, rec.Phase, rec.Mode)
	} else {
		fmt.Println("未找到有效诊断快照：ip rule 源 IP 无法精确识别，将跳过 rule 删除（避免误删他人规则）。")
	}

	// 3) 平台残留清理（Linux 真实实现；其它平台降级为提示）。
	cleaner, ok := rescueCleaner()
	if !ok {
		fmt.Println("当前平台不支持自动残留清理，请手工执行 ip rule show / route -n 检查。")
	} else {
		report := cleaner.CleanResidual(snap)
		if len(report.Removed) == 0 {
			fmt.Println("无需清理，或没有可精确匹配的残留资源。")
		}
		for _, line := range report.Removed {
			fmt.Println("已清理: " + line)
		}
		for _, line := range report.Warnings {
			fmt.Println("告警: " + line)
		}
		// 删不到（如同 CIDR 但网关为 0.0.0.0）时，把崩溃前落盘的现场打印出来：
		// 断网用户只有本地控制台，这份输出是手工复核的唯一依据。只读展示，不额外删任何东西。
		if len(report.Warnings) > 0 {
			printDiagnosticEvidence(systemState)
		}
	}

	// 4) 清 state（幂等；失败只提示，不掩盖前面的清理结果）。
	if err := rescueStateClear(); err != nil {
		fmt.Printf("清除状态文件失败: %v\n", err)
	} else {
		fmt.Println("已清除状态文件。")
	}

	fmt.Println("rescue 完成。若网络仍异常，请执行 `ip rule show` 与 `ip route show table all` 人工复核。")
	return nil
}

// diagEvidenceKeys 是按展示优先级排列的诊断现场项（Linux 与 Windows 各有两套命令）。
var diagEvidenceKeys = []string{
	"ip_rule_show", "ip_route_table_main", "ip_route_table_100", "ip_route_table_101",
	"route_print", "netsh_ipv4_show_route",
}

// printDiagnosticEvidence 在存在未清理项时打印崩溃前落盘的只读命令输出，供人工复核。
// 内容来自快照而非当前系统（当前可能已断网），并做长度封顶避免刷屏。
func printDiagnosticEvidence(systemState map[string]string) {
	if len(systemState) == 0 {
		return
	}
	printed := false
	for _, key := range diagEvidenceKeys {
		text, ok := systemState[key]
		if !ok || strings.TrimSpace(text) == "" {
			continue
		}
		if !printed {
			fmt.Println("--- 上次诊断现场（崩溃前落盘，供人工复核）---")
			printed = true
		}
		trimmed := strings.TrimRight(text, "\n")
		if len(trimmed) > 4000 {
			trimmed = trimmed[:4000] + "\n...(已截断)"
		}
		fmt.Printf("[%s]\n%s\n", key, trimmed)
	}
}
