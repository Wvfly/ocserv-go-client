// Package diagnostics 提供跨平台的"策略应用前后系统状态快照"落盘能力。
//
// 核心价值：进程崩溃（panic/OOM/SIGKILL）时 defer 清理链路不会执行，
// 内存状态全部丢失；只有落盘的 before/after 快照能在重启/断网后读到现场。
// 本包只依赖标准库与 state 包，不含任何平台命令或 GOOS 分支，任意平台可编译单测。
package diagnostics

import (
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/govpn/ocserv-go-client/state"
)

const (
	// PhaseBefore 标记 ApplyPlan 执行前的快照。
	PhaseBefore = "before"
	// PhaseAfter 标记 ApplyPlan 执行后的快照（成功与失败都写）。
	PhaseAfter = "after"

	// DefaultMaxBytes 是诊断日志默认大小上限（1 MiB），防止无限增长。
	DefaultMaxBytes int64 = 1 << 20
)

// RuleSpec 描述一条本项目的 ip rule（源选路规则三元组）。
// 清理时按 SrcCIDR + Table + Priority 精确匹配，绝不按 table/优先级模糊删除。
type RuleSpec struct {
	SrcCIDR  string `json:"src_cidr"`
	Table    int    `json:"table"`
	Priority int    `json:"priority"`
}

// TableRouteSpec 描述本项目写入独立 table（100/101）的一条路由。
type TableRouteSpec struct {
	Table    int    `json:"table"`
	DestCIDR string `json:"dest_cidr"`
	Via      string `json:"via,omitempty"`
}

// MainRouteSpec 描述本项目写入主表的具体例外路由。
// LinkIndex 仅作诊断记录：重启后 ifindex 可能变化，rescue 清理时不依赖它，
// 只用 DestCIDR + Via 精确匹配，避免"index 变了就删不掉"。
type MainRouteSpec struct {
	DestCIDR  string `json:"dest_cidr"`
	Via       string `json:"via,omitempty"`
	LinkIndex int    `json:"link_index,omitempty"`
	Origin    string `json:"origin,omitempty"` // lan-exclude | server-pin
}

// PlanSnapshot 是一次策略计划将落地/已落地的资源摘要。
// rescue / 启动残留清理只依据本结构精确删除，字段含义：
//   - Rules          : ip rule 三元组（global 类：physIP→100、tunIP→101）
//   - TableRoutes    : table 100/101 内的路由
//   - MainRoutes     : 主表例外（LAN 钉住、服务端 /32 钉住），带网关可精确反查
//   - OtherRoutes    : 仅展示不清理的资源（如 tunnel_only 的 TUN 网段），
//     防止误删用户自己的同 CIDR 路由
type PlanSnapshot struct {
	Mode             string           `json:"mode,omitempty"`
	UsePolicyRouting bool             `json:"use_policy_routing"`
	Reason           string           `json:"reason,omitempty"`
	Rules            []RuleSpec       `json:"rules,omitempty"`
	TableRoutes      []TableRouteSpec `json:"table_routes,omitempty"`
	MainRoutes       []MainRouteSpec  `json:"main_routes,omitempty"`
	OtherRoutes      []string         `json:"other_routes,omitempty"`

	// ---- 崩溃自愈/精确清理辅助信息（缺失时 rescue 会重新发现，零回退）----
	// PhysIP/TunIP/PhysGW 记录 ApplyPlan 解析出的真实上下文，修复"快照只记了 rule 101、
	// 没记 rule 100（physIP 未注入）导致 rescue 漏删物理规则"的问题。
	PhysIP string `json:"phys_ip,omitempty"`
	TunIP  string `json:"tun_ip,omitempty"`
	PhysGW string `json:"phys_gw,omitempty"`

	// TunnelDefaultRoute 标记本项目在 Linux 主表新建了指向 TUN 的默认路由（metric 50）。
	// 与用户原有物理默认路由（带网关、不同出接口）严格区分；只有此位为 true 且
	// TunName 解析出的出接口与路由 LinkIndex 一致时，rescue 才允许清理默认路由。
	TunnelDefaultRoute bool   `json:"tunnel_default_route,omitempty"`
	TunName            string `json:"tun_name,omitempty"`

	// RpFilter 记录按源选路启用时 rp_filter 的调整前后值；无策略路由时为 nil。
	RpFilter *RpFilterSnapshot `json:"rp_filter,omitempty"`
}

// Record 是诊断日志的一行（JSON Lines）。
type Record struct {
	Time     string            `json:"time"`
	Phase    string            `json:"phase"`
	Mode     string            `json:"mode,omitempty"`
	Outcome  string            `json:"outcome,omitempty"` // "" | ok | failed:<reason>
	Snapshot *PlanSnapshot     `json:"snapshot,omitempty"`
	System   map[string]string `json:"system,omitempty"` // 命令名 → 只读命令输出
}

// CleanReport 是残留清理的结果，供 rescue/启动自愈逐条打印中文反馈。
type CleanReport struct {
	Removed  []string `json:"removed,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// Enabled 返回诊断快照是否开启。
// 环境变量 GOVPN_DIAGNOSTICS=0 可关闭（如受限环境/磁盘只读），默认开启。
func Enabled() bool {
	return os.Getenv("GOVPN_DIAGNOSTICS") != "0"
}

// DefaultPath 返回诊断日志默认路径：<state 目录>/diagnostics.log。
// GOVPN_DIAGNOSTICS_PATH 可覆盖（测试与非标准部署）。
func DefaultPath() string {
	if p := os.Getenv("GOVPN_DIAGNOSTICS_PATH"); p != "" {
		return p
	}
	return filepath.Join(filepath.Dir(state.Path()), "diagnostics.log")
}

// MaxBytesFromEnv 读取大小上限；非法/非正数回退默认值。
func MaxBytesFromEnv() int64 {
	raw := os.Getenv("GOVPN_DIAGNOSTICS_MAX_BYTES")
	if raw == "" {
		return DefaultMaxBytes
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return DefaultMaxBytes
	}
	return n
}

// NewRecord 构造一条带 RFC3339 纳秒时间戳的记录。
func NewRecord(phase, mode, outcome string) Record {
	return Record{
		Time:    time.Now().Format(time.RFC3339Nano),
		Phase:   phase,
		Mode:    mode,
		Outcome: outcome,
	}
}
