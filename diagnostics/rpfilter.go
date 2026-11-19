// Package diagnostics —— rp_filter 调整的落盘记账与诊断快照字段。
//
// 背景：进程崩溃（SIGKILL/OOM/panic）时 defer 清理链不执行，内存中的"原值"随之丢失，
// 若只把原值放在内存里就再也无法把 rp_filter 恢复原样。因此调整 sysctl 之前必须
// 先把原值原子落盘（ledger），下次启动自愈/rescue 依据它恢复；没有记账时只告警，
// 绝不猜测用户配置。
//
// 本文件只依赖标准库，不含 GOOS 分支，任意平台可编译。
package diagnostics

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// rpFilterLedgerEnv 允许测试/非标准部署覆盖记账文件路径。
const rpFilterLedgerEnv = "GOVPN_RPFILTER_LEDGER_PATH"

// ErrRpFilterLedgerNotFound 表示没有本项目 rp_filter 调整记账（未改过或已恢复）。
var ErrRpFilterLedgerNotFound = errors.New("diagnostics: 无 rp_filter 调整记账")

// RpFilterSnapshot 记录一次 rp_filter 调整的前后值，随诊断快照落盘。
//
// map 的 key 是完整 sysctl 名，如 "net.ipv4.conf.all.rp_filter"、
// "net.ipv4.conf.ens33.rp_filter"，便于崩溃后人工直接对照 sysctl 命令。
type RpFilterSnapshot struct {
	Before  map[string]int `json:"before,omitempty"`  // 调整前原值（仅记账真正改过的项）
	After   map[string]int `json:"after,omitempty"`   // 调整后写回的值
	Changed []string       `json:"changed,omitempty"` // 实际写入过的 sysctl 名
	Warning string         `json:"warning,omitempty"` // 只读/写失败或"无记账但当前为 loose"提示
}

// RpFilterLedger 是崩溃恢复用的原值记账文件（JSON，原子替换写入）。
type RpFilterLedger struct {
	Version   int            `json:"version"`
	Original  map[string]int `json:"original"`         // sysctl 名 → 调整前原值
	ChangedAt string         `json:"changed_at"`       // 调整时间（RFC3339Nano）
	Mode      string         `json:"mode,omitempty"`   // 触发调整的策略模式
	Reason    string         `json:"reason,omitempty"` // 触发原因（源码选路非对称流）
}

// rpFilterLedgerPath 返回记账文件路径：默认与 diagnostics.log 同目录。
func rpFilterLedgerPath() string {
	if p := os.Getenv(rpFilterLedgerEnv); p != "" {
		return p
	}
	return filepath.Join(filepath.Dir(DefaultPath()), "rp_filter_ledger.json")
}

// SaveRpFilterLedger 原子写入原值记账（先写临时文件再 rename）。
// 必须在写 sysctl 之前调用，保证"改了就一定有原值可恢复"。
func SaveRpFilterLedger(l *RpFilterLedger) error {
	if l == nil || len(l.Original) == 0 {
		return fmt.Errorf("diagnostics: rp_filter 记账为空")
	}
	path := rpFilterLedgerPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("diagnostics: 创建 rp_filter 记账目录失败: %w", err)
	}
	ledger := *l
	if ledger.Version <= 0 {
		ledger.Version = 1
	}
	if ledger.ChangedAt == "" {
		ledger.ChangedAt = time.Now().Format(time.RFC3339Nano)
	}
	ledger.Original = cloneIntMap(l.Original)
	data, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return fmt.Errorf("diagnostics: 序列化 rp_filter 记账失败: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("diagnostics: 写 rp_filter 临时记账失败: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("diagnostics: 提交 rp_filter 记账失败: %w", err)
	}
	return nil
}

// LoadRpFilterLedger 读取原值记账；文件不存在返回 ErrRpFilterLedgerNotFound。
func LoadRpFilterLedger() (*RpFilterLedger, error) {
	data, err := os.ReadFile(rpFilterLedgerPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrRpFilterLedgerNotFound
		}
		return nil, fmt.Errorf("diagnostics: 读取 rp_filter 记账失败: %w", err)
	}
	var l RpFilterLedger
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, fmt.Errorf("diagnostics: 解析 rp_filter 记账失败: %w", err)
	}
	if len(l.Original) == 0 {
		return nil, ErrRpFilterLedgerNotFound
	}
	return &l, nil
}

// ClearRpFilterLedger 在恢复完成后清除记账（不存在视为成功，幂等）。
func ClearRpFilterLedger() error {
	err := os.Remove(rpFilterLedgerPath())
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("diagnostics: 清除 rp_filter 记账失败: %w", err)
	}
	return nil
}

// cloneIntMap 深拷贝 map，避免调用方后续修改污染落盘数据。
func cloneIntMap(src map[string]int) map[string]int {
	out := make(map[string]int, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}
