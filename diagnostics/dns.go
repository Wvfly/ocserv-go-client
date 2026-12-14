// Package diagnostics —— 原始 DNS 的持久化记账（崩溃恢复与多轮重连防污染的共用底座）。
//
// 设计要点（与 rp_filter ledger 同范式，但语义更严格）：
//   - 先记账后改：platform 在写 /etc/resolv.conf 或 netsh 之前必须先 SaveDNSLedgerIfAbsent；
//     记账失败则拒绝改动系统 DNS（护栏 R0）。
//   - 首写胜出：SaveDNSLedgerIfAbsent 发现已有 ledger 时返回 ErrDNSLedgerExists 且绝不覆盖，
//     这是多轮重连备份污染（R2）的根本修复——第 2 轮起原始 DNS 不再被当前生效值覆盖。
//   - 原子写：.tmp + rename，读者只会看到完整旧文件或完整新文件。
//   - 崩溃安全：记账先落盘，进程崩溃后 ledger 仍在，启动自愈可恢复原始 DNS（R5）。
//   - 无备份护栏：没有 ledger 时恢复方返回 ErrDNSNoBackup，绝不猜测原值（R0/R6）。
//
// 本文件只依赖标准库与同包的 diagnostics.DefaultPath，无 build tag，任意平台可编译。
package diagnostics

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// dnsLedgerEnv 允许测试/非标准部署覆盖 DNS 记账文件路径。
const dnsLedgerEnv = "GOVPN_DNS_LEDGER_PATH"

// dnsLedgerVersion 是当前记账格式版本；读取时对缺字段的旧记账容忍并按 1 处理。
const dnsLedgerVersion = 1

// DNS 记账哨兵错误。调用方用 errors.Is 判定，便于上层归一为 skip/no-op。
var (
	// ErrDNSLedgerNotFound 表示没有原始 DNS 记账（未改过、已恢复或内容为空）。
	ErrDNSLedgerNotFound = errors.New("diagnostics: 无原始 DNS 记账")
	// ErrDNSLedgerExists 表示已有原始 DNS 记账：首写胜出，拒绝覆盖。
	ErrDNSLedgerExists = errors.New("diagnostics: 已有原始 DNS 记账（首写胜出，拒绝覆盖）")
	// ErrDNSNoBackup 表示无原始 DNS 备份，恢复方必须拒绝猜测并停止改动。
	ErrDNSNoBackup = errors.New("diagnostics: 无原始 DNS 备份，拒绝猜测恢复")
)

// dnsLedgerMu 串行化本进程内的记账读/写/清除，防止 Web 即时改与重连/断开并发时
// 出现 "检查存在" 与 "提交写入" 之间的竞态（R7）。跨进程仅 daemon 单点写，不存在竞争。
var dnsLedgerMu sync.Mutex

// DNSLedger 是崩溃恢复用的"系统原始 DNS"记账，原子替换写入。
// 一份 ledger 同时服务 Linux 与 Windows，用 Kind 区分读取/恢复策略。
type DNSLedger struct {
	Version int    `json:"version"`  // 恒为 1
	PID     int    `json:"pid"`      // 记账进程，供启动自愈判活
	Kind    string `json:"kind"`     // "linux_resolvconf" | "windows_adapter"
	SavedAt string `json:"saved_at"` // RFC3339Nano

	// ---- Linux 专用 ----
	Path            string `json:"path,omitempty"`             // 通常为 /etc/resolv.conf
	Existed         bool   `json:"existed"`                    // 记账前文件是否存在
	IsSymlink       bool   `json:"is_symlink"`                 // 是否为符号链接
	LinkTarget      string `json:"link_target,omitempty"`      // 符号链接原目标
	OriginalContent string `json:"original_content,omitempty"` // 原内容 base64（仅普通文件）

	// ---- Windows 专用 ----
	Adapter         string   `json:"adapter,omitempty"` // TUN 适配器名（govpn0）
	DHCPEnabled     bool     `json:"dhcp_enabled"`
	OriginalServers []string `json:"original_servers,omitempty"`
}

// dnsLedgerPath 返回记账文件路径：默认与 diagnostics.log / rp_filter ledger 同目录。
func dnsLedgerPath() string {
	if p := os.Getenv(dnsLedgerEnv); p != "" {
		return p
	}
	return filepath.Join(filepath.Dir(DefaultPath()), "dns_ledger.json")
}

// SaveDNSLedgerIfAbsent 首写胜出：ledger 已存在时原样返回 ErrDNSLedgerExists，
// 绝不改写里面的原始 DNS —— 这是 R2（多轮重连备份污染）的根本修复。
// 不存在时原子写（.tmp + rename）；调用方应在改系统 DNS 之前调用本函数。
func SaveDNSLedgerIfAbsent(l *DNSLedger) error {
	if l == nil {
		return fmt.Errorf("diagnostics: DNS 记账为空")
	}

	dnsLedgerMu.Lock()
	defer dnsLedgerMu.Unlock()

	path := dnsLedgerPath()
	// 首写胜出判定：正式路径存在即视为已记账（rename 保证正式路径不会是半截文件）。
	if _, err := os.Stat(path); err == nil {
		return ErrDNSLedgerExists
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("diagnostics: 检查 DNS 记账失败: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("diagnostics: 创建 DNS 记账目录失败: %w", err)
	}

	ledger := *l
	if ledger.Version <= 0 {
		ledger.Version = dnsLedgerVersion
	}
	if ledger.SavedAt == "" {
		ledger.SavedAt = time.Now().Format(time.RFC3339Nano)
	}
	if len(ledger.OriginalServers) > 0 {
		// 深拷贝切片，避免调用方后续修改污染已落盘内容。
		ledger.OriginalServers = append([]string(nil), l.OriginalServers...)
	}
	data, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return fmt.Errorf("diagnostics: 序列化 DNS 记账失败: %w", err)
	}

	tmp := path + ".tmp"
	// 清理上次崩溃可能残留的临时文件；写入使用 0600 权限。
	_ = os.Remove(tmp)
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("diagnostics: 写 DNS 临时记账失败: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("diagnostics: 提交 DNS 记账失败: %w", err)
	}
	return nil
}

// LoadDNSLedger 读取记账；不存在或内容为空返回 ErrDNSLedgerNotFound。
// 只读正式路径，.tmp 从不作为数据源（R8）。
func LoadDNSLedger() (*DNSLedger, error) {
	dnsLedgerMu.Lock()
	defer dnsLedgerMu.Unlock()

	data, err := os.ReadFile(dnsLedgerPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrDNSLedgerNotFound
		}
		return nil, fmt.Errorf("diagnostics: 读取 DNS 记账失败: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, ErrDNSLedgerNotFound
	}
	var ledger DNSLedger
	if err := json.Unmarshal(data, &ledger); err != nil {
		return nil, fmt.Errorf("diagnostics: 解析 DNS 记账失败: %w", err)
	}
	if ledger.Version <= 0 {
		// 对缺字段的旧记账零值容忍，按当前版本处理。
		ledger.Version = dnsLedgerVersion
	}
	return &ledger, nil
}

// ClearDNSLedger 恢复成功后清除记账（不存在视为成功，幂等）。
func ClearDNSLedger() error {
	dnsLedgerMu.Lock()
	defer dnsLedgerMu.Unlock()

	err := os.Remove(dnsLedgerPath())
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("diagnostics: 清除 DNS 记账失败: %w", err)
	}
	return nil
}

// encodeDNSContent 把原始 DNS 内容编码为 base64 文本，避免 JSON 字节数组膨胀。
// 空内容返回空串，与 omitempty 配合不产生冗余字段。
func encodeDNSContent(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// decodeDNSContent 把 base64 文本还原为原始字节；空串返回 (nil, nil)。
func decodeDNSContent(encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(encoded)
}
