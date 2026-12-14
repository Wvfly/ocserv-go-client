//go:build linux
// +build linux

// Package platform —— Linux DNS 记账/符号链接/原子写离线单测。
// 全程使用临时目录：改写可注入的 resolvConfPath 与 GOVPN_DNS_LEDGER_PATH，
// 绝不触碰测试机的 /etc/resolv.conf 或真实记账文件。
package platform

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/model"
)

// useTempLinuxDNS 把 resolv.conf 与 ledger 都隔离到临时目录，返回 resolv.conf 路径。
func useTempLinuxDNS(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "resolv.conf")
	orig := resolvConfPath
	resolvConfPath = path
	t.Cleanup(func() { resolvConfPath = orig })
	t.Setenv("GOVPN_DNS_LEDGER_PATH", filepath.Join(dir, "dns_ledger.json"))
	return path
}

// makeSymlinkResolvConf 在临时目录创建一个指向 target 的 resolv.conf 符号链接。
func makeSymlinkResolvConf(t *testing.T, path, targetRel, content string) string {
	t.Helper()
	target := filepath.Join(filepath.Dir(path), targetRel)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatalf("创建 target 目录失败: %v", err)
	}
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		t.Fatalf("写 target 失败: %v", err)
	}
	if err := os.Symlink(targetRel, path); err != nil {
		t.Fatalf("创建符号链接失败: %v", err)
	}
	return target
}

func dnsCfg(servers ...string) model.DNSConfig {
	cfg := model.DNSConfig{Servers: make([]net.IP, 0, len(servers))}
	for _, s := range servers {
		ip := net.ParseIP(s)
		if ip == nil {
			panic("非法测试 IP: " + s)
		}
		cfg.Servers = append(cfg.Servers, ip)
	}
	return cfg
}

// 核心回归：符号链接场景下 Lstat/Readlink 结果落 ledger，写生效 DNS 走 tmp+rename
// 替换链接本体，不写穿 target（R1）。
func TestLinuxApplyDNSOnSymlinkRecordsLedgerAndReplacesLink(t *testing.T) {
	path := useTempLinuxDNS(t)
	targetRel := filepath.Join("run", "stub-resolv.conf")
	const original = "nameserver 10.0.0.1\nsearch corp.local\n"
	target := makeSymlinkResolvConf(t, path, targetRel, original)

	p := &linuxPlatform{}
	if err := p.ApplyDNS(dnsCfg("8.8.8.8")); err != nil {
		t.Fatalf("ApplyDNS 失败: %v", err)
	}

	// 写入后应是普通文件而非符号链接（rename 替换链接本体）。
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat 失败: %v", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("R1 回归：写生效 DNS 后仍是符号链接，说明写穿了 target")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取生效 DNS 失败: %v", err)
	}
	if string(data) != "nameserver 8.8.8.8\n" {
		t.Fatalf("生效 DNS 内容不符: %q", data)
	}

	// target 必须原封不动（外部守护进程管理的原文件）。
	targetData, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("读取 target 失败: %v", err)
	}
	if string(targetData) != original {
		t.Fatalf("R1 回归：target 被写穿: got=%q want=%q", targetData, original)
	}

	// ledger 必须记录链接结构与原始内容（base64）。
	ledger, err := diagnostics.LoadDNSLedger()
	if err != nil {
		t.Fatalf("读取 ledger 失败: %v", err)
	}
	if ledger.Kind != "linux_resolvconf" || ledger.Path != path || ledger.PID != os.Getpid() {
		t.Fatalf("ledger 元数据不符: %+v", ledger)
	}
	if !ledger.Existed || !ledger.IsSymlink {
		t.Fatalf("ledger 未记录原文件存在与符号链接: %+v", ledger)
	}
	if ledger.LinkTarget != targetRel {
		t.Fatalf("LinkTarget = %q, want %q", ledger.LinkTarget, targetRel)
	}
	decoded, err := base64.StdEncoding.DecodeString(ledger.OriginalContent)
	if err != nil || string(decoded) != original {
		t.Fatalf("OriginalContent 不符: decoded=%q err=%v", decoded, err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), ".resolv.conf.govpn.tmp")); !os.IsNotExist(err) {
		t.Fatalf("原子写后不应残留临时文件: %v", err)
	}
}

// 普通文件场景 + 首写胜出：第二轮重连不得用当前 VPN DNS 覆盖首轮原值（R2）。
func TestLinuxApplyDNSRegularFileAndFirstWriteWins(t *testing.T) {
	path := useTempLinuxDNS(t)
	const original = "nameserver 192.168.1.1\n"
	if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
		t.Fatalf("写原始 resolv.conf 失败: %v", err)
	}

	p := &linuxPlatform{}
	if err := p.ApplyDNS(dnsCfg("8.8.8.8")); err != nil {
		t.Fatalf("首轮 ApplyDNS 失败: %v", err)
	}
	first, err := diagnostics.LoadDNSLedger()
	if err != nil {
		t.Fatalf("读取首轮 ledger 失败: %v", err)
	}
	if first.IsSymlink || first.LinkTarget != "" || !first.Existed {
		t.Fatalf("普通文件 ledger 字段不符: %+v", first)
	}
	decoded, err := base64.StdEncoding.DecodeString(first.OriginalContent)
	if err != nil || string(decoded) != original {
		t.Fatalf("首轮 OriginalContent 不符: decoded=%q err=%v", decoded, err)
	}

	// 第二轮：磁盘上已是 VPN DNS，重新 ApplyDNS 不得污染 ledger。
	if err := p.ApplyDNS(dnsCfg("1.1.1.1")); err != nil {
		t.Fatalf("二轮 ApplyDNS 失败: %v", err)
	}
	second, err := diagnostics.LoadDNSLedger()
	if err != nil {
		t.Fatalf("读取二轮 ledger 失败: %v", err)
	}
	if second.OriginalContent != first.OriginalContent || second.LinkTarget != first.LinkTarget {
		t.Fatalf("R2 回归：多轮重连污染了原始记账: first=%+v second=%+v", first, second)
	}
}

// 恢复符号链接：删普通文件 + 按 ledger 重建链接，并清 ledger（R1）。
func TestLinuxRestoreDNSRebuildsSymlink(t *testing.T) {
	path := useTempLinuxDNS(t)
	targetRel := filepath.Join("run", "stub-resolv.conf")
	const original = "nameserver 10.0.0.1\n"
	target := makeSymlinkResolvConf(t, path, targetRel, original)

	p := &linuxPlatform{}
	if err := p.ApplyDNS(dnsCfg("8.8.8.8")); err != nil {
		t.Fatalf("ApplyDNS 失败: %v", err)
	}
	if err := p.RestoreDNS(); err != nil {
		t.Fatalf("RestoreDNS 失败: %v", err)
	}

	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("恢复后 Lstat 失败: %v", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("恢复后应重新成为符号链接，交还守护进程控制权")
	}
	gotTarget, err := os.Readlink(path)
	if err != nil || gotTarget != targetRel {
		t.Fatalf("重建的 LinkTarget = %q err=%v, want %q", gotTarget, err, targetRel)
	}
	// 恢复不得写回 target 内容（target 可能已被守护进程合法更新）。
	targetData, err := os.ReadFile(target)
	if err != nil || string(targetData) != original {
		t.Fatalf("target 不应被改写: got=%q err=%v", targetData, err)
	}
	if _, err := diagnostics.LoadDNSLedger(); !errors.Is(err, diagnostics.ErrDNSLedgerNotFound) {
		t.Fatalf("恢复成功后应清除 ledger: %v", err)
	}
}

// Existed=false：原文件不存在时恢复只删掉自己创建的普通文件。
func TestLinuxRestoreDNSRemovesCreatedFile(t *testing.T) {
	path := useTempLinuxDNS(t)
	p := &linuxPlatform{}
	if err := p.ApplyDNS(dnsCfg("8.8.8.8")); err != nil {
		t.Fatalf("ApplyDNS 失败: %v", err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("ApplyDNS 后文件应存在: %v", err)
	}
	if err := p.RestoreDNS(); err != nil {
		t.Fatalf("RestoreDNS 失败: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("Existed=false 场景恢复后文件应被删除: %v", err)
	}
	if _, err := diagnostics.LoadDNSLedger(); !errors.Is(err, diagnostics.ErrDNSLedgerNotFound) {
		t.Fatalf("恢复成功后应清除 ledger: %v", err)
	}
}

// 无 ledger：恢复必须返回 ErrDNSNoBackup 且不写不删任何文件（R0）。
func TestLinuxRestoreDNSNoLedgerNoop(t *testing.T) {
	path := useTempLinuxDNS(t)
	const sentinel = "nameserver 9.9.9.9\n"
	if err := os.WriteFile(path, []byte(sentinel), 0o644); err != nil {
		t.Fatalf("写哨兵文件失败: %v", err)
	}

	p := &linuxPlatform{}
	if err := p.RestoreDNS(); !errors.Is(err, diagnostics.ErrDNSNoBackup) {
		t.Fatalf("无 ledger 应返回 ErrDNSNoBackup, got %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != sentinel {
		t.Fatalf("无 ledger 时不得改动 DNS 文件: got=%q err=%v", data, err)
	}
}

// 恢复失败（空 LinkTarget 导致 os.Symlink 失败）必须保留 ledger 供自愈（R9）。
func TestLinuxRestoreDNSFailureKeepsLedger(t *testing.T) {
	path := useTempLinuxDNS(t)
	ledgerPath := filepath.Join(filepath.Dir(path), "dns_ledger.json")
	bad := &diagnostics.DNSLedger{
		Version:    1,
		PID:        os.Getpid(),
		Kind:       "linux_resolvconf",
		Path:       path,
		Existed:    true,
		IsSymlink:  true,
		LinkTarget: "", // 空目标必然导致 os.Symlink 失败
	}
	data, err := json.Marshal(bad)
	if err != nil {
		t.Fatalf("序列化 ledger 失败: %v", err)
	}
	if err := os.WriteFile(ledgerPath, data, 0o600); err != nil {
		t.Fatalf("写 ledger 失败: %v", err)
	}
	if err := os.WriteFile(path, []byte("nameserver 8.8.8.8\n"), 0o644); err != nil {
		t.Fatalf("写当前 DNS 文件失败: %v", err)
	}

	p := &linuxPlatform{}
	if err := p.RestoreDNS(); err == nil {
		t.Fatal("空 LinkTarget 的符号链接重建应失败")
	}
	got, err := diagnostics.LoadDNSLedger()
	if err != nil {
		t.Fatalf("恢复失败后 ledger 必须保留: %v", err)
	}
	if !got.IsSymlink || got.LinkTarget != "" {
		t.Fatalf("保留的 ledger 内容被篡改: %+v", got)
	}
}

// DNSState 只读快照：符号链接字段完整且不会改动磁盘链接。
func TestLinuxDNSStateReadOnly(t *testing.T) {
	path := useTempLinuxDNS(t)
	targetRel := filepath.Join("run", "stub-resolv.conf")
	const original = "nameserver 172.16.0.2\n"
	makeSymlinkResolvConf(t, path, targetRel, original)

	p := &linuxPlatform{}
	state, err := p.DNSState()
	if err != nil {
		t.Fatalf("DNSState 失败: %v", err)
	}
	if !state.Existed || !state.IsLink || state.LinkTo != targetRel || string(state.Content) != original {
		t.Fatalf("DNSState 快照不符: %+v", state)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("DNSState 不得改动磁盘链接: err=%v", err)
	}
}

// 首读失败护栏：路径是目录时 Lstat 成功但 ReadFile 失败，必须拒绝写 DNS 且不记账（R0）。
func TestLinuxApplyDNSReadFailureRefusesWrite(t *testing.T) {
	path := useTempLinuxDNS(t)
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatalf("创建目录失败: %v", err)
	}

	p := &linuxPlatform{}
	if err := p.ApplyDNS(dnsCfg("8.8.8.8")); !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("首读失败应返回 ErrTunnelSetup, got %v", err)
	}
	if _, err := diagnostics.LoadDNSLedger(); !errors.Is(err, diagnostics.ErrDNSLedgerNotFound) {
		t.Fatalf("首读失败时不得记账: %v", err)
	}
	// 目录不应被 rename 成普通文件。
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		t.Fatalf("首读失败时不得改写目标: err=%v", err)
	}
}
