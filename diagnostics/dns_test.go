package diagnostics

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// useTempDNSLedger 把 DNS 记账文件隔离到临时目录，避免测试改动真实系统路径。
func useTempDNSLedger(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dns_ledger.json")
	t.Setenv(dnsLedgerEnv, path)
	return path
}

// TestDNSLedgerSaveIfAbsentWins 是关键回归：第二笔写入必须拒绝覆盖第一笔原始 DNS（R2 修复）。
func TestDNSLedgerSaveIfAbsentWins(t *testing.T) {
	path := useTempDNSLedger(t)

	first := &DNSLedger{
		PID:             1234,
		Kind:            "linux_resolvconf",
		Path:            "/etc/resolv.conf",
		Existed:         true,
		IsSymlink:       true,
		LinkTarget:      "../run/systemd/resolve/stub-resolv.conf",
		OriginalContent: encodeDNSContent([]byte("nameserver 192.168.1.1\n")),
	}
	if err := SaveDNSLedgerIfAbsent(first); err != nil {
		t.Fatalf("首笔记账写入失败: %v", err)
	}

	// 第二笔内容完全不同（模拟下一轮重连把当前生效 DNS 当原值备份）。
	second := &DNSLedger{
		PID:             1234,
		Kind:            "linux_resolvconf",
		Path:            "/etc/resolv.conf",
		Existed:         true,
		IsSymlink:       false,
		OriginalContent: encodeDNSContent([]byte("nameserver 8.8.8.8\n")),
		Adapter:         "govpn0",
		DHCPEnabled:     true,
	}
	err := SaveDNSLedgerIfAbsent(second)
	if !errors.Is(err, ErrDNSLedgerExists) {
		t.Fatalf("重复写入应返回 ErrDNSLedgerExists, got %v", err)
	}

	// 落盘内容必须仍是第一笔，绝不能被第二笔污染。
	got, err := LoadDNSLedger()
	if err != nil {
		t.Fatalf("读取记账失败: %v", err)
	}
	if got.LinkTarget != first.LinkTarget || got.OriginalContent != first.OriginalContent {
		t.Fatalf("原始 DNS 记账被覆盖（R2 回归）: got=%+v want=%+v", got, first)
	}
	if got.Adapter != "" || got.DHCPEnabled {
		t.Fatalf("第二笔字段不应出现在落盘内容: %+v", got)
	}

	// 直接读文件再次确认磁盘内容未被改写。
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取记账文件失败: %v", err)
	}
	if !bytes.Contains(data, []byte(first.LinkTarget)) {
		t.Fatal("磁盘上的记账文件不是首写内容")
	}
}

// TestDNSLedgerReconnectNeverRepollutesBackup 直接守护 R2 的 bug 语义：
// 首轮记下"原始 DNS A"，随后每次重连都试图把"当前生效的 VPN DNS B"当原值再备份一次。
// 无论重连多少轮，磁盘上必须始终是 A —— 若有人把首写胜出改成覆盖写，本测试立刻失败。
func TestDNSLedgerReconnectNeverRepollutesBackup(t *testing.T) {
	path := useTempDNSLedger(t)

	const originalA = "nameserver 192.168.1.1\nsearch corp.local\n"
	original := &DNSLedger{
		PID:             777,
		Kind:            "linux_resolvconf",
		Path:            "/etc/resolv.conf",
		Existed:         true,
		IsSymlink:       true,
		LinkTarget:      "../run/systemd/resolve/stub-resolv.conf",
		OriginalContent: encodeDNSContent([]byte(originalA)),
	}
	if err := SaveDNSLedgerIfAbsent(original); err != nil {
		t.Fatalf("首轮记账失败: %v", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取首轮记账失败: %v", err)
	}

	// 模拟 3 轮重连，每轮都拿"当前 VPN 生效 DNS"去尝试重新备份。
	polluted := []string{"nameserver 8.8.8.8\n", "nameserver 1.1.1.1\n", "nameserver 10.99.0.2\n"}
	for round, dns := range polluted {
		attempt := &DNSLedger{
			PID:             777,
			Kind:            "linux_resolvconf",
			Path:            "/etc/resolv.conf",
			Existed:         true,
			IsSymlink:       false,
			OriginalContent: encodeDNSContent([]byte(dns)),
			Adapter:         "govpn0",
			DHCPEnabled:     true,
		}
		if err := SaveDNSLedgerIfAbsent(attempt); !errors.Is(err, ErrDNSLedgerExists) {
			t.Fatalf("第 %d 轮重连备份应被首写胜出拒绝, got %v", round+1, err)
		}

		got, err := LoadDNSLedger()
		if err != nil {
			t.Fatalf("第 %d 轮读取记账失败: %v", round+1, err)
		}
		if decoded, err := decodeDNSContent(got.OriginalContent); err != nil || string(decoded) != originalA {
			t.Fatalf("第 %d 轮原始 DNS 被污染: content=%q err=%v", round+1, got.OriginalContent, err)
		}
		if got.LinkTarget != original.LinkTarget {
			t.Fatalf("第 %d 轮符号链接原目标被污染: got=%q want=%q", round+1, got.LinkTarget, original.LinkTarget)
		}
		if got.IsSymlink != original.IsSymlink || got.Adapter != "" || got.DHCPEnabled {
			t.Fatalf("第 %d 轮出现了污染字段: %+v", round+1, got)
		}
	}

	// 字节级确认：所有重连轮次都没有改写过记账文件。
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取最终记账失败: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("多轮重连后记账文件字节发生变化（R2 回归）")
	}
}

// TestDNSLedgerNotFoundAndClearIdempotent 验证空账/清除的哨兵与幂等语义。
func TestDNSLedgerNotFoundAndClearIdempotent(t *testing.T) {
	path := useTempDNSLedger(t)

	if _, err := LoadDNSLedger(); !errors.Is(err, ErrDNSLedgerNotFound) {
		t.Fatalf("无记账时应返回 ErrDNSLedgerNotFound, got %v", err)
	}
	if err := ClearDNSLedger(); err != nil {
		t.Fatalf("清除不存在的记账应幂等成功: %v", err)
	}

	// 内容为空的文件按"无记账"处理。
	if err := os.WriteFile(path, []byte("  \n\t"), 0o600); err != nil {
		t.Fatalf("写入空记账失败: %v", err)
	}
	if _, err := LoadDNSLedger(); !errors.Is(err, ErrDNSLedgerNotFound) {
		t.Fatalf("空内容应返回 ErrDNSLedgerNotFound, got %v", err)
	}
	// 空文件已存在，首写胜出仍应拒绝覆盖。
	if err := SaveDNSLedgerIfAbsent(&DNSLedger{Kind: "linux_resolvconf"}); !errors.Is(err, ErrDNSLedgerExists) {
		t.Fatalf("已存在（即使为空）应返回 ErrDNSLedgerExists, got %v", err)
	}
}

// TestDNSLedgerRoundTrip 覆盖 Save→Load→Clear→Load 全链路。
func TestDNSLedgerRoundTrip(t *testing.T) {
	path := useTempDNSLedger(t)

	want := &DNSLedger{
		PID:             4321,
		Kind:            "windows_adapter",
		Adapter:         "govpn0",
		DHCPEnabled:     false,
		OriginalServers: []string{"192.168.1.1", "192.168.1.2"},
	}
	if err := SaveDNSLedgerIfAbsent(want); err != nil {
		t.Fatalf("保存记账失败: %v", err)
	}
	got, err := LoadDNSLedger()
	if err != nil {
		t.Fatalf("读取记账失败: %v", err)
	}
	if got.Version != 1 || got.SavedAt == "" {
		t.Fatalf("记账元数据未补全: %+v", got)
	}
	if got.Kind != want.Kind || got.Adapter != want.Adapter || got.DHCPEnabled != want.DHCPEnabled {
		t.Fatalf("记账字段不匹配: got=%+v want=%+v", got, want)
	}
	if len(got.OriginalServers) != len(want.OriginalServers) {
		t.Fatalf("OriginalServers 长度 = %d, want %d", len(got.OriginalServers), len(want.OriginalServers))
	}
	for i := range want.OriginalServers {
		if got.OriginalServers[i] != want.OriginalServers[i] {
			t.Errorf("OriginalServers[%d] = %q, want %q", i, got.OriginalServers[i], want.OriginalServers[i])
		}
	}

	// 深拷贝验证：修改载入结果不影响再次读取的落盘内容。
	got.OriginalServers[0] = "10.0.0.1"
	again, err := LoadDNSLedger()
	if err != nil {
		t.Fatalf("二次读取失败: %v", err)
	}
	if again.OriginalServers[0] != "192.168.1.1" {
		t.Fatal("落盘内容被载入方意外污染")
	}

	if err := ClearDNSLedger(); err != nil {
		t.Fatalf("清除记账失败: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("记账文件应被删除: %v", err)
	}
	if _, err := LoadDNSLedger(); !errors.Is(err, ErrDNSLedgerNotFound) {
		t.Fatalf("清除后应返回 ErrDNSLedgerNotFound, got %v", err)
	}
}

// TestDNSLedgerAtomicWrite 验证 rename 后无 .tmp 残留且正式文件是完整 JSON。
func TestDNSLedgerAtomicWrite(t *testing.T) {
	path := useTempDNSLedger(t)

	if err := SaveDNSLedgerIfAbsent(&DNSLedger{Kind: "linux_resolvconf", Existed: true}); err != nil {
		t.Fatalf("保存记账失败: %v", err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("原子写后不应残留 .tmp 文件: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取记账文件失败: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("落盘内容必须是完整 JSON: %v", err)
	}
	if decoded["kind"] != "linux_resolvconf" {
		t.Fatalf("落盘 JSON 缺字段: %v", decoded)
	}
	// Windows 文件系统不实现 Unix 权限位，os.WriteFile 的 perm 参数在
	// Windows 上不会体现到 Mode().Perm()；权限断言仅在类 Unix 平台生效。
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat 失败: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("记账文件权限 = %o, want 600", perm)
		}
	}
}

// TestDNSContentBase64RoundTrip 验证 base64 编解码对二进制与空内容均正确。
func TestDNSContentBase64RoundTrip(t *testing.T) {
	cases := [][]byte{
		nil,
		{},
		[]byte("nameserver 8.8.8.8\n"),
		{0x00, 0xff, 0x01, 0x80, 0x0a, 0x0d},
	}
	for i, raw := range cases {
		encoded := encodeDNSContent(raw)
		got, err := decodeDNSContent(encoded)
		if err != nil {
			t.Fatalf("case %d 解码失败: %v", i, err)
		}
		if len(got) != len(raw) {
			t.Fatalf("case %d 长度 = %d, want %d", i, len(got), len(raw))
		}
		if !bytes.Equal(got, raw) && len(raw) > 0 {
			t.Fatalf("case %d 内容不一致: got=%v want=%v", i, got, raw)
		}
	}
	if _, err := decodeDNSContent("!!not-base64!!"); err == nil {
		t.Fatal("非法 base64 必须返回错误")
	}
}

// TestDNSLedgerPathEnvOverride 验证 GOVPN_DNS_LEDGER_PATH 覆盖默认路径。
func TestDNSLedgerPathEnvOverride(t *testing.T) {
	path := useTempDNSLedger(t)
	if got := dnsLedgerPath(); got != path {
		t.Fatalf("dnsLedgerPath() = %q, want %q", got, path)
	}
	if err := SaveDNSLedgerIfAbsent(&DNSLedger{Kind: "linux_resolvconf"}); err != nil {
		t.Fatalf("保存记账失败: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("记账应写入环境变量指定路径: %v", err)
	}
}

// TestDNSSentinelsDistinct 确保三个哨兵错误互不相等，便于上层用 errors.Is 精确归一。
func TestDNSSentinelsDistinct(t *testing.T) {
	if errors.Is(ErrDNSLedgerNotFound, ErrDNSLedgerExists) ||
		errors.Is(ErrDNSLedgerExists, ErrDNSNoBackup) ||
		errors.Is(ErrDNSLedgerNotFound, ErrDNSNoBackup) {
		t.Fatal("DNS 哨兵错误必须互不相同")
	}
}
