package diagnostics

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// useTempLedger 把记账文件隔离到临时目录，避免测试改动真实系统路径。
func useTempLedger(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rp_filter_ledger.json")
	t.Setenv(rpFilterLedgerEnv, path)
	return path
}

// TestRpFilterLedgerRoundTrip 验证原值记账可原子落盘、读取、清除（崩溃恢复的数据源）。
func TestRpFilterLedgerRoundTrip(t *testing.T) {
	path := useTempLedger(t)
	if _, err := LoadRpFilterLedger(); !errors.Is(err, ErrRpFilterLedgerNotFound) {
		t.Fatalf("无记账时应返回 ErrRpFilterLedgerNotFound, got %v", err)
	}

	want := &RpFilterLedger{
		Original: map[string]int{
			"net.ipv4.conf.all.rp_filter":   1,
			"net.ipv4.conf.ens33.rp_filter": 1,
		},
		Mode:   "global_exclude_lan",
		Reason: "PBR 非对称流",
	}
	if err := SaveRpFilterLedger(want); err != nil {
		t.Fatalf("保存记账失败: %v", err)
	}
	got, err := LoadRpFilterLedger()
	if err != nil {
		t.Fatalf("读取记账失败: %v", err)
	}
	if got.Version != 1 || got.ChangedAt == "" || got.Mode != want.Mode {
		t.Fatalf("记账元数据不完整: %+v", got)
	}
	for key, value := range want.Original {
		if got.Original[key] != value {
			t.Errorf("原值 %s = %d, want %d", key, got.Original[key], value)
		}
	}
	// 深拷贝验证：修改载入结果不影响再次读取的落盘内容。
	got.Original["net.ipv4.conf.all.rp_filter"] = 0
	again, err := LoadRpFilterLedger()
	if err != nil {
		t.Fatalf("二次读取失败: %v", err)
	}
	if again.Original["net.ipv4.conf.all.rp_filter"] != 1 {
		t.Fatal("落盘内容被载入方意外污染")
	}

	if err := ClearRpFilterLedger(); err != nil {
		t.Fatalf("清除记账失败: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("记账文件应被删除: %v", err)
	}
	if err := ClearRpFilterLedger(); err != nil {
		t.Fatalf("重复清除应幂等: %v", err)
	}
}

// TestSaveRpFilterLedgerRejectsEmpty 空记账不得落盘（避免自愈时误改 0 个键）。
func TestSaveRpFilterLedgerRejectsEmpty(t *testing.T) {
	useTempLedger(t)
	if err := SaveRpFilterLedger(&RpFilterLedger{}); err == nil {
		t.Fatal("空原值记账必须被拒绝")
	}
}
