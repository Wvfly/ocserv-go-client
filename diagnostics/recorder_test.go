package diagnostics

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAppendBeforeAfterAndCrashReadable 验证 before/after 都落盘、带时间戳，
// 并模拟崩溃留下的半行尾部：ReadLastRecord 仍能读到最后一条完整记录。
func TestAppendBeforeAfterAndCrashReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diagnostics.log")
	t.Setenv("GOVPN_DIAGNOSTICS_PATH", path)
	t.Setenv("GOVPN_DIAGNOSTICS", "1")

	r := NewRecorder()
	before := NewRecord(PhaseBefore, "global_exclude_lan", "")
	before.System = map[string]string{"ip_rule_show": "pref 100 from all lookup 100"}
	if err := r.Append(before); err != nil {
		t.Fatalf("Append(before) 失败: %v", err)
	}
	after := NewRecord(PhaseAfter, "global_exclude_lan", "ok")
	after.Snapshot = &PlanSnapshot{Mode: "global_exclude_lan", UsePolicyRouting: true}
	if err := r.Append(after); err != nil {
		t.Fatalf("Append(after) 失败: %v", err)
	}

	// 模拟进程崩溃：最后一行只写了一半。
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("打开日志失败: %v", err)
	}
	_, _ = f.WriteString(`{"time":"2026-`)
	_ = f.Close()

	rec, err := ReadLastRecord(path)
	if err != nil {
		t.Fatalf("ReadLastRecord 失败: %v", err)
	}
	if rec.Phase != PhaseAfter || rec.Mode != "global_exclude_lan" || rec.Snapshot == nil {
		t.Fatalf("读到的不是 after 完整记录: %+v", rec)
	}
	if rec.Time == "" {
		t.Fatal("记录应带时间戳")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "ip_rule_show") {
		t.Fatal("落盘内容应包含系统命令输出")
	}
}

// TestSizeLimit 验证日志大小封顶：大量追加后仍保留最新一条完整记录。
func TestSizeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diagnostics.log")
	r := &Recorder{Path: path, Enabled: true, MaxBytes: 512}
	for i := 0; i < 20; i++ {
		rec := NewRecord(PhaseAfter, "global", "ok")
		rec.System = map[string]string{"pad": strings.Repeat("x", 120)}
		if err := r.Append(rec); err != nil {
			t.Fatalf("Append(%d) 失败: %v", i, err)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > 512 {
		t.Fatalf("日志超过上限: size=%d max=512", info.Size())
	}
	if _, err := ReadLastRecord(path); err != nil {
		t.Fatalf("裁剪后最新记录仍应可读: %v", err)
	}
}

// TestDisabled 验证 GOVPN_DIAGNOSTICS=0 时不写盘（返回 ErrDisabled，调用方忽略即可）。
func TestDisabled(t *testing.T) {
	t.Setenv("GOVPN_DIAGNOSTICS", "0")
	path := filepath.Join(t.TempDir(), "should-not-exist.log")
	t.Setenv("GOVPN_DIAGNOSTICS_PATH", path)
	r := NewRecorder()
	if err := r.Append(NewRecord(PhaseBefore, "global", "")); !errors.Is(err, ErrDisabled) {
		t.Fatalf("关闭时应返回 ErrDisabled, 实际 %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("关闭时不应创建日志文件")
	}
}

// TestWriteFailureDoesNotPanic 验证目录不可写时 Append 返回错误而非 panic，
// 调用方据此降级为告警即可（不影响 ApplyPlan 主流程）。
func TestWriteFailureDoesNotPanic(t *testing.T) {
	dir := t.TempDir()
	r := &Recorder{Path: filepath.Join(dir, "already-a-directory"), Enabled: true, MaxBytes: DefaultMaxBytes}
	if err := os.Mkdir(r.Path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := r.Append(NewRecord(PhaseBefore, "global", "")); err == nil {
		t.Fatal("写文件失败时应返回错误供调用方告警")
	}
}
