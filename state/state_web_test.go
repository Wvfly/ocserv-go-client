// T01 状态底座单测：新增 Web/Mode/ApplyStatus 字段的向后兼容性。
package state

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestLegacyStateLoadsWithZeroWebFields 守护向后兼容：v1.7 旧状态文件缺少新增字段，
// Load 必须不报错且新字段为零值。
func TestLegacyStateLoadsWithZeroWebFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-state.json")
	t.Setenv("GOVPN_STATE_PATH", path)

	legacyJSON := `{
  "pid": 4242,
  "server": "vpn.example.com:443",
  "local_ip": "10.8.0.6",
  "tunnel": "cstp",
  "started_at": "2026-11-17T15:28:53Z",
  "mtu": 1406
}`
	if err := os.WriteFile(path, []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("写入旧状态文件失败: %v", err)
	}

	got, err := Load()
	if err != nil {
		t.Fatalf("旧状态文件 Load() 应成功, 实际 err=%v", err)
	}
	if got.PID != 4242 || got.MTU != 1406 || got.Tunnel != "cstp" {
		t.Errorf("旧字段解析异常: %+v", got)
	}
	if got.Web.Enabled || got.Web.Listen != "" || got.Web.Port != 0 {
		t.Errorf("缺失 Web 字段应零值, 实际 %+v", got.Web)
	}
	if got.Mode != "" || got.ApplyStatus != "" {
		t.Errorf("缺失 Mode/ApplyStatus 应零值, 实际 mode=%q status=%q", got.Mode, got.ApplyStatus)
	}
	if !got.StartedAt.Equal(time.Date(2026, 11, 17, 15, 28, 53, 0, time.UTC)) {
		t.Errorf("StartedAt 解析异常: %v", got.StartedAt)
	}
}

// TestConnStateStatusFieldsRoundTrip 验证新增字段 Save/Load 往返一致。
func TestConnStateStatusFieldsRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "web-state.json")
	t.Setenv("GOVPN_STATE_PATH", path)

	want := sampleState()
	want.Web = WebInfo{Enabled: true, Listen: "127.0.0.1", Port: 8300}
	want.Mode = "global_exclude_lan"
	want.ApplyStatus = "partial_reconnect"

	if err := Save(want); err != nil {
		t.Fatalf("Save() 失败: %v", err)
	}
	got, err := Load()
	if err != nil {
		t.Fatalf("Load() 失败: %v", err)
	}
	if got.Web != want.Web {
		t.Errorf("Web = %+v, 期望 %+v", got.Web, want.Web)
	}
	if got.Mode != want.Mode || got.ApplyStatus != want.ApplyStatus {
		t.Errorf("Mode/ApplyStatus = %q/%q, 期望 %q/%q", got.Mode, got.ApplyStatus, want.Mode, want.ApplyStatus)
	}
}

// TestWebInfoZeroValueRoundTrip 未启用 Web 时字段应保持零值（旧 CLI 行为）。
func TestWebInfoZeroValueRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plain-state.json")
	t.Setenv("GOVPN_STATE_PATH", path)

	s := sampleState()
	if err := Save(s); err != nil {
		t.Fatalf("Save() 失败: %v", err)
	}
	got, err := Load()
	if err != nil {
		t.Fatalf("Load() 失败: %v", err)
	}
	if got.Web.Enabled || got.Web.Listen != "" || got.Web.Port != 0 {
		t.Errorf("未启用 Web 时应零值, 实际 %+v", got.Web)
	}
}
