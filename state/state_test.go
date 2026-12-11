package state

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func sampleState() *ConnState {
	return &ConnState{
		PID:       4242,
		Server:    "vpn.example.com:443",
		LocalIP:   "10.8.0.6",
		Tunnel:    "cstp",
		StartedAt: time.Date(2026, 11, 17, 15, 28, 53, 0, time.UTC),
		MTU:       1406,
	}
}

func TestPathOverrideAndDefault(t *testing.T) {
	custom := filepath.Join(t.TempDir(), "custom.json")
	t.Setenv("GOVPN_STATE_PATH", custom)
	if got := Path(); got != custom {
		t.Errorf("Path() = %q, 期望环境变量值 %q", got, custom)
	}

	t.Setenv("GOVPN_STATE_PATH", "")
	if got := Path(); got != defaultStatePath {
		t.Errorf("Path() = %q, 期望默认值 %q", got, defaultStatePath)
	}
}

func TestStateRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	t.Setenv("GOVPN_STATE_PATH", path)

	if Exists() {
		t.Fatal("初始状态文件不应存在")
	}
	if _, err := Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load() 空文件应返回 ErrNotFound, 实际 err=%v", err)
	}

	want := sampleState()
	if err := Save(want); err != nil {
		t.Fatalf("Save() 失败: %v", err)
	}
	if !Exists() {
		t.Fatal("Save() 后 Exists() 应为 true")
	}
	// 锁文件应被释放。
	if _, err := os.Stat(lockPath()); !os.IsNotExist(err) {
		t.Errorf("Save() 后锁文件应被删除, stat err=%v", err)
	}

	got, err := Load()
	if err != nil {
		t.Fatalf("Load() 失败: %v", err)
	}
	if got.PID != want.PID || got.Server != want.Server || got.LocalIP != want.LocalIP ||
		got.Tunnel != want.Tunnel || got.MTU != want.MTU {
		t.Errorf("Load() = %+v, 期望 %+v", got, want)
	}
	if !got.StartedAt.Equal(want.StartedAt) {
		t.Errorf("StartedAt = %v, 期望 %v", got.StartedAt, want.StartedAt)
	}

	if err := Clear(); err != nil {
		t.Fatalf("Clear() 失败: %v", err)
	}
	if Exists() {
		t.Fatal("Clear() 后 Exists() 应为 false")
	}
	if _, err := Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Clear() 后 Load() 应返回 ErrNotFound, 实际 err=%v", err)
	}
}

func TestSaveNil(t *testing.T) {
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(t.TempDir(), "state.json"))
	if err := Save(nil); err == nil {
		t.Fatal("Save(nil) 应返回错误")
	}
}

func TestClearWhenMissingIsSuccess(t *testing.T) {
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(t.TempDir(), "state.json"))
	if err := Clear(); err != nil {
		t.Fatalf("状态文件不存在时 Clear() 应成功, 实际 err=%v", err)
	}
}

func TestSaveOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	t.Setenv("GOVPN_STATE_PATH", path)

	first := sampleState()
	first.PID = 100
	if err := Save(first); err != nil {
		t.Fatalf("第一次 Save() 失败: %v", err)
	}
	second := sampleState()
	second.PID = 200
	second.Tunnel = "dtls"
	if err := Save(second); err != nil {
		t.Fatalf("第二次 Save() 失败: %v", err)
	}
	got, err := Load()
	if err != nil {
		t.Fatalf("Load() 失败: %v", err)
	}
	if got.PID != 200 || got.Tunnel != "dtls" {
		t.Errorf("Save 覆盖失败: got=%+v", got)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("临时文件应已 rename 清理, stat err=%v", err)
	}
}

func TestLoadCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	t.Setenv("GOVPN_STATE_PATH", path)
	if err := os.WriteFile(path, []byte("not-json"), 0o600); err != nil {
		t.Fatalf("写入损坏文件失败: %v", err)
	}
	_, err := Load()
	if err == nil {
		t.Fatal("Load() 损坏文件应返回错误")
	}
	if !errors.Is(err, ErrNotFound) && !strings.Contains(err.Error(), "解析状态文件失败") {
		t.Errorf("错误信息不符合预期: %v", err)
	}
}

func TestSaveCreatesMissingParentDirectory(t *testing.T) {
	// Save() 源码中显式调用 os.MkdirAll(filepath.Dir(path))，
	// 因此当上层目录不存在时也应能成功落盘。
	path := filepath.Join(t.TempDir(), "nested", "deep", "state.json")
	t.Setenv("GOVPN_STATE_PATH", path)

	if err := Save(sampleState()); err != nil {
		t.Fatalf("Save() 在父目录不存在时应自动创建目录并成功, 实际 err=%v", err)
	}
	got, err := Load()
	if err != nil {
		t.Fatalf("Load() 失败: %v", err)
	}
	if got.PID != 4242 {
		t.Errorf("PID = %d, 期望 4242", got.PID)
	}
}

// TestConcurrentSavesOnMissingParentDir 补强验证本次修复未引入回归：
// 多实例在父目录不存在的全新环境下并发 Save，MkdirAll 幂等 + 锁文件串行化后，
// 应全部成功、状态文件始终是完整 JSON、锁最终被释放（对应架构 R8）。
func TestConcurrentSavesOnMissingParentDir(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fresh", "govpn", "state.json")
	t.Setenv("GOVPN_STATE_PATH", path)

	const n = 8
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(pid int) {
			defer wg.Done()
			s := sampleState()
			s.PID = pid
			errs <- Save(s)
		}(1000 + i)
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Errorf("并发 Save 返回错误: %v", err)
		}
	}
	if !Exists() {
		t.Fatal("并发 Save 后状态文件应存在")
	}
	got, err := Load()
	if err != nil {
		t.Fatalf("并发 Save 后 Load() 应读到完整状态, 实际 err=%v", err)
	}
	if got.PID < 1000 || got.PID >= 1000+n {
		t.Errorf("最终状态 PID = %d, 应在并发写入集合内", got.PID)
	}
	if _, err := os.Stat(lockPath()); !os.IsNotExist(err) {
		t.Errorf("并发 Save 后锁文件应释放, stat err=%v", err)
	}
}

// TestLoadLegacyStateWithoutLinkFields 验证旧版 state 文件（无重连字段）仍可读取，
// 且新增字段为零值——这是 v1.1 "零值兼容旧文件" 的核心契约。
func TestLoadLegacyStateWithoutLinkFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-state.json")
	t.Setenv("GOVPN_STATE_PATH", path)
	legacy := `{"pid":4242,"server":"vpn.example.com:443","local_ip":"10.8.0.6","tunnel":"cstp","mtu":1406,"web":{"enabled":false},"mode":"tunnel_only"}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatalf("写旧版状态文件失败: %v", err)
	}
	got, err := Load()
	if err != nil {
		t.Fatalf("旧版状态文件应可读取: %v", err)
	}
	if got.PID != 4242 || got.Server != "vpn.example.com:443" || got.Tunnel != "cstp" {
		t.Fatalf("旧字段读取错误: %+v", got)
	}
	if got.LinkStatus != "" || got.ReconnectAttempt != 0 || got.ReconnectMaxAttempts != 0 ||
		got.NextRetryAt != "" || got.LastError != "" || got.UpdatedAt != "" {
		t.Fatalf("旧文件新字段应为零值: %+v", got)
	}
	if got.IsReconnectingState() {
		t.Error("旧文件不应被判为重连中")
	}
}

func TestReconnectFieldsRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	t.Setenv("GOVPN_STATE_PATH", path)
	want := sampleState()
	want.LinkStatus = LinkReconnecting
	want.ReconnectAttempt = 3
	want.ReconnectMaxAttempts = 5
	want.NextRetryAt = "2026-12-10T12:00:10Z"
	want.LastError = "连接被对端关闭（原因已脱敏）"
	want.UpdatedAt = "2026-12-10T12:00:00Z"
	if err := Save(want); err != nil {
		t.Fatalf("Save 失败: %v", err)
	}
	got, err := Load()
	if err != nil {
		t.Fatalf("Load 失败: %v", err)
	}
	if got.LinkStatus != want.LinkStatus || got.ReconnectAttempt != want.ReconnectAttempt ||
		got.ReconnectMaxAttempts != want.ReconnectMaxAttempts || got.NextRetryAt != want.NextRetryAt ||
		got.LastError != want.LastError || got.UpdatedAt != want.UpdatedAt {
		t.Fatalf("重连字段 round-trip 失败: got=%+v want=%+v", got, want)
	}
	if !got.IsReconnectingState() {
		t.Error("LinkStatus=reconnecting 应判定为重连中")
	}
}

func TestReconnectFieldJSONTagsAreSnakeCase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	t.Setenv("GOVPN_STATE_PATH", path)
	if err := Save(sampleState()); err != nil {
		t.Fatalf("Save 失败: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读状态文件失败: %v", err)
	}
	text := string(data)
	for _, key := range []string{
		`"link_status"`,
		`"reconnect_attempt"`,
		`"reconnect_max_attempts"`,
		`"next_retry_at"`,
		`"last_error"`,
		`"updated_at"`,
	} {
		// 这些字段带 omitempty，旧样本为零值可能不落盘；用带全字段的样本再断言。
		if !strings.Contains(text, key) {
			t.Logf("零值样本中未出现 %s（omitempty 预期行为）", key)
		}
	}
	full := sampleState()
	full.LinkStatus = LinkReconnecting
	full.ReconnectAttempt = 1
	full.ReconnectMaxAttempts = 5
	full.NextRetryAt = "2026-12-10T12:00:10Z"
	full.LastError = "reason"
	full.UpdatedAt = "2026-12-10T12:00:00Z"
	if err := Save(full); err != nil {
		t.Fatalf("Save 失败: %v", err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatalf("读状态文件失败: %v", err)
	}
	for _, key := range []string{
		`"link_status"`, `"reconnect_attempt"`, `"reconnect_max_attempts"`,
		`"next_retry_at"`, `"last_error"`, `"updated_at"`,
	} {
		if !strings.Contains(string(data), key) {
			t.Errorf("状态文件缺少 snake_case 字段 %s: %s", key, string(data))
		}
	}
	for _, forbidden := range []string{`"linkStatus"`, `"reconnectAttempt"`, `"nextRetryAt"`, `"lastError"`, `"updatedAt"`} {
		if strings.Contains(string(data), forbidden) {
			t.Errorf("状态文件出现驼峰字段 %s", forbidden)
		}
	}
}

func TestIsReconnectingStateTableDriven(t *testing.T) {
	tests := []struct {
		name string
		st   *ConnState
		want bool
	}{
		{name: "nil 接收者", st: nil, want: false},
		{name: "空状态", st: &ConnState{}, want: false},
		{name: "旧文件空链路态", st: &ConnState{PID: 1}, want: false},
		{name: "已连接", st: &ConnState{LinkStatus: LinkConnected}, want: false},
		{name: "失败", st: &ConnState{LinkStatus: LinkFailed}, want: false},
		{name: "重连中", st: &ConnState{LinkStatus: LinkReconnecting}, want: true},
		{name: "大小写不匹配", st: &ConnState{LinkStatus: "RECONNECTING"}, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.st.IsReconnectingState(); got != tc.want {
				t.Fatalf("IsReconnectingState() = %t, 期望 %t", got, tc.want)
			}
		})
	}
}
