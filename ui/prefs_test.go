package ui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
)

func useTempConfigDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old := userConfigDir
	userConfigDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { userConfigDir = old })
	return dir
}

func TestPrefsRoundTripAndPermissions(t *testing.T) {
	dir := useTempConfigDir(t)
	in := Prefs{
		Server: "vpn.example.com", Username: "alice", RouteMode: config.RouteModeGlobalExcludeLAN,
		Auth: "userpass", Fingerprint: "firefox", Listen: "127.0.0.1", Port: 18300,
		Token: "optional-token", Theme: "sage",
	}
	if err := SavePrefs(in); err != nil {
		t.Fatalf("SavePrefs: %v", err)
	}
	path := filepath.Join(dir, "govpn", "prefs.json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("偏好文件权限 = %o，期望 600", info.Mode().Perm())
	}
	got := LoadPrefs()
	if got != in {
		t.Fatalf("LoadPrefs = %+v，期望 %+v", got, in)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["password"]; ok {
		t.Fatal("偏好文件不得包含 password 字段")
	}
}

func TestPrefsLoadFallbackOnCorruption(t *testing.T) {
	dir := useTempConfigDir(t)
	path := filepath.Join(dir, "govpn", "prefs.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := LoadPrefs()
	want := DefaultPrefs()
	if got != want {
		t.Fatalf("损坏文件应回退默认值: got %+v want %+v", got, want)
	}

	// 部分非法字段不应污染其余合法字段。
	partial := `{"server":"vpn.example.com","route_mode":"bogus","port":99999,"fingerprint":"firefox"}`
	if err := os.WriteFile(path, []byte(partial), 0o600); err != nil {
		t.Fatal(err)
	}
	got = LoadPrefs()
	if got.Server != "vpn.example.com" || got.RouteMode != want.RouteMode ||
		got.Port != want.Port || got.Fingerprint != "firefox" {
		t.Fatalf("部分非法字段处理异常: %+v", got)
	}
}

func TestPrefsAndMarkerNeverStorePassword(t *testing.T) {
	dir := useTempConfigDir(t)
	secret := "super-secret-do-not-persist"
	// 凭据只存在于进程内存；偏好/标记写入发生时不得把它带到磁盘。
	m := NewManager(*config.Default(), 1)
	m.SetCredential(secret)
	if err := SavePrefs(Prefs{Server: "s", Username: "alice"}); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteMarker("127.0.0.1", 8300); err != nil {
		t.Fatal(err)
	}
	if got, _ := m.cred.Snapshot(); got != secret {
		t.Fatalf("内存凭据应保持原值，实际 %q", got)
	}
	for _, name := range []string{"prefs.json", markerFile} {
		data, err := os.ReadFile(filepath.Join(dir, "govpn", name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), secret) {
			t.Errorf("%s 泄漏了凭据字符串", name)
		}
	}
}

func TestMarkerLifecycle(t *testing.T) {
	dir := useTempConfigDir(t)
	path, err := WriteMarker("127.0.0.1", 18300)
	if err != nil {
		t.Fatalf("WriteMarker: %v", err)
	}
	if path != filepath.Join(dir, "govpn", markerFile) {
		t.Errorf("标记路径 = %s", path)
	}
	marker, err := ReadMarker()
	if err != nil {
		t.Fatalf("ReadMarker: %v", err)
	}
	if marker.PID != os.Getpid() || marker.Listen != "127.0.0.1" || marker.Port != 18300 {
		t.Errorf("标记内容 = %+v", marker)
	}
	if marker.StartedAt.IsZero() {
		t.Error("StartedAt 不应为零值")
	}
	if err := RemoveMarker(); err != nil {
		t.Fatalf("RemoveMarker: %v", err)
	}
	if _, err := ReadMarker(); err == nil {
		t.Error("删除后 ReadMarker 应报错")
	}
	if err := RemoveMarker(); err != nil {
		t.Errorf("重复删除应幂等: %v", err)
	}
}
