package ui

import (
	"os"
	"path/filepath"
	"testing"
)

// TestConfigDirEnvOverrideAndFallback 验证提权链路注入的 GOVPN_UI_CONFIG_DIR
// 优先于 userConfigDir，并且未注入/空白时完整回退到原有逻辑。
func TestConfigDirEnvOverrideAndFallback(t *testing.T) {
	base := useTempConfigDir(t)
	override := filepath.Join(base, "Config Dir With Spaces", "govpn")

	t.Setenv("GOVPN_UI_CONFIG_DIR", override)
	if got, want := configDir(), filepath.Clean(override); got != want {
		t.Fatalf("configDir() = %q，期望 %q", got, want)
	}
	if got, want := MarkerPath(), filepath.Join(override, markerFile); got != want {
		t.Errorf("MarkerPath() = %q，期望 %q", got, want)
	}
	if got, want := PrefsPath(), filepath.Join(override, "prefs.json"); got != want {
		t.Errorf("PrefsPath() = %q，期望 %q", got, want)
	}
	if path, err := WriteMarker("127.0.0.1", 8300); err != nil || path != filepath.Join(override, markerFile) {
		t.Fatalf("WriteMarker = (%q, %v)", path, err)
	}
	if err := SavePrefs(DefaultPrefs()); err != nil {
		t.Fatalf("SavePrefs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(override, markerFile)); err != nil {
		t.Fatalf("marker 未写入注入目录: %v", err)
	}
	if _, err := os.Stat(filepath.Join(override, "prefs.json")); err != nil {
		t.Fatalf("prefs 未写入注入目录: %v", err)
	}

	// 空白值视作未注入，恢复原有 <UserConfigDir>/govpn 行为。
	t.Setenv("GOVPN_UI_CONFIG_DIR", "   \t ")
	if got, want := configDir(), filepath.Join(base, "govpn"); got != want {
		t.Errorf("空白 env 时 configDir() = %q，期望 %q", got, want)
	}
	t.Setenv("GOVPN_UI_CONFIG_DIR", "")
	if got, want := MarkerPath(), filepath.Join(base, "govpn", markerFile); got != want {
		t.Errorf("unset 后 MarkerPath() = %q，期望 %q", got, want)
	}
}

// TestOwnerUIDGIDFromEnv 覆盖 uid/gid 解析的合法与异常输入。
func TestOwnerUIDGIDFromEnv(t *testing.T) {
	tests := []struct {
		name    string
		uid     string
		gid     string
		wantOK  bool
		wantUID int
		wantGID int
	}{
		{name: "both set", uid: " 501 ", gid: "20", wantOK: true, wantUID: 501, wantGID: 20},
		{name: "root", uid: "0", gid: "0", wantOK: true, wantUID: 0, wantGID: 0},
		{name: "missing uid", uid: "", gid: "20"},
		{name: "missing gid", uid: "501", gid: ""},
		{name: "invalid uid", uid: "abc", gid: "20"},
		{name: "invalid gid", uid: "501", gid: "x"},
		{name: "negative uid", uid: "-1", gid: "20"},
		{name: "negative gid", uid: "501", gid: "-2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GOVPN_UI_OWNER_UID", tt.uid)
			t.Setenv("GOVPN_UI_OWNER_GID", tt.gid)
			uid, gid, ok := ownerUIDGIDFromEnv()
			if ok != tt.wantOK || uid != tt.wantUID || gid != tt.wantGID {
				t.Fatalf("ownerUIDGIDFromEnv() = (%d, %d, %v)，期望 (%d, %d, %v)",
					uid, gid, ok, tt.wantUID, tt.wantGID, tt.wantOK)
			}
		})
	}
}

// TestWriteAtomicIgnoresInvalidOrFailingChown 验证无效 uid/gid 与 chown 失败
// 都不会阻断 marker/prefs 写入（Windows 无有效 owner，chown 必然失败但被忽略）。
func TestWriteAtomicIgnoresInvalidOrFailingChown(t *testing.T) {
	base := useTempConfigDir(t)
	for _, tc := range []struct {
		name string
		uid  string
		gid  string
	}{
		{name: "invalid values", uid: "not-a-number", gid: "also-bad"},
		{name: "chown likely fails", uid: "2147483647", gid: "2147483647"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GOVPN_UI_CONFIG_DIR", filepath.Join(base, tc.name, "govpn"))
			t.Setenv("GOVPN_UI_OWNER_UID", tc.uid)
			t.Setenv("GOVPN_UI_OWNER_GID", tc.gid)
			if _, err := WriteMarker("127.0.0.1", 8300); err != nil {
				t.Fatalf("WriteMarker 被 chown 阻断: %v", err)
			}
			if err := SavePrefs(DefaultPrefs()); err != nil {
				t.Fatalf("SavePrefs 被 chown 阻断: %v", err)
			}
			if _, err := ReadMarker(); err != nil {
				t.Fatalf("ReadMarker: %v", err)
			}
		})
	}
}
