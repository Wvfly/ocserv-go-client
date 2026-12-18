//go:build !windows

package credential

import (
	"path/filepath"
	"runtime"
	"testing"
)

// TestDefaultStateDirForOS 是 macOS socket 路径分裂的护栏：
// darwin 没有 /run 目录，后端 platform/darwin.go 的 init 也指向 /var/run/govpn，
// 因此 GUI 必须用 /var/run/govpn；其它 Unix 保持 /run/govpn。
func TestDefaultStateDirForOS(t *testing.T) {
	cases := []struct {
		goos string
		want string
	}{
		{"darwin", "/var/run/govpn"},
		{"linux", "/run/govpn"},
	}
	for _, tc := range cases {
		if got := defaultStateDirForOS(tc.goos); got != tc.want {
			t.Errorf("defaultStateDirForOS(%q) = %q, 期望 %q", tc.goos, got, tc.want)
		}
	}
}

func TestCredentialSocketPathDefault(t *testing.T) {
	t.Setenv("GOVPN_STATE_PATH", "")
	want := filepath.Join(defaultStateDirForOS(runtime.GOOS), socketName)
	if got := credentialSocketPath(); got != want {
		t.Errorf("credentialSocketPath() = %q, 期望 %q", got, want)
	}
}

func TestCredentialSocketPathOverride(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(dir, "nested", "state.json"))
	if got, want := credentialSocketPath(), filepath.Join(dir, "nested", socketName); got != want {
		t.Errorf("credentialSocketPath() = %q, 期望 %q", got, want)
	}
	// StatePath 必须与 socket 同目录，供提权链路注入，保证两端一致。
	if got, want := StatePath(), filepath.Join(dir, "nested", "state.json"); got != want {
		t.Errorf("StatePath() = %q, 期望 %q", got, want)
	}
}

func TestStatePathDefault(t *testing.T) {
	t.Setenv("GOVPN_STATE_PATH", "")
	want := filepath.Join(defaultStateDirForOS(runtime.GOOS), "state.json")
	if got := StatePath(); got != want {
		t.Errorf("StatePath() = %q, 期望 %q", got, want)
	}
}
