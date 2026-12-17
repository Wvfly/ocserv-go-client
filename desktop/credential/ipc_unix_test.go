//go:build !windows

package credential

import (
	"path/filepath"
	"testing"
)

func TestCredentialSocketPathDefault(t *testing.T) {
	t.Setenv("GOVPN_STATE_PATH", "")
	if got, want := credentialSocketPath(), filepath.Join(defaultStateDir, socketName); got != want {
		t.Errorf("credentialSocketPath() = %q, 期望 %q", got, want)
	}
}

func TestCredentialSocketPathOverride(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(dir, "nested", "state.json"))
	if got, want := credentialSocketPath(), filepath.Join(dir, "nested", socketName); got != want {
		t.Errorf("credentialSocketPath() = %q, 期望 %q", got, want)
	}
}
