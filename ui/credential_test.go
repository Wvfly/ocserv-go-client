package ui

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSessionCredentialsLifecycle(t *testing.T) {
	c := &sessionCredentials{}
	if c.Present() {
		t.Fatal("零值凭据不应存在")
	}
	if _, ok := c.Snapshot(); ok {
		t.Fatal("零值凭据 Snapshot 应返回 ok=false")
	}

	c.Set("s3cret")
	if !c.Present() {
		t.Fatal("Set 后 Present 应为 true")
	}
	got, ok := c.Snapshot()
	if !ok || got != "s3cret" {
		t.Fatalf("Snapshot = (%q,%v)，期望 (s3cret,true)", got, ok)
	}
	if c.setTime().IsZero() {
		t.Error("Set 后应记录写入时刻")
	}

	// 返回的是副本，外部改写不影响内部。
	got = "mutated"
	again, _ := c.Snapshot()
	if again != "s3cret" {
		t.Errorf("Snapshot 返回了内部引用：%q", again)
	}

	c.Clear()
	if c.Present() {
		t.Error("Clear 后不应持有密码")
	}
	if _, ok := c.Snapshot(); ok {
		t.Error("Clear 后 Snapshot 应返回 ok=false")
	}
	if !c.setTime().IsZero() {
		t.Error("Clear 后写入时刻应清零")
	}
	c.Clear() // 幂等
}

func TestSessionCredentialsNilSafe(t *testing.T) {
	var c *sessionCredentials
	c.Set("x")
	if c.Present() || c.setTime().IsZero() == false {
		t.Error("nil 接收者行为异常")
	}
	if _, ok := c.Snapshot(); ok {
		t.Error("nil 接收者不应报告凭据存在")
	}
}

func TestSessionCredentialsNoDiskSideEffect(t *testing.T) {
	dir := t.TempDir()
	old := userConfigDir
	userConfigDir = func() (string, error) { return dir, nil }
	defer func() { userConfigDir = old }()

	c := &sessionCredentials{}
	c.Set("do-not-write-me")
	_ = c.Present()
	_, _ = c.Snapshot()
	c.Clear()

	entries, err := os.ReadDir(filepath.Join(dir, "govpn"))
	if err == nil && len(entries) != 0 {
		t.Fatalf("凭据操作不应产生文件，实际: %v", entries)
	}
}
