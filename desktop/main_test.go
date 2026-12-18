package main

import (
	"path/filepath"
	"testing"
)

// TestShellLogPathOverride 验证环境变量覆盖日志路径。
func TestShellLogPathOverride(t *testing.T) {
	t.Setenv("GOVPN_DESKTOP_LOG", filepath.Join(t.TempDir(), "custom.log"))
	got, err := shellLogPath()
	if err != nil {
		t.Fatalf("shellLogPath 返回错误: %v", err)
	}
	if filepath.Base(got) != "custom.log" {
		t.Fatalf("日志路径 = %q，期望以 custom.log 结尾", got)
	}
}

// TestShellLogPathDefault 验证默认路径以 govpn/desktop.log 结尾。
func TestShellLogPathDefault(t *testing.T) {
	t.Setenv("GOVPN_DESKTOP_LOG", "")
	got, err := shellLogPath()
	if err != nil {
		t.Fatalf("shellLogPath 返回错误: %v", err)
	}
	if filepath.Base(got) != desktopLogFile {
		t.Fatalf("默认日志文件名 = %q，期望 %q", filepath.Base(got), desktopLogFile)
	}
	if filepath.Base(filepath.Dir(got)) != "govpn" {
		t.Fatalf("默认日志父目录 = %q，期望 govpn", filepath.Base(filepath.Dir(got)))
	}
}
