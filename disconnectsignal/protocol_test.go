package disconnectsignal

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"
)

// TestValidateCommand 验证命令严格校验：仅合法 shutdown 命令（忽略首尾空白）放行，
// 其他任何变体（空/错误版本/附加内容/二进制垃圾/超长）一律拒绝，杜绝误发。
func TestValidateCommand(t *testing.T) {
	cases := []struct {
		name  string
		input []byte
		want  bool
	}{
		{"合法命令", []byte(CmdShutdown), true},
		{"合法命令带首尾空白", []byte("  GOVPN-SHUTDOWN-v1\r\n  "), true},
		{"空命令", []byte(""), false},
		{"仅空白", []byte(" \t\r\n"), false},
		{"旧版本号", []byte("GOVPN-SHUTDOWN-v0\n"), false},
		{"新版本号", []byte("GOVPN-SHUTDOWN-v2\n"), false},
		{"缺少版本号", []byte("GOVPN-SHUTDOWN\n"), false},
		{"附加额外内容", []byte(CmdShutdown + "EXTRA"), false},
		{"大小写不符", []byte("govpn-shutdown-v1\n"), false},
		{"二进制垃圾", []byte{0x00, 0x01, 0xff, 0x80}, false},
		{"命令后内嵌NUL字节", append([]byte(CmdShutdown), 0x00), false},
		{"前置垃圾", append([]byte("X"), []byte(CmdShutdown)...), false},
		{"超长输入", bytes.Repeat([]byte("A"), 8192), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := validateCommand(tc.input); got != tc.want {
				t.Fatalf("validateCommand(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

// TestPipeName 验证 PID → 命名管道名的纯字符串映射，覆盖 0/负数/正常 PID。
func TestPipeName(t *testing.T) {
	cases := []struct {
		pid  int
		want string
	}{
		{0, `\\.\pipe\govpn_0`},
		{1, `\\.\pipe\govpn_1`},
		{23660, `\\.\pipe\govpn_23660`},
		{-1, `\\.\pipe\govpn_-1`},
	}
	for _, tc := range cases {
		if got := PipeName(tc.pid); got != tc.want {
			t.Fatalf("PipeName(%d) = %q, want %q", tc.pid, got, tc.want)
		}
	}
}

// TestProtocolConstants 锁定协议常量与超时值，防止无意改动破坏两端兼容性。
func TestProtocolConstants(t *testing.T) {
	if CmdShutdown != "GOVPN-SHUTDOWN-v1\n" {
		t.Fatalf("CmdShutdown = %q", CmdShutdown)
	}
	if AckOK != "OK\n" {
		t.Fatalf("AckOK = %q", AckOK)
	}
	if dialTimeout != 1500*time.Millisecond {
		t.Fatalf("dialTimeout = %v", dialTimeout)
	}
	if readTimeout != 2*time.Second {
		t.Fatalf("readTimeout = %v", readTimeout)
	}
}

// TestPipeSDDL 验证生产管道安全描述符限定 SYSTEM + 内建管理员组，
// 且带 DACL Protected 标志（D:P）防止继承过宽权限。
func TestPipeSDDL(t *testing.T) {
	const want = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
	if pipeSDDL != want {
		t.Fatalf("pipeSDDL = %q, want %q", pipeSDDL, want)
	}
}

// TestErrNoListenerWrapping 验证哨兵错误可用 errors.Is 判定，
// 即使被 cmd 层用 %w 包裹多层仍可识别。
func TestErrNoListenerWrapping(t *testing.T) {
	wrapped := fmt.Errorf("disconnect: %w（%s）", ErrNoListener, "建议")
	if !errors.Is(wrapped, ErrNoListener) {
		t.Fatalf("errors.Is 未能识别被包裹的 ErrNoListener: %v", wrapped)
	}
	if ErrNoListener.Error() == "" {
		t.Fatal("ErrNoListener 文案不应为空")
	}
}
