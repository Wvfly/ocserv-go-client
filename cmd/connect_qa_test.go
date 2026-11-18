package cmd

// 本文件为 QA 独立回归补强用例（严过关），不修改工程师已落盘的 connect_test.go。
// 覆盖：冲突校验、优先级、管道路径、终端路径、兜底、安全六类契约。

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/logger"
)

// captureProcStderr 把 os.Stderr 临时替换为管道，返回"关闭写端并读取全部输出"的函数。
// 仅捕获进程级 fmt.Fprint(os.Stderr)；logger 的输出需在测试里单独用 captureLogger 捕获。
func captureProcStderr(t *testing.T) func() string {
	t.Helper()
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("创建 stderr 管道失败: %v", err)
	}
	os.Stderr = w
	t.Cleanup(func() {
		os.Stderr = old
		_ = r.Close()
	})
	return func() string {
		_ = w.Close()
		b, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("读取捕获的 stderr 失败: %v", err)
		}
		return string(b)
	}
}

// captureProcStdout 把 os.Stdout 临时替换为管道，验证提示不会污染机器可读输出。
func captureProcStdout(t *testing.T) func() string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("创建 stdout 管道失败: %v", err)
	}
	os.Stdout = w
	t.Cleanup(func() {
		os.Stdout = old
		_ = r.Close()
	})
	return func() string {
		_ = w.Close()
		b, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("读取捕获的 stdout 失败: %v", err)
		}
		return string(b)
	}
}

// captureLogger 把 logger 输出重定向到 buffer，返回读取函数；用 logrus 的 Out 字段精确还原。
func captureLogger(t *testing.T) func() string {
	t.Helper()
	old := logger.L().Out
	var buf bytes.Buffer
	logger.SetOutput(&buf)
	t.Cleanup(func() { logger.SetOutput(old) })
	return func() string { return buf.String() }
}

// TestQAResolvePasswordConflict 冲突场景：同时给 --password 与 --password-stdin。
func TestQAResolvePasswordConflict(t *testing.T) {
	cfg := config.Default()
	calls := 0
	readFn := func(io.Reader) (string, error) {
		calls++
		return "SHOULD-NOT-BE-USED", nil
	}

	err := resolvePassword(cfg, "PLAIN-SECRET-XYZ", true, readFn, strings.NewReader("pipe\n"))

	if err == nil {
		t.Fatal("同时给出两个密码来源应返回错误")
	}
	if code := exitCode(err); code != ExitUsage {
		t.Errorf("退出码 = %d，期望 ExitUsage(%d)", code, ExitUsage)
	}
	if calls != 0 {
		t.Errorf("冲突时不应读取 stdin，实际 readFn 调用 %d 次", calls)
	}
	if cfg.Password != "" {
		t.Errorf("冲突时 cfg.Password 应保持空，实际 %q", cfg.Password)
	}
	if strings.Contains(err.Error(), "PLAIN-SECRET-XYZ") {
		t.Error("冲突错误不得回显明文密码")
	}
}

// TestQAResolvePasswordStdinUsesReader stdin 模式：readFn 必须收到传入的 reader 且正确去 CRLF。
func TestQAResolvePasswordStdinUsesReader(t *testing.T) {
	cfg := config.Default()
	const input = "PIPE-SECRET-123\r\n"
	var gotInput string
	readFn := func(r io.Reader) (string, error) {
		b, err := io.ReadAll(r)
		if err != nil {
			return "", err
		}
		gotInput = string(b)
		return readPasswordStdin(bytes.NewReader(b))
	}

	if err := resolvePassword(cfg, "", true, readFn, strings.NewReader(input)); err != nil {
		t.Fatalf("resolvePassword(stdin) 不应报错: %v", err)
	}
	if gotInput != input {
		t.Errorf("readFn 收到的 reader 内容 = %q，期望 %q", gotInput, input)
	}
	if cfg.Password != "PIPE-SECRET-123" {
		t.Errorf("cfg.Password = %q，期望去除 CRLF 的 %q", cfg.Password, "PIPE-SECRET-123")
	}
}

// TestQAResolvePasswordPriorityMatrix 优先级矩阵：明文 / stdin / 冲突 / 都不给。
func TestQAResolvePasswordPriorityMatrix(t *testing.T) {
	const (
		plainPwd = "PLAIN-PWD-001"
		stdinRaw = "STDIN-PWD-002\n"
		stdinPwd = "STDIN-PWD-002"
	)
	tests := []struct {
		name      string
		plain     string
		useStdin  bool
		wantCalls int
		wantPwd   string
		wantErr   bool
	}{
		{name: "仅明文写入且不读stdin", plain: plainPwd, useStdin: false, wantCalls: 0, wantPwd: plainPwd},
		{name: "仅stdin读取并写入", plain: "", useStdin: true, wantCalls: 1, wantPwd: stdinPwd},
		{name: "两者都给报错且不写入", plain: plainPwd, useStdin: true, wantCalls: 0, wantPwd: "", wantErr: true},
		{name: "都不给保持空", plain: "", useStdin: false, wantCalls: 0, wantPwd: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.Default()
			calls := 0
			readFn := func(r io.Reader) (string, error) {
				calls++
				return readPasswordStdin(r)
			}
			err := resolvePassword(cfg, tt.plain, tt.useStdin, readFn, strings.NewReader(stdinRaw))
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v，wantErr = %v", err, tt.wantErr)
			}
			if calls != tt.wantCalls {
				t.Errorf("readFn 调用 %d 次，期望 %d", calls, tt.wantCalls)
			}
			if cfg.Password != tt.wantPwd {
				t.Errorf("cfg.Password = %q，期望 %q", cfg.Password, tt.wantPwd)
			}
		})
	}
}

// TestQAReadPasswordInteractivePipeNoPrompt 管道路径：即使注入 isTerminal=true，
// 非 *os.File 的 reader 也必须走按行读取，且不打印任何交互提示（保持 echo 管道行为）。
func TestQAReadPasswordInteractivePipeNoPrompt(t *testing.T) {
	stubTerminal(t, true, func(int) ([]byte, error) {
		t.Error("管道场景不应调用不回显读取")
		return nil, errors.New("unexpected")
	})
	readStderr := captureProcStderr(t)

	got, err := readPasswordInteractive(strings.NewReader("PIPE-ONLY-777\r\n"))
	errOut := readStderr()

	if err != nil {
		t.Fatalf("管道路径不应报错: %v", err)
	}
	if got != "PIPE-ONLY-777" {
		t.Errorf("got = %q，期望 %q", got, "PIPE-ONLY-777")
	}
	if strings.Contains(errOut, promptPassword) || strings.Contains(errOut, promptPasswordFallback) {
		t.Errorf("管道路径不得打印交互提示，stderr = %q", errOut)
	}
}

// TestQAReadPasswordInteractiveTerminalContract 终端路径契约：
// 提示只到 stderr、不污染 stdout、不回显读取拿到正确 fd、[]byte 转 string、不误读 stdin 文件。
func TestQAReadPasswordInteractiveTerminalContract(t *testing.T) {
	const secret = "NOECHO-SECRET-889"
	var gotFD int
	stubTerminal(t, true, func(fd int) ([]byte, error) {
		gotFD = fd
		return []byte(secret), nil
	})
	f := tempStdinFile(t, "FILE-CONTENT-MUST-NOT-BE-USED\n")
	readStderr := captureProcStderr(t)
	readStdout := captureProcStdout(t)

	got, err := readPasswordInteractive(f)
	errOut := readStderr()
	outOut := readStdout()

	if err != nil {
		t.Fatalf("终端路径不应报错: %v", err)
	}
	if got != secret {
		t.Errorf("got = %q，期望 noEcho 返回值（[]byte 已转 string）%q", got, secret)
	}
	if gotFD != int(f.Fd()) {
		t.Errorf("noEcho 收到 fd=%d，期望 stdin fd=%d", gotFD, int(f.Fd()))
	}
	if !strings.Contains(errOut, promptPassword) {
		t.Errorf("stderr 应含提示 %q，实际 %q", promptPassword, errOut)
	}
	if strings.Contains(errOut, secret) {
		t.Error("stderr 不得回显密码明文")
	}
	if outOut != "" {
		t.Errorf("stdout 必须为空（提示只走 stderr），实际 %q", outOut)
	}
}

// TestQAReadPasswordInteractiveFallbackWarnNoLeak 兜底路径：不回显失败时
// 输出 Warn（不含密码）、打印兜底提示，并成功从 stdin 回退读取。
func TestQAReadPasswordInteractiveFallbackWarnNoLeak(t *testing.T) {
	const secret = "FALLBACK-SECRET-556"
	stubTerminal(t, true, func(int) ([]byte, error) {
		return nil, errors.New("inappropriate ioctl for device")
	})
	f := tempStdinFile(t, secret+"\n")
	readLog := captureLogger(t)
	readStderr := captureProcStderr(t)

	got, err := readPasswordInteractive(f)
	errOut := readStderr()
	logs := readLog()

	if err != nil {
		t.Fatalf("兜底路径不应报错: %v", err)
	}
	if got != secret {
		t.Errorf("got = %q，期望从 stdin 回退读到的 %q", got, secret)
	}
	if !strings.Contains(errOut, promptPasswordFallback) {
		t.Errorf("stderr 应含兜底提示 %q，实际 %q", promptPasswordFallback, errOut)
	}
	if !strings.Contains(logs, "回退") {
		t.Errorf("Warn 日志应说明回退，实际 = %q", logs)
	}
	if strings.Contains(logs, secret) {
		t.Errorf("Warn 日志不得包含密码明文，实际 = %q", logs)
	}
	if strings.Contains(errOut, secret) {
		t.Error("stderr 不得回显密码明文")
	}
}

// TestQAReadPasswordInteractiveTerminalEmpty 终端空密码：直接报错，不回退、不误读 stdin 文件。
func TestQAReadPasswordInteractiveTerminalEmpty(t *testing.T) {
	stubTerminal(t, true, func(int) ([]byte, error) { return []byte(""), nil })
	f := tempStdinFile(t, "FALLBACK-MUST-NOT-RUN\n")
	readStderr := captureProcStderr(t)

	got, err := readPasswordInteractive(f)
	errOut := readStderr()

	if err == nil || got != "" {
		t.Fatalf("终端空密码应报错，got=%q err=%v", got, err)
	}
	if !strings.Contains(err.Error(), "空密码") {
		t.Errorf("错误应说明空密码，实际 = %v", err)
	}
	if strings.Contains(errOut, promptPasswordFallback) {
		t.Error("空密码属于输入错误，不应触发兜底提示")
	}
}

// TestQAResolvePasswordErrorsNeverLeak 安全：解析过程中的错误信息不得回显任何明文密码。
func TestQAResolvePasswordErrorsNeverLeak(t *testing.T) {
	const secret = "LEAK-CHECK-SECRET-334"
	tests := []struct {
		name string
		run  func() error
	}{
		{
			name: "冲突错误",
			run: func() error {
				cfg := config.Default()
				return resolvePassword(cfg, secret, true, func(io.Reader) (string, error) {
					return "unused", nil
				}, strings.NewReader(""))
			},
		},
		{
			name: "stdin读取失败错误",
			run: func() error {
				cfg := config.Default()
				return resolvePassword(cfg, "", true, func(io.Reader) (string, error) {
					return "", errors.New("底层读取失败")
				}, strings.NewReader(""))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.run()
			if err == nil {
				t.Fatal("期望返回错误")
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("错误信息不得回显密码明文，实际 = %q", err.Error())
			}
		})
	}
}

// TestQARedactedAfterResolvePassword 安全：resolvePassword 写入后 Redacted() 仍脱敏。
func TestQARedactedAfterResolvePassword(t *testing.T) {
	const secret = "MASK-ME-SECRET-990"
	cfg := config.Default()
	cfg.Server = "vpn.example.com"
	cfg.Username = "alice"

	if err := resolvePassword(cfg, secret, false, nil, nil); err != nil {
		t.Fatalf("resolvePassword 不应报错: %v", err)
	}
	red := cfg.Redacted()
	if strings.Contains(red, secret) {
		t.Errorf("Redacted() 不得包含密码明文，实际 = %s", red)
	}
	if !strings.Contains(red, "password=***") {
		t.Errorf("Redacted() 应以掩码表示非空密码，实际 = %s", red)
	}

	cfg.Password = ""
	if red := cfg.Redacted(); strings.Contains(red, "***") {
		t.Errorf("空密码时 Redacted() 不应显示掩码，实际 = %s", red)
	}
}
