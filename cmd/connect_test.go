package cmd

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/daemon"
)

// stubTerminal 注入终端相关依赖，返回还原函数。涉及包级变量，测试不可并行。
func stubTerminal(t *testing.T, terminal bool, noEcho func(int) ([]byte, error)) {
	t.Helper()
	oldTerminal, oldNoEcho := isTerminal, readPasswordNoEcho
	isTerminal = func(int) bool { return terminal }
	readPasswordNoEcho = noEcho
	t.Cleanup(func() {
		isTerminal, readPasswordNoEcho = oldTerminal, oldNoEcho
	})
}

// tempStdinFile 创建一个内容为 content 的临时文件，模拟可注入 fd 的 stdin。
func tempStdinFile(t *testing.T, content string) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdin-")
	if err != nil {
		t.Fatalf("创建临时 stdin 文件失败: %v", err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatalf("写入临时 stdin 文件失败: %v", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("重置临时 stdin 文件失败: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestResolvePasswordPlain(t *testing.T) {
	cfg := config.Default()
	called := false
	readFn := func(io.Reader) (string, error) {
		called = true
		return "from-stdin", nil
	}
	if err := resolvePassword(cfg, "plain-secret", false, readFn, strings.NewReader("")); err != nil {
		t.Fatalf("resolvePassword 不应报错: %v", err)
	}
	if cfg.Password != "plain-secret" {
		t.Errorf("cfg.Password = %q, 期望 %q", cfg.Password, "plain-secret")
	}
	if called {
		t.Error("--password 明文模式不应调用 stdin 读取函数")
	}
}

func TestResolvePasswordConflict(t *testing.T) {
	cfg := config.Default()
	err := resolvePassword(cfg, "plain", true,
		func(io.Reader) (string, error) { return "from-stdin", nil },
		strings.NewReader(""))
	if err == nil {
		t.Fatal("同时给出 --password 与 --password-stdin 应返回错误")
	}
	if !errors.Is(err, errUsage) {
		t.Errorf("冲突错误应为 usageError（退出码 2），实际: %v", err)
	}
	if !strings.Contains(err.Error(), "不能同时使用") {
		t.Errorf("冲突错误文案应说明二者不能同时使用，实际: %v", err)
	}
	if cfg.Password != "" {
		t.Error("冲突时不应写入任何密码")
	}
}

func TestResolvePasswordNoneKeepsEmpty(t *testing.T) {
	cfg := config.Default()
	called := false
	err := resolvePassword(cfg, "", false,
		func(io.Reader) (string, error) {
			called = true
			return "", errors.New("不应被调用")
		},
		strings.NewReader(""))
	if err != nil {
		t.Fatalf("未指定任何密码来源时不应报错: %v", err)
	}
	if cfg.Password != "" {
		t.Errorf("cfg.Password 应留空由认证层处理，实际 %q", cfg.Password)
	}
	if called {
		t.Error("未指定 --password-stdin 时不应读取 stdin")
	}
}

func TestResolvePasswordStdin(t *testing.T) {
	cfg := config.Default()
	if err := resolvePassword(cfg, "", true, readPasswordInteractive, strings.NewReader("pipe-secret\r\n")); err != nil {
		t.Fatalf("resolvePassword(stdin) 不应报错: %v", err)
	}
	if cfg.Password != "pipe-secret" {
		t.Errorf("cfg.Password = %q, 期望 %q（应去除 \\r\\n）", cfg.Password, "pipe-secret")
	}
}

func TestResolvePasswordStdinErrorIsUsageError(t *testing.T) {
	cfg := config.Default()
	err := resolvePassword(cfg, "", true,
		func(io.Reader) (string, error) { return "", errors.New("读取管道失败") },
		strings.NewReader(""))
	if !errors.Is(err, errUsage) {
		t.Errorf("stdin 读取错误应包装为 usageError，实际: %v", err)
	}
	if !strings.Contains(err.Error(), "读取管道失败") {
		t.Errorf("错误信息应保留底层原因，实际: %v", err)
	}
}

func TestResolvePasswordStdinEmptyFromReader(t *testing.T) {
	cfg := config.Default()
	err := resolvePassword(cfg, "", true,
		func(io.Reader) (string, error) { return "", nil },
		strings.NewReader(""))
	if !errors.Is(err, errUsage) {
		t.Errorf("读取到空密码应返回 usageError，实际: %v", err)
	}
}

func TestReadPasswordStdin(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "unix newline", input: "secret\n", want: "secret"},
		{name: "windows newline", input: "secret\r\n", want: "secret"},
		{name: "no newline until EOF", input: "secret", want: "secret"},
		{name: "trailing spaces preserved", input: "secret   \n", want: "secret   "},
		{name: "empty line", input: "\n", wantErr: true},
		{name: "empty input", input: "", wantErr: true},
		{name: "crlf only", input: "\r\n", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readPasswordStdin(strings.NewReader(tt.input))
			if (err != nil) != tt.wantErr {
				t.Fatalf("readPasswordStdin(%q) err = %v, wantErr = %v", tt.input, err, tt.wantErr)
			}
			if err == nil && got != tt.want {
				t.Errorf("readPasswordStdin(%q) = %q, 期望 %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestReadPasswordInteractivePipePath(t *testing.T) {
	// reader 不是 *os.File，即使注入 isTerminal=true 也必须直接走管道按行读取，
	// 不能调用 term.ReadPassword（在无终端管道上会报错）。
	stubTerminal(t, true, func(int) ([]byte, error) {
		t.Error("管道场景不应调用不回显读取")
		return nil, errors.New("unexpected")
	})
	got, err := readPasswordInteractive(strings.NewReader("line-secret\r\n"))
	if err != nil {
		t.Fatalf("管道路径不应报错: %v", err)
	}
	if got != "line-secret" {
		t.Errorf("got = %q, 期望 %q", got, "line-secret")
	}
}

func TestReadPasswordInteractiveTerminalNoEcho(t *testing.T) {
	stubTerminal(t, true, func(int) ([]byte, error) {
		return []byte("noecho-secret"), nil
	})
	f := tempStdinFile(t, "unused-from-file\n")

	oldStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("创建 stderr 管道失败: %v", err)
	}
	os.Stderr = w
	t.Cleanup(func() { os.Stderr = oldStderr })

	got, err := readPasswordInteractive(f)
	_ = w.Close()
	if err != nil {
		t.Fatalf("终端不回显路径不应报错: %v", err)
	}
	if got != "noecho-secret" {
		t.Errorf("got = %q, 期望 %q", got, "noecho-secret")
	}

	out, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil {
		t.Fatalf("读取捕获的 stderr 失败: %v", err)
	}
	if !strings.Contains(string(out), promptPassword) {
		t.Errorf("终端路径应先打印 %q 提示，实际 stderr = %q", promptPassword, string(out))
	}
}

func TestReadPasswordInteractiveFallback(t *testing.T) {
	// 不回显读取失败（例如伪终端环境）时应回退到按行读取并成功返回。
	stubTerminal(t, true, func(int) ([]byte, error) {
		return nil, errors.New("inappropriate ioctl")
	})
	f := tempStdinFile(t, "fallback-secret\n")

	got, err := readPasswordInteractive(f)
	if err != nil {
		t.Fatalf("回退路径不应报错: %v", err)
	}
	if got != "fallback-secret" {
		t.Errorf("got = %q, 期望 %q", got, "fallback-secret")
	}
}

func TestReadPasswordInteractiveTerminalEmptyThenFallbackError(t *testing.T) {
	// 不回显读取返回空密码时按错误处理；随后回退读取也应因文件已被消费而报错，
	// 这里仅验证空密码分支不会静默通过。
	stubTerminal(t, true, func(int) ([]byte, error) {
		return []byte(""), nil
	})
	f := tempStdinFile(t, "")
	_, err := readPasswordInteractive(f)
	if err == nil {
		t.Fatal("终端读取到空密码应返回错误")
	}
	if !strings.Contains(err.Error(), "空密码") {
		t.Errorf("错误信息应说明空密码，实际: %v", err)
	}
}

func TestPasswordFlagsRegistered(t *testing.T) {
	if connectCmd.Flags().Lookup("password") == nil {
		t.Error("--password flag 未注册")
	}
	stdinFlag := connectCmd.Flags().Lookup("password-stdin")
	if stdinFlag == nil {
		t.Fatal("--password-stdin flag 未注册")
	}
	if !strings.Contains(stdinFlag.Usage, "交互式") || !strings.Contains(stdinFlag.Usage, "不回显") {
		t.Errorf("--password-stdin help 应说明交互式不回显，实际: %q", stdinFlag.Usage)
	}
	passwordFlag := connectCmd.Flags().Lookup("password")
	if !strings.Contains(passwordFlag.Usage, "不安全") {
		t.Errorf("--password help 应标注不安全，实际: %q", passwordFlag.Usage)
	}
}

// ---------- T03：daemon / Web / 路由策略 flag 与 token 注入 ----------

// TestDaemonAndWebFlagsRegistered 锁定 flag 注册与 -D/-d 大小写共存。
func TestDaemonAndWebFlagsRegistered(t *testing.T) {
	want := []struct {
		name      string
		shorthand string
	}{
		{name: "daemon", shorthand: "D"},
		{name: "web", shorthand: ""},
		{name: "listen", shorthand: ""},
		{name: "port", shorthand: ""},
		{name: "token", shorthand: ""},
		{name: "token-file", shorthand: ""},
		{name: "log-file", shorthand: ""},
		{name: "route-mode", shorthand: ""},
	}
	for _, w := range want {
		f := connectCmd.Flags().Lookup(w.name)
		if f == nil {
			t.Errorf("--%s 未注册", w.name)
			continue
		}
		if f.Shorthand != w.shorthand {
			t.Errorf("--%s shorthand = %q, 期望 %q", w.name, f.Shorthand, w.shorthand)
		}
	}
	debug := rootCmd.PersistentFlags().Lookup("debug")
	if debug == nil || debug.Shorthand != "d" {
		t.Fatal("-d 必须保持为全局 debug flag")
	}
	daemonFlag := connectCmd.Flags().Lookup("daemon")
	if daemonFlag == nil || daemonFlag.Shorthand != "D" {
		t.Fatal("-D 必须绑定到 --daemon")
	}
	if !strings.Contains(connectCmd.Flags().Lookup("token").Usage, "不安全") {
		t.Error("--token help 应提示明文风险")
	}
	if got := connectCmd.Flags().Lookup("route-mode").DefValue; got != config.DefaultRouteMode {
		t.Errorf("--route-mode 默认值 = %q, 期望 %q", got, config.DefaultRouteMode)
	}
	if got := connectCmd.Flags().Lookup("port").DefValue; got != "8300" {
		t.Errorf("--port 默认值 = %q, 期望 8300", got)
	}
}

// TestResolveTokenPriority 覆盖 env > token-file > 明文 flag 的注入优先级。
func TestResolveTokenPriority(t *testing.T) {
	old := readTokenFile
	t.Cleanup(func() { readTokenFile = old })
	readTokenFile = func(path string) ([]byte, error) { return []byte("from-file\n"), nil }
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	tests := []struct {
		name    string
		plain   string
		file    string
		env     map[string]string
		want    string
		wantErr bool
	}{
		{name: "nothing", want: ""},
		{name: "plain only", plain: "from-flag", want: "from-flag"},
		{name: "file only", file: "/etc/token", want: "from-file"},
		{name: "env primary", plain: "p", file: "/etc/token", env: map[string]string{"GOVPN_WEB_TOKEN": "from-env"}, want: "from-env"},
		{name: "env alias", env: map[string]string{"GVPN_TOKEN": "from-alias"}, want: "from-alias"},
		{name: "plain and file conflict", plain: "p", file: "/etc/token", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.Default()
			err := resolveToken(cfg, tt.plain, tt.file, env(tt.env))
			if (err != nil) != tt.wantErr {
				t.Fatalf("resolveToken err = %v, wantErr = %t", err, tt.wantErr)
			}
			if err == nil && cfg.Token != tt.want {
				t.Errorf("Token = %q, 期望 %q", cfg.Token, tt.want)
			}
			if err == nil && cfg.TokenFile != "" {
				t.Errorf("注入成功后 TokenFile 应清空, 实际 %q", cfg.TokenFile)
			}
		})
	}
}

// TestResolveTokenFileErrors 验证 token-file 读取失败/空内容不会静默放行。
// TestInternalChildFlagHidden 保证 Cobra 能解析内部标记且不暴露在 help（否则子进程启动即 unknown flag）。
func TestInternalChildFlagHidden(t *testing.T) {
	f := connectCmd.Flags().Lookup(daemon.ChildFlagName)
	if f == nil {
		t.Fatalf("--%s 未注册，子进程会被 Cobra 拒绝", daemon.ChildFlagName)
	}
	if !f.Hidden {
		t.Errorf("--%s 应为隐藏 flag", daemon.ChildFlagName)
	}
}

func TestResolveTokenFileErrors(t *testing.T) {
	old := readTokenFile
	t.Cleanup(func() { readTokenFile = old })
	cfg := config.Default()
	readTokenFile = func(string) ([]byte, error) { return nil, os.ErrNotExist }
	if err := resolveToken(cfg, "", "/missing", nil); !errors.Is(err, errUsage) {
		t.Fatalf("读取失败应为 usageError, 实际 %v", err)
	}
	readTokenFile = func(string) ([]byte, error) { return []byte("  \n"), nil }
	if err := resolveToken(cfg, "", "/empty", nil); err == nil {
		t.Error("空 token 文件应报错")
	}
}
