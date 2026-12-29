package elevate

import (
	"strings"
	"testing"
)

// TestBuildEnvPrefixQuotesPathWithSpaces 验证含空格路径被整体加单引号，
// 四个 env 变量齐全且 uid/gid 正确。
func TestBuildEnvPrefixQuotesPathWithSpaces(t *testing.T) {
	const configDir = "/Users/testuser/Library/Application Support/govpn"
	const statePath = "/var/run/govpn/state.json"
	tokens := buildEnvPrefix(configDir, statePath, 501, 20)
	want := []string{
		"env",
		"GOVPN_UI_CONFIG_DIR='/Users/testuser/Library/Application Support/govpn'",
		"GOVPN_STATE_PATH='/var/run/govpn/state.json'",
		"GOVPN_UI_OWNER_UID='501'",
		"GOVPN_UI_OWNER_GID='20'",
	}
	if len(tokens) != len(want) {
		t.Fatalf("tokens = %q，期望 %q", tokens, want)
	}
	for i := range want {
		if tokens[i] != want[i] {
			t.Errorf("tokens[%d] = %q，期望 %q", i, tokens[i], want[i])
		}
	}
	joined := strings.Join(tokens, " ")
	if !strings.Contains(joined, "GOVPN_STATE_PATH='/var/run/govpn/state.json'") {
		t.Errorf("提权 env 前缀缺少 GOVPN_STATE_PATH: %q", joined)
	}
}

// TestBuildEnvPrefixEmptyConfigDir 验证 configDir/statePath 为空时都不注入，
// 只保留 UID/GID。
func TestBuildEnvPrefixEmptyConfigDir(t *testing.T) {
	tokens := buildEnvPrefix("", "", 0, 0)
	want := []string{"env", "GOVPN_UI_OWNER_UID='0'", "GOVPN_UI_OWNER_GID='0'"}
	if len(tokens) != len(want) {
		t.Fatalf("tokens = %q，期望 %q", tokens, want)
	}
	for i := range want {
		if tokens[i] != want[i] {
			t.Errorf("tokens[%d] = %q，期望 %q", i, tokens[i], want[i])
		}
	}
	for _, token := range tokens {
		if strings.Contains(token, "GOVPN_UI_CONFIG_DIR") || strings.Contains(token, "GOVPN_STATE_PATH") {
			t.Errorf("空值不应注入路径变量: %q", token)
		}
	}
}

// TestBuildEnvPrefixEscapesSingleQuote 验证路径内嵌单引号按 POSIX sh 规则转义。
func TestBuildEnvPrefixEscapesSingleQuote(t *testing.T) {
	tokens := buildEnvPrefix(`/tmp/it's govpn`, "/var/run/govpn/state.json", 7, 8)
	want := "GOVPN_UI_CONFIG_DIR='/tmp/it'\\''s govpn'"
	if len(tokens) < 2 || tokens[1] != want {
		t.Fatalf("tokens = %q，期望第二项为 %q", tokens, want)
	}
}

// TestBuildEnvPrefixStatePathWithSpaces 是 socket 路径分裂的护栏：
// statePath 含空格时也必须整体加单引号，且位于 CONFIG_DIR 与 UID 之间。
func TestBuildEnvPrefixStatePathWithSpaces(t *testing.T) {
	const statePath = "/Users/test user/govpn/state.json"
	tokens := buildEnvPrefix("/Users/test user/Library/govpn", statePath, 501, 20)
	want := "GOVPN_STATE_PATH='/Users/test user/govpn/state.json'"
	if len(tokens) < 3 || tokens[2] != want {
		t.Fatalf("tokens = %q，期望第三项为 %q", tokens, want)
	}
}

// TestShellQuoteRejectsUnquotedSpaces 验证 shellQuote 对普通字符串与空串的行为。
func TestShellQuoteRejectsUnquotedSpaces(t *testing.T) {
	if got, want := shellQuote("/a b/c"), "'/a b/c'"; got != want {
		t.Errorf("shellQuote = %q，期望 %q", got, want)
	}
	if got, want := shellQuote(""), "''"; got != want {
		t.Errorf("shellQuote(\"\") = %q，期望 %q", got, want)
	}
}

// TestBackgroundCommandAppendsLogWithSpaces 验证含空格日志路径被整体加单引号、
// stdin 从 /dev/null 重定向且 stdout/stderr 追写重定向正确，且不再使用 nohup。
func TestBackgroundCommandAppendsLogWithSpaces(t *testing.T) {
	const logPath = "/Users/test user/Library/Application Support/govpn/ui-daemon.log"
	got := backgroundCommand("/Applications/GoVPN.app/Contents/MacOS/govpn", []string{"ui-daemon"}, logPath)
	want := "'/Applications/GoVPN.app/Contents/MacOS/govpn' 'ui-daemon' </dev/null >> " +
		"'/Users/test user/Library/Application Support/govpn/ui-daemon.log' 2>&1 &"
	if got != want {
		t.Fatalf("backgroundCommand = %q，期望 %q", got, want)
	}
	if strings.Contains(got, "nohup") {
		t.Error("不得使用 nohup（macOS BSD nohup 在无 tty 环境 TIOCDETACH 失败）")
	}
	if !strings.Contains(got, "</dev/null") {
		t.Error("后台命令必须从 /dev/null 重定向 stdin")
	}
	if strings.Contains(got, ">/dev/null") {
		t.Error("日志路径非空时不应丢弃输出到 /dev/null")
	}
}

// TestBackgroundCommandEmptyLogPathKeepsDevNull 验证 logPath 为空时只把输出丢弃到
// /dev/null，stdin 仍从 /dev/null 重定向，且不含 nohup。
func TestBackgroundCommandEmptyLogPathKeepsDevNull(t *testing.T) {
	got := backgroundCommand("/opt/govpn/govpn", []string{"ui-daemon", "--quiet"}, "")
	want := "'/opt/govpn/govpn' 'ui-daemon' '--quiet' </dev/null >/dev/null 2>&1 &"
	if got != want {
		t.Fatalf("backgroundCommand = %q，期望 %q", got, want)
	}
	if strings.Contains(got, "nohup") {
		t.Error("不得使用 nohup")
	}
}

// TestAppleScriptQuoteEscapesBackslashAndDoubleQuote 验证 do shell script 字面量转义顺序。
func TestAppleScriptQuoteEscapesBackslashAndDoubleQuote(t *testing.T) {
	in := `env A='C:\Program Files\app' echo "ok"`
	want := `env A='C:\\Program Files\\app' echo \"ok\"`
	if got := appleScriptQuote(in); got != want {
		t.Fatalf("appleScriptQuote = %q，期望 %q", got, want)
	}
}

// TestLaunchShellCommandAppleScriptEscaping 验证 trap 前缀 + env 前缀 + 含空格
// 日志命令经 AppleScript 转义后仍保留完整单引号路径与追写重定向。
func TestLaunchShellCommandAppleScriptEscaping(t *testing.T) {
	const configDir = "/Users/test user/Library/Application Support/govpn"
	const statePath = "/var/run/govpn/state.json"
	const logPath = configDir + "/ui-daemon.log"
	envPrefix := buildEnvPrefix(configDir, statePath, 501, 20)
	shellCmd := buildLaunchShellCommand(envPrefix,
		"/Applications/GoVPN.app/Contents/MacOS/govpn", []string{"ui-daemon"}, logPath)
	if !strings.HasPrefix(shellCmd, "trap '' HUP; env ") {
		t.Errorf("trap 必须位于 env 前缀之前: %s", shellCmd)
	}
	script := `do shell script "` + appleScriptQuote(shellCmd) + `" with administrator privileges`
	for _, want := range []string{
		"trap '' HUP; env ",
		"GOVPN_UI_CONFIG_DIR='/Users/test user/Library/Application Support/govpn'",
		"GOVPN_STATE_PATH='/var/run/govpn/state.json'",
		"</dev/null >> '/Users/test user/Library/Application Support/govpn/ui-daemon.log' 2>&1 &",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("AppleScript 命令缺少 %q: %s", want, script)
		}
	}
}

// TestBackgroundShellNeverUsesNohupAndTrapsHUP 是 macOS BSD nohup 崩溃的回归护栏：
// 生成的 shellCmd 不含 nohup，以 `trap '' HUP; ` 开头，且把 stdin 指向 /dev/null。
func TestBackgroundShellNeverUsesNohupAndTrapsHUP(t *testing.T) {
	envPrefix := buildEnvPrefix("/Users/testuser/Library/Application Support/govpn",
		"/var/run/govpn/state.json", 501, 20)
	shellCmd := buildLaunchShellCommand(envPrefix, "/opt/govpn/govpn", []string{"ui-daemon"},
		"/Users/testuser/Library/Application Support/govpn/ui-daemon.log")
	if strings.Contains(shellCmd, "nohup") {
		t.Errorf("shellCmd 不得包含 nohup: %s", shellCmd)
	}
	if !strings.HasPrefix(shellCmd, "trap '' HUP; env ") {
		t.Errorf("shellCmd 必须以 trap '' HUP; env 开头（trap 在 env 之前）: %s", shellCmd)
	}
	if !strings.Contains(shellCmd, "</dev/null") {
		t.Errorf("shellCmd 必须重定向 stdin 到 /dev/null: %s", shellCmd)
	}
	// 复制 envPrefix，不得污染调用方底层数组。
	if len(envPrefix) != 5 || envPrefix[0] != "env" {
		t.Errorf("envPrefix 被污染: %q", envPrefix)
	}
}
