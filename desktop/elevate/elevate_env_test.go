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

// TestNohupCommandAppendsLogWithSpaces 验证含空格日志路径被整体加单引号且追写重定向正确。
func TestNohupCommandAppendsLogWithSpaces(t *testing.T) {
	const logPath = "/Users/test user/Library/Application Support/govpn/ui-daemon.log"
	got := nohupCommand("/Applications/GoVPN.app/Contents/MacOS/govpn", []string{"ui-daemon"}, logPath)
	want := "nohup '/Applications/GoVPN.app/Contents/MacOS/govpn' 'ui-daemon' >> " +
		"'/Users/test user/Library/Application Support/govpn/ui-daemon.log' 2>&1 &"
	if got != want {
		t.Fatalf("nohupCommand = %q，期望 %q", got, want)
	}
	if strings.Contains(got, "/dev/null") {
		t.Error("日志路径非空时不应丢弃输出到 /dev/null")
	}
}

// TestNohupCommandEmptyLogPathKeepsDevNull 验证 logPath 为空时保持旧行为。
func TestNohupCommandEmptyLogPathKeepsDevNull(t *testing.T) {
	got := nohupCommand("/opt/govpn/govpn", []string{"ui-daemon", "--quiet"}, "")
	want := "nohup '/opt/govpn/govpn' 'ui-daemon' '--quiet' >/dev/null 2>&1 &"
	if got != want {
		t.Fatalf("nohupCommand = %q，期望 %q", got, want)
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

// TestLaunchShellCommandAppleScriptEscaping 验证 env 前缀 + 含空格日志命令经
// AppleScript 转义后仍保留完整单引号路径与追写重定向。
func TestLaunchShellCommandAppleScriptEscaping(t *testing.T) {
	const configDir = "/Users/test user/Library/Application Support/govpn"
	const statePath = "/var/run/govpn/state.json"
	const logPath = configDir + "/ui-daemon.log"
	tokens := append(buildEnvPrefix(configDir, statePath, 501, 20),
		nohupCommand("/Applications/GoVPN.app/Contents/MacOS/govpn", []string{"ui-daemon"}, logPath))
	shellCmd := strings.Join(tokens, " ")
	script := `do shell script "` + appleScriptQuote(shellCmd) + `" with administrator privileges`
	for _, want := range []string{
		"GOVPN_UI_CONFIG_DIR='/Users/test user/Library/Application Support/govpn'",
		"GOVPN_STATE_PATH='/var/run/govpn/state.json'",
		">> '/Users/test user/Library/Application Support/govpn/ui-daemon.log' 2>&1 &",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("AppleScript 命令缺少 %q: %s", want, script)
		}
	}
}
