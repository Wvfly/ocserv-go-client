// Package daemon 静态契约测试：守护 Unix 后台化不得同时设置 Setsid/Setpgid。
// 本机为 Windows，无法直接执行 Unix 特有的 SysProcAttr，故采用读源码断言的
// 静态测试：确保把 Setpgid 重新加回 daemon_unix.go 的 Spawn 时该测试立即失败。
package daemon

import (
	"os"
	"regexp"
	"testing"
)

// TestDaemonUnixSpawnSetsidOnly 断言 Unix 后台 Spawn 的 SysProcAttr 只设置 Setsid。
//
// 根因：Go 的 forkExec 先调用 setsid() 使子进程成为新 session 的 session leader
// （同时也是进程组 leader，PGID==PID），随后对 session leader 调用 setpgid(0,0)
// 返回 EPERM，导致 os/exec 报 "fork/exec <exe>: operation not permitted"。
// 用户真机以 -D 后台启动时正因此失败；仅 Setsid 已足以脱离控制终端。
func TestDaemonUnixSpawnSetsidOnly(t *testing.T) {
	src, err := os.ReadFile("daemon_unix.go")
	if err != nil {
		t.Fatalf("读取 daemon_unix.go 失败: %v", err)
	}

	// 提取 cmd.SysProcAttr = &syscall.SysProcAttr{...} 大括号内的字段字面量。
	attrRe := regexp.MustCompile(`cmd\.SysProcAttr\s*=\s*&syscall\.SysProcAttr\{([^}]*)\}`)
	m := attrRe.FindStringSubmatch(string(src))
	if m == nil {
		t.Fatal("daemon_unix.go 中未找到 cmd.SysProcAttr = &syscall.SysProcAttr{...} 赋值，契约漂移")
	}
	fields := m[1]

	if !regexp.MustCompile(`\bSetsid\s*:\s*true\b`).MatchString(fields) {
		t.Errorf("Spawn 的 SysProcAttr 必须设置 Setsid: true 以脱离控制终端，实际字段: %q", fields)
	}
	if regexp.MustCompile(`\bSetpgid\b`).MatchString(fields) {
		t.Errorf("Spawn 的 SysProcAttr 不得设置 Setpgid（与 Setsid 同设会因 session leader 上 setpgid 返回 EPERM，导致 -D 启动失败），实际字段: %q", fields)
	}
}
