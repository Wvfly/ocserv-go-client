package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/processalive"
	"github.com/govpn/ocserv-go-client/state"
)

// captureCommandStdout 捕获命令的 stdout 输出，供输出文案断言（测试串行执行）。
func captureCommandStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("创建管道失败: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()
	fn()
	_ = w.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("读取 stdout 失败: %v", err)
	}
	_ = r.Close()
	return string(data)
}

// setupStatusState 在临时目录写入状态文件。
func setupStatusState(t *testing.T, pid int) {
	t.Helper()
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(t.TempDir(), "state.json"))
	if err := state.Save(&state.ConnState{PID: pid, Server: "vpn.example.com:443", LocalIP: "10.99.0.2"}); err != nil {
		t.Fatalf("保存测试状态失败: %v", err)
	}
}

// injectProcessCheck 注入 PID 存活判定。
func injectProcessCheck(t *testing.T, fn processalive.Checker) {
	t.Helper()
	old := checkProcess
	checkProcess = fn
	t.Cleanup(func() { checkProcess = old })
}

// TestStatusReportsStaleState 覆盖真机谎报事故：PID 已退出时必须打印残留提示与
// rescue 处置建议，绝不再无条件打印"已连接"。
func TestStatusReportsStaleState(t *testing.T) {
	setupStatusState(t, 71926)
	injectProcessCheck(t, func(int) (processalive.State, error) { return processalive.Gone, nil })

	out := captureCommandStdout(t, func() {
		if err := runStatus(nil, nil); err != nil {
			t.Fatalf("runStatus 失败: %v", err)
		}
	})
	if strings.Contains(out, "状态:        已连接") {
		t.Fatal("进程已退出时不得谎报已连接")
	}
	if !strings.Contains(out, "状态文件残留") || !strings.Contains(out, "71926 已退出") {
		t.Fatalf("未明确提示残留状态: %q", out)
	}
	if !strings.Contains(out, "govpn rescue") {
		t.Fatalf("缺少可执行的处置建议: %q", out)
	}
}

// TestStatusAlive 验证进程存活时维持原有输出。
func TestStatusAlive(t *testing.T) {
	setupStatusState(t, 4242)
	injectProcessCheck(t, func(int) (processalive.State, error) { return processalive.Alive, nil })
	out := captureCommandStdout(t, func() {
		if err := runStatus(nil, nil); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "状态:        已连接") || !strings.Contains(out, "进程 PID:    4242") {
		t.Fatalf("存活时应显示已连接与 PID: %q", out)
	}
}

// TestStatusNoAccess 验证 EPERM 态：按存活处理（不误判残留），同时如实标注无权限。
func TestStatusNoAccess(t *testing.T) {
	setupStatusState(t, 4242)
	injectProcessCheck(t, func(int) (processalive.State, error) { return processalive.NoAccess, nil })
	out := captureCommandStdout(t, func() {
		if err := runStatus(nil, nil); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "已连接") || !strings.Contains(out, "无权限查询") {
		t.Fatalf("EPERM 态输出错误: %q", out)
	}
	if strings.Contains(out, "状态文件残留") {
		t.Fatal("EPERM 证明进程存在，不得提示残留")
	}
}

// ---- Q4：重连中间态 / 失败态 / 旧文件兼容 / 进程 Gone 优先级 ----

// setupFullStatusState 写入带完整链路字段的 state；nextRetryAt 为空表示不在退避等待。
func setupFullStatusState(t *testing.T, st *state.ConnState) {
	t.Helper()
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(t.TempDir(), "state.json"))
	if err := state.Save(st); err != nil {
		t.Fatalf("保存测试状态失败: %v", err)
	}
}

// TestStatusLinkStatusBranches 表驱动覆盖：重连态(Alive/NoAccess/Unknown)、失败态、
// 旧 state(空 LinkStatus)/connected 逐字保持、以及进程 Gone 优先级高于重连态展示。
func TestStatusLinkStatusBranches(t *testing.T) {
	future := time.Now().Add(3 * time.Second).UTC().Format(time.RFC3339)
	reconnecting := func() *state.ConnState {
		return &state.ConnState{
			PID: 4242, Server: "vpn.example.com:443", LocalIP: "10.99.0.2", Tunnel: "cstp", MTU: 1406,
			LinkStatus: state.LinkReconnecting, ReconnectAttempt: 2, ReconnectMaxAttempts: 5,
			NextRetryAt: future, LastError: "网络连接超时",
			StartedAt: time.Now().Add(-90 * time.Second),
		}
	}

	tests := []struct {
		name         string
		st           *state.ConnState
		alive        processalive.State
		checkErr     error
		wantContains []string
		wantAbsent   []string
	}{
		{
			name: "重连态 Alive", st: reconnecting(), alive: processalive.Alive,
			wantContains: []string{"重连中(第 2/5 次)", "上次原因:    网络连接超时", "进程 PID:    4242", "上次连接时长"},
			wantAbsent:   []string{"状态:        已连接"},
		},
		{
			name: "重连态 NoAccess", st: reconnecting(), alive: processalive.NoAccess,
			wantContains: []string{"重连中(第 2/5 次)", "下次重试:"},
			wantAbsent:   []string{"无权限查询"},
		},
		{
			name: "重连态 Unknown(checkErr)", st: reconnecting(), alive: processalive.Unknown,
			checkErr:     fmt.Errorf("PID 状态无法确认"),
			wantContains: []string{"重连中(第 2/5 次)"},
			wantAbsent:   []string{"状态未知"},
		},
		{
			name: "重连态 next_retry_at 过期显示即将重试", alive: processalive.Alive,
			st: func() *state.ConnState {
				s := reconnecting()
				s.NextRetryAt = time.Now().Add(-2 * time.Second).UTC().Format(time.RFC3339)
				return s
			}(),
			wantContains: []string{"重连中(第 2/5 次)", "即将重试"},
		},
		{
			name: "失败态", alive: processalive.Alive,
			st: &state.ConnState{
				PID: 4242, LinkStatus: state.LinkFailed, LastError: "自动重连次数耗尽",
			},
			wantContains: []string{"重连失败（已放弃，进程即将退出）", "上次原因:    自动重连次数耗尽"},
			wantAbsent:   []string{"重连中("},
		},
		{
			name: "旧文件空 LinkStatus 逐字保持", alive: processalive.Alive,
			st:           &state.ConnState{PID: 4242, Server: "vpn.example.com:443", LocalIP: "10.99.0.2", Tunnel: "cstp", MTU: 1406},
			wantContains: []string{"状态:        已连接", "进程 PID:    4242", "连接时长:"},
			wantAbsent:   []string{"重连中(", "上次原因", "上次连接时长", "下次重试"},
		},
		{
			name: "connected 显式值逐字保持", alive: processalive.Alive,
			st:           &state.ConnState{PID: 4242, LinkStatus: state.LinkConnected, Server: "s", MTU: 1406},
			wantContains: []string{"状态:        已连接", "进程 PID:    4242"},
			wantAbsent:   []string{"重连中("},
		},
		{
			name: "进程 Gone 优先级高于重连态", alive: processalive.Gone,
			st:           reconnecting(),
			wantContains: []string{"状态文件残留", "71926", "govpn rescue"},
			wantAbsent:   []string{"重连中("},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Gone 用例的 PID 文案断言用真实 PID，单独修正。
			if tt.alive == processalive.Gone {
				tt.st.PID = 71926
			}
			setupFullStatusState(t, tt.st)
			injectProcessCheck(t, func(int) (processalive.State, error) { return tt.alive, tt.checkErr })
			out := captureCommandStdout(t, func() {
				if err := runStatus(nil, nil); err != nil {
					t.Fatalf("runStatus 失败: %v", err)
				}
			})
			for _, token := range tt.wantContains {
				if !strings.Contains(out, token) {
					t.Errorf("输出缺少 %q: %s", token, out)
				}
			}
			for _, token := range tt.wantAbsent {
				if strings.Contains(out, token) {
					t.Errorf("输出不应含 %q: %s", token, out)
				}
			}
		})
	}
}
