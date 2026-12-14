package cmd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/dnsctl"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/processalive"
	"github.com/govpn/ocserv-go-client/state"
)

// ---- fake 平台：主 Platform + 可选 DNSManager，避免测试触碰真实系统 DNS ----

type dnsFakePlatform struct{}

func (dnsFakePlatform) Name() string                                                  { return "dns-fake" }
func (dnsFakePlatform) CheckPrivilege() error                                         { return nil }
func (dnsFakePlatform) CreateTUN(string, int) (platform.TUNDevice, error)             { return nil, nil }
func (dnsFakePlatform) ConfigureAddress(platform.TUNDevice, net.IP, net.IPMask) error { return nil }
func (dnsFakePlatform) SetMTU(platform.TUNDevice, int) error                          { return nil }
func (dnsFakePlatform) AddRoutes(platform.TUNDevice, []model.Route) error             { return nil }
func (dnsFakePlatform) SetDNS(model.DNSConfig) error                                  { return nil }
func (dnsFakePlatform) Restore() error                                                { return nil }

type dnsFakeManagerPlatform struct {
	dnsFakePlatform
	restores   int
	restoreErr error
	snap       model.DNSState
	snapErr    error
}

func (p *dnsFakeManagerPlatform) ApplyDNS(model.DNSConfig) error { return nil }
func (p *dnsFakeManagerPlatform) RestoreDNS() error {
	p.restores++
	return p.restoreErr
}
func (p *dnsFakeManagerPlatform) DNSState() (model.DNSState, error) { return p.snap, p.snapErr }

func injectDNSSend(t *testing.T, fn func(int, dnsctl.Command) (dnsctl.Reply, error)) {
	t.Helper()
	orig := dnsSend
	dnsSend = fn
	t.Cleanup(func() { dnsSend = orig })
}

func injectDNSPlatform(t *testing.T, pf platform.Platform) {
	t.Helper()
	orig := dnsPlatformNew
	dnsPlatformNew = func() platform.Platform { return pf }
	t.Cleanup(func() { dnsPlatformNew = orig })
}

func injectDNSProcessCheck(t *testing.T, fn func(int) (processalive.State, error)) {
	t.Helper()
	orig := dnsProcessCheck
	dnsProcessCheck = fn
	t.Cleanup(func() { dnsProcessCheck = orig })
}

func writeTestDNSLedger(t *testing.T, pid int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dns_ledger.json")
	t.Setenv("GOVPN_DNS_LEDGER_PATH", path)
	if err := diagnostics.SaveDNSLedgerIfAbsent(&diagnostics.DNSLedger{
		PID: pid, Kind: "linux_resolvconf", SavedAt: "2026-12-12T10:00:00Z",
	}); err != nil {
		t.Fatalf("写测试 DNS 记账失败: %v", err)
	}
}

// ---- --dns flag ----

// TestDNSFlagRegisteredAndRepeatable 锁定 flag 注册、StringSlice 类型与可重复语义。
func TestDNSFlagRegisteredAndRepeatable(t *testing.T) {
	f := connectCmd.Flags().Lookup("dns")
	if f == nil {
		t.Fatal("--dns 未注册")
	}
	if f.Value.Type() != "stringSlice" {
		t.Fatalf("--dns 类型 = %q, want stringSlice", f.Value.Type())
	}
	for _, token := range []string{"自定义 DNS", "可重复", "非法项过滤", "回退服务端 DNS"} {
		if !strings.Contains(f.Usage, token) {
			t.Errorf("--dns help 缺少 %q: %s", token, f.Usage)
		}
	}

	orig := append([]string(nil), flagDNS...)
	t.Cleanup(func() { flagDNS = orig })
	flagDNS = nil
	if err := f.Value.Set("8.8.8.8"); err != nil {
		t.Fatalf("--dns 第一次 Set 失败: %v", err)
	}
	if err := f.Value.Set("1.1.1.1"); err != nil {
		t.Fatalf("--dns 第二次 Set 失败: %v", err)
	}
	want := []string{"8.8.8.8", "1.1.1.1"}
	if !reflect.DeepEqual(flagDNS, want) {
		t.Fatalf("重复 --dns 绑定结果 = %v, want %v", flagDNS, want)
	}
}

// TestConnectFlagDNSReachesConfig 验证 runConnect 将 flagDNS 写入 cfg.DNS，
// 且未给 --dns 时保持 nil（服务端下发 DNS 的零值语义）。
func TestConnectFlagDNSReachesConfig(t *testing.T) {
	origServer, origUser, origPwd, origStdin, origDNS, origNoReconnect := flagServer, flagUsername, flagPassword, flagPasswordStdin, flagDNS, flagNoAutoReconnect
	origDNSFlag := connectCmd.Flags().Lookup("dns")
	t.Cleanup(func() {
		flagServer, flagUsername, flagPassword, flagPasswordStdin, flagDNS, flagNoAutoReconnect = origServer, origUser, origPwd, origStdin, origDNS, origNoReconnect
		if origDNSFlag != nil {
			// 先让 pflag 内部状态归位，再恢复包级切片值，避免污染后续单测。
			_ = origDNSFlag.Value.Set(strings.Join(origDNS, ","))
			flagDNS = origDNS
		}
	})
	t.Setenv("GOVPN_DNS_LEDGER_PATH", filepath.Join(t.TempDir(), "dns_ledger.json"))
	// 关闭自动重连，使 runConnect 走可注入的 sessionConnect（与既有 connect 测试同范式）。
	flagServer, flagUsername, flagPassword, flagPasswordStdin, flagNoAutoReconnect = "vpn.example.com:443", "alice", "secret", false, true

	cases := []struct {
		name string
		dns  []string
		want []string
	}{
		{name: "未指定 --dns", dns: nil, want: nil},
		{name: "重复 --dns", dns: []string{"8.8.8.8", "1.1.1.1"}, want: []string{"8.8.8.8", "1.1.1.1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flagDNS = append([]string(nil), tc.dns...)
			var got *config.Config
			injectConnectRunners(t,
				func(_ context.Context, cfg *config.Config) error { t.Fatal("不应走重连路径"); return nil },
				func(_ context.Context, cfg *config.Config) error { got = cfg; return nil })
			if err := runConnect(newDisconnectTestCmd(context.Background()), nil); err != nil {
				t.Fatalf("runConnect 失败: %v", err)
			}
			if got == nil {
				t.Fatal("sessionConnect 未被调用")
			}
			if !reflect.DeepEqual(got.DNS, tc.want) {
				t.Fatalf("cfg.DNS = %v, want %v", got.DNS, tc.want)
			}
		})
	}
}

// ---- dns set / reset 的 IPC 接线 ----

func setupDNSState(t *testing.T, pid int) {
	t.Helper()
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(t.TempDir(), "state.json"))
	if err := state.Save(&state.ConnState{PID: pid, Server: "vpn.example.com:443"}); err != nil {
		t.Fatalf("保存测试状态失败: %v", err)
	}
}

func TestDNSSetSendsOpAndServers(t *testing.T) {
	setupDNSState(t, 4242)
	var gotPID int
	var gotCmd dnsctl.Command
	injectDNSSend(t, func(pid int, cmd dnsctl.Command) (dnsctl.Reply, error) {
		gotPID, gotCmd = pid, cmd
		return dnsctl.Reply{Status: "ok", Message: "DNS 已更新"}, nil
	})
	out := captureCommandStdout(t, func() {
		err := runDNSSet(newDisconnectTestCmd(context.Background()), []string{"8.8.8.8", "1.1.1.1"})
		if err != nil {
			t.Fatalf("dns set 不应报错: %v", err)
		}
	})
	if gotPID != 4242 {
		t.Fatalf("dnsctl.Send PID = %d, want 4242", gotPID)
	}
	if gotCmd.Op != dnsctl.OpSet || !reflect.DeepEqual(gotCmd.Servers, []string{"8.8.8.8", "1.1.1.1"}) {
		t.Fatalf("dnsctl 命令 = %+v, want OpSet + servers", gotCmd)
	}
	if !strings.Contains(out, "DNS 已更新") {
		t.Fatalf("未打印 reply.Message: %q", out)
	}
}

func TestDNSResetSendsOpReset(t *testing.T) {
	setupDNSState(t, 4242)
	var gotCmd dnsctl.Command
	injectDNSSend(t, func(_ int, cmd dnsctl.Command) (dnsctl.Reply, error) {
		gotCmd = cmd
		return dnsctl.Reply{Status: "ok", Message: "已恢复系统原始 DNS（连接保持）"}, nil
	})
	out := captureCommandStdout(t, func() {
		if err := runDNSReset(newDisconnectTestCmd(context.Background()), nil); err != nil {
			t.Fatalf("dns reset 不应报错: %v", err)
		}
	})
	if gotCmd.Op != dnsctl.OpReset || len(gotCmd.Servers) != 0 {
		t.Fatalf("dnsctl 命令 = %+v, want OpReset 无服务器载荷", gotCmd)
	}
	if !strings.Contains(out, "已恢复系统原始 DNS") {
		t.Fatalf("未打印 reply.Message: %q", out)
	}
}

func TestDNSNoListenerFriendlyError(t *testing.T) {
	setupDNSState(t, 4242)
	injectDNSSend(t, func(int, dnsctl.Command) (dnsctl.Reply, error) {
		return dnsctl.Reply{}, fmt.Errorf("transport: %w", dnsctl.ErrNoListener)
	})
	for name, run := range map[string]func() error{
		"set": func() error {
			return runDNSSet(newDisconnectTestCmd(context.Background()), []string{"8.8.8.8"})
		},
		"reset": func() error {
			return runDNSReset(newDisconnectTestCmd(context.Background()), nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := run()
			if err == nil {
				t.Fatal("无监听端应返回错误")
			}
			if !errors.Is(err, dnsctl.ErrNoListener) {
				t.Fatalf("错误链应保留 ErrNoListener: %v", err)
			}
			if !strings.Contains(err.Error(), "连接进程未响应，请确认 VPN 已连接") {
				t.Fatalf("缺少友好提示: %v", err)
			}
			// 无连接进程按通用码 ExitGeneral 退出（选码与测试断言一致）。
			if got := exitCode(err); got != ExitGeneral {
				t.Fatalf("exitCode = %d, want ExitGeneral(%d)", got, ExitGeneral)
			}
		})
	}
}

func TestDNSSetArgumentErrorsAreUsage(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"空参数", nil},
		{"超过16项", make([]string, config.MaxDNSServers+1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := runDNSSet(newDisconnectTestCmd(context.Background()), tc.args)
			if err == nil || !errors.Is(err, errUsage) {
				t.Fatalf("参数错误应映射 ExitUsage, err=%v", err)
			}
			if exitCode(err) != ExitUsage {
				t.Fatalf("exitCode = %d, want ExitUsage", exitCode(err))
			}
		})
	}
}

// ---- dns show 离线可用 ----

func TestDNSShowWithoutLedgerOrConnection(t *testing.T) {
	t.Setenv("GOVPN_DNS_LEDGER_PATH", filepath.Join(t.TempDir(), "dns_ledger.json"))
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(t.TempDir(), "state.json"))
	injectDNSPlatform(t, dnsFakePlatform{}) // 不支持 DNSManager：应静默跳过
	injectDNSSend(t, func(int, dnsctl.Command) (dnsctl.Reply, error) {
		t.Fatal("无连接进程时 dns show 不应发起 IPC")
		return dnsctl.Reply{}, nil
	})
	out := captureCommandStdout(t, func() {
		if err := runDNSShow(newDisconnectTestCmd(context.Background()), nil); err != nil {
			t.Fatalf("离线 dns show 不应失败: %v", err)
		}
	})
	if !strings.Contains(out, "无 DNS 备份记录") {
		t.Fatalf("缺少无账本文案: %q", out)
	}
}

func TestDNSShowLedgerAndCurrentDNS(t *testing.T) {
	writeTestDNSLedger(t, 4242)
	setupDNSState(t, 4242)
	injectDNSPlatform(t, &dnsFakeManagerPlatform{
		snap: model.DNSState{Existed: true, DHCP: false, Servers: []string{"192.168.1.1"}},
	})
	injectDNSSend(t, func(pid int, cmd dnsctl.Command) (dnsctl.Reply, error) {
		if pid != 4242 || cmd.Op != dnsctl.OpShow {
			t.Fatalf("show IPC 参数错误: pid=%d cmd=%+v", pid, cmd)
		}
		return dnsctl.Reply{Status: "ok", Message: `{"servers":["8.8.8.8"],"source":"custom"}`}, nil
	})
	out := captureCommandStdout(t, func() {
		if err := runDNSShow(newDisconnectTestCmd(context.Background()), nil); err != nil {
			t.Fatalf("dns show 不应失败: %v", err)
		}
	})
	for _, token := range []string{"DNS 备份: 存在", "2026-12-12T10:00:00Z", "记账 PID: 4242", "192.168.1.1", "8.8.8.8", "custom"} {
		if !strings.Contains(out, token) {
			t.Errorf("dns show 输出缺少 %q: %q", token, out)
		}
	}
}

// ---- connect 启动自愈四态 ----

func TestRecoverDNSOnStartupOnlyWhenProcessGone(t *testing.T) {
	cases := []struct {
		name  string
		alive processalive.State
		err   error
		want  int
	}{
		{"Alive 不恢复", processalive.Alive, nil, 0},
		{"NoAccess 不恢复", processalive.NoAccess, nil, 0},
		{"Unknown 不恢复", processalive.Unknown, nil, 0},
		{"判定出错不恢复", processalive.Gone, errors.New("内核查询失败"), 0},
		{"Gone 才恢复", processalive.Gone, nil, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writeTestDNSLedger(t, 4242)
			injectDNSProcessCheck(t, func(pid int) (processalive.State, error) {
				if pid != 4242 {
					t.Fatalf("判活 PID = %d, want 4242", pid)
				}
				return tc.alive, tc.err
			})
			pf := &dnsFakeManagerPlatform{}
			injectDNSPlatform(t, pf)
			recoverDNSOnStartup()
			if pf.restores != tc.want {
				t.Fatalf("RestoreDNS 调用次数 = %d, want %d", pf.restores, tc.want)
			}
		})
	}
}

func TestRecoverDNSOnStartupNoLedgerNoAction(t *testing.T) {
	t.Setenv("GOVPN_DNS_LEDGER_PATH", filepath.Join(t.TempDir(), "dns_ledger.json"))
	injectDNSProcessCheck(t, func(int) (processalive.State, error) {
		t.Fatal("无记账时不应判活")
		return processalive.Unknown, nil
	})
	pf := &dnsFakeManagerPlatform{}
	injectDNSPlatform(t, pf)
	recoverDNSOnStartup()
	if pf.restores != 0 {
		t.Fatalf("无记账不应恢复, restores=%d", pf.restores)
	}
}

func TestRecoverDNSOnStartupRestoreFailureOnlyWarns(t *testing.T) {
	writeTestDNSLedger(t, 4242)
	injectDNSProcessCheck(t, func(int) (processalive.State, error) { return processalive.Gone, nil })
	pf := &dnsFakeManagerPlatform{restoreErr: errors.New("恢复失败")}
	injectDNSPlatform(t, pf)
	readWarns := captureLogger(t)
	// 本函数无返回值：失败时必须正常返回（不 panic、不阻断连接）。
	recoverDNSOnStartup()
	if pf.restores != 1 {
		t.Fatalf("RestoreDNS 调用次数 = %d, want 1", pf.restores)
	}
	if got := readWarns(); !strings.Contains(got, "DNS 启动自愈失败") || !strings.Contains(got, "恢复失败") {
		t.Fatalf("恢复失败应只告警: %q", got)
	}
}

func TestRecoverDNSOnStartupUnsupportedPlatformSkips(t *testing.T) {
	writeTestDNSLedger(t, 4242)
	injectDNSProcessCheck(t, func(int) (processalive.State, error) { return processalive.Gone, nil })
	injectDNSPlatform(t, dnsFakePlatform{})
	recoverDNSOnStartup() // 无 DNSManager：不 panic 即可
}

func TestDNSSubcommandsRegistered(t *testing.T) {
	want := map[string]bool{"show": false, "set": false, "reset": false}
	for _, c := range dnsCmd.Commands() {
		if _, ok := want[c.Name()]; ok {
			want[c.Name()] = true
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("dns %s 子命令未注册", name)
		}
	}
	found := false
	for _, c := range rootCmd.Commands() {
		if c == dnsCmd {
			found = true
		}
	}
	if !found {
		t.Error("dnsCmd 未注册到 rootCmd")
	}
}
