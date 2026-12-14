package session

import (
	"encoding/json"
	"errors"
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
)

// dnsFakePlatform 同时实现 Platform 与可选的 DNSManager，
// 用于验证注入点、即时改与主动回退分别调用了正确的平台方法。
type dnsFakePlatform struct {
	setCalls   []model.DNSConfig
	setErr     error
	applyCalls []model.DNSConfig
	applyErr   error
	restoreN   int
	restoreErr error
	state      model.DNSState
	stateErr   error
}

func (p *dnsFakePlatform) Name() string                                      { return "dns-fake" }
func (p *dnsFakePlatform) CheckPrivilege() error                             { return nil }
func (p *dnsFakePlatform) CreateTUN(string, int) (platform.TUNDevice, error) { return nil, nil }
func (p *dnsFakePlatform) ConfigureAddress(platform.TUNDevice, net.IP, net.IPMask) error {
	return nil
}
func (p *dnsFakePlatform) SetMTU(platform.TUNDevice, int) error              { return nil }
func (p *dnsFakePlatform) AddRoutes(platform.TUNDevice, []model.Route) error { return nil }
func (p *dnsFakePlatform) Restore() error                                    { return nil }
func (p *dnsFakePlatform) SetDNS(cfg model.DNSConfig) error {
	p.setCalls = append(p.setCalls, cfg)
	return p.setErr
}
func (p *dnsFakePlatform) ApplyDNS(cfg model.DNSConfig) error {
	p.applyCalls = append(p.applyCalls, cfg)
	return p.applyErr
}
func (p *dnsFakePlatform) RestoreDNS() error {
	p.restoreN++
	return p.restoreErr
}
func (p *dnsFakePlatform) DNSState() (model.DNSState, error) { return p.state, p.stateErr }

var (
	_ platform.Platform   = (*dnsFakePlatform)(nil)
	_ platform.DNSManager = (*dnsFakePlatform)(nil)
)

// newDNSSession 构造隔离了 ledger/state 路径的 Session + fake 平台。
func newDNSSession(t *testing.T, cfg *config.Config) (*Session, *dnsFakePlatform) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("GOVPN_DNS_LEDGER_PATH", filepath.Join(dir, "dns_ledger.json"))
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(dir, "state.json"))
	pf := &dnsFakePlatform{}
	s := New(cfg)
	s.pf = pf
	return s, pf
}

func ipList(raw ...string) []net.IP {
	out := make([]net.IP, 0, len(raw))
	for _, item := range raw {
		out = append(out, net.ParseIP(item))
	}
	return out
}

// TestConnectDNSAppliesEffectiveConfig 覆盖自定义/全非法回退/空配置/无源四种注入决策。
func TestConnectDNSAppliesEffectiveConfig(t *testing.T) {
	cases := []struct {
		name       string
		custom     []string
		server     []net.IP
		want       []string
		wantSource string
	}{
		{
			name:       "custom overrides server",
			custom:     []string{"8.8.8.8", "1.1.1.1"},
			server:     ipList("9.9.9.9"),
			want:       []string{"8.8.8.8", "1.1.1.1"},
			wantSource: model.DNSSourceCustom,
		},
		{
			name:       "custom with surrounding spaces",
			custom:     []string{" 8.8.8.8 "},
			server:     ipList("9.9.9.9"),
			want:       []string{"8.8.8.8"},
			wantSource: model.DNSSourceCustom,
		},
		{
			name:       "all invalid falls back",
			custom:     []string{"bad", "::1"},
			server:     ipList("9.9.9.9"),
			want:       []string{"9.9.9.9"},
			wantSource: model.DNSSourceFallback,
		},
		{
			name:       "empty uses server",
			custom:     nil,
			server:     ipList("9.9.9.9"),
			want:       []string{"9.9.9.9"},
			wantSource: model.DNSSourceServer,
		},
		{
			name:       "no source",
			custom:     nil,
			server:     nil,
			want:       []string{},
			wantSource: "unknown",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{DNS: tc.custom}
			s, pf := newDNSSession(t, cfg)
			if err := s.connectDNS(model.DNSConfig{Servers: tc.server, Search: []string{"example.com"}}); err != nil {
				t.Fatalf("connectDNS 失败: %v", err)
			}
			if len(pf.setCalls) != 1 {
				t.Fatalf("SetDNS 应调用一次, 实际 %d", len(pf.setCalls))
			}
			if got := ipsToStrings(pf.setCalls[0].Servers); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("SetDNS 收到 %v, want %v", got, tc.want)
			}
			view := s.DNS()
			if view.Source != tc.wantSource {
				t.Fatalf("DNS().Source = %q, want %q", view.Source, tc.wantSource)
			}
			if !reflect.DeepEqual(view.Servers, tc.want) {
				t.Fatalf("DNS().Servers = %v, want %v", view.Servers, tc.want)
			}
			if !reflect.DeepEqual(view.Server, ipsToStrings(tc.server)) {
				t.Fatalf("服务端下发值记录错误: %v", view.Server)
			}
			if !reflect.DeepEqual(view.Custom, append([]string{}, tc.custom...)) {
				t.Fatalf("自定义值视图错误: %v", view.Custom)
			}
		})
	}
}

// TestConnectDNSDoesNotBlockConnectionOnPlatformError 止血守护：平台 SetDNS 失败
// 只降级告警，不得返回 error —— 否则托管重连循环会把已建立的 CSTP 隧道判定为
// 异常断线，反复 Close/Restore 导致“永远连不上”。决策链与快照必须照常发布。
func TestConnectDNSDoesNotBlockConnectionOnPlatformError(t *testing.T) {
	s, pf := newDNSSession(t, &config.Config{})
	pf.setErr = errors.New("resolv.conf read-only")
	if err := s.connectDNS(model.DNSConfig{Servers: ipList("8.8.8.8")}); err != nil {
		t.Fatalf("DNS 配置失败不得阻断 VPN 主连接: %v", err)
	}
	if len(pf.setCalls) != 1 {
		t.Fatalf("SetDNS 仍应被调用一次, 实际 %d", len(pf.setCalls))
	}
	// 失败时同样保留已算好的来源与生效值，供 DNS()/Web 视图读取。
	view := s.DNS()
	if view.Source != model.DNSSourceServer || !reflect.DeepEqual(view.Servers, []string{"8.8.8.8"}) {
		t.Fatalf("DNS 失败不应改变已发布的决策快照: %+v", view)
	}
}

// TestSetDNSNowAppliesAndPublishes 验证即时设置走 ApplyDNS、来源更新与快照发布。
func TestSetDNSNowAppliesAndPublishes(t *testing.T) {
	s, pf := newDNSSession(t, &config.Config{})
	if err := s.connectDNS(model.DNSConfig{Servers: ipList("9.9.9.9")}); err != nil {
		t.Fatalf("准备连接 DNS 失败: %v", err)
	}
	res := s.SetDNSNow(ipList("1.1.1.1"), []string{"example.com"})
	if res.Status != "ok" {
		t.Fatalf("SetDNSNow = %+v", res)
	}
	if len(pf.applyCalls) != 1 || len(pf.setCalls) != 1 {
		t.Fatalf("即时改必须走 ApplyDNS 而非 SetDNS: apply=%d set=%d", len(pf.applyCalls), len(pf.setCalls))
	}
	if got := ipsToStrings(pf.applyCalls[0].Servers); !reflect.DeepEqual(got, []string{"1.1.1.1"}) {
		t.Fatalf("ApplyDNS 服务器错误: %v", got)
	}
	if pf.applyCalls[0].Search[0] != "example.com" {
		t.Fatalf("搜索域丢失: %v", pf.applyCalls[0].Search)
	}
	if got := s.DNS(); got.Source != model.DNSSourceCustom || !reflect.DeepEqual(got.Servers, []string{"1.1.1.1"}) {
		t.Fatalf("DNS 视图未更新: %+v", got)
	}
	if !s.Snapshot().Connected {
		t.Fatal("即时改后应发布已连接快照")
	}
}

// TestSetDNSNowEmptyFallsBackToServer 空列表按设计回退服务端 DNS，不修改用户配置。
func TestSetDNSNowEmptyFallsBackToServer(t *testing.T) {
	s, pf := newDNSSession(t, &config.Config{DNS: []string{"8.8.8.8"}})
	if err := s.connectDNS(model.DNSConfig{Servers: ipList("9.9.9.9")}); err != nil {
		t.Fatalf("准备连接 DNS 失败: %v", err)
	}
	res := s.SetDNSNow(nil, nil)
	if res.Status != "ok" || !strings.Contains(res.Message, "服务端") {
		t.Fatalf("空列表应回退服务端 DNS: %+v", res)
	}
	if got := ipsToStrings(pf.applyCalls[0].Servers); !reflect.DeepEqual(got, []string{"9.9.9.9"}) {
		t.Fatalf("回退值错误: %v", got)
	}
	if got := s.DNS(); got.Source != model.DNSSourceServer {
		t.Fatalf("来源应为 server: %+v", got)
	}
	if !reflect.DeepEqual(s.cfg.DNS, []string{"8.8.8.8"}) {
		t.Fatalf("即时改不应修改 cfg.DNS: %v", s.cfg.DNS)
	}
}

// TestSetDNSNowAllInvalidFallsBack 全部非法时状态为 fallback。
func TestSetDNSNowAllInvalidFallsBack(t *testing.T) {
	s, _ := newDNSSession(t, &config.Config{})
	if err := s.connectDNS(model.DNSConfig{Servers: ipList("9.9.9.9")}); err != nil {
		t.Fatalf("准备连接 DNS 失败: %v", err)
	}
	res := s.SetDNSNow(ipList("::1"), nil)
	if res.Status != "fallback" || s.DNS().Source != model.DNSSourceFallback {
		t.Fatalf("全非法应回退并标记 fallback: res=%+v view=%+v", res, s.DNS())
	}
}

// TestSetDNSNowUnsupportedPlatform 平台不具备 DNSManager 时明确失败，不 panic。
func TestSetDNSNowUnsupportedPlatform(t *testing.T) {
	s, _ := newDNSSession(t, &config.Config{})
	s.pf = &restoreErrPlatform{} // 只实现 Platform，未实现 DNSManager
	if res := s.SetDNSNow(ipList("8.8.8.8"), nil); res.Status != "failed" || !strings.Contains(res.Message, "不支持") {
		t.Fatalf("不支持的平台应明确失败: %+v", res)
	}
	if res := s.ResetDNSNow(); res.Status != "failed" || !strings.Contains(res.Message, "不支持") {
		t.Fatalf("不支持的平台回退应明确失败: %+v", res)
	}
}

// TestResetDNSNow 覆盖成功回退、无记账提示与真实失败三条路径。
func TestResetDNSNow(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		s, pf := newDNSSession(t, &config.Config{})
		if err := s.connectDNS(model.DNSConfig{Servers: ipList("9.9.9.9")}); err != nil {
			t.Fatalf("准备连接 DNS 失败: %v", err)
		}
		res := s.ResetDNSNow()
		if res.Status != "ok" || pf.restoreN != 1 {
			t.Fatalf("回退失败: res=%+v calls=%d", res, pf.restoreN)
		}
		if got := s.DNS(); got.Source != model.DNSSourceSystem || len(got.Servers) != 0 {
			t.Fatalf("回退后应标记 system 且清空生效值: %+v", got)
		}
		if !s.Snapshot().Connected {
			t.Fatal("主动回退不得断开连接")
		}
	})
	t.Run("no backup is not an error", func(t *testing.T) {
		s, pf := newDNSSession(t, &config.Config{})
		if err := s.connectDNS(model.DNSConfig{Servers: ipList("9.9.9.9")}); err != nil {
			t.Fatalf("准备连接 DNS 失败: %v", err)
		}
		pf.restoreErr = diagnostics.ErrDNSNoBackup
		res := s.ResetDNSNow()
		if res.Status != "ok" || !strings.Contains(res.Message, "无原始备份") {
			t.Fatalf("无记账应返回 ok 提示: %+v", res)
		}
		if got := s.DNS().Source; got != model.DNSSourceServer {
			t.Fatalf("未实际改动 DNS 时不应改来源（仍应保持注入时的 server）: %q", got)
		}
	})
	t.Run("real failure", func(t *testing.T) {
		s, pf := newDNSSession(t, &config.Config{})
		pf.restoreErr = errors.New("netsh failed")
		if res := s.ResetDNSNow(); res.Status != "failed" || !strings.Contains(res.Message, "netsh failed") {
			t.Fatalf("真实失败应上报: %+v", res)
		}
	})
}

// TestDNSViewReadsLedgerReadOnly 验证备份状态来自 ledger 只读读取，且 DTO 字段为 snake_case。
func TestDNSViewReadsLedgerReadOnly(t *testing.T) {
	s, pf := newDNSSession(t, &config.Config{DNS: []string{"8.8.8.8"}})
	if err := s.connectDNS(model.DNSConfig{Servers: ipList("9.9.9.9")}); err != nil {
		t.Fatalf("准备连接 DNS 失败: %v", err)
	}
	if got := s.DNS(); got.BackupExists {
		t.Fatal("无 ledger 时 BackupExists 应为 false")
	}
	ledger := &diagnostics.DNSLedger{PID: 4321, Kind: "linux_resolvconf", SavedAt: "2026-12-12T00:00:00Z"}
	if err := diagnostics.SaveDNSLedgerIfAbsent(ledger); err != nil {
		t.Fatalf("写 ledger 失败: %v", err)
	}
	view := s.DNS()
	if !view.BackupExists || view.BackupSavedAt != ledger.SavedAt {
		t.Fatalf("备份状态读取错误: %+v", view)
	}
	if pf.restoreN != 0 || len(pf.applyCalls) != 0 {
		t.Fatal("DNS() 是只读视图，不得触发平台改动")
	}
	data, err := json.Marshal(view)
	if err != nil {
		t.Fatalf("序列化 DTO 失败: %v", err)
	}
	for _, key := range []string{`"servers"`, `"source"`, `"custom"`, `"server"`, `"backup_exists"`, `"backup_saved_at"`} {
		if !strings.Contains(string(data), key) {
			t.Errorf("DTO 缺少 snake_case 字段 %s: %s", key, data)
		}
	}
}

// TestDNSControlLifecycle 验证 dnsctl 监听启停与 IPC 命令到 Session 入口的映射。
func TestDNSControlLifecycle(t *testing.T) {
	s, pf := newDNSSession(t, &config.Config{})
	if err := s.connectDNS(model.DNSConfig{Servers: ipList("9.9.9.9")}); err != nil {
		t.Fatalf("准备连接 DNS 失败: %v", err)
	}

	old := startDNSListener
	defer func() { startDNSListener = old }()
	stopN := 0
	var captured func(dnsctl.Command) dnsctl.Reply
	startDNSListener = func(pid int, cb func(dnsctl.Command) dnsctl.Reply) (func(), error) {
		if pid <= 0 {
			t.Errorf("非法 PID: %d", pid)
		}
		captured = cb
		return func() { stopN++ }, nil
	}
	if err := s.startDNSControl(); err != nil {
		t.Fatalf("startDNSControl 失败: %v", err)
	}
	if captured == nil {
		t.Fatal("未注册 DNS 控制回调")
	}
	if reply := captured(dnsctl.Command{Op: dnsctl.OpSet, Servers: []string{"8.8.8.8", "garbage"}}); reply.Status != "ok" {
		t.Fatalf("set 命令映射错误: %+v", reply)
	}
	if got := ipsToStrings(pf.applyCalls[0].Servers); !reflect.DeepEqual(got, []string{"8.8.8.8"}) {
		t.Fatalf("set 命令应过滤非法项: %v", got)
	}
	if reply := captured(dnsctl.Command{Op: dnsctl.OpReset}); reply.Status != "ok" {
		t.Fatalf("reset 命令映射错误: %+v", reply)
	}
	if reply := captured(dnsctl.Command{Op: dnsctl.OpShow}); reply.Status != "ok" || !strings.Contains(reply.Message, "backup_exists") {
		t.Fatalf("show 命令应返回 DNS 视图 JSON: %+v", reply)
	}
	if reply := captured(dnsctl.Command{Op: "unknown"}); reply.Status != "failed" {
		t.Fatalf("未知命令应失败: %+v", reply)
	}

	s.stopDNSControl()
	s.stopDNSControl()
	if stopN != 1 {
		t.Fatalf("stop 应幂等, 实际调用 %d 次", stopN)
	}
	// Close 内再兜底调用一次，仍应保持幂等。
	if err := s.Close(); err != nil {
		t.Fatalf("Close 失败: %v", err)
	}
	if stopN != 1 {
		t.Fatalf("Close 不得重复停止监听, 实际 %d", stopN)
	}
}
