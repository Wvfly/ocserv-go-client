package reconnect

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/model"
)

func statusTestSession(snap model.WebStatus, view model.PolicyViewDTO) *fakeSession {
	return &fakeSession{snap: snap, policyView: view}
}

func TestStatusProviderSnapshotOverlayAndConnectedDerivation(t *testing.T) {
	cfg := testConfig(5)
	p := NewStatusProvider(cfg)
	sess := statusTestSession(model.WebStatus{
		Connected: false, // Session 自身布尔值故意旧，必须被 Provider 覆盖派生
		Status:    "stale",
		Server:    "vpn.example.com:443",
		LocalIP:   "10.8.0.6",
		Mode:      "tunnel_only",
	}, model.PolicyViewDTO{Mode: "tunnel_only"})
	p.SetSession(sess)

	p.MarkConnected()
	st := p.Snapshot()
	if st.Status != model.LinkStatusConnected || !st.Connected {
		t.Fatalf("MarkConnected 后链路态应为 connected 且 Connected=true: %+v", st)
	}
	if st.Server != "vpn.example.com:443" || st.LocalIP != "10.8.0.6" {
		t.Fatalf("Session 快照的业务字段应保留: %+v", st)
	}
	if st.ReconnectAttempt != 0 || st.ReconnectMaxAttempts != 0 || st.LastError != "" {
		t.Fatalf("成功后重连字段应清零: %+v", st)
	}

	p.MarkReconnecting(2, 5, "对端关闭链路", 9)
	st = p.Snapshot()
	if st.Status != model.LinkStatusReconnecting || st.Connected {
		t.Fatalf("重连态 Connected 必须由 Status 派生为 false: %+v", st)
	}
	if st.ReconnectAttempt != 2 || st.ReconnectMaxAttempts != 5 {
		t.Fatalf("重连元数据未覆盖到快照: %+v", st)
	}
	if st.NextRetryInSec < 8 || st.NextRetryInSec > 9 {
		t.Fatalf("倒计时应由绝对时刻现算，实际 %d", st.NextRetryInSec)
	}
	if st.LastError != "对端关闭链路" {
		t.Fatalf("LastError 未覆盖: %q", st.LastError)
	}

	p.MarkFailed("重连次数耗尽")
	st = p.Snapshot()
	if st.Status != model.LinkStatusFailed || st.Connected {
		t.Fatalf("失败态 Connected 必须为 false: %+v", st)
	}

	p.MarkDisconnected()
	st = p.Snapshot()
	if st.Status != "" || st.Connected || st.ReconnectAttempt != 0 {
		t.Fatalf("断开态应清空链路字段: %+v", st)
	}
}

func TestStatusProviderNextRetryRecomputedAtReadTime(t *testing.T) {
	p := NewStatusProvider(testConfig(5))
	p.MarkReconnecting(1, 5, "链路异常", 30)
	st := p.Snapshot()
	if st.NextRetryInSec <= 0 || st.NextRetryInSec > 30 {
		t.Fatalf("首次读取倒计时应在 (0,30] 内，实际 %d", st.NextRetryInSec)
	}
	// 模拟时间流逝：把绝对时刻改到过去，无需任何写盘即可读到 0。
	p.mu.Lock()
	p.nextRetryAt = time.Now().Add(-time.Second)
	p.mu.Unlock()
	if got := p.Snapshot().NextRetryInSec; got != 0 {
		t.Fatalf("过期重试时刻应读到 0，实际 %d", got)
	}
}

func TestStatusProviderPolicyDelegationAndArchive(t *testing.T) {
	cfg := testConfig(5)
	cfg.RouteMode = config.RouteModeGlobal
	p := NewStatusProvider(cfg)
	view := model.PolicyViewDTO{Mode: "global", ApplyStatus: "applied", Rules: []model.RouteView{{CIDR: "10.0.0.0/8"}}}
	p.SetSession(statusTestSession(model.WebStatus{Status: model.LinkStatusConnected}, view))
	if got := p.Policy(); got.Mode != "global" || len(got.Rules) != 1 {
		t.Fatalf("Policy 应委派当前 Session: %+v", got)
	}
	p.ArchiveAndClear()
	if got := p.Policy(); got.Mode != config.RouteModeGlobal {
		t.Fatalf("无 Session 时应回退配置模式，实际 %+v", got)
	}
	// 归档后仍保留最后一帧快照的业务字段。
	if got := p.Snapshot(); got.Server != "" {
		t.Fatalf("空快照业务字段应为空: %+v", got)
	}
}

func TestStatusProviderControllerRejectsDuringReconnect(t *testing.T) {
	p := NewStatusProvider(testConfig(5))
	sess := statusTestSession(model.WebStatus{Status: model.LinkStatusConnected}, model.PolicyViewDTO{Mode: "tunnel_only"})
	p.SetSession(sess)

	p.MarkReconnecting(1, 5, "链路异常", 2)
	res := p.ApplyPolicy(context.Background(), "tunnel_only", false)
	if res.Status != "failed" || sess.applyCalls != 0 {
		t.Fatalf("重连中必须拒绝策略变更: %+v, calls=%d", res, sess.applyCalls)
	}
	res = p.AddRoute(context.Background(), "10.0.0.0/8")
	if res.Status != "failed" || sess.routeCalls != 0 {
		t.Fatalf("重连中必须拒绝路由变更: %+v, calls=%d", res, sess.routeCalls)
	}

	p.MarkConnected()
	res = p.ApplyPolicy(context.Background(), "tunnel_only", false)
	if res.Status != "applied" || sess.applyCalls != 1 {
		t.Fatalf("已连接时应委派 Controller: %+v, calls=%d", res, sess.applyCalls)
	}
	res = p.DelRoute(context.Background(), "10.0.0.0/8")
	if res.Status != "applied" || sess.routeCalls != 1 {
		t.Fatalf("已连接时应委派删路由: %+v, calls=%d", res, sess.routeCalls)
	}

	p.MarkFailed("耗尽")
	res = p.AddLANExclude(context.Background(), "192.168.0.0/16")
	if res.Status != "failed" || sess.routeCalls != 1 {
		t.Fatalf("失败终态应拒绝变更: %+v, calls=%d", res, sess.routeCalls)
	}
}

func TestStatusProviderWithoutSessionRejectsController(t *testing.T) {
	p := NewStatusProvider(testConfig(5))
	res := p.ApplyPolicy(context.Background(), "tunnel_only", false)
	if res.Status != "failed" {
		t.Fatalf("无 Session 时应返回失败结果，实际 %+v", res)
	}
}

// ---- T03：StatusProvider 的 DNS 三方法（委托 / 重连间隙兜底）----

// dnsCapableSession 在既有 fakeSession 上追加 DNS 能力，验证可选接口断言路径。
type dnsCapableSession struct {
	fakeSession
	view       model.DNSViewDTO
	setIPs     []net.IP
	setCalls   int
	resetCalls int
	result     model.DNSApplyResultDTO
}

func (f *dnsCapableSession) DNS() model.DNSViewDTO { return f.view }
func (f *dnsCapableSession) SetDNSNow(ips []net.IP, _ []string) model.DNSApplyResultDTO {
	f.setCalls++
	f.setIPs = append([]net.IP(nil), ips...)
	return f.result
}
func (f *dnsCapableSession) ResetDNSNow() model.DNSApplyResultDTO {
	f.resetCalls++
	return f.result
}

var (
	_ SessionLike   = (*dnsCapableSession)(nil)
	_ dnsController = (*dnsCapableSession)(nil)
)

func TestStatusProviderDNSWithoutSessionFallsBack(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GOVPN_DNS_LEDGER_PATH", filepath.Join(dir, "dns_ledger.json"))
	p := NewStatusProvider(testConfig(5))

	view := p.DNS()
	if view.Source != model.DNSSourceSystem || len(view.Servers) != 0 || len(view.Custom) != 0 || len(view.Server) != 0 {
		t.Fatalf("无 Session 时应返回 system 空视图: %+v", view)
	}
	if view.BackupExists {
		t.Fatal("无 ledger 时 BackupExists 应为 false")
	}

	ledger := &diagnostics.DNSLedger{PID: 7777, Kind: "linux_resolvconf", SavedAt: "2026-12-12T01:02:03Z"}
	if err := diagnostics.SaveDNSLedgerIfAbsent(ledger); err != nil {
		t.Fatalf("准备 ledger 失败: %v", err)
	}
	view = p.DNS()
	if !view.BackupExists || view.BackupSavedAt != ledger.SavedAt {
		t.Fatalf("重连间隙应只读 ledger 展示备份状态: %+v", view)
	}

	for _, res := range []model.DNSApplyResultDTO{
		p.SetDNS(context.Background(), []string{"8.8.8.8"}),
		p.ResetDNS(context.Background()),
	} {
		if res.Status != "failed" || res.Message != "重连中/未连接，DNS 操作不可用" {
			t.Fatalf("无 Session 时 DNS 操作应明确拒绝: %+v", res)
		}
	}
}

func TestStatusProviderDNSDelegatesToSession(t *testing.T) {
	t.Setenv("GOVPN_DNS_LEDGER_PATH", filepath.Join(t.TempDir(), "dns_ledger.json"))
	p := NewStatusProvider(testConfig(5))
	sess := &dnsCapableSession{
		view:   model.DNSViewDTO{Servers: []string{"8.8.8.8"}, Source: model.DNSSourceCustom},
		result: model.DNSApplyResultDTO{Status: "ok", Message: "done"},
	}
	p.SetSession(sess)

	if got := p.DNS(); got.Source != model.DNSSourceCustom || len(got.Servers) != 1 {
		t.Fatalf("DNS 视图应委派当前 Session: %+v", got)
	}
	res := p.SetDNS(context.Background(), []string{"8.8.8.8", "bad-ip", "::1"})
	if res.Status != "ok" || sess.setCalls != 1 {
		t.Fatalf("SetDNS 应委派: %+v calls=%d", res, sess.setCalls)
	}
	if len(sess.setIPs) != 1 || sess.setIPs[0].String() != "8.8.8.8" {
		t.Fatalf("非法/非 IPv4 项应被过滤: %v", sess.setIPs)
	}
	if res := p.ResetDNS(context.Background()); res.Status != "ok" || sess.resetCalls != 1 {
		t.Fatalf("ResetDNS 应委派: %+v calls=%d", res, sess.resetCalls)
	}

	// 归档后无当前 Session，必须回到拒绝路径（重连间隙不能操作 DNS）。
	p.ArchiveAndClear()
	if res := p.SetDNS(context.Background(), []string{"8.8.8.8"}); res.Status != "failed" {
		t.Fatalf("归档后应拒绝 DNS 操作: %+v", res)
	}
	if got := p.DNS(); got.Source != model.DNSSourceSystem || len(got.Servers) != 0 {
		t.Fatalf("归档后 DNS 视图应回到 system 空列表: %+v", got)
	}
}

func TestStatusProviderDNSWithSessionLackingDNSCapability(t *testing.T) {
	t.Setenv("GOVPN_DNS_LEDGER_PATH", filepath.Join(t.TempDir(), "dns_ledger.json"))
	p := NewStatusProvider(testConfig(5))
	// fakeSession 不实现 DNS 能力：必须安全降级，不得 panic。
	p.SetSession(statusTestSession(model.WebStatus{}, model.PolicyViewDTO{}))
	if res := p.SetDNS(context.Background(), []string{"8.8.8.8"}); res.Status != "failed" {
		t.Fatalf("无 DNS 能力的 Session 应明确失败: %+v", res)
	}
	if res := p.ResetDNS(context.Background()); res.Status != "failed" {
		t.Fatalf("无 DNS 能力的 Session 回退应明确失败: %+v", res)
	}
	if got := p.DNS().Source; got != model.DNSSourceSystem {
		t.Fatalf("无 DNS 能力应回退 system 视图: %q", got)
	}
}
