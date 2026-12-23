package ui

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/reconnect"
)

// fakeSession 是零网络/零提权的会话替身：可排队返回错误、记录每轮密码，
// 并实现 StatusProvider 的 DNS 可选接口与 web.Controller 七个方法。
type fakeSession struct {
	mu sync.Mutex

	connectErrs []error
	connectN    int
	returnN     int
	passwords   []string
	lastCfg     config.Config

	// block 为非空时模拟 Connect 阻塞（链路存活期）；blockFromCall 为 1 起的
	// 轮次序号，0 表示从首轮起阻塞，用于模拟"前几轮失败、最后一轮连上"。
	block         chan struct{}
	blockFromCall int
	beforeConnect func()
	user          bool
	reqDisc       bool
	closed        bool

	policyCalls []string
	dnsSetCalls []string
	dnsResetN   int
}

func (f *fakeSession) Connect(ctx context.Context) error {
	f.mu.Lock()
	f.connectN++
	n := f.connectN
	block, blockFrom, hook := f.block, f.blockFromCall, f.beforeConnect
	f.mu.Unlock()

	defer func() {
		f.mu.Lock()
		f.returnN++
		f.mu.Unlock()
	}()

	if hook != nil {
		hook()
	}
	if block != nil && (blockFrom == 0 || n >= blockFrom) {
		select {
		case <-block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.connectErrs) > 0 {
		err := f.connectErrs[0]
		f.connectErrs = f.connectErrs[1:]
		return err
	}
	return nil
}

func (f *fakeSession) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return nil
}

func (f *fakeSession) Snapshot() model.WebStatus {
	return model.WebStatus{Connected: true, Status: model.LinkStatusConnected, Server: "fake.example.com"}
}

func (f *fakeSession) Policy() model.PolicyViewDTO {
	return model.PolicyViewDTO{Mode: config.RouteModeTunnelOnly}
}

func (f *fakeSession) DNS() model.DNSViewDTO {
	return model.DNSViewDTO{Source: model.DNSSourceSystem, Servers: []string{}}
}

func (f *fakeSession) UserInitiated() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.user
}

func (f *fakeSession) RequestDisconnect() {
	f.mu.Lock()
	f.reqDisc = true
	f.user = true
	f.mu.Unlock()
}

func (f *fakeSession) ApplyPolicy(_ context.Context, mode string, _ bool) model.ApplyResultDTO {
	f.record("apply:" + mode)
	return model.ApplyResultDTO{Status: "ok"}
}

func (f *fakeSession) AddRoute(_ context.Context, cidr string) model.ApplyResultDTO {
	f.record("add:" + cidr)
	return model.ApplyResultDTO{Status: "ok"}
}

func (f *fakeSession) DelRoute(_ context.Context, cidr string) model.ApplyResultDTO {
	f.record("del:" + cidr)
	return model.ApplyResultDTO{Status: "ok"}
}

func (f *fakeSession) AddLANExclude(_ context.Context, cidr string) model.ApplyResultDTO {
	f.record("lan-add:" + cidr)
	return model.ApplyResultDTO{Status: "ok"}
}

func (f *fakeSession) DelLANExclude(_ context.Context, cidr string) model.ApplyResultDTO {
	f.record("lan-del:" + cidr)
	return model.ApplyResultDTO{Status: "ok"}
}

func (f *fakeSession) SetDNS(_ context.Context, servers []string) model.DNSApplyResultDTO {
	f.record("dns:" + strings.Join(servers, ","))
	return model.DNSApplyResultDTO{Status: "ok"}
}

func (f *fakeSession) ResetDNS(_ context.Context) model.DNSApplyResultDTO {
	f.record("dns-reset")
	return model.DNSApplyResultDTO{Status: "ok"}
}

func (f *fakeSession) SetDNSNow(ips []net.IP, _ []string) model.DNSApplyResultDTO {
	f.mu.Lock()
	for _, ip := range ips {
		f.dnsSetCalls = append(f.dnsSetCalls, ip.String())
	}
	f.mu.Unlock()
	return model.DNSApplyResultDTO{Status: "ok"}
}

func (f *fakeSession) ResetDNSNow() model.DNSApplyResultDTO {
	f.mu.Lock()
	f.dnsResetN++
	f.mu.Unlock()
	return model.DNSApplyResultDTO{Status: "ok"}
}

func (f *fakeSession) record(op string) {
	f.mu.Lock()
	f.policyCalls = append(f.policyCalls, op)
	f.mu.Unlock()
}

func (f *fakeSession) snapshotCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.policyCalls...)
}

func (f *fakeSession) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connectN
}

// returnCount 返回 Connect 已返回的次数；与 callCount 对比可判定链路是否仍在保持。
func (f *fakeSession) returnCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.returnN
}

func (f *fakeSession) seenPasswords() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.passwords...)
}

func (f *fakeSession) lastConfig() config.Config {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastCfg
}

func (f *fakeSession) wasRequested() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reqDisc
}

// newTestManager 构造注入 fake 的 Manager，并预置一份内存凭据。
func newTestManager(t *testing.T) (*Manager, *fakeSession) {
	t.Helper()
	base := config.Default()
	base.Server = "base.example.com"
	base.Username = "base-user"
	base.Reconnect.MaxAttempts = 5
	m := NewManager(*base, 4242)
	f := &fakeSession{}
	m.newSessionFn = func(cfg *config.Config) reconnect.SessionLike {
		f.mu.Lock()
		f.passwords = append(f.passwords, cfg.Password)
		f.lastCfg = *cfg
		f.mu.Unlock()
		return f
	}
	m.SetCredential("pw-1")
	return m, f
}

func waitPhase(t *testing.T, m *Manager, want Phase, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if m.Phase() == want {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("阶段未在 %s 内到达 %s，当前 %s", timeout, want, m.Phase())
}

func TestManagerRequiresCredential(t *testing.T) {
	base := config.Default()
	base.Server = "vpn.example.com"
	m := NewManager(*base, 7)
	f := &fakeSession{}
	m.newSessionFn = func(*config.Config) reconnect.SessionLike { return f }

	got := m.Connect(context.Background(), model.ConnectRequestDTO{})
	if got.Status != "failed" || got.Message != "请先输入连接凭据" {
		t.Fatalf("无凭据连接结果 = %+v", got)
	}
	if f.callCount() != 0 {
		t.Error("无凭据不应创建会话")
	}
	if m.Phase() != PhaseIdle {
		t.Errorf("阶段 = %s，期望 idle", m.Phase())
	}
}

func TestManagerConnectValidationFailure(t *testing.T) {
	m, f := newTestManager(t)
	m.mu.Lock()
	m.cfg.Server = ""
	m.mu.Unlock()
	got := m.Connect(context.Background(), model.ConnectRequestDTO{})
	if got.Status != "failed" {
		t.Fatalf("非法配置应返回 failed，实际 %+v", got)
	}
	if f.callCount() != 0 {
		t.Error("校验失败不应创建会话")
	}
}

func TestManagerConnectMergeAndDisconnect(t *testing.T) {
	m, f := newTestManager(t)
	// Connect 返回即断线：用阻塞 fake 模拟链路存活期。
	block := make(chan struct{})
	f.block = block
	defer func() {
		select {
		case <-block:
		default:
			close(block)
		}
	}()
	got := m.Connect(context.Background(), model.ConnectRequestDTO{
		Server: "req.example.com", Username: "req-user", RouteMode: "GLOBAL",
		Auth: "userpass", Fingerprint: "firefox", DTLS: ptrOf(true),
	})
	if got.Status != "accepted" || got.PID != 4242 {
		t.Fatalf("连接结果 = %+v", got)
	}
	waitPhase(t, m, PhaseConnected, time.Second)

	cfg := f.lastConfig()
	if cfg.Server != "req.example.com" || cfg.Username != "req-user" ||
		cfg.RouteMode != "global" || cfg.Fingerprint != "firefox" || !cfg.DTLS {
		t.Fatalf("请求字段未正确覆盖 base: %+v", cfg)
	}
	if cfg.Password != "pw-1" {
		t.Errorf("会话密码应来自内存凭据，实际 %q", cfg.Password)
	}

	st := m.Snapshot()
	if !st.Connected || st.Status != model.LinkStatusConnected {
		t.Fatalf("Snapshot = %+v", st)
	}

	disc := m.Disconnect(context.Background())
	if disc.Status != "accepted" {
		t.Fatalf("断开结果 = %+v", disc)
	}
	if !f.wasRequested() {
		t.Error("Disconnect 应调用 Session.RequestDisconnect")
	}
	if m.Phase() != PhaseIdle {
		t.Errorf("断开后阶段 = %s", m.Phase())
	}
	if _, ok := m.cred.Snapshot(); ok {
		t.Error("断开后应清空内存凭据")
	}
	if m.Snapshot().Status != "" {
		t.Error("断开后链路状态应清空")
	}
}

func TestManagerBusyAndAlreadyConnected(t *testing.T) {
	m, f := newTestManager(t)
	// 建链前会发布 connected，因此把阶段停在 PhaseConnecting 需要卡在 newSessionFn。
	created := make(chan struct{})
	release := make(chan struct{})
	block := make(chan struct{})
	f.block = block
	m.newSessionFn = func(*config.Config) reconnect.SessionLike {
		close(created)
		<-release
		return f
	}
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
		select {
		case <-block:
		default:
			close(block)
		}
	}()

	if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "accepted" {
		t.Fatalf("首个请求 = %+v", got)
	}
	select {
	case <-created:
	case <-time.After(time.Second):
		t.Fatal("后台会话创建未开始")
	}
	waitPhase(t, m, PhaseConnecting, time.Second)
	if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "busy" {
		t.Fatalf("连接中重复请求应 busy，实际 %+v", got)
	}

	close(release)
	// 发布 connected 后 Session.Connect 阻塞，阶段已是 PhaseConnected。
	waitPhase(t, m, PhaseConnected, time.Second)
	if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "already_connected" {
		t.Fatalf("建链中已发布 connected，重复请求应 already_connected，实际 %+v", got)
	}
	_ = m.Disconnect(context.Background())
}

func TestManagerDisconnectWhenIdle(t *testing.T) {
	m, _ := newTestManager(t)
	got := m.Disconnect(context.Background())
	if got.Status != "not_connected" {
		t.Fatalf("空闲断开结果 = %+v", got)
	}
}

func TestManagerConcurrentConnectExclusive(t *testing.T) {
	m, f := newTestManager(t)
	// 卡在 newSessionFn 上让 phase 稳定处于 Connecting，并发请求必然看到 busy。
	created := make(chan struct{})
	release := make(chan struct{})
	block := make(chan struct{})
	f.block = block
	m.newSessionFn = func(*config.Config) reconnect.SessionLike {
		close(created)
		<-release
		return f
	}
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
		select {
		case <-block:
		default:
			close(block)
		}
	}()

	if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "accepted" {
		t.Fatalf("首个请求 = %+v", got)
	}
	<-created
	waitPhase(t, m, PhaseConnecting, time.Second)

	const n = 11
	results := make(chan string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- m.Connect(context.Background(), model.ConnectRequestDTO{}).Status
		}()
	}
	wg.Wait()
	close(results)

	for status := range results {
		if status != "busy" {
			t.Errorf("连接建立中的并发请求状态 = %q，期望 busy", status)
		}
	}
	close(release)
	waitPhase(t, m, PhaseConnected, time.Second)
	if f.callCount() != 1 {
		t.Errorf("会话创建次数 = %d，期望 1", f.callCount())
	}
	_ = m.Disconnect(context.Background())
}

func TestManagerControllerDelegation(t *testing.T) {
	m, f := newTestManager(t)
	block := make(chan struct{})
	f.block = block
	defer func() {
		select {
		case <-block:
		default:
			close(block)
		}
	}()
	if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "accepted" {
		t.Fatalf("连接失败: %+v", got)
	}
	waitPhase(t, m, PhaseConnected, time.Second)
	ctx := context.Background()

	if r := m.ApplyPolicy(ctx, "tunnel_only", true); r.Status != "ok" {
		t.Errorf("ApplyPolicy = %+v", r)
	}
	if r := m.AddRoute(ctx, "10.0.0.0/24"); r.Status != "ok" {
		t.Errorf("AddRoute = %+v", r)
	}
	if r := m.DelRoute(ctx, "10.0.0.1/32"); r.Status != "ok" {
		t.Errorf("DelRoute = %+v", r)
	}
	if r := m.AddLANExclude(ctx, "192.168.0.0/16"); r.Status != "ok" {
		t.Errorf("AddLANExclude = %+v", r)
	}
	if r := m.DelLANExclude(ctx, "172.16.0.0/16"); r.Status != "ok" {
		t.Errorf("DelLANExclude = %+v", r)
	}
	if r := m.SetDNS(ctx, []string{"1.1.1.1"}); r.Status != "ok" {
		t.Errorf("SetDNS = %+v", r)
	} else if calls := f.dnsSetCalls; len(calls) != 1 || calls[0] != "1.1.1.1" {
		t.Errorf("SetDNSNow 收到 %v", calls)
	}
	if r := m.ResetDNS(ctx); r.Status != "ok" {
		t.Errorf("ResetDNS = %+v", r)
	}

	// SetDNS/ResetDNS 由 Provider 委派到 Session 的即时能力接口 SetDNSNow/ResetDNSNow，
	// 因此这里只断言策略五项的委派序列，DNS 由下面的 dnsSetCalls/dnsResetN 断言。
	want := []string{
		"apply:tunnel_only", "add:10.0.0.0/24", "del:10.0.0.1/32",
		"lan-add:192.168.0.0/16", "lan-del:172.16.0.0/16",
	}
	got := f.snapshotCalls()
	if len(got) != len(want) {
		t.Fatalf("策略调用序列 = %v，期望 %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("策略调用[%d] = %q，期望 %q", i, got[i], want[i])
		}
	}
	if f.dnsResetN != 1 {
		t.Errorf("ResetDNSNow 调用次数 = %d", f.dnsResetN)
	}
	if view := m.Policy(); view.Mode != config.RouteModeTunnelOnly {
		t.Errorf("Policy = %+v", view)
	}
	if view := m.DNS(); view.Source != model.DNSSourceSystem {
		t.Errorf("DNS = %+v", view)
	}
	_ = m.Disconnect(context.Background())
}

func TestManagerSetCredentialResetsIdleStatus(t *testing.T) {
	m, _ := newTestManager(t)
	m.provider.MarkFailed("旧错误")
	if m.Snapshot().Status != model.LinkStatusFailed {
		t.Fatal("前置 MarkFailed 未生效")
	}
	m.SetCredential("pw-2")
	if m.Snapshot().Status != "" {
		t.Errorf("空闲阶段重设凭据应清零状态，实际 %+v", m.Snapshot())
	}
	if got, _ := m.cred.Snapshot(); got != "pw-2" {
		t.Errorf("新密码 = %q", got)
	}
}

func TestManagerSanitizesValidationError(t *testing.T) {
	m, _ := newTestManager(t)
	m.mu.Lock()
	m.cfg.Server = "vpn.example.com"
	m.cfg.Auth = "bad-auth"
	m.mu.Unlock()
	got := m.Connect(context.Background(), model.ConnectRequestDTO{})
	if got.Status != "failed" || got.Message == "" {
		t.Fatalf("结果 = %+v", got)
	}
	if !strings.Contains(got.Message, "bad-auth") {
		t.Errorf("校验失败应给出具体原因，实际 %q", got.Message)
	}
}
