package session

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/daemon"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/policy"
	"github.com/govpn/ocserv-go-client/web"
)

// restoreErrPlatform 是只关注 Restore 返回错误的 mock Platform，
// 其余方法返回零值，仅用于验证 Close 的错误归一逻辑。
type restoreErrPlatform struct {
	restoreErr error
	restoreN   int
}

func (p *restoreErrPlatform) Name() string                                      { return "mock" }
func (p *restoreErrPlatform) CheckPrivilege() error                             { return nil }
func (p *restoreErrPlatform) CreateTUN(string, int) (platform.TUNDevice, error) { return nil, nil }
func (p *restoreErrPlatform) ConfigureAddress(platform.TUNDevice, net.IP, net.IPMask) error {
	return nil
}
func (p *restoreErrPlatform) SetMTU(platform.TUNDevice, int) error              { return nil }
func (p *restoreErrPlatform) AddRoutes(platform.TUNDevice, []model.Route) error { return nil }
func (p *restoreErrPlatform) SetDNS(model.DNSConfig) error                      { return nil }
func (p *restoreErrPlatform) Restore() error {
	p.restoreN++
	return p.restoreErr
}

var _ platform.Platform = (*restoreErrPlatform)(nil)

// TestCloseIgnoresAlreadyClosed 验证 forwarder 提前关 TUN 后，
// Restore 返回 os.ErrClosed / "file already closed" 被幂等归一，不再产生清理错误。
func TestCloseIgnoresAlreadyClosed(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"os.ErrClosed", os.ErrClosed},
		{"wrapped os.ErrClosed", fmt.Errorf("close tun: %w", os.ErrClosed)},
		{"literal already closed", errors.New("close tun: file already closed")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pf := &restoreErrPlatform{restoreErr: tc.err}
			s := New(&config.Config{})
			s.pf = pf
			// 不设置 stateOK/data/control，聚焦 pf.Restore 分支。
			if err := s.Close(); err != nil {
				t.Fatalf("Close() 应归一重复关闭错误, 实际 %v", err)
			}
			if pf.restoreN != 1 {
				t.Fatalf("Restore 调用次数 = %d, 期望 1", pf.restoreN)
			}
			// Close 幂等：第二次调用不再执行 Restore。
			if err := s.Close(); err != nil {
				t.Fatalf("第二次 Close() 应幂等返回 nil, 实际 %v", err)
			}
			if pf.restoreN != 1 {
				t.Fatalf("第二次 Close 不应再调 Restore, 实际 %d", pf.restoreN)
			}
		})
	}
}

// TestClosePropagatesRealRestoreError 验证非「已关闭」类错误仍照常上抛，不被误吞。
func TestClosePropagatesRealRestoreError(t *testing.T) {
	realErr := errors.New("netsh: permission denied")
	pf := &restoreErrPlatform{restoreErr: realErr}
	s := New(&config.Config{})
	s.pf = pf

	err := s.Close()
	if err == nil {
		t.Fatal("真实平台错误应上抛, 实际 nil")
	}
	if !errors.Is(err, realErr) {
		t.Fatalf("Close() err = %v, 期望包含 %v", err, realErr)
	}
}

// TestStartDisconnectMonitorWiresCancel 验证注入的 fake listener 拿到的 onShutdown
// 回调会触发 s.cancel()，多次触发安全，且返回的 stop 由调用方按需关闭。
func TestStartDisconnectMonitorWiresCancel(t *testing.T) {
	orig := startDisconnectListener
	defer func() { startDisconnectListener = orig }()

	var captured func(string)
	stopCalls := 0
	startDisconnectListener = func(pid int, onShutdown func(string)) (func(), error) {
		if pid <= 0 {
			t.Errorf("pid = %d, 期望正整数", pid)
		}
		captured = onShutdown
		return func() { stopCalls++ }, nil
	}

	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(&config.Config{})
	s.cancel = cancel

	stop, err := s.startDisconnectMonitor()
	if err != nil {
		t.Fatalf("startDisconnectMonitor() 失败: %v", err)
	}
	if stop == nil {
		t.Fatal("应返回非空 stop")
	}
	if captured == nil {
		t.Fatal("onShutdown 回调未传给 fake listener")
	}

	captured("named-pipe")
	select {
	case <-runCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("onShutdown 未触发 s.cancel()")
	}

	// 多次/并发到达时 context.CancelFunc 幂等，不应 panic。
	captured("named-pipe")
	captured("signal")
	captured("named-pipe")

	stop()
	if stopCalls != 1 {
		t.Fatalf("stop 调用次数 = %d, 期望 1", stopCalls)
	}
}

// TestStartDisconnectMonitorConcurrentShutdown 验证多个 shutdown 回调并发到达
// （模拟 Windows 多条管道连接 + Ctrl+C 同时触发）时 context 取消幂等、不 panic。
func TestStartDisconnectMonitorConcurrentShutdown(t *testing.T) {
	orig := startDisconnectListener
	defer func() { startDisconnectListener = orig }()

	var captured func(string)
	startDisconnectListener = func(_ int, onShutdown func(string)) (func(), error) {
		captured = onShutdown
		return func() {}, nil
	}

	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(&config.Config{})
	s.cancel = cancel
	if _, err := s.startDisconnectMonitor(); err != nil {
		t.Fatalf("startDisconnectMonitor() 失败: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				captured("named-pipe")
			} else {
				captured("signal")
			}
		}(i)
	}
	wg.Wait()
	select {
	case <-runCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("并发回调未触发 cancel")
	}
}

// TestStartDisconnectMonitorPropagatesError 验证监听启动失败时错误被包裹上报，
// 且保留原错误链（errors.Is 可判定）。
func TestStartDisconnectMonitorPropagatesError(t *testing.T) {
	orig := startDisconnectListener
	defer func() { startDisconnectListener = orig }()

	wantErr := errors.New("create pipe failed")
	startDisconnectListener = func(int, func(string)) (func(), error) { return nil, wantErr }

	s := New(&config.Config{})
	stop, err := s.startDisconnectMonitor()
	if stop != nil {
		t.Fatal("失败时不应返回 stop")
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, 期望包含 %v", err, wantErr)
	}
}

// TestStartDisconnectMonitorNilStop 验证注入实现返回 nil stop 时被归一为 no-op，
// 避免 Connect 的 defer 调用 panic。
func TestStartDisconnectMonitorNilStop(t *testing.T) {
	orig := startDisconnectListener
	defer func() { startDisconnectListener = orig }()

	startDisconnectListener = func(int, func(string)) (func(), error) { return nil, nil }
	s := New(&config.Config{})
	stop, err := s.startDisconnectMonitor()
	if err != nil {
		t.Fatalf("startDisconnectMonitor() 失败: %v", err)
	}
	if stop == nil {
		t.Fatal("nil stop 应被归一为 no-op")
	}
	stop() // 不应 panic
}

// ---------- T05：Session 实现 web.StateProvider / web.Controller ----------

// sessionFakeExecutor 记录 ApplyPlan 调用，供 Controller 委派验证。
type sessionFakeExecutor struct {
	plans int
	caps  platform.PlatformCapability
}

func (f *sessionFakeExecutor) ApplyPlan(*platform.RoutePlan) error { f.plans++; return nil }
func (f *sessionFakeExecutor) ClearPlan() error                    { return nil }
func (f *sessionFakeExecutor) Capability() platform.PlatformCapability {
	return f.caps
}

type sessionStubState struct{}

func (sessionStubState) Snapshot() model.WebStatus   { return model.WebStatus{} }
func (sessionStubState) Policy() model.PolicyViewDTO { return model.PolicyViewDTO{} }
func (sessionStubState) DNS() model.DNSViewDTO {
	return model.DNSViewDTO{Servers: []string{}, Custom: []string{}, Server: []string{}}
}

type sessionStubController struct{}

func (sessionStubController) ApplyPolicy(context.Context, string, bool) model.ApplyResultDTO {
	return model.ApplyResultDTO{Status: "applied"}
}
func (sessionStubController) AddRoute(context.Context, string) model.ApplyResultDTO {
	return model.ApplyResultDTO{Status: "applied"}
}
func (sessionStubController) DelRoute(context.Context, string) model.ApplyResultDTO {
	return model.ApplyResultDTO{Status: "applied"}
}
func (sessionStubController) AddLANExclude(context.Context, string) model.ApplyResultDTO {
	return model.ApplyResultDTO{Status: "applied"}
}
func (sessionStubController) DelLANExclude(context.Context, string) model.ApplyResultDTO {
	return model.ApplyResultDTO{Status: "applied"}
}
func (sessionStubController) SetDNS(context.Context, []string) model.DNSApplyResultDTO {
	return model.DNSApplyResultDTO{Status: "ok", Message: "ok"}
}
func (sessionStubController) ResetDNS(context.Context) model.DNSApplyResultDTO {
	return model.DNSApplyResultDTO{Status: "ok", Message: "ok"}
}

// TestSessionProviderWithoutConnect 验证连接前 Snapshot/Policy 安全返回零值，Controller 明确失败不 panic。
func TestSessionProviderWithoutConnect(t *testing.T) {
	cfg := config.Default()
	cfg.Server = "vpn.example.com"
	cfg.RouteMode = config.RouteModeTunnelOnly
	s := New(cfg)

	if got := s.Snapshot(); got.Connected || got.Server != "" {
		t.Errorf("连接前快照应为空: %+v", got)
	}
	if got := s.Policy(); got.Mode != config.RouteModeTunnelOnly {
		t.Errorf("连接前策略应回退配置模式, 实际 %q", got.Mode)
	}
	for _, res := range []model.ApplyResultDTO{
		s.ApplyPolicy(context.Background(), "custom", false),
		s.AddRoute(context.Background(), "10.0.0.0/8"),
		s.DelRoute(context.Background(), "10.0.0.0/8"),
	} {
		if res.Status != string(policy.StatusFailed) || res.Message == "" {
			t.Errorf("无管理器时 Controller 应明确失败: %+v", res)
		}
	}
}

// TestSessionControllerDelegatesToManager 验证 Provider/Controller 正确读取并委派 PolicyManager。
func TestSessionControllerDelegatesToManager(t *testing.T) {
	cfg := config.Default()
	cfg.Server = "vpn.example.com"
	cfg.RouteMode = config.RouteModeTunnelOnly
	s := New(cfg)
	exec := &sessionFakeExecutor{caps: platform.PlatformCapability{SourceBasedRouting: true, CanHotSwitchGlobal: true}}
	s.policyMgr = policy.NewManager(exec, policy.ConfigSnapshot{
		ServerRoutes: []model.Route{{Dest: net.IPNet{IP: net.ParseIP("10.10.5.0").To4(), Mask: net.CIDRMask(24, 32)}}},
		RouteMode:    policy.ModeTunnelOnly,
	})
	s.connServer = "vpn.example.com:443"
	s.connLocal = "172.25.4.15"
	s.connTunnel = "cstp"
	s.connMTU = 1406
	s.connStart = time.Now()
	s.publishSnapshot(true)

	res := s.ApplyPolicy(context.Background(), string(policy.ModeCustom), false)
	if res.Status != string(policy.StatusApplied) {
		t.Fatalf("ApplyPolicy = %+v", res)
	}
	snap := s.Snapshot()
	if !snap.Connected || snap.Mode != string(policy.ModeCustom) || snap.Server != "vpn.example.com:443" || snap.MTU != 1406 {
		t.Fatalf("快照字段异常: %+v", snap)
	}
	if snap.UptimeSec < 0 {
		t.Error("uptime 不应为负")
	}
	if len(snap.Routes) == 0 || snap.Routes[0].CIDR != "10.10.5.0/24" {
		t.Errorf("快照应含服务端下发路由: %+v", snap.Routes)
	}
	if got := s.Policy(); got.Mode != string(policy.ModeCustom) || len(got.Rules) == 0 {
		t.Errorf("Policy() = %+v", got)
	}

	if got := s.AddRoute(context.Background(), "192.168.77.0/24"); got.Status != string(policy.StatusApplied) {
		t.Fatalf("AddRoute = %+v", got)
	}
	if got := s.DelRoute(context.Background(), "192.168.77.0/24"); got.Status != string(policy.StatusApplied) {
		t.Fatalf("DelRoute = %+v", got)
	}
	if exec.plans < 3 {
		t.Errorf("三次变更应至少触发 3 次 ApplyPlan, 实际 %d", exec.plans)
	}
}

// TestSessionCloseCleansPIDAndWeb 验证 Close 追加的 PID 清理与 Web 关闭幂等，且既有 pf.Restore 仍执行一次。
func TestSessionCloseCleansPIDAndWeb(t *testing.T) {
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(t.TempDir(), "state.json"))
	if err := daemon.WritePID(4242); err != nil {
		t.Fatalf("WritePID 失败: %v", err)
	}
	srv, err := web.New(config.Default().WebCfg(), sessionStubState{}, sessionStubController{})
	if err != nil {
		t.Fatalf("web.New 失败: %v", err)
	}

	pf := &restoreErrPlatform{}
	s := New(&config.Config{})
	s.pf = pf
	s.webSrv = srv
	s.publishSnapshot(true)

	if err := s.Close(); err != nil {
		t.Fatalf("Close() 失败: %v", err)
	}
	if pf.restoreN != 1 {
		t.Errorf("既有 Restore 应仍执行一次, 实际 %d", pf.restoreN)
	}
	if _, err := daemon.ReadPID(); err == nil {
		t.Error("Close() 后 PID 文件应被清理")
	}
	if s.Snapshot().Connected {
		t.Error("Close() 后快照应为断开态")
	}
	if err := s.Close(); err != nil {
		t.Errorf("第二次 Close 应幂等成功: %v", err)
	}
	if pf.restoreN != 1 {
		t.Errorf("幂等 Close 不应重复 Restore, 实际 %d", pf.restoreN)
	}
}
