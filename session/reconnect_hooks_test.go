package session

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/daemon"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/state"
)

// stubPlatform 是只满足 Platform 接口的空实现，用于离线验证托管分支不建 Web。
type stubPlatform struct{}

func (stubPlatform) Name() string                                                  { return "stub" }
func (stubPlatform) CheckPrivilege() error                                         { return nil }
func (stubPlatform) CreateTUN(string, int) (platform.TUNDevice, error)             { return nil, nil }
func (stubPlatform) ConfigureAddress(platform.TUNDevice, net.IP, net.IPMask) error { return nil }
func (stubPlatform) SetMTU(platform.TUNDevice, int) error                          { return nil }
func (stubPlatform) AddRoutes(platform.TUNDevice, []model.Route) error             { return nil }
func (stubPlatform) SetDNS(model.DNSConfig) error                                  { return nil }
func (stubPlatform) Restore() error                                                { return nil }

func TestManagedOptionSetsFlagOnlyWhenRequested(t *testing.T) {
	cfg := &config.Config{}
	if New(cfg).managed {
		t.Fatal("session.New(cfg) 必须保持非托管模式")
	}
	if !New(cfg, Managed()).managed {
		t.Fatal("session.New(cfg, Managed()) 应进入托管模式")
	}
	// nil Option 不应 panic，且不改变模式。
	if New(cfg, nil).managed {
		t.Fatal("nil Option 不应把 Session 置为托管模式")
	}
}

func TestManagedCloseKeepsStateAndPID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	t.Setenv("GOVPN_STATE_PATH", path)
	if err := state.Save(&state.ConnState{PID: os.Getpid(), Server: "vpn.example.com:443"}); err != nil {
		t.Fatalf("准备 state 失败: %v", err)
	}
	if err := daemon.WritePID(os.Getpid()); err != nil {
		t.Fatalf("准备 PID 文件失败: %v", err)
	}

	s := New(&config.Config{}, Managed())
	s.stateOK = true
	if err := s.Close(); err != nil {
		t.Fatalf("托管 Close 失败: %v", err)
	}
	if !state.Exists() {
		t.Fatal("托管 Close 必须保留 state 文件（重连间隙 status/disconnect 依赖）")
	}
	if _, err := daemon.ReadPID(); err != nil {
		t.Fatalf("托管 Close 必须保留 daemon PID 文件: %v", err)
	}
	// 清理测试残留。
	_ = state.Clear()
	_ = daemon.RemovePID()
}

func TestUnmanagedCloseStillRemovesStateAndPID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	t.Setenv("GOVPN_STATE_PATH", path)
	if err := state.Save(&state.ConnState{PID: os.Getpid(), Server: "vpn.example.com:443"}); err != nil {
		t.Fatalf("准备 state 失败: %v", err)
	}
	if err := daemon.WritePID(os.Getpid()); err != nil {
		t.Fatalf("准备 PID 文件失败: %v", err)
	}

	s := New(&config.Config{})
	s.stateOK = true
	if err := s.Close(); err != nil {
		t.Fatalf("非托管 Close 失败: %v", err)
	}
	if state.Exists() {
		t.Fatal("非托管 Close 必须照旧清除 state 文件（回归守护）")
	}
	if _, err := daemon.ReadPID(); err == nil {
		t.Fatal("非托管 Close 必须照旧清除 daemon PID 文件（回归守护）")
	}
}

func TestManagedDisconnectMonitorIsNoOp(t *testing.T) {
	old := startDisconnectListener
	defer func() { startDisconnectListener = old }()
	calls := 0
	startDisconnectListener = func(pid int, cb func(string)) (func(), error) {
		calls++
		return func() {}, nil
	}

	managed := New(&config.Config{}, Managed())
	stop, err := managed.startDisconnectMonitor()
	if err != nil || stop == nil {
		t.Fatalf("托管 startDisconnectMonitor 应返回安全的 no-op stop: err=%v", err)
	}
	stop()
	if calls != 0 {
		t.Fatalf("托管模式不得启动断开监听，实际调用 %d 次（Windows 双监听风险）", calls)
	}

	plain := New(&config.Config{})
	if _, err := plain.startDisconnectMonitor(); err != nil {
		t.Fatalf("非托管 startDisconnectMonitor 失败: %v", err)
	}
	if calls != 1 {
		t.Fatalf("非托管模式应保持原有监听行为，实际调用 %d 次", calls)
	}
}

func TestManagedSignalWatchersAreNoOp(t *testing.T) {
	s := New(&config.Config{}, Managed())
	s.watchSignals()
	s.stopSignals()
	if s.sigStop != nil {
		t.Fatal("托管模式不应创建信号停止 channel")
	}
}

func TestUserInitiatedSetByIPCCallback(t *testing.T) {
	old := startDisconnectListener
	defer func() { startDisconnectListener = old }()
	var callback func(string)
	startDisconnectListener = func(pid int, cb func(string)) (func(), error) {
		callback = cb
		return func() {}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(&config.Config{})
	s.cancel = cancel
	if _, err := s.startDisconnectMonitor(); err != nil {
		t.Fatalf("启动监听失败: %v", err)
	}
	if callback == nil {
		t.Fatal("fake 监听器应捕获到回调")
	}
	if s.UserInitiated() {
		t.Fatal("初始状态不应是用户主动断开")
	}
	callback("named-pipe")
	if !s.UserInitiated() {
		t.Fatal("IPC 回调必须置位 UserInitiated()")
	}
	if ctx.Err() == nil {
		t.Fatal("IPC 回调必须触发 s.cancel()")
	}
}

func TestManagedAttachPolicyAndWebDoesNotCreateServer(t *testing.T) {
	cfg := &config.Config{
		Server:      "127.0.0.1:443",
		Fingerprint: "chrome",
		MTU:         1406,
		Web:         true,
		RouteMode:   config.RouteModeTunnelOnly,
	}
	s := New(cfg, Managed())
	s.pf = stubPlatform{}
	if err := s.attachPolicyAndWeb(context.Background(), net.ParseIP("10.8.0.6"), nil, "govpn0", false); err != nil {
		t.Fatalf("托管 attachPolicyAndWeb 失败: %v", err)
	}
	if s.webSrv != nil {
		t.Fatal("托管模式不得创建 Web 服务（由 Runner 跨轮常驻持有）")
	}
	if s.policyMgr == nil {
		t.Fatal("策略管理器仍应照常创建，不能因为托管模式降级")
	}
	if view := s.Snapshot(); view.Status != "connected" || !view.Connected {
		t.Fatalf("connect 快照应发布 connected 链路态: %+v", view)
	}
}

func TestUnmanagedIpCallbackErrorContract(t *testing.T) {
	// 回归守护：非托管监听器启动失败时错误文案保持不变（errors.Is 链仍可判定）。
	old := startDisconnectListener
	defer func() { startDisconnectListener = old }()
	want := errors.New("fake listen failure")
	startDisconnectListener = func(pid int, cb func(string)) (func(), error) { return nil, want }
	s := New(&config.Config{})
	_, err := s.startDisconnectMonitor()
	if !errors.Is(err, want) {
		t.Fatalf("非托管监听失败应保留原错误链 (%v)，实际 %v", want, err)
	}
}
