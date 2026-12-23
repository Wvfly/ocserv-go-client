package ui

import (
	"context"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
)

// connectWithWSRequest 用阻塞 fake 会话完成一次连接，并返回会话实际收到的配置快照。
func connectWithWSRequest(t *testing.T, req model.ConnectRequestDTO) config.Config {
	t.Helper()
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
	got := m.Connect(context.Background(), req)
	if got.Status != "accepted" {
		t.Fatalf("连接结果 = %+v", got)
	}
	waitPhase(t, m, PhaseConnected, time.Second)
	return f.lastConfig()
}

// TestManagerWSDefaultNoOverride 验证 GUI 未下发任何 WS 键时（WebSocket=nil、
// 其余零值/nil），cfg 的 WS 字段与 daemon 基础配置逐字一致。
func TestManagerWSDefaultNoOverride(t *testing.T) {
	base := config.Default()
	cfg := connectWithWSRequest(t, model.ConnectRequestDTO{})
	if cfg.WebSocket != base.WebSocket ||
		cfg.WSPath != base.WSPath ||
		cfg.WSQuery != base.WSQuery ||
		cfg.WSSubprotocol != base.WSSubprotocol ||
		cfg.WSPingInterval != base.WSPingInterval ||
		cfg.WSFallback != base.WSFallback {
		t.Errorf("WS 默认请求覆盖了基础配置: got=%+v, base=%+v", cfg, base)
	}
}

// TestManagerWSEnabledOverridesEachField 验证 WS 启用时六个字段逐字段覆盖。
func TestManagerWSEnabledOverridesEachField(t *testing.T) {
	ping, fallback := 10, false
	cfg := connectWithWSRequest(t, model.ConnectRequestDTO{
		WebSocket: ptrOf(true), WSPath: ptrOf("/chat/"), WSQuery: ptrOf("EIO=4&transport=websocket"),
		WSSubprotocol: ptrOf("chat.v2"), WSPingInterval: &ping, WSFallback: &fallback,
	})
	if !cfg.WebSocket {
		t.Error("cfg.WebSocket 应为 true")
	}
	if cfg.WSPath != "/chat/" || cfg.WSQuery != "EIO=4&transport=websocket" ||
		cfg.WSSubprotocol != "chat.v2" {
		t.Errorf("WS 字符串参数未覆盖: %+v", cfg)
	}
	if cfg.WSPingInterval != 10 {
		t.Errorf("WSPingInterval = %d, 期望 10", cfg.WSPingInterval)
	}
	if cfg.WSFallback {
		t.Error("WSFallback 应被显式 &false 关闭")
	}
	we := cfg.WSEffective()
	if we.Path != "/chat/" || we.PingInterval != 10 || we.Fallback {
		t.Errorf("WSEffective 未反映显式覆盖: %+v", we)
	}
}

// TestManagerWSExplicitZeroAndFalse 验证指针的 &0 / &false 不被当成「未指定」而丢失。
func TestManagerWSExplicitZeroAndFalse(t *testing.T) {
	ping, fallback := 0, false
	cfg := connectWithWSRequest(t, model.ConnectRequestDTO{
		WebSocket: ptrOf(true), WSPingInterval: &ping, WSFallback: &fallback,
	})
	if cfg.WSPingInterval != 0 {
		t.Errorf("显式 &0 应把心跳写为 0, 实际 %d", cfg.WSPingInterval)
	}
	if cfg.WSFallback {
		t.Error("显式 &false 应关闭降级")
	}
	we := cfg.WSEffective()
	if we.PingInterval != 0 || we.Fallback {
		t.Errorf("WSEffective 应尊重显式 0/false: %+v", we)
	}
}

// TestManagerWSValidateSkippedWhenDisabled 验证 WebSocket=false 时 cfg.Validate()
// 完全跳过 WS 校验：即便基础配置中残留非法 WS 值，连接仍被受理。
func TestManagerWSValidateSkippedWhenDisabled(t *testing.T) {
	m, f := newTestManager(t)
	m.mu.Lock()
	m.cfg.WebSocket = false
	m.cfg.WSPath = "not-a-path with space"
	m.cfg.WSSubprotocol = ""
	m.cfg.WSPingInterval = -999
	m.mu.Unlock()

	block := make(chan struct{})
	f.block = block
	defer func() {
		select {
		case <-block:
		default:
			close(block)
		}
	}()
	got := m.Connect(context.Background(), model.ConnectRequestDTO{})
	if got.Status != "accepted" {
		t.Fatalf("WS 关闭时应跳过 WS 校验，实际 %+v", got)
	}
	waitPhase(t, m, PhaseConnected, time.Second)
	if cfg := f.lastConfig(); cfg.WebSocket || cfg.WSPingInterval != -999 {
		t.Errorf("非法 WS 值应原样保留但不参与校验: %+v", cfg)
	}
}

// TestManagerWSEnabledInvalidConfigRejected 守护反面：WS 启用后校验必须生效，
// 避免上面的「关闭时跳过」被误实现成对 WS 完全不校验。
func TestManagerWSEnabledInvalidConfigRejected(t *testing.T) {
	m, f := newTestManager(t)
	got := m.Connect(context.Background(), model.ConnectRequestDTO{
		WebSocket: ptrOf(true), WSPath: ptrOf("no-leading-slash"),
	})
	if got.Status != "failed" {
		t.Fatalf("非法 WS 路径应拒绝连接，实际 %+v", got)
	}
	if f.callCount() != 0 {
		t.Error("校验失败不应创建会话")
	}
}

// TestManagerWSExplicitFalseResetsStickyTrue 是本次 bug 的端到端回归守护：
// 先用 &true 连一次让 m.cfg.WebSocket 变 true，主动断开后再用 &false 连接，
// 必须把配置切回非 WS 模式；若把 &false 当成「未指定」则本测试会失败。
func TestManagerWSExplicitFalseResetsStickyTrue(t *testing.T) {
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

	first := m.Connect(context.Background(), model.ConnectRequestDTO{WebSocket: ptrOf(true)})
	if first.Status != "accepted" {
		t.Fatalf("首次连接结果 = %+v", first)
	}
	waitPhase(t, m, PhaseConnected, time.Second)
	if cfg := f.lastConfig(); !cfg.WebSocket {
		t.Fatal("首次连接应启用 WS")
	}
	m.mu.Lock()
	sticky := m.cfg.WebSocket
	m.mu.Unlock()
	if !sticky {
		t.Fatal("首次连接后 m.cfg.WebSocket 应为 true（前置条件）")
	}

	disconnected := m.Disconnect(context.Background())
	if disconnected.Status != "accepted" {
		t.Fatalf("断开结果 = %+v", disconnected)
	}
	waitPhase(t, m, PhaseIdle, time.Second)
	// 等后台会话真正退出（Disconnect 会清凭据，需在其收口后重新投递）。
	deadline := time.Now().Add(time.Second)
	for f.returnCount() < 1 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if f.returnCount() < 1 {
		t.Fatal("后台会话未在 1s 内退出")
	}
	m.SetCredential("pw-2")

	second := m.Connect(context.Background(), model.ConnectRequestDTO{WebSocket: ptrOf(false)})
	if second.Status != "accepted" {
		t.Fatalf("第二次连接结果 = %+v", second)
	}
	waitPhase(t, m, PhaseConnected, time.Second)
	if cfg := f.lastConfig(); cfg.WebSocket {
		t.Error("显式 &false 必须把会话配置切回非 WS 模式")
	}
	m.mu.Lock()
	final := m.cfg.WebSocket
	m.mu.Unlock()
	if final {
		t.Error("显式 &false 必须把 m.cfg.WebSocket 重置为 false")
	}
}
