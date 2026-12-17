package ui

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/auth"
	"github.com/govpn/ocserv-go-client/model"
)

// waitClosed 等待信号关闭；用于把"已进入退避"这类瞬间状态变成确定性断言点。
func waitClosed(t *testing.T, ch <-chan struct{}, desc string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatalf("等待超时: %s", desc)
	}
}

// TestConnectedPublishedWhileConnectBlocks 是本次修复的核心回归测试：
// 真实 Session.Connect 在链路保持期间永远阻塞，只有建链前发布 connected，
// /api/status 才可能返回 connected=true。
func TestConnectedPublishedWhileConnectBlocks(t *testing.T) {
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
		t.Fatalf("Connect = %+v", got)
	}
	waitUntil(t, func() bool {
		return f.callCount() == 1 && f.returnCount() == 0 && m.Snapshot().Connected
	}, time.Second, "Connect 阻塞中且已发布 connected")

	// Connect 确实还没返回——证明 connected 不是靠"连接成功后"回写得到的。
	if got := f.returnCount(); got != 0 {
		t.Fatalf("Connect 已返回 %d 次，未模拟出阻塞链路", got)
	}
	st := m.Snapshot()
	if st.Status != model.LinkStatusConnected || !st.Connected {
		t.Fatalf("阻塞期 Snapshot = %+v，期望 status=connected/connected=true", st)
	}
	if m.Phase() != PhaseConnected {
		t.Errorf("阻塞期阶段 = %s，期望 connected", m.Phase())
	}
	if st.ReconnectAttempt != 0 || st.LastError != "" {
		t.Errorf("阻塞期重连元数据应清零: %+v", st)
	}
	_ = m.Disconnect(context.Background())
}

// TestCleanConnectReturnIsAbnormalDisconnect 验证 Connect 干净返回 nil 时
// 进入重连而不是再次误标 connected；随后的失败覆盖掉此前提前发布的 connected。
func TestCleanConnectReturnIsAbnormalDisconnect(t *testing.T) {
	started := make(chan struct{})
	hold := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(hold) }) }
	t.Cleanup(release)
	withInstantBackoff(t, func(ctx context.Context, _ time.Duration) bool {
		select {
		case <-started:
		default:
			close(started)
		}
		<-hold
		return ctx.Err() == nil
	})

	var m *Manager
	var f *fakeSession
	m, f = newTestManager(t)
	m.mu.Lock()
	m.cfg.Reconnect.MaxAttempts = 1
	m.mu.Unlock()

	var published atomic.Bool
	f.beforeConnect = func() {
		if st := m.Snapshot(); st.Connected && st.Status == model.LinkStatusConnected {
			published.Store(true)
		}
	}
	if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "accepted" {
		t.Fatalf("Connect = %+v", got)
	}
	waitClosed(t, started, "Connect 干净返回后进入首次退避")

	if !published.Load() {
		t.Fatal("调用 Connect 之前未发布 connected")
	}
	if f.returnCount() == 0 {
		t.Fatal("首轮 Connect 应已返回")
	}
	st := m.Snapshot()
	if st.Status != model.LinkStatusReconnecting || st.Connected {
		t.Fatalf("干净返回后 Snapshot = %+v，期望 reconnecting/connected=false", st)
	}
	if st.ReconnectAttempt != 1 || st.ReconnectMaxAttempts != 1 {
		t.Errorf("重连序号 = %+v，期望 1/1", st)
	}
	if st.LastError == "" {
		t.Error("异常掉线应带脱敏原因")
	}

	release()
	waitPhase(t, m, PhaseIdle, time.Second)
	if got := f.callCount(); got != 2 {
		t.Errorf("Connect 次数 = %d，期望 2（首轮 + 1 次重连）", got)
	}
	if st := m.Snapshot(); st.Status != model.LinkStatusFailed || st.Connected {
		t.Errorf("耗尽后 Snapshot = %+v，期望 failed/connected=false", st)
	}
}

// TestUserIntentStopsReconnect 覆盖两种用户意图：ctx 取消（Disconnect）与
// Session 自报 UserInitiated 后干净返回 nil。两种情况都不得重连。
func TestUserIntentStopsReconnect(t *testing.T) {
	t.Run("context cancelled by Disconnect", func(t *testing.T) {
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
			t.Fatalf("Connect = %+v", got)
		}
		waitUntil(t, func() bool { return m.Snapshot().Connected }, time.Second, "发布 connected")
		if got := m.Disconnect(context.Background()); got.Status != "accepted" {
			t.Fatalf("Disconnect = %+v", got)
		}
		waitPhase(t, m, PhaseIdle, time.Second)
		time.Sleep(20 * time.Millisecond)

		if got := f.callCount(); got != 1 {
			t.Errorf("用户断开后 Connect 次数 = %d，期望 1（不重连）", got)
		}
		if st := m.Snapshot(); st.Connected || st.Status != "" {
			t.Errorf("断开后 Snapshot = %+v，期望链路态清空", st)
		}
	})

	t.Run("session reports user initiated with nil", func(t *testing.T) {
		m, f := newTestManager(t)
		block := make(chan struct{})
		f.block = block
		f.user = true // 模拟 Session 自己判定为用户主动断开
		if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "accepted" {
			t.Fatalf("Connect = %+v", got)
		}
		waitUntil(t, func() bool { return m.Snapshot().Connected }, time.Second, "发布 connected")

		close(block) // ctx 不取消，Connect 干净返回 nil
		waitPhase(t, m, PhaseIdle, time.Second)
		time.Sleep(20 * time.Millisecond)

		if got := f.callCount(); got != 1 {
			t.Errorf("UserInitiated 后 Connect 次数 = %d，期望 1（不重连）", got)
		}
		if st := m.Snapshot(); st.Connected {
			t.Errorf("UserInitiated 后不应仍为 connected: %+v", st)
		}
	})
}

// TestFailureOverridesPublishedConnected 验证提前发布的 connected 一定能被
// MarkFailed（确定性失败）/MarkReconnecting（可重试失败）覆盖，绝不残留假连接态。
func TestFailureOverridesPublishedConnected(t *testing.T) {
	t.Run("mark failed overrides connected", func(t *testing.T) {
		m, f := newTestManager(t)
		f.connectErrs = []error{auth.ErrAuthFailed}
		var published atomic.Bool
		f.beforeConnect = func() {
			if st := m.Snapshot(); st.Connected && st.Status == model.LinkStatusConnected {
				published.Store(true)
			}
		}
		if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "accepted" {
			t.Fatalf("Connect = %+v", got)
		}
		waitPhase(t, m, PhaseIdle, time.Second)

		if !published.Load() {
			t.Fatal("Connect 前未发布 connected，测试失去前提")
		}
		st := m.Snapshot()
		if st.Status != model.LinkStatusFailed || st.Connected {
			t.Errorf("认证失败后 Snapshot = %+v，期望 failed/connected=false", st)
		}
		if got := f.callCount(); got != 1 {
			t.Errorf("确定性失败不应重试，Connect 次数 = %d", got)
		}
	})

	t.Run("mark reconnecting overrides connected", func(t *testing.T) {
		started := make(chan struct{})
		var once sync.Once
		withInstantBackoff(t, func(ctx context.Context, _ time.Duration) bool {
			once.Do(func() { close(started) })
			<-ctx.Done() // 保持 reconnecting 快照，供断言观察
			return false
		})

		m, f := newTestManager(t)
		f.connectErrs = []error{errors.New("链路抖动")}
		var published atomic.Bool
		f.beforeConnect = func() {
			if m.Snapshot().Connected {
				published.Store(true)
			}
		}
		if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "accepted" {
			t.Fatalf("Connect = %+v", got)
		}
		waitClosed(t, started, "失败后进入退避")

		if !published.Load() {
			t.Fatal("Connect 前未发布 connected，测试失去前提")
		}
		st := m.Snapshot()
		if st.Status != model.LinkStatusReconnecting || st.Connected {
			t.Errorf("失败后 Snapshot = %+v，期望 reconnecting/connected=false", st)
		}
		if st.LastError == "" {
			t.Error("reconnecting 应保留脱敏原因")
		}
		_ = m.Disconnect(context.Background())
		waitPhase(t, m, PhaseIdle, time.Second)
	})
}

// TestPublishConnectedBeforeLinkGuards 验证建链前发布的竞态守卫：
// ctx 取消 / Disconnecting / Idle 阶段都不允许回写 connected。
func TestPublishConnectedBeforeLinkGuards(t *testing.T) {
	cases := []struct {
		name  string
		phase Phase
		ctx   func() (context.Context, context.CancelFunc)
	}{
		{"canceled context", PhaseConnecting, func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx, func() {}
		}},
		{"disconnecting phase", PhaseDisconnecting, func() (context.Context, context.CancelFunc) {
			return context.WithCancel(context.Background())
		}},
		{"idle phase", PhaseIdle, func() (context.Context, context.CancelFunc) {
			return context.WithCancel(context.Background())
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, f := newTestManager(t)
			m.mu.Lock()
			m.phase = tc.phase
			m.mu.Unlock()
			ctx, cancel := tc.ctx()
			defer cancel()

			if m.publishConnectedBeforeLink(ctx, f) {
				t.Fatal("应拒绝回写 connected")
			}
			if st := m.Snapshot(); st.Connected || st.Status != "" {
				t.Errorf("守卫拒绝后 Snapshot = %+v，期望链路态为空", st)
			}
			if got := m.Phase(); got != tc.phase {
				t.Errorf("阶段被误改 = %s，期望 %s", got, tc.phase)
			}
		})
	}

	t.Run("connecting phase publishes", func(t *testing.T) {
		m, f := newTestManager(t)
		m.mu.Lock()
		m.phase = PhaseConnecting
		m.mu.Unlock()
		if !m.publishConnectedBeforeLink(context.Background(), f) {
			t.Fatal("Connecting 阶段应允许发布")
		}
		if st := m.Snapshot(); !st.Connected || st.Status != model.LinkStatusConnected {
			t.Errorf("发布后 Snapshot = %+v", st)
		}
		if m.Phase() != PhaseConnected {
			t.Errorf("发布后阶段 = %s，期望 connected", m.Phase())
		}
	})
}
