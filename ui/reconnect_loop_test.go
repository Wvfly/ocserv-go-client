package ui

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/auth"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/reconnect"
)

func waitUntil(t *testing.T, cond func() bool, timeout time.Duration, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("等待超时: %s", desc)
}

func withInstantBackoff(t *testing.T, fn func(context.Context, time.Duration) bool) {
	t.Helper()
	old := waitBackoffFn
	waitBackoffFn = fn
	t.Cleanup(func() { waitBackoffFn = old })
}

func TestReconnectFirstSuccessMarksConnected(t *testing.T) {
	m, f := newTestManager(t)
	// Connect 返回即断线；只有它仍阻塞（链路保持中）才是"连接成功"。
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
	waitUntil(t, func() bool { return f.callCount() == 1 && f.returnCount() == 0 }, time.Second, "Connect 进入阻塞")
	if f.returnCount() != 0 {
		t.Fatal("Connect 不应在链路保持期间返回")
	}

	st := m.Snapshot()
	if st.Status != model.LinkStatusConnected || !st.Connected {
		t.Errorf("Snapshot = %+v，期望 connected（Connect 仍在阻塞）", st)
	}
	if st.ReconnectAttempt != 0 || st.LastError != "" {
		t.Errorf("连接保持期重连元数据应清零: %+v", st)
	}
	if pw := f.seenPasswords(); len(pw) != 1 || pw[0] != "pw-1" {
		t.Errorf("首轮密码 = %v，期望 [pw-1]", pw)
	}
	_ = m.Disconnect(context.Background())
}

func TestReconnectMarksReconnectingWithAttemptAndStatus(t *testing.T) {
	var mu sync.Mutex
	var m *Manager
	observed := make([]model.WebStatus, 0, 4)
	withInstantBackoff(t, func(_ context.Context, d time.Duration) bool {
		mu.Lock()
		observed = append(observed, m.Snapshot())
		mu.Unlock()
		if d <= 0 {
			t.Errorf("退避时长应大于 0，实际 %s", d)
		}
		return true
	})

	var f *fakeSession
	m, f = newTestManager(t)
	// nil 现在表示"异常掉线"而不是连接成功，因此用两次真实失败 + max=2
	// 构造确定性的两轮退避，随后进入 failed 终态。
	m.mu.Lock()
	m.cfg.Reconnect.MaxAttempts = 2
	m.mu.Unlock()
	f.connectErrs = []error{errors.New("网络中断"), errors.New("链路超时")}
	if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "accepted" {
		t.Fatalf("Connect = %+v", got)
	}
	waitPhase(t, m, PhaseIdle, time.Second)
	if got := f.callCount(); got != 3 {
		t.Errorf("Connect 次数 = %d，期望 3（首轮 + 2 次重连）", got)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(observed) != 2 {
		t.Fatalf("退避次数 = %d，期望 2", len(observed))
	}
	for i, st := range observed {
		if st.Status != model.LinkStatusReconnecting || st.Connected {
			t.Errorf("第 %d 次退避状态 = %q connected=%v", i+1, st.Status, st.Connected)
		}
		if st.ReconnectAttempt != i+1 {
			t.Errorf("第 %d 次退避 reconnect_attempt = %d", i+1, st.ReconnectAttempt)
		}
		if st.ReconnectMaxAttempts != 2 {
			t.Errorf("第 %d 次退避 max = %d", i+1, st.ReconnectMaxAttempts)
		}
		if st.LastError == "" || strings.Contains(st.LastError, "password") {
			t.Errorf("第 %d 次退避 last_error = %q", i+1, st.LastError)
		}
	}
}

func TestReconnectExhaustedMarksFailedAndClearsCredential(t *testing.T) {
	withInstantBackoff(t, func(_ context.Context, _ time.Duration) bool { return true })
	m, f := newTestManager(t)
	m.mu.Lock()
	m.cfg.Reconnect.MaxAttempts = 2
	m.mu.Unlock()
	errBoom := errors.New("password=super-secret 链路中断")
	f.connectErrs = make([]error, 10)
	for i := range f.connectErrs {
		f.connectErrs[i] = errBoom
	}

	if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "accepted" {
		t.Fatalf("Connect = %+v", got)
	}
	waitUntil(t, func() bool { return f.callCount() == 3 }, time.Second, "首轮 + 2 次重连")
	waitPhase(t, m, PhaseIdle, time.Second)

	st := m.Snapshot()
	if st.Status != model.LinkStatusFailed {
		t.Errorf("耗尽后状态 = %q，期望 failed", st.Status)
	}
	if strings.Contains(st.LastError, "super-secret") {
		t.Errorf("last_error 泄漏密码: %q", st.LastError)
	}
	if st.LastError == "" {
		t.Error("耗尽后应保留脱敏原因")
	}
	if _, ok := m.cred.Snapshot(); ok {
		t.Error("耗尽后应清空内存凭据")
	}
	if f.callCount() != 3 {
		t.Errorf("连接次数 = %d，期望 3（首轮 + 2 次重连）", f.callCount())
	}
}

func TestReconnectUserDisconnectStopsImmediately(t *testing.T) {
	withInstantBackoff(t, func(_ context.Context, _ time.Duration) bool { return true })
	m, f := newTestManager(t)
	f.connectErrs = []error{reconnect.ErrUserDisconnect, nil, nil}

	if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "accepted" {
		t.Fatalf("Connect = %+v", got)
	}
	waitUntil(t, func() bool { return f.callCount() >= 1 && m.Phase() == PhaseIdle }, time.Second, "用户断开后回到 idle")

	time.Sleep(20 * time.Millisecond)
	if got := f.callCount(); got != 1 {
		t.Errorf("用户断开后不应继续重连，实际连接次数 %d", got)
	}
	if _, ok := m.cred.Snapshot(); ok {
		t.Error("用户断开后应清空内存凭据")
	}
}

func TestReconnectReinjectsPasswordEveryRound(t *testing.T) {
	var m *Manager
	withInstantBackoff(t, func(_ context.Context, _ time.Duration) bool {
		m.SetCredential("pw-2") // GUI 在退避期间投递新密码
		return true
	})
	var f *fakeSession
	m, f = newTestManager(t)
	block := make(chan struct{})
	f.block = block
	f.blockFromCall = 2 // 首轮失败，第二轮连上并保持
	f.connectErrs = []error{errors.New("掉线")}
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
	waitPhase(t, m, PhaseConnected, time.Second)
	waitUntil(t, func() bool { return f.callCount() == 2 && f.returnCount() == 1 }, time.Second, "第二轮已进入保持期")

	pw := f.seenPasswords()
	if len(pw) != 2 || pw[0] != "pw-1" || pw[1] != "pw-2" {
		t.Errorf("每轮密码 = %v，期望 [pw-1 pw-2]", pw)
	}
	cfg := f.lastConfig()
	if cfg.Password != "pw-2" {
		t.Errorf("第二轮注入密码 = %q，期望 pw-2", cfg.Password)
	}
	_ = m.Disconnect(context.Background())
}

func TestReconnectCancelDuringBackoff(t *testing.T) {
	var m *Manager
	withInstantBackoff(t, func(ctx context.Context, _ time.Duration) bool {
		_ = m.Disconnect(context.Background())
		return ctx.Err() == nil
	})
	var f *fakeSession
	m, f = newTestManager(t)
	f.connectErrs = []error{errors.New("掉线"), nil}

	if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "accepted" {
		t.Fatalf("Connect = %+v", got)
	}
	waitUntil(t, func() bool { return m.Phase() == PhaseIdle }, time.Second, "退避期断开后回到 idle")

	if got := f.callCount(); got != 1 {
		t.Errorf("退避期被断开后不应再连接，实际次数 %d", got)
	}
	if _, ok := m.cred.Snapshot(); ok {
		t.Error("退避期断开后应清空凭据")
	}
}

func TestReconnectAuthFailureShortCircuits(t *testing.T) {
	withInstantBackoff(t, func(_ context.Context, _ time.Duration) bool { return true })
	m, f := newTestManager(t)
	f.connectErrs = []error{auth.ErrAuthFailed, nil, nil}

	if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "accepted" {
		t.Fatalf("Connect = %+v", got)
	}
	waitUntil(t, func() bool { return m.Phase() == PhaseIdle }, time.Second, "认证失败后回到 idle")

	if got := f.callCount(); got != 1 {
		t.Errorf("认证失败不应重试，实际连接次数 %d", got)
	}
	if st := m.Snapshot(); st.Status != model.LinkStatusFailed {
		t.Errorf("认证失败状态 = %q，期望 failed", st.Status)
	}
}
