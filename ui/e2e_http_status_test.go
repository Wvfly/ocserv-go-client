package ui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/web"
)

// e2eStatusEnvelope 对应桌面壳 api.Status() 实际消费的 HTTP 响应：
// {code, data, message}，data 即 /api/status 的 WebStatus JSON。
type e2eStatusEnvelope struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    struct {
		Connected        bool   `json:"connected"`
		Status           string `json:"status"`
		LastError        string `json:"last_error"`
		ReconnectAttempt int    `json:"reconnect_attempt"`
	} `json:"data"`
}

// newE2EStatusServer 用真实 web.New + 真实 Manager 构造 HTTP handler。
// 与桌面壳启动时把 ui.Manager 注入 web 的装配方式完全一致，因此 /api/status
// 读到的是 Manager.Snapshot()（经 reconnect.StatusProvider），不是任何 fake 的快照。
func newE2EStatusServer(t *testing.T, m *Manager) http.Handler {
	t.Helper()
	srv, err := web.New(config.WebConfig{
		Listen: config.DefaultWebListen,
		Port:   18080,
		Token:  "", // 关闭鉴权：本测试只验证状态读取链路
	}, m, m)
	if err != nil {
		t.Fatalf("web.New 失败: %v", err)
	}
	return srv.Handler()
}

// e2eGetStatus 打真实 GET /api/status 并解析 JSON 信封。
func e2eGetStatus(t *testing.T, h http.Handler) e2eStatusEnvelope {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/status", strings.NewReader(""))
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var env e2eStatusEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("解析 /api/status JSON 失败: %v, body=%s", err, rec.Body.String())
	}
	if env.Code != 0 {
		t.Fatalf("/api/status code = %d（期望 0）, body=%s", env.Code, rec.Body.String())
	}
	// 同时确认 wire 上真的存在 connected/status 键，避免零值默认蒙混过关。
	var raw struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("解析 /api/status 原始 JSON 失败: %v", err)
	}
	for _, key := range []string{"connected", "status"} {
		if _, ok := raw.Data[key]; !ok {
			t.Fatalf("/api/status data 缺少 JSON 键 %q: %s", key, rec.Body.String())
		}
	}
	return env
}

// TestE2EStatusOverHTTPConnectedWhileLinkAlive 是本次修复最关键的一层证据：
// 真实 Session.Connect 在链路存活期永远阻塞，桌面壳只能靠 /api/status 判断切页。
// 本测试完全通过 HTTP 层观察，不读 Manager.Snapshot()。
func TestE2EStatusOverHTTPConnectedWhileLinkAlive(t *testing.T) {
	// Arrange: fake SessionLike 阻塞在 channel 上，模拟链路存活中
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
	h := newE2EStatusServer(t, m)

	// Act
	if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "accepted" {
		t.Fatalf("Connect = %+v", got)
	}

	// Assert: 仅在链路仍阻塞、Connect 尚未返回时，从 HTTP 读到 connected=true
	waitUntil(t, func() bool {
		return f.callCount() == 1 && f.returnCount() == 0 && e2eGetStatus(t, h).Data.Connected
	}, time.Second, "Connect 阻塞期间 /api/status 已返回 connected=true")

	st := e2eGetStatus(t, h)
	if st.Data.Status != model.LinkStatusConnected || !st.Data.Connected {
		t.Fatalf("/api/status data = %+v, 期望 status=connected / connected=true", st.Data)
	}
	if st.Data.LastError != "" || st.Data.ReconnectAttempt != 0 {
		t.Errorf("链路保持期不应有重连元数据: %+v", st.Data)
	}
	if got := f.returnCount(); got != 0 {
		t.Fatalf("Connect 已返回 %d 次，未模拟出链路存活（测试前提失效）", got)
	}
	if m.Phase() != PhaseConnected {
		t.Errorf("阶段 = %s，期望 connected", m.Phase())
	}
	_ = m.Disconnect(context.Background())
}

// TestE2EStatusOverHTTPCleanReturnGoesReconnecting 反向验证：
// Connect 干净返回 nil（链路终止）后，HTTP 层必须立刻不再报告 connected，
// 并归一为带脱敏原因的异常掉线进入 reconnecting / failed。
// LastError 非空断言是"nil 未被当成成功"的关键探针（见变异测试 3）。
func TestE2EStatusOverHTTPCleanReturnGoesReconnecting(t *testing.T) {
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
		<-hold // 把 reconnecting 快照钉住，供 HTTP 断言观察
		return ctx.Err() == nil
	})

	m, f := newTestManager(t)
	m.mu.Lock()
	m.cfg.Reconnect.MaxAttempts = 1
	m.mu.Unlock()
	h := newE2EStatusServer(t, m)

	if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "accepted" {
		t.Fatalf("Connect = %+v", got)
	}
	waitClosed(t, started, "Connect 干净返回后进入首次退避")

	// 链路终止后：HTTP 层 connected=false 且 status=reconnecting
	st := e2eGetStatus(t, h)
	if st.Data.Connected {
		t.Fatalf("Connect 返回后 /api/status 仍 connected=true: %+v", st.Data)
	}
	if st.Data.Status != model.LinkStatusReconnecting {
		t.Fatalf("Connect 返回后 /api/status status = %q，期望 reconnecting", st.Data.Status)
	}
	if strings.TrimSpace(st.Data.LastError) == "" {
		t.Fatalf("干净返回必须归一为异常掉线并带脱敏原因，/api/status data = %+v", st.Data)
	}
	if f.returnCount() == 0 {
		t.Fatal("首轮 Connect 应已返回")
	}

	// 放行退避，最后一轮耗尽后进入 failed 终态
	release()
	waitPhase(t, m, PhaseIdle, time.Second)
	st = e2eGetStatus(t, h)
	if st.Data.Connected || st.Data.Status != model.LinkStatusFailed {
		t.Errorf("耗尽后 /api/status = %+v，期望 failed / connected=false", st.Data)
	}
	if got := f.callCount(); got != 2 {
		t.Errorf("Connect 次数 = %d，期望 2（首轮 + 1 次重连）", got)
	}
}

// TestE2EStatusOverHTTPUserDisconnectDoesNotReconnect 反向验证用户意图：
// Disconnect 取消 ctx 后不重连（连接次数=1），HTTP 层链路态被清空。
func TestE2EStatusOverHTTPUserDisconnectDoesNotReconnect(t *testing.T) {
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
	h := newE2EStatusServer(t, m)

	if got := m.Connect(context.Background(), model.ConnectRequestDTO{}); got.Status != "accepted" {
		t.Fatalf("Connect = %+v", got)
	}
	waitUntil(t, func() bool { return e2eGetStatus(t, h).Data.Connected }, time.Second, "先发布 connected")
	if st := e2eGetStatus(t, h); !st.Data.Connected || st.Data.Status != model.LinkStatusConnected {
		t.Fatalf("断开前 /api/status = %+v", st.Data)
	}

	if got := m.Disconnect(context.Background()); got.Status != "accepted" {
		t.Fatalf("Disconnect = %+v", got)
	}
	waitPhase(t, m, PhaseIdle, time.Second)
	time.Sleep(20 * time.Millisecond) // 让后台 goroutine 彻底收口

	st := e2eGetStatus(t, h)
	if st.Data.Connected || st.Data.Status != "" {
		t.Errorf("用户断开后 /api/status = %+v，期望链路态清空", st.Data)
	}
	if got := f.callCount(); got != 1 {
		t.Errorf("用户主动断开后 Connect 次数 = %d，期望 1（不重连）", got)
	}
	if !f.wasRequested() {
		t.Error("Disconnect 应调用 Session.RequestDisconnect")
	}
}
