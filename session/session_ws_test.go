package session

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/cstp"
	"github.com/govpn/ocserv-go-client/tlsutil"
)

// stubTunnel 同时满足 wsHandshaker 与 cstpConnector，便于统计降级分支是否命中。
type stubTunnel struct {
	kind         string
	resp         *http.Response
	handshakeErr error
	connectResp  *http.Response
	connectErr   error
	closed       bool
	pings        chan struct{}
}

func (s *stubTunnel) ReadFrame() (*cstp.Frame, error) { return nil, io.EOF }
func (s *stubTunnel) WriteFrame(*cstp.Frame) error    { return nil }
func (s *stubTunnel) Close() error {
	s.closed = true
	return nil
}
func (s *stubTunnel) Conn() *utls.UConn { return nil }
func (s *stubTunnel) MTU() int          { return 1406 }
func (s *stubTunnel) Kind() string      { return s.kind }
func (s *stubTunnel) DoWSHandshake(string) (*http.Response, error) {
	return s.resp, s.handshakeErr
}
func (s *stubTunnel) DoConnect(*http.Request) (*http.Response, error) {
	return s.connectResp, s.connectErr
}
func (s *stubTunnel) Ping() error {
	if s.pings != nil {
		select {
		case s.pings <- struct{}{}:
		default:
		}
	}
	return nil
}

// dialCounts 统计各分支命中次数。
type dialCounts struct {
	dial int
	ws   int
	cstp int
}

// stubTunnelDeps 注入隧道依赖，返回计数指针；t.Cleanup 自动还原全局 hook。
func stubTunnelDeps(t *testing.T, wsTun, cstpTun *stubTunnel, firstDialErr error) *dialCounts {
	t.Helper()
	oldDial, oldNewWS, oldNewCSTP := sessionDialTunnelConn, sessionNewWSTunnel, sessionNewCSTPTunnel
	counts := &dialCounts{}
	sessionDialTunnelConn = func(_ context.Context, _ string, _ string,
		_ *tlsutil.FingerprintProfile, _ *tls.Config) (*utls.UConn, error) {
		counts.dial++
		if counts.dial == 1 && firstDialErr != nil {
			return nil, firstDialErr
		}
		return nil, nil
	}
	sessionNewWSTunnel = func(_ *utls.UConn, _ int, _ *config.Config) wsHandshaker {
		counts.ws++
		return wsTun
	}
	sessionNewCSTPTunnel = func(_ *utls.UConn, _ int) cstpConnector {
		counts.cstp++
		return cstpTun
	}
	t.Cleanup(func() {
		sessionDialTunnelConn, sessionNewWSTunnel, sessionNewCSTPTunnel = oldDial, oldNewWS, oldNewCSTP
	})
	return counts
}

// wsOKResponse 返回带必要 X-CSTP-* 头的 101 响应（供 ParseConnectResponse 使用）。
func wsOKResponse() *http.Response {
	h := http.Header{}
	h.Set("X-CSTP-Address", "10.9.0.7")
	h.Set("X-CSTP-MTU", "1406")
	return &http.Response{
		StatusCode: http.StatusSwitchingProtocols,
		Status:     "101 Switching Protocols",
		Header:     h,
		Body:       http.NoBody,
	}
}

// cstpOKResponse 返回传统 CONNECT 200 响应。
func cstpOKResponse() *http.Response {
	h := http.Header{}
	h.Set("X-CSTP-Address", "10.0.0.9")
	h.Set("X-CSTP-MTU", "1406")
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     h,
		Body:       http.NoBody,
	}
}

func wsTestSession(enabled, fallback bool) *Session {
	cfg := config.Default()
	cfg.Server = "vpn.example.com"
	cfg.WebSocket = enabled
	cfg.WSFallback = fallback
	return New(cfg)
}

// TestDialTunnelSelectsWS 开启 WS 时优先建立 WSTunnel，不触碰传统 CONNECT。
func TestDialTunnelSelectsWS(t *testing.T) {
	wsTun := &stubTunnel{kind: "websocket", resp: wsOKResponse()}
	ct := &stubTunnel{kind: "cstp", connectResp: cstpOKResponse()}
	counts := stubTunnelDeps(t, wsTun, ct, nil)
	s := wsTestSession(true, true)

	tun, tc, err := s.dialTunnel(context.Background(), "https://vpn.example.com:443", "vpn.example.com", "webvpn=TOKEN")
	if err != nil {
		t.Fatalf("dialTunnel 失败: %v", err)
	}
	if tun.Kind() != "websocket" || tc.Info.Address.String() != "10.9.0.7" {
		t.Errorf("返回的隧道/配置异常: kind=%s addr=%v", tun.Kind(), tc.Info.Address)
	}
	if counts.ws != 1 || counts.cstp != 0 {
		t.Errorf("应只走 WS: ws=%d cstp=%d", counts.ws, counts.cstp)
	}
}

// TestWSFallbackBranches 404 / bad-subprotocol / decoy200 / 网络失败都应降级 CONNECT。
func TestWSFallbackBranches(t *testing.T) {
	cases := []struct {
		name         string
		firstDialErr error
		wsErr        error
	}{
		{name: "404", wsErr: &cstp.WSHandshakeError{Kind: cstp.WSErrUnavailable, StatusCode: 404}},
		{name: "bad-subprotocol", wsErr: &cstp.WSHandshakeError{
			Kind: cstp.WSErrSubprotocol, StatusCode: 400, Expected: "chat.v1", Actual: "chat.v2",
		}},
		{name: "decoy200", wsErr: &cstp.WSHandshakeError{Kind: cstp.WSErrUnavailable, StatusCode: 200}},
		{name: "network-error", firstDialErr: tlsutil.ErrNetwork},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wsTun := &stubTunnel{kind: "websocket", handshakeErr: tc.wsErr}
			ct := &stubTunnel{kind: "cstp", connectResp: cstpOKResponse()}
			counts := stubTunnelDeps(t, wsTun, ct, tc.firstDialErr)
			s := wsTestSession(true, true)

			tun, cfg, err := s.dialTunnel(context.Background(), "https://vpn.example.com:443", "vpn.example.com", "webvpn=TOKEN")
			if err != nil {
				t.Fatalf("降级后应成功: %v", err)
			}
			if tun.Kind() != "cstp" || cfg.Info.Address.String() != "10.0.0.9" {
				t.Errorf("未走传统 CONNECT: kind=%s addr=%v", tun.Kind(), cfg.Info.Address)
			}
			if counts.cstp != 1 {
				t.Errorf("CONNECT 调用次数 = %d, 期望 1", counts.cstp)
			}
		})
	}
}

// TestNoFallbackOnCookieInvalid 503 cookie-invalid 不降级，直接返回认证错误。
func TestNoFallbackOnCookieInvalid(t *testing.T) {
	wsTun := &stubTunnel{kind: "websocket", handshakeErr: &cstp.WSHandshakeError{
		Kind: cstp.WSErrCookieInvalid, StatusCode: 503, Detail: "cookie/session 校验失败",
	}}
	ct := &stubTunnel{kind: "cstp", connectResp: cstpOKResponse()}
	counts := stubTunnelDeps(t, wsTun, ct, nil)
	s := wsTestSession(true, true)

	_, _, err := s.dialTunnel(context.Background(), "https://vpn.example.com:443", "vpn.example.com", "webvpn=TOKEN")
	if err == nil {
		t.Fatal("cookie-invalid 应直接报错")
	}
	var wsErr *cstp.WSHandshakeError
	if !errors.As(err, &wsErr) || wsErr.Kind != cstp.WSErrCookieInvalid {
		t.Errorf("应返回 cookie-invalid 错误, 实际: %v", err)
	}
	if counts.cstp != 0 {
		t.Errorf("cookie-invalid 禁止降级, 实际 CONNECT 调用 %d 次", counts.cstp)
	}
}

// TestNoFallbackOnBadRequest 400 bad-request 属服务端实现异常，不降级。
func TestNoFallbackOnBadRequest(t *testing.T) {
	wsTun := &stubTunnel{kind: "websocket", handshakeErr: &cstp.WSHandshakeError{
		Kind: cstp.WSErrBadRequest, StatusCode: 400,
	}}
	ct := &stubTunnel{kind: "cstp", connectResp: cstpOKResponse()}
	counts := stubTunnelDeps(t, wsTun, ct, nil)
	s := wsTestSession(true, true)

	_, _, err := s.dialTunnel(context.Background(), "https://vpn.example.com:443", "vpn.example.com", "webvpn=TOKEN")
	if err == nil || counts.cstp != 0 {
		t.Fatalf("bad-request 不应降级: err=%v cstp=%d", err, counts.cstp)
	}
}

// TestNoFallbackWhenDisabled --ws-fallback=false 时任何 WS 失败都报错。
func TestNoFallbackWhenDisabled(t *testing.T) {
	cases := []error{
		&cstp.WSHandshakeError{Kind: cstp.WSErrUnavailable, StatusCode: 404},
		&cstp.WSHandshakeError{Kind: cstp.WSErrSubprotocol, StatusCode: 400, Expected: "chat.v1", Actual: "chat.v2"},
	}
	for _, wsErr := range cases {
		wsTun := &stubTunnel{kind: "websocket", handshakeErr: wsErr}
		ct := &stubTunnel{kind: "cstp", connectResp: cstpOKResponse()}
		counts := stubTunnelDeps(t, wsTun, ct, nil)
		s := wsTestSession(true, false)

		_, _, err := s.dialTunnel(context.Background(), "https://vpn.example.com:443", "vpn.example.com", "webvpn=TOKEN")
		if err == nil {
			t.Fatalf("WSFallback=false 时 WS 失败应报错: %v", wsErr)
		}
		if counts.cstp != 0 {
			t.Errorf("WSFallback=false 禁止降级, 实际 CONNECT 调用 %d 次", counts.cstp)
		}
		if strings.Contains(wsErr.Error(), "chat.v1") && !strings.Contains(err.Error(), "chat.v1") {
			t.Errorf("版本不匹配错误应打印期望/实际子协议: %v", err)
		}
	}
}

// TestDialTunnelWebSocketDisabled 关闭 WS 时完全没有 WS 探测，逐字走 CONNECT。
func TestDialTunnelWebSocketDisabled(t *testing.T) {
	wsTun := &stubTunnel{kind: "websocket", resp: wsOKResponse()}
	ct := &stubTunnel{kind: "cstp", connectResp: cstpOKResponse()}
	counts := stubTunnelDeps(t, wsTun, ct, nil)
	s := wsTestSession(false, true)

	tun, _, err := s.dialTunnel(context.Background(), "https://vpn.example.com:443", "vpn.example.com", "webvpn=TOKEN")
	if err != nil {
		t.Fatalf("dialTunnel 失败: %v", err)
	}
	if tun.Kind() != "cstp" || counts.ws != 0 || counts.cstp != 1 {
		t.Errorf("WebSocket=false 零回归失败: kind=%s ws=%d cstp=%d", tun.Kind(), counts.ws, counts.cstp)
	}
}

// TestWSFallbackOn101HeaderParseFailure 验证直接使用 tryWSTunnel 第 4 返回值：
// 101 头缺 X-CSTP-Address 时 tryWSTunnel 返回可降级=true，必须落到 CONNECT。
func TestWSFallbackOn101HeaderParseFailure(t *testing.T) {
	invalid := &http.Response{
		StatusCode: http.StatusSwitchingProtocols,
		Status:     "101 Switching Protocols",
		Header:     http.Header{}, // 无 X-CSTP-*，ParseConnectResponse 失败
		Body:       http.NoBody,
	}
	wsTun := &stubTunnel{kind: "websocket", resp: invalid}
	ct := &stubTunnel{kind: "cstp", connectResp: cstpOKResponse()}
	counts := stubTunnelDeps(t, wsTun, ct, nil)
	s := wsTestSession(true, true)

	tun, cfg, err := s.dialTunnel(context.Background(), "https://vpn.example.com:443", "vpn.example.com", "webvpn=TOKEN")
	if err != nil {
		t.Fatalf("101 头解析失败应降级 CONNECT: %v", err)
	}
	if tun.Kind() != "cstp" || cfg.Info.Address.String() != "10.0.0.9" || counts.cstp != 1 {
		t.Errorf("未正确降级: kind=%s cstp=%d", tun.Kind(), counts.cstp)
	}
}

// TestWSPingLoopScheduledAndStops 验证短周期 ticker 确实调用 Ping，
// 且 ctx 取消后协程退出（done 关闭），不再产生后续 ping。
func TestWSPingLoopScheduledAndStops(t *testing.T) {
	s := wsTestSession(true, true)
	tun := &stubTunnel{kind: "websocket", pings: make(chan struct{}, 16)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s.startWSPingLoopWithInterval(ctx, tun, 20*time.Millisecond)
	select {
	case <-tun.pings:
	case <-time.After(time.Second):
		t.Fatal("WSPingInterval 未触发 Ping()")
	}
	done := s.wsPingLoopDone()
	if done == nil {
		t.Fatal("保活协程未登记 done 信号")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ctx 取消后保活协程未退出（goroutine 泄漏）")
	}
	// 清空退出前可能已排队的一次 ping，再确认不再新增。
	for {
		select {
		case <-tun.pings:
			continue
		default:
		}
		break
	}
	time.Sleep(60 * time.Millisecond)
	if len(tun.pings) != 0 {
		t.Errorf("协程退出后仍有 %d 次 ping", len(tun.pings))
	}
}

// TestWSPingLoopDisabled 验证 interval=0 与非 WS 隧道都不会启动保活协程。
func TestWSPingLoopDisabled(t *testing.T) {
	s := wsTestSession(true, true)
	s.cfg.WSPingInterval = 0
	s.startWSPingLoop(context.Background(), &stubTunnel{kind: "websocket"})
	if s.wsPingLoopDone() != nil {
		t.Error("ws-ping-interval=0 不应启动保活协程")
	}

	s.cfg.WSPingInterval = 25
	s.startWSPingLoop(context.Background(), &stubTunnel{kind: "cstp"})
	if s.wsPingLoopDone() != nil {
		t.Error("非 WS 隧道不应启动保活协程")
	}
}

// TestStopWSPingLoopIdempotent 验证 stop 可重复调用且协程退出。
func TestStopWSPingLoopIdempotent(t *testing.T) {
	s := wsTestSession(true, true)
	tun := &stubTunnel{kind: "websocket", pings: make(chan struct{}, 16)}
	s.startWSPingLoopWithInterval(context.Background(), tun, time.Hour)
	done := s.wsPingLoopDone()
	s.stopWSPingLoop()
	s.stopWSPingLoop()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stopWSPingLoop 后保活协程未退出")
	}
}
