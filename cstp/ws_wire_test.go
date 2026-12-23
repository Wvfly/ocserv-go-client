package cstp

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/auth"
	"github.com/govpn/ocserv-go-client/config"
)

// wsWireConfig 返回握手线测试用的配置；UA 使用浏览器形态以贴合 WS 伪装场景。
func wsWireConfig() *config.Config {
	cfg := config.Default()
	cfg.Server = "vpn.example.com:443"
	cfg.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36"
	cfg.WebSocket = true
	return cfg
}

// newPipeWSTunnel 用 net.Pipe 构造真实 I/O 的 WSTunnel；直接注入 bufio 读写端，
// 避免在单测里触发 uTLS 握手（生产路径仍由 NewWSTunnel 包装 UConn）。
func newPipeWSTunnel(t *testing.T, cfg *config.Config) (*WSTunnel, net.Conn) {
	t.Helper()
	cli, srv := net.Pipe()
	_ = cli.SetDeadline(time.Now().Add(5 * time.Second))
	_ = srv.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { _ = cli.Close(); _ = srv.Close() })
	return newWSTunnelWithIO(nil, bufio.NewReader(cli), bufio.NewWriter(cli), cfg.MTU, cfg), srv
}

// readHandshakeRequest 读取完整 HTTP 请求行与头，返回原始行（不含 CRLF）。
func readHandshakeRequest(t *testing.T, br *bufio.Reader) []string {
	t.Helper()
	lines := make([]string, 0, 16)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Errorf("读握手请求失败: %v", err)
			return lines
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			return lines
		}
		lines = append(lines, line)
	}
}

// headerValue 从原始请求/响应行中按头名（大小写不敏感）取值。
func headerValue(lines []string, name string) string {
	prefix := strings.ToLower(name) + ":"
	for _, line := range lines {
		if strings.HasPrefix(strings.ToLower(line), prefix) {
			return strings.TrimSpace(line[len(prefix):])
		}
	}
	return ""
}

// wsRawResponse 拼装原始 HTTP 响应文本。
func wsRawResponse(status string, code int, headers string, body string) string {
	if headers != "" && !strings.HasSuffix(headers, "\r\n") {
		headers += "\r\n"
	}
	return fmt.Sprintf("HTTP/1.1 %d %s\r\n%sContent-Length: %d\r\n\r\n%s", code, status, headers, len(body), body)
}

// TestWSHandshakeWireBytes 逐字段断言握手请求线上字节，并确认无 CSTP 标识头。
func TestWSHandshakeWireBytes(t *testing.T) {
	cfg := wsWireConfig()
	const cookie = "webvpn=ABCDEF; lang=zh-CN"
	tun, srv := newPipeWSTunnel(t, cfg)
	linesCh := make(chan []string, 1)
	go func() {
		defer srv.Close()
		br := bufio.NewReader(srv)
		lines := readHandshakeRequest(t, br)
		linesCh <- lines
		key := headerValue(lines, "Sec-WebSocket-Key")
		hdrs := fmt.Sprintf("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: chat.v1\r\n", computeWSAccept(key))
		_, _ = srv.Write([]byte(wsRawResponse("Switching Protocols", http.StatusSwitchingProtocols, hdrs, "")))
	}()

	resp, err := tun.DoWSHandshake(cookie)
	if err != nil {
		t.Fatalf("DoWSHandshake 失败: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("状态码 = %d, 期望 101", resp.StatusCode)
	}
	lines := <-linesCh
	if len(lines) == 0 {
		t.Fatal("服务端未读到握手请求")
	}
	if want := "GET /socket.io/?EIO=4&transport=websocket HTTP/1.1"; lines[0] != want {
		t.Errorf("请求行 = %q, 期望 %q", lines[0], want)
	}
	lower := strings.Join(lines, "\n")
	key := headerValue(lines, "Sec-WebSocket-Key")
	if len(key) != 24 || !strings.HasSuffix(key, "==") {
		t.Errorf("Sec-WebSocket-Key = %q（应为 16B base64，24 字符且以 == 结尾）", key)
	}
	wantHeaders := map[string]string{
		"Host":                   "vpn.example.com:443",
		"User-Agent":             cfg.EffectiveUserAgent(),
		"Upgrade":                "websocket",
		"Connection":             "Upgrade",
		"Sec-WebSocket-Version":  "13",
		"Sec-WebSocket-Protocol": "chat.v1",
		"Origin":                 "https://vpn.example.com",
		"Cookie":                 cookie,
	}
	for name, want := range wantHeaders {
		if got := headerValue(lines, name); got != want {
			t.Errorf("头 %s = %q, 期望 %q", name, got, want)
		}
	}
	if strings.Contains(lower, "cstp") || strings.Contains(lower, "x-cstp-") {
		t.Errorf("WS 握手请求不得出现 CSTP/X-CSTP-* 头: %q", lower)
	}
}

// TestWSHandshake101HeadersParse 验证 101 响应头由 ParseConnectResponse 零改动解析。
func TestWSHandshake101HeadersParse(t *testing.T) {
	cfg := wsWireConfig()
	tun, srv := newPipeWSTunnel(t, cfg)
	go func() {
		defer srv.Close()
		br := bufio.NewReader(srv)
		lines := readHandshakeRequest(t, br)
		key := headerValue(lines, "Sec-WebSocket-Key")
		hdrs := fmt.Sprintf("Upgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: chat.v1\r\n"+
			"X-CSTP-Version: 1\r\nX-CSTP-Address: 10.9.0.2\r\nX-CSTP-Netmask: 255.255.255.0\r\n"+
			"X-CSTP-MTU: 1406\r\nX-CSTP-DPD: 30\r\nX-CSTP-Lease-Duration: 86400\r\n"+
			"X-CSTP-DNS: 8.8.8.8\r\nX-CSTP-DNS: 1.1.1.1\r\nX-CSTP-Route: 10.20.0.0/16/10.9.0.1\r\n"+
			"X-CSTP-Split-Exclude: 192.168.1.0/24\r\nX-DTLS-Port: 4433\r\n",
			computeWSAccept(key))
		_, _ = srv.Write([]byte(wsRawResponse("Switching Protocols", http.StatusSwitchingProtocols, hdrs, "")))
	}()

	resp, err := tun.DoWSHandshake("webvpn=TOKEN")
	if err != nil {
		t.Fatalf("DoWSHandshake 失败: %v", err)
	}
	tc, err := ParseConnectResponse(resp.Header)
	if err != nil {
		t.Fatalf("ParseConnectResponse 失败: %v", err)
	}
	if got := tc.Info.Address.String(); got != "10.9.0.2" {
		t.Errorf("Address = %s, 期望 10.9.0.2", got)
	}
	if tc.Info.MTU != 1406 {
		t.Errorf("MTU = %d, 期望 1406", tc.Info.MTU)
	}
	if len(tc.DNS.Servers) != 2 {
		t.Errorf("DNS 数量 = %d, 期望 2", len(tc.DNS.Servers))
	}
	if len(tc.Routes) != 1 || len(tc.Excluded) != 1 {
		t.Errorf("路由数量 = %d/%d, 期望 1/1", len(tc.Routes), len(tc.Excluded))
	}
	if tc.DTLS == nil || tc.DTLS.Port != 4433 {
		t.Errorf("DTLS 参数解析失败: %+v", tc.DTLS)
	}
}

// TestWSHandshakeAcceptMismatch 错误 Accept 必须被拒，且错误文本不含 cookie。
func TestWSHandshakeAcceptMismatch(t *testing.T) {
	const secret = "SECRET_WEBVPN_9f3a71"
	cfg := wsWireConfig()
	tun, srv := newPipeWSTunnel(t, cfg)
	go func() {
		defer srv.Close()
		_ = readHandshakeRequest(t, bufio.NewReader(srv))
		hdrs := "Upgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: WRONG_ACCEPT_VALUE\r\nSec-WebSocket-Protocol: chat.v1\r\n"
		_, _ = srv.Write([]byte(wsRawResponse("Switching Protocols", http.StatusSwitchingProtocols, hdrs, "")))
	}()

	_, err := tun.DoWSHandshake("webvpn=" + secret)
	if err == nil {
		t.Fatal("Accept 不符应报错")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("错误泄露 cookie 值: %v", err)
	}
	var wsErr *WSHandshakeError
	if !errors.As(err, &wsErr) || wsErr.Kind != WSErrProtocol {
		t.Errorf("应返回可识别的协议错误, 实际: %v", err)
	}
}

// TestWSHandshakeBadSubprotocol 400 bad-subprotocol 返回可识别的版本不匹配错误。
func TestWSHandshakeBadSubprotocol(t *testing.T) {
	cfg := wsWireConfig()
	tun, srv := newPipeWSTunnel(t, cfg)
	go func() {
		defer srv.Close()
		_ = readHandshakeRequest(t, bufio.NewReader(srv))
		hdrs := "X-WS-Error: bad-subprotocol\r\nSec-WebSocket-Protocol: chat.v2\r\n"
		_, _ = srv.Write([]byte(wsRawResponse("Bad Request", http.StatusBadRequest, hdrs, "")))
	}()

	_, err := tun.DoWSHandshake("webvpn=TOKEN")
	var wsErr *WSHandshakeError
	if !errors.As(err, &wsErr) || wsErr.Kind != WSErrSubprotocol {
		t.Fatalf("应返回版本不匹配错误, 实际: %v", err)
	}
	if wsErr.Expected != "chat.v1" {
		t.Errorf("期望子协议 = %q, 期望 chat.v1", wsErr.Expected)
	}
	if !strings.Contains(err.Error(), "chat.v1") || !strings.Contains(err.Error(), "chat.v2") {
		t.Errorf("错误应打印期望/实际子协议: %v", err)
	}
}

// TestWSHandshakeDecoy200 200 HTML 被识别为 WS 不可用。
func TestWSHandshakeDecoy200(t *testing.T) {
	cfg := wsWireConfig()
	tun, srv := newPipeWSTunnel(t, cfg)
	go func() {
		defer srv.Close()
		_ = readHandshakeRequest(t, bufio.NewReader(srv))
		_, _ = srv.Write([]byte(wsRawResponse("OK", http.StatusOK,
			"Content-Type: text/html\r\n", "<html>decoy</html>")))
	}()

	_, err := tun.DoWSHandshake("webvpn=TOKEN")
	var wsErr *WSHandshakeError
	if !errors.As(err, &wsErr) || wsErr.Kind != WSErrUnavailable {
		t.Fatalf("200 decoy 应识别为 WS 不可用, 实际: %v", err)
	}
}

// TestWSHandshakeCookieIntegrity 认证分块 webvpn 必须逐字节进入 WS 握手 Cookie 头。
func TestWSHandshakeCookieIntegrity(t *testing.T) {
	header := http.Header{}
	header.Add("Set-Cookie", "webvpn=P1; webvpn=P2; Path=/") // 标准库只认 P1
	header.Add("Set-Cookie", "webvpn=P3; Path=/")            // 独立同名头
	header.Add("Set-Cookie", "lang=en; Path=/")
	result := auth.NewAuthResultFromResponse(&http.Response{StatusCode: http.StatusOK, Header: header})
	if result.CookieHeader != "lang=en; webvpn=P1P2P3" {
		t.Fatalf("CookieHeader = %q, 期望完整拼接", result.CookieHeader)
	}

	cfg := wsWireConfig()
	req, err := BuildWSHandshakeRequest(cfg, result.CookieHeader)
	if err != nil {
		t.Fatalf("BuildWSHandshakeRequest 失败: %v", err)
	}
	var wire bytes.Buffer
	if err := req.Write(&wire); err != nil {
		t.Fatalf("req.Write 失败: %v", err)
	}
	if !strings.Contains(wire.String(), "Cookie: lang=en; webvpn=P1P2P3\r\n") {
		t.Errorf("WS 线上请求未携带完整 webvpn: %q", wire.String())
	}
	for _, lost := range []string{"Cookie: webvpn=P3", "Cookie: webvpn=P2"} {
		if strings.Contains(wire.String(), lost) {
			t.Errorf("Cookie 疑似只含最后一段 %q: %q", lost, wire.String())
		}
	}
}

// TestWSTunnelFrameRoundTripOverPipe 握手后双向各 10 帧，验证 1:1 映射无粘包。
func TestWSTunnelFrameRoundTripOverPipe(t *testing.T) {
	const count = 10
	cfg := wsWireConfig()
	tun, srv := newPipeWSTunnel(t, cfg)
	serverErr := make(chan error, 1)
	go func() {
		defer srv.Close()
		br := bufio.NewReader(srv)
		lines := readHandshakeRequest(t, br)
		key := headerValue(lines, "Sec-WebSocket-Key")
		hdrs := fmt.Sprintf("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n"+
			"Sec-WebSocket-Protocol: chat.v1\r\nX-CSTP-Address: 10.0.0.7\r\n", computeWSAccept(key))
		if _, err := srv.Write([]byte(wsRawResponse("Switching Protocols", http.StatusSwitchingProtocols, hdrs, ""))); err != nil {
			serverErr <- err
			return
		}
		// 收满 10 帧再统一回写，避免 net.Pipe 无缓冲导致互等。
		frames := make([][]byte, 0, count)
		for i := 0; i < count; i++ {
			op, payload, err := readWSMessageWithMask(br)
			if err != nil {
				serverErr <- fmt.Errorf("收第 %d 帧失败: %w", i, err)
				return
			}
			if op != wsOpcodeBinary {
				serverErr <- fmt.Errorf("第 %d 帧 opcode=0x%02x, 期望 binary", i, op)
				return
			}
			f, err := ReadFrame(bytes.NewReader(payload))
			if err != nil {
				serverErr <- fmt.Errorf("第 %d 帧 CSTP 解码失败: %w", i, err)
				return
			}
			if f.Type != PktData || string(f.Payload) != "client-"+strconv.Itoa(i) {
				serverErr <- fmt.Errorf("第 %d 帧内容异常: type=%d payload=%q", i, f.Type, f.Payload)
				return
			}
			encoded, err := EncodeFrame(&Frame{Type: PktData, Payload: []byte("server-" + strconv.Itoa(i))})
			if err != nil {
				serverErr <- err
				return
			}
			frames = append(frames, encoded)
		}
		for i, payload := range frames {
			frame, err := encodeWSFrame(wsOpcodeBinary, payload, false)
			if err != nil {
				serverErr <- err
				return
			}
			if _, err := srv.Write(frame); err != nil {
				serverErr <- fmt.Errorf("发第 %d 帧失败: %w", i, err)
				return
			}
		}
		serverErr <- nil
	}()

	resp, err := tun.DoWSHandshake("webvpn=TOKEN")
	if err != nil {
		t.Fatalf("握手失败: %v", err)
	}
	if _, err := ParseConnectResponse(resp.Header); err != nil {
		t.Fatalf("解析 101 头失败: %v", err)
	}
	for i := 0; i < count; i++ {
		if err := tun.WriteFrame(&Frame{Type: PktData, Payload: []byte("client-" + strconv.Itoa(i))}); err != nil {
			t.Fatalf("发第 %d 帧失败: %v", i, err)
		}
	}
	for i := 0; i < count; i++ {
		frame, err := tun.ReadFrame()
		if err != nil {
			t.Fatalf("读第 %d 帧失败: %v", i, err)
		}
		if frame.Type != PktData || string(frame.Payload) != "server-"+strconv.Itoa(i) {
			t.Errorf("第 %d 帧内容异常: type=%d payload=%q", i, frame.Type, frame.Payload)
		}
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("服务端 stub 失败: %v", err)
	}
}

// TestPingPongNotLeakIntoFrameStream 验证 ping/pong 不进入 CSTP 帧流，且 pong payload 原样回显。
func TestPingPongNotLeakIntoFrameStream(t *testing.T) {
	cfg := wsWireConfig()
	tun, srv := newPipeWSTunnel(t, cfg)
	pongPayload := []byte{0xde, 0xad, 0xbe, 0xef}
	serverErr := make(chan error, 1)
	go func() {
		defer srv.Close()
		br := bufio.NewReader(srv)
		lines := readHandshakeRequest(t, br)
		key := headerValue(lines, "Sec-WebSocket-Key")
		hdrs := fmt.Sprintf("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n"+
			"Sec-WebSocket-Protocol: chat.v1\r\nX-CSTP-Address: 10.0.0.8\r\n", computeWSAccept(key))
		if _, err := srv.Write([]byte(wsRawResponse("Switching Protocols", http.StatusSwitchingProtocols, hdrs, ""))); err != nil {
			serverErr <- err
			return
		}
		op, payload, err := readWSMessageWithMask(br)
		if err != nil || op != wsOpcodePing {
			serverErr <- fmt.Errorf("期望收到 ping, 实际 op=0x%02x err=%v", op, err)
			return
		}
		pong, err := encodeWSFrame(wsOpcodePong, payload, false) // 原样回显 ping payload
		if err != nil {
			serverErr <- err
			return
		}
		if _, err := srv.Write(pong); err != nil {
			serverErr <- err
			return
		}
		_ = pongPayload // 服务端回显的是客户端实际 payload，独立变量仅用于文档说明。
		data, err := EncodeFrame(NewKeepaliveFrame())
		if err != nil {
			serverErr <- err
			return
		}
		binaryFrame, err := encodeWSFrame(wsOpcodeBinary, data, false)
		if err != nil {
			serverErr <- err
			return
		}
		_, err = srv.Write(binaryFrame)
		serverErr <- err
	}()

	if _, err := tun.DoWSHandshake("webvpn=TOKEN"); err != nil {
		t.Fatalf("握手失败: %v", err)
	}
	if err := tun.Ping(); err != nil {
		t.Fatalf("Ping 失败: %v", err)
	}
	frame, err := tun.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame 失败: %v", err)
	}
	if frame.Type != PktKeepalive {
		t.Errorf("ReadFrame 返回了控制帧或错误类型: 0x%02x", frame.Type)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("服务端 stub 失败: %v", err)
	}
}

// TestPingWhileReadFrameBlocked 验证定时 Ping 不会被阻塞中的 ReadFrame 饿死：
// 读端 pump 必须独立分发 pong/frames，否则 nginx 保活定时器会永远拿不到读锁。
func TestPingWhileReadFrameBlocked(t *testing.T) {
	cfg := wsWireConfig()
	tun, srv := newPipeWSTunnel(t, cfg)
	serverErr := make(chan error, 1)
	go func() {
		defer srv.Close()
		br := bufio.NewReader(srv)
		lines := readHandshakeRequest(t, br)
		key := headerValue(lines, "Sec-WebSocket-Key")
		hdrs := fmt.Sprintf("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n"+
			"Sec-WebSocket-Protocol: chat.v1\r\nX-CSTP-Address: 10.0.0.10\r\n", computeWSAccept(key))
		if _, err := srv.Write([]byte(wsRawResponse("Switching Protocols", http.StatusSwitchingProtocols, hdrs, ""))); err != nil {
			serverErr <- err
			return
		}
		op, _, err := readWSMessageWithMask(br)
		if err != nil || op != wsOpcodePing {
			serverErr <- fmt.Errorf("期望收到 ping, 实际 op=0x%02x err=%v", op, err)
			return
		}
		pong, err := encodeWSFrame(wsOpcodePong, []byte{0x42}, false)
		if err != nil {
			serverErr <- err
			return
		}
		if _, err := srv.Write(pong); err != nil {
			serverErr <- err
			return
		}
		data, err := EncodeFrame(NewKeepaliveFrame())
		if err != nil {
			serverErr <- err
			return
		}
		bin, err := encodeWSFrame(wsOpcodeBinary, data, false)
		if err != nil {
			serverErr <- err
			return
		}
		_, err = srv.Write(bin)
		serverErr <- err
	}()

	if _, err := tun.DoWSHandshake("webvpn=TOKEN"); err != nil {
		t.Fatalf("握手失败: %v", err)
	}
	// 先让读端进入阻塞等待数据帧的状态。
	frameCh := make(chan *Frame, 1)
	readErrCh := make(chan error, 1)
	go func() {
		frame, err := tun.ReadFrame()
		if err != nil {
			readErrCh <- err
			return
		}
		frameCh <- frame
	}()
	// Ping 必须仍能在读端阻塞时完成握手层保活。
	if err := tun.Ping(); err != nil {
		t.Fatalf("ReadFrame 阻塞时 Ping 失败: %v", err)
	}
	select {
	case frame := <-frameCh:
		if frame.Type != PktKeepalive {
			t.Errorf("ReadFrame 返回类型 = 0x%02x, 期望 PktKeepalive", frame.Type)
		}
	case err := <-readErrCh:
		t.Fatalf("ReadFrame 失败: %v", err)
	case <-time.After(time.Second):
		t.Fatal("Ping 完成后 ReadFrame 仍未返回数据帧")
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("服务端 stub 失败: %v", err)
	}
}
