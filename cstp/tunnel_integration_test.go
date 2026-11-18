package cstp

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/auth"
	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/logger"
)

// pipeResp 描述模拟服务端对一次 CONNECT 请求返回的原始 HTTP 响应。
type pipeResp struct {
	status  string
	code    int
	headers string // 原始头行，每行以 \r\n 结尾（可省略末尾 \r\n）
	body    string
}

// pipeCapture 记录模拟服务端实际读到的 CONNECT 请求行。
type pipeCapture struct {
	mu        sync.Mutex
	reqLines []string
}

func (c *pipeCapture) add(line string) {
	c.mu.Lock()
	c.reqLines = append(c.reqLines, line)
	c.mu.Unlock()
}

func (c *pipeCapture) lines() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.reqLines...)
}

// startPipeConnectServer 用 net.Pipe 构造真实 TCP 语义的连接对，
// 服务端 goroutine 逐个读取 CONNECT 请求（请求行 + 头）并按 resps 顺序回写响应。
// 返回的 CSTPTunnel 持有真实 conn 的读写端，DoConnect 走真实的 Write/ReadResponse I/O。
func startPipeConnectServer(t *testing.T, resps []pipeResp, cap *pipeCapture) *CSTPTunnel {
	t.Helper()
	srvConn, cliConn := net.Pipe()
	_ = srvConn.SetDeadline(time.Now().Add(5 * time.Second))
	_ = cliConn.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { _ = cliConn.Close() })

	go func() {
		defer srvConn.Close()
		br := bufio.NewReader(srvConn)
		for _, rp := range resps {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			cap.add(strings.TrimRight(line, "\r\n"))
			// 读完请求头直到空行。
			for {
				l, e := br.ReadString('\n')
				if e != nil {
					return
				}
				if l == "\r\n" || l == "\n" {
					break
				}
			}
			hdrs := rp.headers
			if hdrs != "" && !strings.HasSuffix(hdrs, "\r\n") {
				hdrs += "\r\n"
			}
			out := fmt.Sprintf("HTTP/1.1 %d %s\r\n%sContent-Length: %d\r\n\r\n%s",
				rp.code, rp.status, hdrs, len(rp.body), rp.body)
			if _, e := srvConn.Write([]byte(out)); e != nil {
				return
			}
		}
	}()

	return &CSTPTunnel{r: bufio.NewReader(cliConn), w: bufio.NewWriter(cliConn)}
}

// TestDoConnect503OverRealConnDiagnostics 端到端验证：真实网络 I/O 下 503 响应
// 的 body 与全部响应头确实进入诊断日志与返回错误，且 Set-Cookie 值被脱敏，
// 同时 503 不触发回退（服务端只收到一次 CONNECT）。
func TestDoConnect503OverRealConnDiagnostics(t *testing.T) {
	const secret = "SECRET_WEBVPN_9f3a71"
	const body = "cookie is not valid; session expired"
	hdrs := "X-Reason: cookie-rejected\r\nSet-Cookie: webvpn=" + secret + "; Path=/"
	cap := &pipeCapture{}
	tun := startPipeConnectServer(t, []pipeResp{{"Service Unavailable", http.StatusServiceUnavailable, hdrs, body}}, cap)

	var logBuf bytes.Buffer
	logger.SetOutput(&logBuf)
	t.Cleanup(func() { logger.SetOutput(os.Stderr) })

	req := BuildConnectRequest("https://vpn.example.com", config.Default(), nil)
	_, err := tun.DoConnect(req)
	if err == nil {
		t.Fatal("503 应返回错误")
	}
	// ① 返回错误必须包含服务端 body 与状态码，但不得泄露 cookie 值。
	for _, want := range []string{"503", body} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("错误应包含 %q, 实际: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("错误泄露了 cookie 值 %q: %v", secret, err)
	}

	// ② 日志必须包含 body、状态文本、全部响应头（头名与未脱敏头值），cookie 值脱敏为 <elided>。
	logs := logBuf.String()
	for _, want := range []string{"503", "Service Unavailable", "X-Reason", "cookie-rejected", "Set-Cookie", "<elided>", body} {
		if !strings.Contains(logs, want) {
			t.Errorf("诊断日志缺少 %q, 实际日志: %s", want, logs)
		}
	}
	if strings.Contains(logs, secret) {
		t.Errorf("诊断日志泄露了 cookie 值 %q: %s", secret, logs)
	}

	// ③ 请求行逐字节正确，且 503 不回退（只发一次 CONNECT）。
	lines := cap.lines()
	if len(lines) != 1 {
		t.Fatalf("CONNECT 请求数 = %d, 期望 1（503 不回退）: %v", len(lines), lines)
	}
	if want := "CONNECT /CSCOSSLC/tunnel HTTP/1.1"; lines[0] != want {
		t.Errorf("请求行 = %q, 期望 %q", lines[0], want)
	}
}

// TestDoConnect404FallbackOverRealConn 端到端验证 404 回退只重试一次，
// 且回退请求行逐字节为根路径，首次仍走 /CSCOSSLC/tunnel。
func TestDoConnect404FallbackOverRealConn(t *testing.T) {
	cap := &pipeCapture{}
	tun := startPipeConnectServer(t, []pipeResp{
		{"Not Found", http.StatusNotFound, "X-Reason: wrong-path\r\n", "no such path"},
		{"Connection Established", http.StatusOK, "X-CSTP-Address: 10.0.0.7\r\n", ""},
	}, cap)

	req := BuildConnectRequest("https://vpn.example.com", config.Default(), nil)
	resp, err := tun.DoConnect(req)
	if err != nil {
		t.Fatalf("回退后应成功, 实际错误: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("回退后 StatusCode = %d, 期望 200", resp.StatusCode)
	}
	lines := cap.lines()
	if len(lines) != 2 {
		t.Fatalf("CONNECT 请求数 = %d, 期望 2（首次 + 一次回退）: %v", len(lines), lines)
	}
	if want := "CONNECT /CSCOSSLC/tunnel HTTP/1.1"; lines[0] != want {
		t.Errorf("首次请求行 = %q, 期望 %q", lines[0], want)
	}
	if want := "CONNECT / HTTP/1.1"; lines[1] != want {
		t.Errorf("回退请求行 = %q, 期望 %q", lines[1], want)
	}
}

// TestConnectRequestWireHeaders 通过真实 req.Write 序列化后逐字节校验线上请求头：
// 双栈地址类型、Base-MTU、UA 伪装与完整 Cookie 头都确实出现在发出的字节里。
func TestConnectRequestWireHeaders(t *testing.T) {
	cfg := config.Default()
	const cookieHeader = "webvpn=P1P2; lang=en; wvpn=PART1PART2"
	req := BuildConnectRequestWithCookieHeader("https://vpn.example.com", cfg, cookieHeader)

	var buf bytes.Buffer
	if err := req.Write(&buf); err != nil {
		t.Fatalf("req.Write() 错误: %v", err)
	}
	wire := buf.String()
	if first := strings.SplitN(wire, "\r\n", 2)[0]; first != "CONNECT /CSCOSSLC/tunnel HTTP/1.1" {
		t.Errorf("请求行 = %q, 期望 %q", first, "CONNECT /CSCOSSLC/tunnel HTTP/1.1")
	}

	// 头名在序列化时被规范化（如 CSTP→Cstp），故统一转小写比较。
	wantHeaders := map[string]string{
		"CSTP":                "1.0",
		"X-CSTP-Version":      "1",
		"X-CSTP-Base-MTU":     strconv.Itoa(DefaultBaseMTU),
		"X-CSTP-MTU":          strconv.Itoa(cfg.MTU),
		"X-CSTP-Address-Type": "IPv6,IPv4",
		"User-Agent":          config.DefaultUserAgent,
		"Cookie":              cookieHeader,
	}
	lowerWire := strings.ToLower(wire)
	for k, v := range wantHeaders {
		needle := strings.ToLower(k + ": " + v + "\r\n")
		if !strings.Contains(lowerWire, needle) {
			t.Errorf("线上请求缺少头 %q: %q（wire=%q）", k, v, wire)
		}
	}
	if !strings.Contains(lowerWire, "x-cstp-hostname:") {
		t.Errorf("线上请求缺少 X-CSTP-Hostname 头: %q", wire)
	}
}

// TestSplitCookieEndToEndIntoConnectWire 端到端串起 bugfix 的核心因果链：
// 认证响应里被标准库误判的分块 webvpn（同一行 + 多行混合）→ AuthResult 拼接完整值
// → CookieHeader 原样注入 CONNECT → 序列化后的线上字节携带完整分块值而非最后一段。
func TestSplitCookieEndToEndIntoConnectWire(t *testing.T) {
	header := http.Header{}
	header.Add("Set-Cookie", "webvpn=P1; webvpn=P2; Path=/") // 标准库只认 P1，P2 被当属性丢弃
	header.Add("Set-Cookie", "webvpn=P3; Path=/")            // 独立同名头
	header.Add("Set-Cookie", "lang=en; Path=/")
	resp := &http.Response{StatusCode: http.StatusOK, Header: header}

	result := auth.NewAuthResultFromResponse(resp)
	if got, want := result.SessionID, "P1P2P3"; got != want {
		t.Fatalf("SessionID = %q, 期望完整拼接 %q（分块不得丢失/覆盖）", got, want)
	}
	if got, want := result.CookieHeader, "lang=en; webvpn=P1P2P3"; got != want {
		t.Fatalf("CookieHeader = %q, 期望 %q", got, want)
	}
	if parts := result.CookieValues["webvpn"]; len(parts) != 3 {
		t.Fatalf("webvpn 分块数 = %d, 期望 3, got %v", len(parts), parts)
	}

	// 用认证结果生成的完整 Cookie 头构造 CONNECT，并校验线上字节原样携带。
	req := BuildConnectRequestWithCookieHeader("https://vpn.example.com", config.Default(), result.CookieHeader)
	var buf bytes.Buffer
	if err := req.Write(&buf); err != nil {
		t.Fatalf("req.Write() 错误: %v", err)
	}
	wire := buf.String()
	if !strings.Contains(wire, "Cookie: lang=en; webvpn=P1P2P3\r\n") {
		t.Errorf("线上 CONNECT 请求未携带完整拼接 Cookie 头: %q", wire)
	}
	for _, lost := range []string{"Cookie: webvpn=P3", "Cookie: webvpn=P2"} {
		if strings.Contains(wire, lost) {
			t.Errorf("线上 Cookie 头疑似只含最后一段 %q: %s", lost, wire)
		}
	}
}

// TestSplitCookieIndependentLinesKeepOrder 是对照用例：纯独立同名 Set-Cookie 行
// 是最常见的 ocserv 分块下发方式，验证该常见场景顺序正确（用于界定 bug 边界）。
func TestSplitCookieIndependentLinesKeepOrder(t *testing.T) {
	header := http.Header{}
	header.Add("Set-Cookie", "webvpn=P1; Path=/")
	header.Add("Set-Cookie", "webvpn=P2; Path=/")
	header.Add("Set-Cookie", "webvpn=P3; Path=/")
	result := auth.NewAuthResultFromResponse(&http.Response{StatusCode: http.StatusOK, Header: header})
	if got, want := result.SessionID, "P1P2P3"; got != want {
		t.Errorf("纯独立行 SessionID = %q, 期望按出现顺序拼接 %q", got, want)
	}
}
