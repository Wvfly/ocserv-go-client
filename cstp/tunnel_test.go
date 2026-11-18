package cstp

import (
	"bufio"
	"bytes"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/logger"
)

// rawHTTPResponse 构造一条带 Content-Length 的原始 HTTP 响应文本，
// 保证 http.ReadResponse 能完整读出 body 后继续读下一条响应。
func rawHTTPResponse(status string, code int, extraHeaders string, body string) string {
	headers := ""
	if extraHeaders != "" {
		headers = strings.TrimRight(extraHeaders, "\r\n") + "\r\n"
	}
	return "HTTP/1.1 " + strconv.Itoa(code) + " " + status + "\r\n" + headers +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
}

// newTestTunnel 用预置响应文本构造不依赖 TLS 的 CSTPTunnel，written 捕获发出的请求。
func newTestTunnel(responses string, written *bytes.Buffer) *CSTPTunnel {
	return &CSTPTunnel{
		r: bufio.NewReader(strings.NewReader(responses)),
		w: bufio.NewWriter(written),
	}
}

// TestDoConnectFallbackOn404And405 验证 404/405 时回退到根路径重试一次。
func TestDoConnectFallbackOn404And405(t *testing.T) {
	cases := []struct {
		name   string
		code   int
		status string
	}{
		{"404", http.StatusNotFound, "Not Found"},
		{"405", http.StatusMethodNotAllowed, "Method Not Allowed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first := rawHTTPResponse(tc.status, tc.code, "X-Reason: bad-path\r\n", "no such path")
			second := rawHTTPResponse("Connection Established", http.StatusOK,
				"X-CSTP-Address: 10.0.0.7\r\n", "")
			var written bytes.Buffer
			tun := newTestTunnel(first+second, &written)
			req := BuildConnectRequest("https://vpn.example.com", config.Default(), nil)

			resp, err := tun.DoConnect(req)
			if err != nil {
				t.Fatalf("DoConnect() 非预期错误: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("回退后 StatusCode = %d, 期望 200", resp.StatusCode)
			}
			sent := written.String()
			if !strings.Contains(sent, "CONNECT /CSCOSSLC/tunnel HTTP/1.1") {
				t.Errorf("首个请求行缺失: %q", sent)
			}
			if !strings.Contains(sent, "CONNECT / HTTP/1.1") {
				t.Errorf("回退请求行缺失: %q", sent)
			}
			if n := strings.Count(sent, "CONNECT "); n != 2 {
				t.Errorf("CONNECT 请求数 = %d, 期望 2（首请求 + 一次回退）: %q", n, sent)
			}
		})
	}
}

// TestDoConnectNoFallbackOn503 验证 503 不回退，且响应体被读取并写入错误。
func TestDoConnectNoFallbackOn503(t *testing.T) {
	const body = "cookie is not valid; session expired"
	raw := rawHTTPResponse("Service Unavailable", http.StatusServiceUnavailable,
		"X-Reason: invalid-cookie\r\n", body)
	var written bytes.Buffer
	tun := newTestTunnel(raw, &written)
	req := BuildConnectRequest("https://vpn.example.com", config.Default(), nil)

	_, err := tun.DoConnect(req)
	if err == nil {
		t.Fatal("503 时应返回错误")
	}
	if !strings.Contains(err.Error(), body) {
		t.Errorf("错误信息应包含服务端响应体 %q, 实际: %v", body, err)
	}
	if !strings.Contains(err.Error(), "503") {
		t.Errorf("错误信息应包含状态码 503, 实际: %v", err)
	}
	if n := strings.Count(written.String(), "CONNECT "); n != 1 {
		t.Errorf("503 不应回退, CONNECT 请求数 = %d: %q", n, written.String())
	}
}

// TestDoConnectDiagnosticsCaptureBodyAndHeaders 验证 --debug 日志能捕获
// 状态码、全部响应头与响应体，且 Set-Cookie 的值被脱敏（会话令牌不外泄）。
func TestDoConnectDiagnosticsCaptureBodyAndHeaders(t *testing.T) {
	const secret = "SECRET_WEBVPN_VALUE"
	const body = "no such user or cookie rejected"
	raw := rawHTTPResponse("Service Unavailable", http.StatusServiceUnavailable,
		"X-Reason: user-not-found\r\nSet-Cookie: webvpn="+secret+"\r\n", body)
	var written bytes.Buffer
	tun := newTestTunnel(raw, &written)

	var logBuf bytes.Buffer
	logger.SetDebug(true)
	logger.SetOutput(&logBuf)
	t.Cleanup(func() {
		logger.SetOutput(os.Stderr)
		logger.SetDebug(false)
	})

	_, _ = tun.DoConnect(BuildConnectRequest("https://vpn.example.com", config.Default(), nil))
	logs := logBuf.String()
	for _, want := range []string{"503", "X-Reason", "user-not-found", body, "<elided>"} {
		if !strings.Contains(logs, want) {
			t.Errorf("诊断日志缺少 %q, 实际日志: %s", want, logs)
		}
	}
	if strings.Contains(logs, secret) {
		t.Errorf("诊断日志泄露了 cookie 值 %q: %s", secret, logs)
	}
}

// TestReadConnectErrorDetailTruncates 验证响应体只读前 512 字节，避免超长 body 刷屏。
func TestReadConnectErrorDetailTruncates(t *testing.T) {
	body := strings.Repeat("A", 700)
	raw := rawHTTPResponse("Service Unavailable", http.StatusServiceUnavailable, "", body)
	var written bytes.Buffer
	tun := newTestTunnel(raw, &written)
	_, err := tun.DoConnect(BuildConnectRequest("https://vpn.example.com", config.Default(), nil))
	if err == nil {
		t.Fatal("503 时应返回错误")
	}
	if strings.Count(err.Error(), "A") != maxConnectErrorBody {
		t.Errorf("错误中的 body 长度 = %d, 期望 %d", strings.Count(err.Error(), "A"), maxConnectErrorBody)
	}
}

// TestFormatConnectHeadersRedactsCookies 验证 Cookie/Set-Cookie 头名保留、值脱敏。
func TestFormatConnectHeadersRedactsCookies(t *testing.T) {
	h := http.Header{}
	h.Set("X-Reason", "bad")
	h.Add("Set-Cookie", "webvpn=TOP_SECRET")
	h.Add("Cookie", "webvpn=ANOTHER_SECRET")
	got := formatConnectHeaders(h)
	if !strings.Contains(got, "X-Reason") || !strings.Contains(got, "Set-Cookie") || !strings.Contains(got, "Cookie") {
		t.Errorf("应保留全部头名称, 实际: %s", got)
	}
	for _, secret := range []string{"TOP_SECRET", "ANOTHER_SECRET"} {
		if strings.Contains(got, secret) {
			t.Errorf("脱敏后的头仍包含 %q: %s", secret, got)
		}
	}
}
