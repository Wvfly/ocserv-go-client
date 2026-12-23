// Package cstp —— CSTPTunnel：在 uTLS 连接上手写 CONNECT 升级，随后接管原始连接做二进制帧读写。
package cstp

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"

	utls "github.com/refraction-networking/utls"

	"github.com/govpn/ocserv-go-client/logger"
)

// maxConnectErrorBody 是失败响应体的最大日志长度（ocserv 常在 503 body 中写明拒绝原因）。
const maxConnectErrorBody = 512

// Tunnel 是 session 层依赖的隧道抽象；CSTPTunnel（传统 CONNECT）与
// WSTunnel（原生 WebSocket）均实现本接口，上层编排放不需要感知承载差异。
type Tunnel interface {
	ReadFrame() (*Frame, error)
	WriteFrame(*Frame) error
	Close() error
	Conn() *utls.UConn
	MTU() int
	Kind() string
}

// 编译期断言：两种隧道都满足统一接口。
var (
	_ Tunnel = (*CSTPTunnel)(nil)
)

// CSTPTunnel 在一条 uTLS 连接上实现 CSTP 帧通道。
// 读写分别加锁，避免上行/下行/心跳并发写乱序（架构 8.5）。
type CSTPTunnel struct {
	conn *utls.UConn
	r    *bufio.Reader
	w    *bufio.Writer
	mtu  int

	readMu  sync.Mutex
	writeMu sync.Mutex
	closeMu sync.Mutex
	closed  bool
}

// NewCSTPTunnel 包装一条已完成 TLS 握手的 UConn。
func NewCSTPTunnel(conn *utls.UConn, mtu int) *CSTPTunnel {
	return &CSTPTunnel{
		conn: conn,
		r:    bufio.NewReader(conn),
		w:    bufio.NewWriter(conn),
		mtu:  mtu,
	}
}

// Conn 返回底层 UConn，供会话编排在需要时统一管理。
func (t *CSTPTunnel) Conn() *utls.UConn { return t.conn }

// DoConnect 手写 CONNECT 请求并用 http.ReadResponse 读响应头，返回响应。
// 之后 HTTP 层不再参与，原始 UConn 交由本 tunnel 接管帧读写。
//
// 行为：
//  1. 默认向 ConnectPath（/CSCOSSLC/tunnel）发起 CONNECT；
//  2. 若返回 404/405，回退到 FallbackConnectPath（/）重试一次；
//  3. 任何非 200 都记录完整诊断（状态码、Status、全部响应头、响应体前 512 字节），
//     并把响应体摘要写入返回的错误，便于 --debug 与常规日志定位 503 根因。
func (t *CSTPTunnel) DoConnect(req *http.Request) (*http.Response, error) {
	resp, path, err := t.sendConnect(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusOK {
		logger.WithStage(logger.StageCSTP).Debugf("CONNECT 响应 %s (path=%s)", resp.Status, path)
		return resp, nil
	}

	// 非 200：先读取 body（服务端常在这里写明拒绝原因），再关闭，避免泄漏。
	detail := readConnectErrorDetail(resp)
	logConnectFailure(resp, path, detail)

	// 少数服务端只接受根路径，404/405 时重试一次。
	if isFallbackStatus(resp.StatusCode) && path == ConnectPath {
		logger.WithStage(logger.StageCSTP).Debugf("CONNECT 路径 %s 返回 %d，回退到 %s 重试一次",
			path, resp.StatusCode, FallbackConnectPath)
		retryReq := req.Clone(req.Context())
		retryReq.URL.Path = FallbackConnectPath
		retryReq.URL.RawPath = ""
		resp2, path2, err2 := t.sendConnect(retryReq)
		if err2 != nil {
			return nil, fmt.Errorf("cstp: CONNECT 回退 %s 失败: %w（首次 %s 返回 HTTP %d，响应体: %s）",
				FallbackConnectPath, err2, path, resp.StatusCode, detail)
		}
		if resp2.StatusCode == http.StatusOK {
			logger.WithStage(logger.StageCSTP).Infof("CONNECT 路径回退成功: %s", path2)
			return resp2, nil
		}
		detail2 := readConnectErrorDetail(resp2)
		logConnectFailure(resp2, path2, detail2)
		return nil, fmt.Errorf("cstp: CONNECT 回退后仍失败: 首次 %s HTTP %d（%s），回退 %s HTTP %d（响应体: %s）",
			path, resp.StatusCode, detail, path2, resp2.StatusCode, detail2)
	}

	return nil, fmt.Errorf("cstp: CONNECT 返回 HTTP %d %s（path=%s，响应体: %s）",
		resp.StatusCode, resp.Status, path, detail)
}

// sendConnect 发送一次 CONNECT 请求并读取响应，同时返回本次使用的路径。
func (t *CSTPTunnel) sendConnect(req *http.Request) (*http.Response, string, error) {
	path := req.URL.Path
	if path == "" {
		path = FallbackConnectPath
	}
	t.writeMu.Lock()
	if err := req.Write(t.w); err != nil {
		t.writeMu.Unlock()
		return nil, path, fmt.Errorf("cstp: 写 CONNECT 请求失败: %w", err)
	}
	if err := t.w.Flush(); err != nil {
		t.writeMu.Unlock()
		return nil, path, fmt.Errorf("cstp: flush CONNECT 请求失败: %w", err)
	}
	t.writeMu.Unlock()

	resp, err := http.ReadResponse(t.r, req)
	if err != nil {
		return nil, path, fmt.Errorf("cstp: 读 CONNECT 响应失败: %w", err)
	}
	return resp, path, nil
}

// isFallbackStatus 判断是否需要回退到根路径。
func isFallbackStatus(code int) bool {
	return code == http.StatusNotFound || code == http.StatusMethodNotAllowed
}

// readConnectErrorDetail 读取失败响应体的前 maxConnectErrorBody 字节并关闭 body。
func readConnectErrorDetail(resp *http.Response) string {
	if resp == nil || resp.Body == nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	buf, _ := io.ReadAll(io.LimitReader(resp.Body, maxConnectErrorBody))
	return strings.TrimSpace(string(buf))
}

// logConnectFailure 打印失败诊断：状态码、Status、全部响应头（cookie 值脱敏）与响应体摘要。
func logConnectFailure(resp *http.Response, path string, body string) {
	logger.WithStage(logger.StageCSTP).Warnf(
		"CONNECT 失败诊断: path=%s status=%d statusText=%q headers={%s} body=%q",
		path, resp.StatusCode, resp.Status, formatConnectHeaders(resp.Header), body)
}

// formatConnectHeaders 格式化全部响应头；Cookie/Set-Cookie 的值以 <elided> 代替，
// 保证 webvpn 等会话令牌绝不会进入日志，同时保留头名称便于诊断。
func formatConnectHeaders(h http.Header) string {
	if len(h) == 0 {
		return ""
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		values := h.Values(k)
		lower := strings.ToLower(k)
		if lower == "cookie" || lower == "set-cookie" {
			redacted := make([]string, len(values))
			for i := range values {
				redacted[i] = "<elided>"
			}
			values = redacted
		}
		parts = append(parts, fmt.Sprintf("%s: %s", k, strings.Join(values, ",")))
	}
	return strings.Join(parts, "; ")
}

// ReadFrame 读取一帧（带读锁）。
func (t *CSTPTunnel) ReadFrame() (*Frame, error) {
	t.readMu.Lock()
	defer t.readMu.Unlock()
	return ReadFrame(t.r)
}

// WriteFrame 写入一帧并立即 flush（带写锁）。
func (t *CSTPTunnel) WriteFrame(f *Frame) error {
	buf, err := EncodeFrame(f)
	if err != nil {
		return err
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if t.closed {
		return fmt.Errorf("cstp: 隧道已关闭")
	}
	if _, err := t.w.Write(buf); err != nil {
		return fmt.Errorf("cstp: 写帧失败: %w", err)
	}
	if err := t.w.Flush(); err != nil {
		return fmt.Errorf("cstp: flush 帧失败: %w", err)
	}
	return nil
}

// Close 关闭底层连接，幂等。
func (t *CSTPTunnel) Close() error {
	t.closeMu.Lock()
	defer t.closeMu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	return t.conn.Close()
}

// MTU 返回隧道 MTU。
func (t *CSTPTunnel) MTU() int { return t.mtu }

// Kind 返回隧道类型标识。
func (t *CSTPTunnel) Kind() string { return "cstp" }
