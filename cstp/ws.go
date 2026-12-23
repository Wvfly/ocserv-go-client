// Package cstp —— WSTunnel：在 uTLS 连接上手写 RFC6455 最小子集，
// 用一条 WS binary message 承载一帧完整 CSTP 帧（1:1 映射，契约 §4.4）。
package cstp

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/logger"
)

const (
	// wsGUID 是 RFC6455 固定的 magic GUID。
	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	// WS opcode（最小子集）。
	wsOpcodeText   byte = 0x1
	wsOpcodeBinary byte = 0x2
	wsOpcodeClose  byte = 0x8
	wsOpcodePing   byte = 0x9
	wsOpcodePong   byte = 0xA

	// maxWSMessagePayload 是契约规定的单条 WS message 上限：8B CSTP 头 + 65535B payload。
	maxWSMessagePayload = CSTPHeaderLen + MaxPayload
	// wsPingTimeout 是等待 pong 的上限，超时按 WS 层连接死亡处理。
	wsPingTimeout = 10 * time.Second
)

// ErrWSNetwork 标记 WS 传输层网络/读写失败，供 session 按降级矩阵判定。
var ErrWSNetwork = errors.New("cstp: websocket network error")

// WSErrorKind 是握手失败的类别，直接对应契约 §10 的降级判定。
type WSErrorKind string

const (
	WSErrUnavailable   WSErrorKind = "ws-unavailable"  // 200 decoy / 404：服务端未开启或路径错
	WSErrSubprotocol   WSErrorKind = "bad-subprotocol" // 版本不匹配
	WSErrCookieInvalid WSErrorKind = "cookie-invalid"  // 会话失效，禁止降级
	WSErrBadRequest    WSErrorKind = "bad-request"     // 服务端实现异常，禁止降级
	WSErrProtocol      WSErrorKind = "ws-protocol"     // Accept/帧格式等协议违规
	WSErrNetwork       WSErrorKind = "ws-network"      // 读写失败，可降级
)

// WSHandshakeError 是 WS 握手阶段的可识别错误。
// Expected/Actual 仅在版本不匹配时填充，供日志打印期望/实际子协议。
type WSHandshakeError struct {
	Kind       WSErrorKind
	StatusCode int
	Expected   string
	Actual     string
	Detail     string
}

// Error 实现 error；不携带 cookie 值，避免日志泄露会话令牌。
func (e *WSHandshakeError) Error() string {
	if e == nil {
		return "cstp: WS 握手错误"
	}
	parts := []string{fmt.Sprintf("cstp: WS 握手失败(%s)", e.Kind)}
	if e.StatusCode != 0 {
		parts = append(parts, fmt.Sprintf("HTTP %d", e.StatusCode))
	}
	if e.Kind == WSErrSubprotocol {
		parts = append(parts, fmt.Sprintf("版本不匹配: 期望子协议 %q, 实际 %q", e.Expected, e.Actual))
	}
	if e.Detail != "" {
		parts = append(parts, e.Detail)
	}
	return strings.Join(parts, ": ")
}

// wsMaskPolicy 约束读帧时 MASK 位方向：客户端收服务端帧必须 MASK=0，
// 服务端收客户端帧必须 MASK=1；纯函数测试可用 wsMaskEither 解析两种帧。
type wsMaskPolicy int

const (
	wsMaskEither wsMaskPolicy = iota
	wsMaskServer              // 期望服务端→客户端（MASK=0）
	wsMaskClient              // 期望客户端→服务端（MASK=1）
)

// WSTunnel 在一条已完成 TLS 握手的 uTLS 连接上实现 WS 承载的 CSTP 隧道。
// 单条 read pump goroutine 统一分发 binary/pong/close，ReadFrame 与 Ping 各自从
// 独立队列取数据，避免定时 Ping 被阻塞中的 ReadFrame 挡住（nginx 保活的关键）。
type WSTunnel struct {
	conn         *utls.UConn
	r            *bufio.Reader
	w            *bufio.Writer
	cfg          *config.Config
	mtu          int
	pingInterval int

	writeMu       sync.Mutex
	closeMu       sync.Mutex
	closed        bool
	handshakeDone bool

	pumpOnce sync.Once
	frames   chan []byte
	pongs    chan []byte
	pumpDone chan struct{}
	pumpStop chan struct{}
	errMu    sync.Mutex
	readErr  error
}

// NewWSTunnel 包装一条已完成 TLS 握手的 UConn。
func NewWSTunnel(conn *utls.UConn, mtu int, cfg *config.Config) *WSTunnel {
	return newWSTunnelWithIO(conn, bufio.NewReader(conn), bufio.NewWriter(conn), mtu, cfg)
}

// newWSTunnelWithIO 允许注入自定义读写端（net.Pipe 单测使用），生产路径走 NewWSTunnel。
func newWSTunnelWithIO(conn *utls.UConn, r *bufio.Reader, w *bufio.Writer, mtu int, cfg *config.Config) *WSTunnel {
	effectiveCfg := config.Default()
	if cfg != nil {
		effectiveCfg = cfg
	}
	if mtu <= 0 {
		mtu = effectiveCfg.MTU
	}
	return &WSTunnel{
		conn:         conn,
		r:            r,
		w:            w,
		cfg:          effectiveCfg,
		mtu:          mtu,
		pingInterval: effectiveCfg.WSEffective().PingInterval,
		pumpStop:     make(chan struct{}),
	}
}

// Conn 返回底层 UConn。
func (t *WSTunnel) Conn() *utls.UConn { return t.conn }

// MTU 返回隧道 MTU。
func (t *WSTunnel) MTU() int { return t.mtu }

// Kind 返回隧道类型标识。
func (t *WSTunnel) Kind() string { return "websocket" }

// PingInterval 返回 WS ping 间隔（秒）；0 表示禁用。
func (t *WSTunnel) PingInterval() int { return t.pingInterval }

// DoWSHandshake 发送 GET + Upgrade 握手并校验 101 响应（Accept / 子协议），
// 成功返回 *http.Response，调用方直接把 Header 交给 ParseConnectResponse。
func (t *WSTunnel) DoWSHandshake(cookieHeader string) (*http.Response, error) {
	req, err := BuildWSHandshakeRequest(t.cfg, cookieHeader)
	if err != nil {
		return nil, err
	}

	t.writeMu.Lock()
	if err := req.Write(t.w); err != nil {
		t.writeMu.Unlock()
		return nil, &WSHandshakeError{Kind: WSErrNetwork, Detail: fmt.Sprintf("写 WS 握手请求失败: %v", err)}
	}
	err = t.w.Flush()
	t.writeMu.Unlock()
	if err != nil {
		return nil, &WSHandshakeError{Kind: WSErrNetwork, Detail: fmt.Sprintf("flush WS 握手请求失败: %v", err)}
	}

	resp, err := http.ReadResponse(t.r, req)
	if err != nil {
		return nil, &WSHandshakeError{Kind: WSErrNetwork, Detail: fmt.Sprintf("读 WS 握手响应失败: %v", err)}
	}
	if resp.Body != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, classifyWSFailure(resp)
	}

	we := t.cfg.WSEffective()
	// RFC6455 Accept 校验。
	wantAccept := computeWSAccept(req.Header.Get("Sec-WebSocket-Key"))
	gotAccept := resp.Header.Get("Sec-WebSocket-Accept")
	if gotAccept != wantAccept {
		return nil, &WSHandshakeError{
			Kind:   WSErrProtocol,
			Detail: "Sec-WebSocket-Accept 与 Sec-WebSocket-Key 不匹配",
		}
	}
	// 升级头自洽性（头名大小写由 http.Header 规范化，值按大小写不敏感比较）。
	if v := strings.ToLower(strings.TrimSpace(resp.Header.Get("Upgrade"))); v != "" && v != "websocket" {
		return nil, &WSHandshakeError{Kind: WSErrProtocol, Detail: fmt.Sprintf("Upgrade 响应头异常: %q", v)}
	}
	if v := strings.ToLower(strings.TrimSpace(resp.Header.Get("Connection"))); v != "" && !strings.Contains(v, "upgrade") {
		return nil, &WSHandshakeError{Kind: WSErrProtocol, Detail: fmt.Sprintf("Connection 响应头异常: %q", v)}
	}
	// 子协议必须回显 chat.v1：这是服务端的第二门控，也是版本标识。
	if !hasWSSubprotocol(resp.Header.Values("Sec-WebSocket-Protocol"), we.Subprotocol) {
		return nil, &WSHandshakeError{
			Kind:     WSErrSubprotocol,
			Expected: we.Subprotocol,
			Actual:   strings.Join(resp.Header.Values("Sec-WebSocket-Protocol"), ","),
			Detail:   "101 响应未回显期望的子协议",
		}
	}

	t.closeMu.Lock()
	t.handshakeDone = true
	t.closeMu.Unlock()
	logger.WithStage(logger.StageCSTP).Debugf("WS 握手成功: path=%s subprotocol=%s accept=%s",
		we.Path, we.Subprotocol, gotAccept)
	return resp, nil
}

// classifyWSFailure 把非 101 响应映射为可判定的错误类别（契约 §4.2 / §10）。
func classifyWSFailure(resp *http.Response) error {
	wsErr := strings.ToLower(strings.TrimSpace(resp.Header.Get("X-WS-Error")))
	status := resp.StatusCode
	switch {
	case status == http.StatusBadRequest && wsErr == string(WSErrSubprotocol):
		return &WSHandshakeError{
			Kind: WSErrSubprotocol, StatusCode: status,
			Expected: WSSubprotocolV1, Actual: resp.Header.Get("Sec-WebSocket-Protocol"),
			Detail: "服务端拒绝子协议",
		}
	case status == http.StatusServiceUnavailable && wsErr == string(WSErrCookieInvalid):
		return &WSHandshakeError{Kind: WSErrCookieInvalid, StatusCode: status, Detail: "cookie/session 校验失败"}
	case status == http.StatusBadRequest:
		return &WSHandshakeError{Kind: WSErrBadRequest, StatusCode: status, Detail: fmt.Sprintf("X-WS-Error=%q", wsErr)}
	default:
		// 200 decoy、404、405 等都视为“WS 不可用/未开启”，允许降级。
		return &WSHandshakeError{Kind: WSErrUnavailable, StatusCode: status, Detail: "服务端未开启 WS 端点或请求被 decoy 拦截"}
	}
}

// hasWSSubprotocol 判断响应头列表（可能逗号分隔）是否回显了期望子协议。
func hasWSSubprotocol(values []string, expected string) bool {
	for _, v := range values {
		for _, item := range strings.Split(v, ",") {
			if strings.TrimSpace(item) == expected {
				return true
			}
		}
	}
	return false
}

// computeWSAccept 计算 RFC6455 Sec-WebSocket-Accept = base64(SHA1(key + GUID))。
func computeWSAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID)) // #nosec G401 -- RFC6455 规定的握手算法
	return base64.StdEncoding.EncodeToString(sum[:])
}

// isWSControlOpcode 判断是否为控制帧 opcode。
func isWSControlOpcode(op byte) bool {
	switch op {
	case wsOpcodeClose, wsOpcodePing, wsOpcodePong:
		return true
	default:
		return false
	}
}

// encodeWSFrame 编码一条 RFC6455 帧（FIN=1，无分片）。mask=true 时生成
// 4 字节 CSPRNG masking key 并对 payload 做 XOR；控制帧 payload 上限 125。
func encodeWSFrame(op byte, payload []byte, mask bool) ([]byte, error) {
	if isWSControlOpcode(op) && len(payload) > 125 {
		return nil, fmt.Errorf("cstp/ws: 控制帧 opcode=0x%02x payload 超长: %d > 125", op, len(payload))
	}
	n := len(payload)
	headerLen := 2
	switch {
	case n <= 125:
	case n <= math.MaxUint16:
		headerLen += 2
	default:
		headerLen += 8
	}
	if mask {
		headerLen += 4
	}
	buf := make([]byte, headerLen+n)
	buf[0] = 0x80 | op // FIN=1
	pos := 2
	switch {
	case n <= 125:
		buf[1] = byte(n)
	case n <= math.MaxUint16:
		buf[1] = 126
		binary.BigEndian.PutUint16(buf[pos:], uint16(n))
		pos += 2
	default:
		buf[1] = 127
		binary.BigEndian.PutUint64(buf[pos:], uint64(n))
		pos += 8
	}
	if mask {
		buf[1] |= 0x80
		// crypto/rand 已经在 headers.go 中作为 CSPRNG 使用；这里复用同一包。
		keyBytes := make([]byte, 4)
		if err := fillWSMaskKey(keyBytes); err != nil {
			return nil, err
		}
		copy(buf[pos:], keyBytes)
		pos += 4
		for i, b := range payload {
			buf[pos+i] = b ^ keyBytes[i%4]
		}
	} else {
		copy(buf[pos:], payload)
	}
	return buf, nil
}

// readWSMessage 读取一条消息，接受任意 MASK 方向（纯函数/服务端对拍用）。
func readWSMessage(r io.Reader) (byte, []byte, error) {
	return readWSMessageWithPolicy(r, wsMaskEither)
}

// readWSMessageWithMask 是客户端帧方向的便捷入口：要求 MASK=1。
func readWSMessageWithMask(r io.Reader) (byte, []byte, error) {
	return readWSMessageWithPolicy(r, wsMaskClient)
}

// readWSMessageWithPolicy 读取并解掩一条完整 WS message。
// 拒绝 RSV!=0、分片、控制帧超长、payload 超过 65543 以及方向错误的 MASK 位。
func readWSMessageWithPolicy(r io.Reader, policy wsMaskPolicy) (byte, []byte, error) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return 0, nil, fmt.Errorf("cstp/ws: 读 WS 帧头失败: %w", err)
	}
	if hdr[0]&0x70 != 0 {
		return 0, nil, fmt.Errorf("cstp/ws: RSV 非零 0x%02x", hdr[0]&0x70)
	}
	if hdr[0]&0x80 == 0 {
		return 0, nil, fmt.Errorf("cstp/ws: 不支持分片帧")
	}
	op := hdr[0] & 0x0f
	masked := hdr[1]&0x80 != 0
	if policy == wsMaskClient && !masked {
		return 0, nil, fmt.Errorf("cstp/ws: 客户端帧 MASK=0，按契约拒绝")
	}
	if policy == wsMaskServer && masked {
		return 0, nil, fmt.Errorf("cstp/ws: 服务端帧 MASK=1，按契约拒绝")
	}

	n := uint64(hdr[1] & 0x7f)
	switch hdr[1] & 0x7f {
	case 126:
		ext := make([]byte, 2)
		if _, err := io.ReadFull(r, ext); err != nil {
			return 0, nil, fmt.Errorf("cstp/ws: 读 126 扩展长度失败: %w", err)
		}
		n = uint64(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		if _, err := io.ReadFull(r, ext); err != nil {
			return 0, nil, fmt.Errorf("cstp/ws: 读 127 扩展长度失败: %w", err)
		}
		n = binary.BigEndian.Uint64(ext)
	}
	if n > maxWSMessagePayload {
		return 0, nil, fmt.Errorf("cstp/ws: WS payload 超长: %d > %d", n, maxWSMessagePayload)
	}
	if isWSControlOpcode(op) && n > 125 {
		return 0, nil, fmt.Errorf("cstp/ws: 控制帧 opcode=0x%02x payload 超长: %d > 125", op, n)
	}

	var key []byte
	if masked {
		key = make([]byte, 4)
		if _, err := io.ReadFull(r, key); err != nil {
			return 0, nil, fmt.Errorf("cstp/ws: 读 masking key 失败: %w", err)
		}
	}
	payload := make([]byte, int(n))
	if n > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, fmt.Errorf("cstp/ws: 读 WS payload(%d) 失败: %w", n, err)
		}
	}
	if masked {
		for i := range payload {
			payload[i] ^= key[i%4]
		}
	}
	return op, payload, nil
}

// WriteFrame 把一帧 CSTP 封装为一条 masked WS binary message 并 flush。
func (t *WSTunnel) WriteFrame(f *Frame) error {
	buf, err := EncodeFrame(f)
	if err != nil {
		return err
	}
	return t.writeWSMessage(wsOpcodeBinary, buf)
}

// writeWSMessage 在写锁内编码并写出一条客户端方向（MASK=1）的 WS message。
func (t *WSTunnel) writeWSMessage(op byte, payload []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	t.closeMu.Lock()
	closed := t.closed
	t.closeMu.Unlock()
	if closed {
		return fmt.Errorf("cstp/ws: 隧道已关闭")
	}
	frame, err := encodeWSFrame(op, payload, true)
	if err != nil {
		return err
	}
	if _, err := t.w.Write(frame); err != nil {
		return fmt.Errorf("cstp/ws: 写 WS message 失败: %w", err)
	}
	if err := t.w.Flush(); err != nil {
		return fmt.Errorf("cstp/ws: flush WS message 失败: %w", err)
	}
	return nil
}

// startReadPump 惰性启动唯一读协程：binary 入帧队列，pong 入 pong 队列，
// 控制帧就地处理。ReadFrame/Ping 绝不直接抢占底层 reader，故可并发工作。
func (t *WSTunnel) startReadPump() {
	t.pumpOnce.Do(func() {
		t.frames = make(chan []byte, 256)
		t.pongs = make(chan []byte, 8)
		t.pumpDone = make(chan struct{})
		go t.readPumpLoop()
	})
}

// readPumpLoop 是 WS 读端唯一消费者；退出时关闭 pumpDone，所有等待方立即得到错误。
func (t *WSTunnel) readPumpLoop() {
	defer close(t.pumpDone)
	for {
		op, payload, err := readWSMessageWithPolicy(t.r, wsMaskServer)
		if err != nil {
			t.setReadErr(normalizeWSReadError(err))
			return
		}
		switch op {
		case wsOpcodeBinary:
			// 帧队列足够容纳保活周期内积累的数据包；消费者是转发器，正常情况下不会长期缺席。
			select {
			case t.frames <- payload:
			case <-t.pumpStop:
				return
			}
		case wsOpcodePing:
			if err := t.writeWSMessage(wsOpcodePong, payload); err != nil {
				t.setReadErr(fmt.Errorf("cstp/ws: 回显 pong 失败: %w", err))
				return
			}
		case wsOpcodePong:
			// pong 只用于存活判定，队列满时丢弃最旧的存活信号不影响后续 ping。
			select {
			case t.pongs <- payload:
			default:
			}
		case wsOpcodeText:
			logger.WithStage(logger.StageCSTP).Debugf("WS 收到未使用的 text message，长度 %d，忽略", len(payload))
		case wsOpcodeClose:
			_ = t.echoClose(payload)
			t.setReadErr(io.EOF)
			return
		default:
			_ = t.writeWSMessage(wsOpcodeClose, closePayload(1002))
			t.setReadErr(fmt.Errorf("cstp/ws: 未知 opcode 0x%02x，已发 close(1002)", op))
			return
		}
	}
}

// normalizeWSReadError 把底层 EOF 归一化为可识别的网络错误，便于上层判定断线。
func normalizeWSReadError(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%w: 读 WS message 失败: %v", ErrWSNetwork, err)
	}
	return fmt.Errorf("cstp/ws: 读 WS message 失败: %w", err)
}

func (t *WSTunnel) setReadErr(err error) {
	t.errMu.Lock()
	defer t.errMu.Unlock()
	if t.readErr == nil {
		t.readErr = err
	}
}

func (t *WSTunnel) readError() error {
	t.errMu.Lock()
	defer t.errMu.Unlock()
	if t.readErr != nil {
		return t.readErr
	}
	return fmt.Errorf("%w: WS 读端已结束", ErrWSNetwork)
}

// ReadFrame 读取下一条 CSTP 帧；ping/pong 由 read pump 处理，不会返回给上层。
func (t *WSTunnel) ReadFrame() (*Frame, error) {
	t.startReadPump()
	// 优先取已排队的帧，避免 pump 结束时误丢缓冲区里尚未消费的数据。
	select {
	case payload := <-t.frames:
		return ReadFrame(bytes.NewReader(payload))
	default:
	}
	select {
	case payload := <-t.frames:
		return ReadFrame(bytes.NewReader(payload))
	case <-t.pumpDone:
		return nil, t.readError()
	}
}

// Ping 发送 WS ping(0x9) 并等待 read pump 递来的 pong(0xA)。
// 与 ReadFrame 并发安全：不会抢占底层 reader，也不会把数据帧吞进控制流程。
func (t *WSTunnel) Ping() error {
	t.startReadPump()
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, uint32(time.Now().Unix()))
	if err := t.writeWSMessage(wsOpcodePing, payload); err != nil {
		return err
	}
	if t.conn != nil {
		_ = t.conn.SetReadDeadline(time.Now().Add(wsPingTimeout))
		defer func() { _ = t.conn.SetReadDeadline(time.Time{}) }()
	}
	timer := time.NewTimer(wsPingTimeout)
	defer timer.Stop()
	select {
	case <-t.pongs:
		return nil
	case <-t.pumpDone:
		return t.readError()
	case <-timer.C:
		return fmt.Errorf("%w: 等待 pong 超时（%s）", ErrWSNetwork, wsPingTimeout)
	}
}

// Close 发送 close(1000) 并关闭底层连接；幂等。WS 下不再单独发 PktDisconn。
func (t *WSTunnel) Close() error {
	t.closeMu.Lock()
	if t.closed {
		t.closeMu.Unlock()
		return nil
	}
	t.closed = true
	close(t.pumpStop)
	t.closeMu.Unlock()

	// 尽力发送 close(1000)，失败不阻断资源释放。
	if frame, err := encodeWSFrame(wsOpcodeClose, closePayload(1000), true); err == nil {
		t.writeMu.Lock()
		_, _ = t.w.Write(frame)
		_ = t.w.Flush()
		t.writeMu.Unlock()
	}
	if t.conn != nil {
		return t.conn.Close()
	}
	return nil
}

// echoClose 按契约 §4.6 回显同 code 的 close 并关闭底层连接。
func (t *WSTunnel) echoClose(payload []byte) error {
	t.closeMu.Lock()
	if t.closed {
		t.closeMu.Unlock()
		return nil
	}
	t.closed = true
	close(t.pumpStop)
	t.closeMu.Unlock()

	if t.conn != nil {
		_ = t.conn.SetReadDeadline(time.Now().Add(time.Second))
	}
	reply := append([]byte(nil), payload...)
	if frame, err := encodeWSFrame(wsOpcodeClose, reply, true); err == nil {
		t.writeMu.Lock()
		_, _ = t.w.Write(frame)
		_ = t.w.Flush()
		t.writeMu.Unlock()
	}
	if t.conn != nil {
		return t.conn.Close()
	}
	return nil
}

// closePayload 生成 close 帧 payload（前 2 字节为大端 code）。
func closePayload(code uint16) []byte {
	p := make([]byte, 2)
	binary.BigEndian.PutUint16(p, code)
	return p
}

// fillWSMaskKey 用 CSPRNG 填充 4 字节 masking key。
func fillWSMaskKey(dst []byte) error {
	if _, err := rand.Read(dst); err != nil {
		return fmt.Errorf("cstp/ws: 生成 masking key 失败: %w", err)
	}
	return nil
}

var _ Tunnel = (*WSTunnel)(nil)
