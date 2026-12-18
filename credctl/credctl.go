// Package credctl 提供 GUI 到提权常驻后端的一次性凭据投递通道。
//
// 与 dnsctl / disconnectsignal 的分工：那两个通道承载控制命令，本通道只承载
// "用户名密码"这一敏感载荷。密码只在进程间内存管道中传输一次，接收端立刻写入
// ui 的进程内凭据容器，绝不经过 argv / 环境变量 / state / 磁盘文件。
//
// 帧格式（全平台一致）：固定版本命令头 + 一行 JSON + "\n"。
// 监听端严格校验命令头与必填 Password，非法帧直接丢弃且不触发回调。
package credctl

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// 协议常量。
const (
	// AckOK 是接收端受理凭据后回写的确认，避免发送端盲目等待超时。
	AckOK = "OK\n"
	// maxFrameBytes 是单帧（含命令头）的字节上限，防御异常大载荷。
	maxFrameBytes = 64 << 10
	// maxPasswordRunes 是密码字符数上限，防止误把整段文件当密码投递。
	maxPasswordRunes = 4096
	// ioTimeout 是单次读写的超时，避免半死连接长期占用 goroutine。
	ioTimeout = 2 * time.Second
)

// ErrInvalidPayload 表示命令头/JSON/必填字段校验失败。
var ErrInvalidPayload = errors.New("credctl: 非法凭据载荷")

// ErrNoListener 表示目标进程未在监听凭据通道（已退出/版本不符/权限被拒）。
var ErrNoListener = errors.New("连接进程未响应凭据投递")

// ownerUIDGIDFromEnv 解析桌面壳提权链路注入的原用户 uid/gid。
// 本函数不区分平台、不产生副作用，便于 Windows 本机单测；实际 chown 只在
// Unix 侧监听端调用，且失败一律忽略。任一变量缺失/非法/负数都返回 ok=false。
func ownerUIDGIDFromEnv() (int, int, bool) {
	uid, uidErr := strconv.Atoi(strings.TrimSpace(os.Getenv("GOVPN_UI_OWNER_UID")))
	gid, gidErr := strconv.Atoi(strings.TrimSpace(os.Getenv("GOVPN_UI_OWNER_GID")))
	if uidErr != nil || gidErr != nil || uid < 0 || gid < 0 {
		return 0, 0, false
	}
	return uid, gid, true
}

// CredentialPayload 是一次凭据投递的内容。
// Password 必填；Server/Username 仅用于接收端核对上下文，便于日志排查串扰（不落盘）。
type CredentialPayload struct {
	Password string `json:"password"`
	Server   string `json:"server,omitempty"`
	Username string `json:"username,omitempty"`
}

// PayloadName 返回固定版本命令头。结尾 \n 是协议的一部分，便于逐行识别。
func PayloadName() string { return "GOVPN-CRED-v1\n" }

// Encode 把载荷序列化为带版本命令头的帧。
func Encode(p CredentialPayload) ([]byte, error) {
	if err := validatePayload(p); err != nil {
		return nil, err
	}
	body, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("credctl: 编码凭据失败: %w", err)
	}
	header := []byte(PayloadName())
	if len(header)+len(body)+1 > maxFrameBytes {
		return nil, fmt.Errorf("%w: 载荷超过 %d 字节", ErrInvalidPayload, maxFrameBytes)
	}
	frame := make([]byte, 0, len(header)+len(body)+1)
	frame = append(frame, header...)
	frame = append(frame, body...)
	frame = append(frame, '\n')
	return frame, nil
}

// Decode 严格解析一帧：命令头必须精确匹配，JSON 必须合法且 Password 非空。
func Decode(b []byte) (CredentialPayload, error) {
	var out CredentialPayload
	header := []byte(PayloadName())
	if len(b) <= len(header) || !bytes.Equal(b[:len(header)], header) {
		return out, fmt.Errorf("%w: 命令头不匹配", ErrInvalidPayload)
	}
	body := bytes.TrimSpace(b[len(header):])
	if len(body) == 0 || len(body) > maxFrameBytes {
		return out, fmt.Errorf("%w: JSON 正文为空或过长", ErrInvalidPayload)
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return out, fmt.Errorf("%w: JSON 非法: %v", ErrInvalidPayload, err)
	}
	if err := validatePayload(out); err != nil {
		return out, err
	}
	return out, nil
}

// validatePayload 校验必填密码、长度与 NUL 字符；Server/Username 为可选上下文。
func validatePayload(p CredentialPayload) error {
	if strings.TrimSpace(p.Password) == "" {
		return fmt.Errorf("%w: Password 不能为空", ErrInvalidPayload)
	}
	if len([]rune(p.Password)) > maxPasswordRunes {
		return fmt.Errorf("%w: Password 超过 %d 字符", ErrInvalidPayload, maxPasswordRunes)
	}
	for _, field := range []string{p.Password, p.Server, p.Username} {
		if strings.ContainsRune(field, 0) {
			return fmt.Errorf("%w: 字段含 NUL 字符", ErrInvalidPayload)
		}
	}
	return nil
}

// handleConnection 处理单个连接：读帧 → 校验 → 回调 → 回 ACK。
// 该函数与传输层无关，Windows 命名管道与 Unix socket 共用同一套协议行为。
func handleConnection(conn net.Conn, onCredential func(CredentialPayload)) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(ioTimeout))

	payload, err := readFrame(conn)
	if err != nil || payload.Password == "" {
		return // 非法帧：直接丢弃，绝不触发回调
	}
	if onCredential != nil {
		onCredential(payload)
	}
	_ = conn.SetWriteDeadline(time.Now().Add(ioTimeout))
	_, _ = io.WriteString(conn, AckOK)
}

// readFrame 从连接读取一帧：先读固定命令头，再读一行 JSON。
// 使用 bufio.Reader 保证一次 Write 被拆成多个 TCP/Unix 分片时仍能正确组帧。
func readFrame(r io.Reader) (CredentialPayload, error) {
	br := bufio.NewReader(io.LimitReader(r, maxFrameBytes))
	header := []byte(PayloadName())
	got := make([]byte, len(header))
	if _, err := io.ReadFull(br, got); err != nil {
		return CredentialPayload{}, fmt.Errorf("%w: 读取命令头失败: %v", ErrInvalidPayload, err)
	}
	if !bytes.Equal(got, header) {
		return CredentialPayload{}, fmt.Errorf("%w: 命令头不匹配", ErrInvalidPayload)
	}
	body, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return CredentialPayload{}, fmt.Errorf("%w: 读取 JSON 失败: %v", ErrInvalidPayload, err)
	}
	return Decode(append(got, body...))
}

// writeFrameAndWaitAck 由平台 Send 复用：写一帧并等待 ACK。
func writeFrameAndWaitAck(conn net.Conn, frame []byte) error {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	if _, err := conn.Write(frame); err != nil {
		return fmt.Errorf("credctl: 写凭据帧失败: %w", err)
	}
	buf := make([]byte, len(AckOK)+8)
	n, err := conn.Read(buf)
	if err != nil {
		return fmt.Errorf("%w: 未收到受理确认: %v", ErrNoListener, err)
	}
	if !strings.HasPrefix(string(buf[:n]), strings.TrimSpace(AckOK)) {
		return fmt.Errorf("%w: 受理确认非法", ErrNoListener)
	}
	return nil
}

// sendImpl / serveImpl 由平台文件提供；本包测试可注入假 transport 验证通用逻辑。
var (
	sendImpl  = sendPlatform
	serveImpl = servePlatform
)

// Send 向 PID 对应的常驻进程投递一次凭据并等待受理确认。
func Send(pid int, p CredentialPayload) error {
	frame, err := Encode(p)
	if err != nil {
		return err
	}
	if sendImpl == nil {
		return fmt.Errorf("%w: 平台 transport 未初始化", ErrNoListener)
	}
	return sendImpl(pid, frame)
}

// Serve 在当前进程启动凭据监听；收到合法载荷后回调 onCredential。
// 返回的 stop 幂等：关闭监听、回收 goroutine 并清理 socket 文件（Windows 管道由内核回收）。
func Serve(pid int, onCredential func(CredentialPayload)) (stop func(), err error) {
	if serveImpl == nil {
		return nil, fmt.Errorf("credctl: 平台 transport 未初始化")
	}
	return serveImpl(pid, onCredential)
}
