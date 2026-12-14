// Package dnsctl 提供 CLI 到连接进程的 DNS 控制 IPC 通道。
//
// 与 disconnectsignal 的分工：disconnectsignal 只承载无载荷的"断开"语义
// （Unix 为 SIGTERM，Windows 为固定命令命名管道），无法携带 DNS 服务器列表；
// dnsctl 走独立通道（Unix domain socket / Windows 命名管道），一问一答 JSON 帧，
// 支持 set/reset/show 三种操作。平台差异全部封装在 build-tag 文件中，
// cmd/session 层无需任何 GOOS / 信号分支。
//
// 铁律：本包只做命令传输，绝不直接改系统 DNS；所有实际操作由
// Session.SetDNSNow / ResetDNSNow 走 DNSManager 完成，保持记账与生效值分离。
package dnsctl

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/govpn/ocserv-go-client/config"
)

// 操作码：与 CLI 子命令一一对应。
const (
	OpSet   = "set"
	OpReset = "reset"
	OpShow  = "show"
)

const (
	// dialTimeout 是客户端连接监听端的超时。
	dialTimeout = 1500 * time.Millisecond
	// ioTimeout 是单次请求/应答读写的超时，避免恶意或半死连接长期占用 goroutine。
	ioTimeout = 2 * time.Second
	// maxFrameBytes 是单帧 JSON 的大小上限，防御异常大载荷。
	maxFrameBytes = 64 << 10
)

// ErrNoListener 表示目标进程没有在监听 DNS 控制通道（已退出/旧版本/权限不足）。
// 用 %w 包裹，便于 cmd 层用 errors.Is 判定。
var ErrNoListener = errors.New("连接进程未响应 DNS 控制请求")

// ErrInvalidCommand 表示命令格式/操作码/载荷不合法，监听端应回 failed 而不是执行。
var ErrInvalidCommand = errors.New("dnsctl: 非法 DNS 控制命令")

// Command 是 CLI 发往连接进程的 DNS 控制命令。
// Servers 仅在 OpSet 时有意义；空列表按设计回退到服务端下发的 DNS。
type Command struct {
	Op      string   `json:"op"`
	Servers []string `json:"servers,omitempty"`
}

// Reply 是一次命令的执行结果，Status 取 "ok" / "fallback" / "failed"。
type Reply struct {
	Status  string `json:"status"`
	Message string `json:"message"`
}

// sendImpl / serveImpl 由平台文件（dnsctl_unix.go / dnsctl_windows.go）在编译期提供。
// 设计为包级函数变量，便于同包单测注入假 transport 做纯逻辑往返验证；
// 生产路径永不改写这两个变量。
var (
	sendImpl  = sendPlatform
	serveImpl = servePlatform
)

// Send 向 PID 对应的连接进程发送一条 DNS 控制命令并等待应答。
// 平台差异全部在 sendImpl 内消化，本函数只做通用校验与降级。
func Send(pid int, cmd Command) (Reply, error) {
	if err := validateCommand(cmd); err != nil {
		return Reply{}, err
	}
	if sendImpl == nil {
		return Reply{}, fmt.Errorf("%w: 平台 transport 未初始化", ErrNoListener)
	}
	return sendImpl(pid, cmd)
}

// Serve 在当前进程启动 DNS 控制监听，收到合法命令后调用 onCommand 并把结果写回。
// 返回的 stop 幂等：关闭监听、回收 goroutine 并清理 socket 文件（Windows 管道由内核回收）。
func Serve(pid int, onCommand func(Command) Reply) (func(), error) {
	if serveImpl == nil {
		return nil, fmt.Errorf("dnsctl: 平台 transport 未初始化")
	}
	return serveImpl(pid, onCommand)
}

// validateCommand 严格校验命令：操作码必须已知，服务器数量受配置护栏约束，
// 单条字符串不得为空/超长/含 NUL。Web 允许的"空列表回退服务端"在这里同样放行。
func validateCommand(cmd Command) error {
	switch cmd.Op {
	case OpSet, OpReset, OpShow:
	default:
		return fmt.Errorf("%w: 未知操作 %q", ErrInvalidCommand, cmd.Op)
	}
	if len(cmd.Servers) > config.MaxDNSServers {
		return fmt.Errorf("%w: DNS 服务器超过 %d 项", ErrInvalidCommand, config.MaxDNSServers)
	}
	for _, raw := range cmd.Servers {
		if raw == "" || len(raw) > 256 {
			return fmt.Errorf("%w: DNS 服务器字符串为空或过长", ErrInvalidCommand)
		}
		for _, r := range raw {
			if r == 0 {
				return fmt.Errorf("%w: DNS 服务器字符串含 NUL", ErrInvalidCommand)
			}
		}
	}
	return nil
}

// encodeFrame 写入一个 JSON 帧。json.Encoder 自带换行分隔，
// 与 Unix stream socket 和 Windows 消息模式管道均兼容。
func encodeFrame(w io.Writer, v any) error {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return fmt.Errorf("dnsctl: 编码帧失败: %w", err)
	}
	return nil
}

// decodeFrame 从连接中读取一个 JSON 帧；LimitReader 限制单帧最大字节数。
func decodeFrame(r io.Reader, v any) error {
	if err := json.NewDecoder(io.LimitReader(r, maxFrameBytes)).Decode(v); err != nil {
		return fmt.Errorf("dnsctl: 解码帧失败: %w", err)
	}
	return nil
}

// handleConnection 处理单个控制连接：读命令 → 校验 → 回调 → 写应答。
// 非法命令也会得到一条 failed 应答，便于 CLI 给出明确提示而不是盲等超时。
// 该函数与传输层无关，两种平台实现共用，保证协议行为完全一致。
func handleConnection(conn net.Conn, onCommand func(Command) Reply) {
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	var cmd Command
	if err := decodeFrame(conn, &cmd); err != nil {
		_ = encodeFrame(conn, Reply{Status: "failed", Message: "命令格式非法"})
		return
	}
	if err := validateCommand(cmd); err != nil {
		_ = encodeFrame(conn, Reply{Status: "failed", Message: err.Error()})
		return
	}
	if onCommand == nil {
		_ = encodeFrame(conn, Reply{Status: "failed", Message: "DNS 控制回调未初始化"})
		return
	}
	reply := onCommand(cmd)
	if reply.Status == "" {
		reply.Status = "failed"
	}
	_ = encodeFrame(conn, reply)
}
