// Package tunnel —— Forwarder：上行/下行/心跳三路转发，全部受 context 控制。
package tunnel

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/govpn/ocserv-go-client/cstp"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/platform"
)

// maxIPPacketSize 是上行读 TUN 的 buffer 大小：IP 包是原子的，必须一次读完。
//
// IPv4 Total Length 为 16 位，单包上限 65535 字节；CSTP 帧的 payload 长度字段
// 同为 16 位（cstp.MaxPayload = 65535），二者恰好一致。按此值分配 buffer 既能
// 容纳任意合法 IP 包，也保证该包能装进单个 CSTP 数据帧。
//
// 绝不能按隧道 MTU（如 1472）分配：wintun 等 L3 TUN 一次 Read 返回的是完整 IP 包，
// buffer 过小会把一个包截成两段并各自封帧，服务端把第一段写入 TUN 时因 IP 头声明的
// Total Length 大于实际负载而报 "Invalid argument"，第二段则被判为 "error parsing
// CSTP data" 并踢线（真实事故：切 global 后流量走隧道即断，tunnel_only 正常）。
const maxIPPacketSize = cstp.MaxPayload

// maxDPDRTTMS 是 DPD 往返时间的合理上限（毫秒）。超过此值视为异常样本
// （系统时钟跳变、连接挂起后积压的迟到响应等）丢弃，避免页面显示荒谬读数。
// 取 60s：远大于正常 RTT 与 DPD 周期，又不会让陈旧样本污染当前值。
const maxDPDRTTMS int64 = 60000

// Forwarder 负责 TUN 与隧道之间的双向帧转发与 DPD 心跳。
type Forwarder struct {
	tun     platform.TUNDevice
	data    Tunnel
	control Tunnel
	dpd     time.Duration

	// rxBytes/txBytes 是累计转发字节数，供 WebStatus 实时展示。
	// 用 atomic.Uint64：uploop/downloop 单写、Web handler 多读，无需互斥锁；
	// 只统计成功转发的 IP 包 payload，不含帧头与 DPD 控制帧。
	rxBytes atomic.Uint64 // 下行：隧道 → TUN（下载）
	txBytes atomic.Uint64 // 上行：TUN → 隧道（上传）

	// dpdSentAt 是最近一次成功发出的 DPD_OUT 请求时刻（UnixNano）。
	// 0 表示当前没有在途请求；被 DPD_RESP 消费后立即清零，
	// 保证一次发送最多计一次 RTT。
	dpdSentAt atomic.Int64
	// latencyMS 是最近一次有效 DPD 往返时间（毫秒），0 表示尚无测量值。
	// 由读循环单写、Web handler 多读，无需互斥锁。
	latencyMS atomic.Uint64
}

// NewForwarder 构造转发器。data 为数据通道（CSTP 或 DTLS），control 恒为 CSTP 控制通道；
// 当 data 与 control 是同一条 CSTP 连接时，控制帧由下行循环处理，不额外起读循环。
func NewForwarder(tun platform.TUNDevice, data, control Tunnel, dpd time.Duration) *Forwarder {
	if dpd <= 0 {
		dpd = 30 * time.Second
	}
	return &Forwarder{tun: tun, data: data, control: control, dpd: dpd}
}

// Stats 返回自转发器启动以来的累计字节数。
// rx 为下行（隧道 → TUN，即下载），tx 为上行（TUN → 隧道，即上传），
// 与 WebStatus 的 rx_bytes/tx_bytes 语义一致；只统计成功转发的 IP payload，
// 不含帧头与 DPD 控制帧。计数为原子值，Web handler 可并发读取。
func (f *Forwarder) Stats() (rx, tx uint64) {
	if f == nil {
		return 0, 0
	}
	return f.rxBytes.Load(), f.txBytes.Load()
}

// LatencyMS 返回最近一次有效 DPD 往返时间（毫秒）；0 表示尚无测量值。
// nil 安全：转发器尚未创建或已销毁时返回 0，便于 Session 直接读取。
func (f *Forwarder) LatencyMS() uint64 {
	if f == nil {
		return 0
	}
	return f.latencyMS.Load()
}

// measureLatency 用一个服务端回送的 DPD_RESP 消费在途请求并计算往返时延。
// 关键语义：只有 PktDPDResp(4) 才是「我们发出的 DPD_OUT 的响应」；
// PktDPDOut(3) 是服务端主动探测，只能回响应，绝不参与计时。
// 用 CAS 清零保证一次发送不会被多个响应重复计数。
func (f *Forwarder) measureLatency() {
	sentAt := f.dpdSentAt.Load()
	if sentAt == 0 {
		return // 无在途请求：迟到/重复响应或首包即 RESP，不产生读数
	}
	if !f.dpdSentAt.CompareAndSwap(sentAt, 0) {
		return // 已被另一个响应消费
	}
	rttMS := time.Since(time.Unix(0, sentAt)).Milliseconds()
	if rttMS <= 0 || rttMS > maxDPDRTTMS {
		return // 异常样本丢弃，保留上一次有效读数
	}
	f.latencyMS.Store(uint64(rttMS))
}

// Run 启动转发循环并阻塞，直到 ctx 取消或发生致命错误。
// 任一循环出错会 cancel 内部 context，唤醒其余阻塞读写，随后统一回收 goroutine。
func (f *Forwarder) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	errCh := make(chan error, 4)
	var wg sync.WaitGroup
	fatal := func(err error) {
		select {
		case errCh <- err:
		default:
		}
		cancel()
	}

	wg.Add(1)
	go func() { defer wg.Done(); f.uploop(runCtx, fatal) }()

	wg.Add(1)
	go func() { defer wg.Done(); f.downloop(runCtx, fatal) }()

	wg.Add(1)
	go func() { defer wg.Done(); f.heartbeat(runCtx, fatal) }()

	// data 与 control 是不同连接时（DTLS 模式），需单独读 CSTP 控制通道。
	if f.data != f.control {
		wg.Add(1)
		go func() { defer wg.Done(); f.controlLoop(runCtx, fatal) }()
	}

	// 等待取消信号或致命错误；ctx 被外部取消属正常退出。
	var runErr error
	select {
	case <-ctx.Done():
		// 正常断开。
	case err := <-errCh:
		runErr = err
		cancel()
	}

	// 关闭底层阻塞读写以唤醒尚在 Read 的 goroutine；关闭幂等由各实现保证。
	// 注意：这里关 TUN 是「唤醒阻塞的 tun.Read」所必需，不能删除；
	// 资源回收 owner 仍是 Session，其 Close 会对重复关闭做幂等归一（见 session.go）。
	_ = f.tun.Close()
	_ = f.data.Close()
	if f.control != f.data {
		_ = f.control.Close()
	}

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		logger.WithStage(logger.StageFWD).Warnf("转发 goroutine 未在 3s 内退出，可能存在阻塞读")
	}

	return runErr
}

// uploop：TUN → 隧道数据通道。TUN 读到的都是完整 IP 包，一律封装为 PktData 数据帧。
// buffer 按 maxIPPacketSize 而非 MTU 分配，保证一个 IP 包恰好对应一个数据帧（详见常量注释）。
func (f *Forwarder) uploop(ctx context.Context, fatal func(error)) {
	buf := make([]byte, maxIPPacketSize)
	for {
		if ctx.Err() != nil {
			return
		}
		n, err := f.tun.Read(buf)
		if err != nil {
			if ctx.Err() == nil {
				fatal(fmt.Errorf("fwd: 读 TUN 失败: %w", err))
			}
			return
		}
		if n <= 0 {
			continue
		}
		payload := make([]byte, n)
		copy(payload, buf[:n])
		if err := f.data.WriteFrame(cstp.NewDataFrame(payload)); err != nil {
			if ctx.Err() == nil {
				fatal(fmt.Errorf("fwd: 写数据帧失败: %w", err))
			}
			return
		}
		// 上行计数：TUN → 隧道 = 上传(tx)。仅 WriteFrame 成功后累加，
		// 只计 IP payload 字节数 n，不含 CSTP/DTLS 帧头。
		f.txBytes.Add(uint64(n))
		logger.WithStage(logger.StageFWD).Debugf("上行 %d 字节 via %s", n, f.data.Kind())
	}
}

// downloop：数据通道 → TUN。按 frame.Type 分发：
// 仅 PktData 写 TUN；其它类型（DPD/保活/断开/压缩/未知）一律交给 handleControl，
// 绝不写 TUN，避免把控制帧当 IP 包注入协议栈。
func (f *Forwarder) downloop(ctx context.Context, fatal func(error)) {
	for {
		if ctx.Err() != nil {
			return
		}
		frame, err := f.data.ReadFrame()
		if err != nil {
			if ctx.Err() == nil {
				fatal(fmt.Errorf("fwd: 读 %s 数据帧失败: %w", f.data.Kind(), err))
			}
			return
		}
		if frame == nil {
			continue
		}
		if frame.Type == cstp.PktData {
			if len(frame.Payload) == 0 {
				continue
			}
			if _, err := f.tun.Write(frame.Payload); err != nil {
				if ctx.Err() == nil {
					fatal(fmt.Errorf("fwd: 写 TUN 失败: %w", err))
				}
				return
			}
			// 下行计数：隧道 → TUN = 下载(rx)。仅成功写入 TUN 后累加；
			// 所有非 PktData 控制帧在上面已分流，绝不计入流量。
			f.rxBytes.Add(uint64(len(frame.Payload)))
			logger.WithStage(logger.StageFWD).Debugf("下行 %d 字节", len(frame.Payload))
			continue
		}
		if f.handleControl(frame, fatal) {
			return
		}
	}
}

// controlLoop：DTLS 模式下单独读取 CSTP 控制通道，分发逻辑与 downloop 的控制分支一致。
// 控制通道不写 TUN。
func (f *Forwarder) controlLoop(ctx context.Context, fatal func(error)) {
	for {
		if ctx.Err() != nil {
			return
		}
		frame, err := f.control.ReadFrame()
		if err != nil {
			if ctx.Err() == nil {
				fatal(fmt.Errorf("fwd: 读控制帧失败: %w", err))
			}
			return
		}
		if frame == nil {
			continue
		}
		if f.handleControl(frame, fatal) {
			return
		}
	}
}

// handleControl 处理所有非 PktData 帧，按 frame.Type（而非 payload 文本）分发。
// 返回 true 表示本次处理触发了致命断开，调用方应立即退出读循环。
//
// 分发矩阵：
//   - PktDPDOut(3)       → 回空 payload 的 DPD_RESP（走 CSTP 控制通道），不计 RTT
//   - PktDPDResp(4)      → 消费在途 DPD_OUT 计算 RTT，不写 TUN、不回包
//   - PktKeepalive(7)    → 忽略，不写 TUN、不回包
//   - PktCompressed(8)   → fatal ErrCompressed（本期未协商压缩）
//   - PktDisconn(5)/9    → fatal 服务端断开
//   - default            → Warn 忽略，不强杀连接（对齐 openconnect unknown_pkt）
func (f *Forwarder) handleControl(frame *Frame, fatal func(error)) bool {
	if frame == nil {
		return false
	}
	switch frame.Type {
	case cstp.PktDPDOut:
		if err := f.control.WriteFrame(cstp.NewDPDResponseFrame()); err != nil {
			logger.WithStage(logger.StageFWD).Warnf("回复 DPD_RESP 失败: %v", err)
		}
		return false
	case cstp.PktDPDResp:
		// 服务端回送的 DPD 响应：用它测 RTT；不写 TUN、不回包。
		f.measureLatency()
		return false
	case cstp.PktKeepalive:
		logger.WithStage(logger.StageFWD).Debugf("忽略控制帧 type=0x%02x", frame.Type)
		return false
	case cstp.PktCompressed:
		// 本期未协商压缩，压缩帧属协议违约：明确报错并终止，绝不写 TUN。
		fatal(fmt.Errorf("fwd: 收到压缩帧(type=0x%02x)但未协商压缩: %w", frame.Type, cstp.ErrCompressed))
		return true
	case cstp.PktDisconn, cstp.PktTermServer:
		// 服务端主动断开或踢线：payload 首字节为原因码，仅用于日志。
		logger.WithStage(logger.StageFWD).Infof("服务端下发断开帧 type=0x%02x payload=%s",
			frame.Type, truncate(fmt.Sprintf("% x", frame.Payload), 128))
		fatal(fmt.Errorf("fwd: 服务端断开(type=0x%02x)", frame.Type))
		return true
	default:
		// 未知类型：宽进忽略，避免因未来新增类型误杀连接。
		logger.WithStage(logger.StageFWD).Warnf("忽略未知帧类型 0x%02x", frame.Type)
		return false
	}
}

// heartbeat：按 dpd 周期发送 DPD 请求帧（空 payload 的 8B 头帧），写控制通道（CSTP）。
func (f *Forwarder) heartbeat(ctx context.Context, fatal func(error)) {
	ticker := time.NewTicker(f.dpd)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := f.control.WriteFrame(cstp.NewDPDFrame()); err != nil {
				if ctx.Err() == nil {
					fatal(fmt.Errorf("fwd: 发送 DPD 失败: %w", err))
				}
				return
			}
			// 只在 DPD_OUT 写成功后记录时刻：失败的重传不应被当作一次探测起点。
			// 复用现有心跳，不额外发包，也不改变 DPD 的收发语义。
			f.dpdSentAt.Store(time.Now().UnixNano())
			logger.WithStage(logger.StageFWD).Debugf("DPD 心跳已发送")
		}
	}
}

// truncate 限制字符串长度，避免日志过长。
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
