//go:build windows
// +build windows

// Package platform —— 把 wintun 的 L3 包接口适配成 io.ReadWriteCloser。
// wintun 是三层（L3）包模式 TUN：一次 Read 得到一个完整 IP 包，与现有 Forwarder
// 的“一次 tun.Read -> 封成 FrameData”语义天然匹配，故转发层零改动。
package platform

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
)

// wintunTUN 把 wintun 的 L3 包接口适配成 io.ReadWriteCloser。
type wintunTUN struct {
	name    string
	adapter *wintun.Adapter
	session wintun.Session
	mtu     int
	closed  atomic.Bool
	once    sync.Once
	pending []byte // 当 Read 的 p 小于整包时缓存尚未读出的剩余字节（单 goroutine 读，无需锁）
}

// 注入点：把第三方调用收敛为包级函数变量，便于离线单测且不触碰真实 DLL。
var (
	wintunReceivePacket        = func(s wintun.Session) ([]byte, error) { return s.ReceivePacket() }
	wintunReleaseReceivePacket = func(s wintun.Session, pkt []byte) { s.ReleaseReceivePacket(pkt) }
	wintunAllocateSendPacket   = func(s wintun.Session, size int) ([]byte, error) {
		return s.AllocateSendPacket(size)
	}
	wintunSendPacket    = func(s wintun.Session, pkt []byte) { s.SendPacket(pkt) }
	wintunSessionEnd    = func(s wintun.Session) { s.End() }
	wintunReadWaitEvent = func(s wintun.Session) windows.Handle { return s.ReadWaitEvent() }
	wintunWait          = func(h windows.Handle, ms uint32) (uint32, error) {
		return windows.WaitForSingleObject(h, ms)
	}
	wintunAdapterClose = func(a *wintun.Adapter) error { return a.Close() }
)

// newWintunTUN 用已启动的 session 构造 TUN 设备。
func newWintunTUN(name string, adapter *wintun.Adapter, session wintun.Session, mtu int) (*wintunTUN, error) {
	if adapter == nil {
		return nil, fmt.Errorf("%w: wintun 适配器为空", ErrTunnelSetup)
	}
	if err := validateInterfaceName(name); err != nil {
		return nil, err
	}
	return &wintunTUN{name: name, adapter: adapter, session: session, mtu: mtu}, nil
}

// Name 返回适配器名，与 netsh 命令中的 name 保持一致。
func (t *wintunTUN) Name() string { return t.name }

// Read 取一个完整 IP 包写入 p；无包时阻塞在 wintun 读事件上，closed 后返回 io.EOF。
// 关键点：无论 p 是否足够大，都必须 ReleaseReceivePacket 归还环形缓冲，否则会丢包。
func (t *wintunTUN) Read(p []byte) (n int, err error) {
	defer recoverWintunPanic(&err)
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if t.closed.Load() {
			return 0, io.EOF
		}
		if len(t.pending) > 0 {
			n = copy(p, t.pending)
			t.pending = t.pending[n:]
			return n, nil
		}
		pkt, recvErr := wintunReceivePacket(t.session)
		if recvErr == nil {
			n = copy(p, pkt)
			if n < len(pkt) {
				// 缓存剩余字节，下一轮 Read 先消费；整包已拷出后可安全归还缓冲。
				t.pending = append(t.pending[:0], pkt[n:]...)
			}
			wintunReleaseReceivePacket(t.session, pkt)
			return n, nil
		}
		if !errors.Is(recvErr, windows.ERROR_NO_MORE_ITEMS) {
			if t.closed.Load() {
				return 0, io.EOF
			}
			return 0, fmt.Errorf("%w: 接收 TUN 包失败: %v", ErrTunnelSetup, recvErr)
		}
		// 环形缓冲为空：等待读事件；Close() 中 session.End() 会 signal 该事件。
		ev := wintunReadWaitEvent(t.session)
		if ev == windows.Handle(0) || ev == windows.InvalidHandle {
			if t.closed.Load() {
				return 0, io.EOF
			}
			return 0, fmt.Errorf("%w: TUN 读事件句柄无效", ErrTunnelSetup)
		}
		ret, waitErr := wintunWait(ev, windows.INFINITE)
		if waitErr != nil || ret == windows.WAIT_FAILED {
			if t.closed.Load() {
				return 0, io.EOF
			}
			return 0, fmt.Errorf("%w: 等待 TUN 读事件失败: %v", ErrTunnelSetup, waitErr)
		}
		// 被唤醒后回到循环顶部：先检查 closed，再尝试 ReceivePacket。
	}
}

// Write 把一个完整 IP 包写入 wintun 发送环。
func (t *wintunTUN) Write(p []byte) (n int, err error) {
	defer recoverWintunPanic(&err)
	if t.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(p) > wintun.PacketSizeMax {
		return 0, fmt.Errorf("%w: IP 包过大（%d > %d）", ErrTunnelSetup, len(p), wintun.PacketSizeMax)
	}
	pkt, allocErr := wintunAllocateSendPacket(t.session, len(p))
	if allocErr != nil {
		return 0, fmt.Errorf("%w: 分配发送包失败: %v", ErrTunnelSetup, allocErr)
	}
	copy(pkt, p)
	wintunSendPacket(t.session, pkt)
	return len(p), nil
}

// Close 先置 closed 再 End session（唤醒阻塞读），随后关闭适配器句柄；
// sync.Once 保证幂等，且绝不调用 Uninstall（不删驱动、不删适配器对象）。
func (t *wintunTUN) Close() (err error) {
	defer recoverWintunPanic(&err)
	t.once.Do(func() {
		t.closed.Store(true)
		wintunSessionEnd(t.session)
		if t.adapter != nil {
			if closeErr := wintunAdapterClose(t.adapter); closeErr != nil {
				err = fmt.Errorf("关闭 wintun 适配器失败: %v", closeErr)
			}
		}
	})
	return err
}

// 编译期断言：接口漂移由编译器发现。
var _ TUNDevice = (*wintunTUN)(nil)
