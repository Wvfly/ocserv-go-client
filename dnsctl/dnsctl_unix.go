//go:build !windows

package dnsctl

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/govpn/ocserv-go-client/daemon"
	"github.com/govpn/ocserv-go-client/processalive"
)

// unixSocketNameFmt 是 state 目录下的 socket 文件名格式。
// 与 daemon.StateDir() 绑定，自动继承 GOVPN_STATE_PATH 覆盖，绝不硬编码路径。
const unixSocketNameFmt = "dns-%d.sock"

// 同一进程内不允许对同一 PID 重复建监听（重连多轮时上一轮必须先 stop）。
var (
	serveMu sync.Mutex
	active  = make(map[string]bool)
)

// SocketPath 返回 PID 对应的 Unix domain socket 路径；纯函数，便于单测断言。
func SocketPath(pid int) string {
	return filepath.Join(daemon.StateDir(), fmt.Sprintf(unixSocketNameFmt, pid))
}

// sendPlatform 是 Unix 侧 Send 实现：连接 socket，写命令帧，读应答帧。
func sendPlatform(pid int, cmd Command) (Reply, error) {
	path := SocketPath(pid)
	conn, err := net.DialTimeout("unix", path, dialTimeout)
	if err != nil {
		return Reply{}, fmt.Errorf("%w: %v", ErrNoListener, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	if err := encodeFrame(conn, cmd); err != nil {
		return Reply{}, fmt.Errorf("dnsctl: 写命令失败: %w", err)
	}
	var reply Reply
	if err := decodeFrame(conn, &reply); err != nil {
		return Reply{}, fmt.Errorf("%w: 未收到合法应答: %v", ErrNoListener, err)
	}
	return reply, nil
}

// servePlatform 在 state 目录建立 Unix socket 监听。
//
// 残留处理（R10）：启动时若目标路径已存在，只在"确认是 socket 且
// 原 PID 已退出（processalive.Gone）或 PID 就是当前进程（上次自身残留）"时 Unlink；
// PID 存活/判定失败/路径不是 socket 一律拒绝，绝不抢占活跃监听或删除用户文件。
func servePlatform(pid int, onCommand func(Command) Reply) (func(), error) {
	path := SocketPath(pid)
	serveMu.Lock()
	defer serveMu.Unlock()
	if active[path] {
		return nil, fmt.Errorf("dnsctl: PID %d 的 DNS 控制监听已存在", pid)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("dnsctl: 创建 state 目录失败: %w", err)
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("dnsctl: %s 已存在且不是 socket，拒绝覆盖", path)
		}
		stale := pid == os.Getpid()
		if !stale {
			if checked, e := processalive.Check(pid); e == nil && checked == processalive.Gone {
				stale = true
			}
		}
		if !stale {
			return nil, fmt.Errorf("dnsctl: PID %d 存活或状态未知，拒绝清理已有 socket %s", pid, path)
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("dnsctl: 清理残留 socket 失败: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("dnsctl: 检查 socket 失败: %w", err)
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("dnsctl: 创建 DNS 控制 socket 失败: %w", err)
	}
	// socket 文件默认受 umask 影响，显式收紧到仅当前用户可访问。
	_ = os.Chmod(path, 0o600)
	active[path] = true

	var once sync.Once
	stop := func() {
		once.Do(func() {
			serveMu.Lock()
			delete(active, path)
			serveMu.Unlock()
			_ = ln.Close()
			// 只删除自己创建的路径；若被外部替换，删除已失败的 Close 句柄也无害。
			_ = os.Remove(path)
		})
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // stop() 关闭监听 → 正常退出
			}
			go handleConnection(conn, onCommand)
		}
	}()
	return stop, nil
}
