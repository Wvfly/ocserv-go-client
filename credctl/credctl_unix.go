//go:build !windows

package credctl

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

// socketName 是 state 目录下固定凭据 socket 名。守护进程单实例，按 PID 绑定
// 反而会让 GUI 难以发现，因此固定文件名，由 0600 权限与 PID 存活检查保护。
const socketName = "govpn-cred.sock"

// dialTimeout 显式声明为变量，便于单测缩短等待。
var dialTimeout = 1500 * time.Millisecond

// 同一进程内不允许对同一路径重复建监听。
var (
	serveMu sync.Mutex
	active  = make(map[string]bool)
)

// SocketPath 返回凭据 Unix socket 路径；自动继承 GOVPN_STATE_PATH 覆盖。
func SocketPath() string { return filepath.Join(daemon.StateDir(), socketName) }

// sendPlatform 是 Unix 侧 Send：连接 socket，写一帧并等待 ACK。
func sendPlatform(_ int, frame []byte) error {
	conn, err := net.DialTimeout("unix", SocketPath(), dialTimeout)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoListener, err)
	}
	return writeFrameAndWaitAck(conn, frame)
}

// servePlatform 在 state 目录建立 Unix socket 监听（0600）。
//
// 残留处理：路径已存在时只接受两种情况——PID 就是当前进程（上次自身残留），
// 或 processalive.Check(pid) 明确返回 Gone。Alive/NoAccess/Unknown 一律拒绝，
// 绝不抢占活跃监听或删除仍被使用的 socket。
func servePlatform(pid int, onCredential func(CredentialPayload)) (func(), error) {
	path := SocketPath()
	serveMu.Lock()
	defer serveMu.Unlock()
	if active[path] {
		return nil, fmt.Errorf("credctl: 凭据监听已存在 %s", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("credctl: 创建 state 目录失败: %w", err)
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("credctl: %s 已存在且不是 socket，拒绝覆盖", path)
		}
		stale := pid == os.Getpid()
		if !stale {
			if checked, e := processalive.Check(pid); e == nil && checked == processalive.Gone {
				stale = true
			}
		}
		if !stale {
			return nil, fmt.Errorf("credctl: PID %d 存活或状态未知，拒绝清理已有 socket %s", pid, path)
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("credctl: 清理残留 socket 失败: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("credctl: 检查 socket 失败: %w", err)
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("credctl: 创建凭据 socket 失败: %w", err)
	}
	_ = os.Chmod(path, 0o600) // 不受 umask 影响，显式收紧到仅当前用户可访问
	// 提权后端以 root 创建 socket，GUI 普通用户默认无权连接；若桌面壳注入了
	// 原用户 uid/gid，则把 socket chown 回原用户，保持 0600 的严格权限不变。
	// 无变量或 chown 失败都不阻断监听建立。
	if uid, gid, ok := ownerUIDGIDFromEnv(); ok {
		_ = os.Chown(path, uid, gid)
	}
	active[path] = true

	var once sync.Once
	stop := func() {
		once.Do(func() {
			serveMu.Lock()
			delete(active, path)
			serveMu.Unlock()
			_ = ln.Close()
			_ = os.Remove(path)
		})
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // stop() 关闭监听 → 正常退出
			}
			go handleConnection(conn, onCredential)
		}
	}()
	return stop, nil
}
