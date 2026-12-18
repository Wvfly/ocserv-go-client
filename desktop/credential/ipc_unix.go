//go:build !windows

package credential

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const socketName = "govpn-cred.sock"

// defaultStateDirForOS 返回各平台的默认 state 目录。
// macOS 没有 /run 目录（后端 platform/darwin.go 的 init 也把
// GOVPN_STATE_PATH 指向 /var/run/govpn），因此 darwin 必须用 /var/run/govpn，
// 否则 GUI 去 /run/govpn 连 socket 会 no such file。其它 Unix 保持 /run/govpn。
func defaultStateDirForOS(goos string) string {
	if goos == "darwin" {
		return "/var/run/govpn"
	}
	return "/run/govpn"
}

// credentialSocketPath 与主模块 credctl.SocketPath 一致：
// 默认 <平台state目录>/govpn-cred.sock，可用 GOVPN_STATE_PATH 推导目录。
func credentialSocketPath() string {
	dir := defaultStateDirForOS(runtime.GOOS)
	if override := strings.TrimSpace(os.Getenv("GOVPN_STATE_PATH")); override != "" {
		dir = filepath.Dir(override)
	}
	return filepath.Join(dir, socketName)
}

// StatePath 返回 GUI 侧推导出的 state.json 路径，与 credentialSocketPath 同源。
// 提权链路据此显式注入 GOVPN_STATE_PATH，保证后端 socket 目录与 GUI 完全一致。
func StatePath() string {
	return filepath.Join(filepath.Dir(credentialSocketPath()), "state.json")
}

// sendCredentialPlatform 通过 Unix socket 写一帧凭据并等待 ACK。
func sendCredentialPlatform(_ int, frame []byte) error {
	path := credentialSocketPath()
	conn, err := net.DialTimeout("unix", path, dialTimeout)
	if err != nil {
		return fmt.Errorf("连接凭据 socket %s 失败: %w", path, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	if _, err := conn.Write(frame); err != nil {
		return fmt.Errorf("写凭据帧失败: %w", err)
	}

	ack := make([]byte, 16)
	n, err := conn.Read(ack)
	if err != nil {
		return fmt.Errorf("未收到凭据受理确认: %w", err)
	}
	if !strings.HasPrefix(string(ack[:n]), strings.TrimSpace(ackOK)) {
		return fmt.Errorf("凭据确认非法: %q", string(ack[:n]))
	}
	return nil
}
