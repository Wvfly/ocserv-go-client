//go:build !windows

package credential

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultStateDir = "/run/govpn"
	socketName      = "govpn-cred.sock"
)

// credentialSocketPath 与主模块 credctl.SocketPath 一致：
// 默认 /run/govpn/govpn-cred.sock，可用 GOVPN_STATE_PATH 推导目录。
func credentialSocketPath() string {
	dir := defaultStateDir
	if override := strings.TrimSpace(os.Getenv("GOVPN_STATE_PATH")); override != "" {
		dir = filepath.Dir(override)
	}
	return filepath.Join(dir, socketName)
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
