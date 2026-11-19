//go:build windows
// +build windows

// Package daemon —— Windows 降级后台化：DETACHED_PROCESS 自重启 + 文件独占锁。
//
// 注意：os/exec.Cmd.ExtraFiles 在 Windows 不受支持，凭据改走一次性环境变量
// GOVPN_DAEMON_PAYLOAD（base64 JSON），子进程读取后立即 Unsetenv；
// argv 中仍无明文。生产推荐路径是 P1 的 svc 服务，本文件只保证机制可用。
package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/logger"
)

func openLogWriter(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("daemon: 创建日志目录失败: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("daemon: 打开日志 %s 失败: %w", path, err)
	}
	return f, nil
}

// Spawn 以 DETACHED_PROCESS + CREATE_NEW_PROCESS_GROUP 重新执行自身。
// 凭据经一次性 env 传递（读取后即清除），不出现在 argv。
func Spawn(cfg *config.Config, creds Credentials) (int, error) {
	if cfg == nil {
		return 0, fmt.Errorf("daemon: 配置为空")
	}
	// 用绝对路径重新执行自身，避免裸敲 govpn.exe 时 os.Args[0] 为裸名触发 Go 1.19+ ErrDot。
	exe, err := resolveSelfExecutable()
	if err != nil {
		return 0, err
	}
	encoded, err := EncodeChildConfigForEnv(BuildChildConfig(cfg, creds))
	if err != nil {
		return 0, err
	}
	logFile, err := openLogWriter(LogPath(cfg.LogFile))
	if err != nil {
		return 0, err
	}

	args := ChildArgs(os.Args[1:], ChildEnvFlagValue)
	cmd := newExecCommand(exe, args...)
	cmd.Env = append(os.Environ(), payloadEnvName+"="+encoded)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
	}
	cmd.Stdin = nil
	cmd.Stdout = logFile
	cmd.Stderr = logFile

	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return 0, fmt.Errorf("daemon: 启动后台进程失败: %w", err)
	}
	_ = logFile.Close()
	pid := cmd.Process.Pid
	if err := WritePID(pid); err != nil {
		return 0, err
	}
	logger.WithStage(logger.StageCmd).Warnf("Windows 后台进程已启动 pid=%d（降级模式；生产建议 govpn service，P1）", pid)
	return pid, nil
}

// processAlive 用 OpenProcess 探测 PID 存活；无权限视为存活（避免误删他人进程锁）。
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	_ = windows.CloseHandle(handle)
	return true
}

// AcquireInstanceLock 用 O_EXCL 独占文件实现单实例；发现 PID 已退出时清理陈旧锁后重试一次。
func AcquireInstanceLock() (func(), error) {
	dir := StateDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("daemon: 创建 state 目录失败: %w", err)
	}
	path := DaemonLockPath()
	open := func() (*os.File, error) {
		return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	}
	f, err := open()
	if errors.Is(err, os.ErrExist) {
		if pid, e := ReadPID(); e != nil || !processAlive(pid) {
			_ = os.Remove(path) // 陈旧锁：进程已退出
			f, err = open()
		}
	}
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("%w: 另一个 govpn 实例正持有锁（%s）", ErrAlreadyRunning, path)
		}
		return nil, fmt.Errorf("daemon: 获取实例锁失败: %w", err)
	}
	release := func() { _ = f.Close(); _ = os.Remove(path) }
	if pid, e := ReadPID(); e == nil && processAlive(pid) {
		release()
		return nil, fmt.Errorf("%w: PID %d 仍存活，请先执行 govpn disconnect", ErrAlreadyRunning, pid)
	}
	return release, nil
}
