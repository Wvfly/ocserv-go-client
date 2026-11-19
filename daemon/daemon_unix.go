//go:build !windows
// +build !windows

// Package daemon —— Unix 后台守护：self re-exec + setsid + ExtraFiles 凭据 + flock 单实例。
package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/logger"
)

// openLogWriter 打开（必要时创建）daemon 日志，父进程与子进程共享同一文件句柄。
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

// Spawn 以 self re-exec 方式启动常驻子进程：
//   - 凭据经 os.Pipe 的 fd 3 传递（ExtraFiles），argv/环境均无明文；
//   - 仅 Setsid 脱离控制终端（不可同时 Setpgid，否则 EPERM），父进程写 PID 后立即返回；
//   - stdout/stderr 重定向到 --log-file（默认 state 目录 govpn.log）。
func Spawn(cfg *config.Config, creds Credentials) (int, error) {
	if cfg == nil {
		return 0, fmt.Errorf("daemon: 配置为空")
	}
	// 用绝对路径重新执行自身，避免裸敲二进制时 os.Args[0] 为裸名触发 Go 1.19+ ErrDot。
	exe, err := resolveSelfExecutable()
	if err != nil {
		return 0, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return 0, fmt.Errorf("daemon: 创建凭据管道失败: %w", err)
	}
	// 同步写管道：负载极小（远小于管道缓冲区），避免 goroutine 在父进程退出时丢失数据。
	if err := WriteChildConfig(w, BuildChildConfig(cfg, creds)); err != nil {
		_ = r.Close()
		_ = w.Close()
		return 0, err
	}
	if err := w.Close(); err != nil {
		_ = r.Close()
		return 0, fmt.Errorf("daemon: 关闭凭据写端失败: %w", err)
	}

	logFile, err := openLogWriter(LogPath(cfg.LogFile))
	if err != nil {
		_ = r.Close()
		return 0, err
	}

	args := ChildArgs(os.Args[1:], ChildFDFlagValue)
	cmd := newExecCommand(exe, args...)
	cmd.ExtraFiles = []*os.File{r} // 子进程 fd 3 = r
	// 只设 Setsid，不能同时设 Setpgid：
	// Go 的 forkExec 先调用 setsid()，子进程随即成为新 session 的 session leader
	// （同时也是进程组 leader，PGID==PID）；随后对 session leader 调用 setpgid(0,0)
	// 会返回 EPERM，导致 os/exec 报 "fork/exec <exe>: operation not permitted"，
	// 用户真机以 -D 后台启动时正是因此失败。setsid() 本身已让子进程脱离控制终端、
	// 成为新 session 与进程组 leader，无需再 setpgid。
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdin = nil
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Env = os.Environ()

	if err := cmd.Start(); err != nil {
		_ = r.Close()
		_ = logFile.Close()
		return 0, fmt.Errorf("daemon: 启动子进程失败: %w", err)
	}
	_ = r.Close()
	// 日志 fd 已由子进程继承，父进程可关闭；子进程持有自己的副本。
	_ = logFile.Close()

	pid := cmd.Process.Pid
	if err := WritePID(pid); err != nil {
		return 0, err
	}
	logger.WithStage(logger.StageCmd).Infof("后台进程已启动 pid=%d log=%s（凭据经 fd 传递，不进 argv）", pid, LogPath(cfg.LogFile))
	return pid, nil
}

// processAlive 判断 PID 是否仍存活（Kill(pid,0) 只探测不改状态）。
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// AcquireInstanceLock 用 flock 获取 daemon 独占锁；同时检查 PID 文件是否仍存活。
// 锁文件与 state.Save 的 state.lock 分离，避免与状态写入互锁。
func AcquireInstanceLock() (func(), error) {
	dir := StateDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("daemon: 创建 state 目录失败: %w", err)
	}
	f, err := os.OpenFile(DaemonLockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("daemon: 打开实例锁失败: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("%w: 另一个 govpn 实例正持有锁（%s）", ErrAlreadyRunning, DaemonLockPath())
		}
		return nil, fmt.Errorf("daemon: 获取实例锁失败: %w", err)
	}

	release := func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
	if pid, e := ReadPID(); e == nil && processAlive(pid) {
		release()
		return nil, fmt.Errorf("%w: PID %d 仍存活，请先执行 govpn disconnect", ErrAlreadyRunning, pid)
	}
	return release, nil
}
