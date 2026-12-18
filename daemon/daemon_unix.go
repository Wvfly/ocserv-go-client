//go:build !windows
// +build !windows

// Package daemon —— Unix 后台守护：self re-exec + setsid + ExtraFiles 凭据 + flock 单实例。
package daemon

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/state"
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
//   - 凭据经 os.Pipe 的 fd 3 传递（ExtraFiles[0]=credR），argv/环境均无明文；
//   - 连接结果经 os.Pipe 的 fd 4 回写（ExtraFiles[1]=readyW）：子进程成功写 "ready"、
//     失败写 "failed <reason>"，父进程带 DefaultReadyTimeout 超时等待，收到 ready 才报成功；
//   - 仅 Setsid 脱离控制终端（不可同时 Setpgid，否则 EPERM）；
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
	// 凭据管道：credR 交给子进程做 fd3（读），credW 父进程写完后立即关闭。
	credR, credW, err := os.Pipe()
	if err != nil {
		return 0, fmt.Errorf("daemon: 创建凭据管道失败: %w", err)
	}
	// 同步写管道：负载极小（远小于管道缓冲区），避免 goroutine 在父进程退出时丢失数据。
	if err := WriteChildConfig(credW, BuildChildConfig(cfg, creds)); err != nil {
		_ = credR.Close()
		_ = credW.Close()
		return 0, err
	}
	if err := credW.Close(); err != nil {
		_ = credR.Close()
		return 0, fmt.Errorf("daemon: 关闭凭据写端失败: %w", err)
	}

	// ready 管道：readyW 交给子进程做 fd4（写），readyR 父进程读。
	readyR, readyW, err := os.Pipe()
	if err != nil {
		_ = credR.Close()
		return 0, fmt.Errorf("daemon: 创建 ready 管道失败: %w", err)
	}

	logFile, err := openLogWriter(LogPath(cfg.LogFile))
	if err != nil {
		_ = credR.Close()
		_ = readyR.Close()
		_ = readyW.Close()
		return 0, err
	}

	args := ChildArgs(os.Args[1:], ChildFDFlagValue)
	cmd := newExecCommand(exe, args...)
	// ExtraFiles 顺序决定 fd：ExtraFiles[0]=fd3 凭据读，ExtraFiles[1]=fd4 ready 写。
	cmd.ExtraFiles = []*os.File{credR, readyW}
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
		_ = credR.Close()
		_ = readyR.Close()
		_ = readyW.Close()
		_ = logFile.Close()
		return 0, fmt.Errorf("daemon: 启动子进程失败: %w", err)
	}
	pid := cmd.Process.Pid
	// 父进程关闭 credR / readyW 副本；尤其 readyW 必须关闭，否则子进程崩溃时
	// 父读端收不到 EOF，会一直干等到 DefaultReadyTimeout 超时。
	_ = credR.Close()
	_ = readyW.Close()
	// 日志 fd 已由子进程继承，父进程可关闭；子进程持有自己的副本。
	_ = logFile.Close()

	// 带超时等待子进程回写连接结果（Linux/macOS 的 os.Pipe 支持 SetReadDeadline）。
	_ = readyR.SetReadDeadline(time.Now().Add(DefaultReadyTimeout))
	line, readErr := bufio.NewReader(readyR).ReadString('\n')
	_ = readyR.Close()

	switch {
	case readErr == nil && strings.HasPrefix(line, "ready"):
		if err := WritePID(pid); err != nil {
			killAndCleanup(cmd)
			return 0, err
		}
		logger.WithStage(logger.StageCmd).Infof("后台进程已连接 pid=%d", pid)
		return pid, nil
	case readErr == nil && strings.HasPrefix(line, "failed "):
		reason := strings.TrimSpace(strings.TrimPrefix(line, "failed "))
		killAndCleanup(cmd)
		return 0, fmt.Errorf("daemon: 后台连接失败: %s", reason)
	default:
		// 超时（os.ErrDeadlineExceeded）/ EOF / 其它读错误一律视为失败：
		// 子进程可能已崩溃或卡住，终止并清理后给出明确报错，绝不误报成功。
		// 保留 readErr 引用，便于将来按错误类型细分日志。
		_ = readErr
		killAndCleanup(cmd)
		return 0, fmt.Errorf("daemon: 等待后台连接就绪超时（%s），已终止子进程", DefaultReadyTimeout)
	}
}

// childSignalPlatform 通过 fd4（ReadyFD）向父进程回写连接结果，格式为一行：
//
//	ready\n             —— 连接成功（reason 为空）
//	failed <reason>\n   —— 连接失败（reason 换行/控制字符已剥离）
//
// 非 daemon 子进程（前台模式）调用为安全 no-op，由 IsChild 守卫。
func childSignalPlatform(kind, reason string) {
	if !IsChild() {
		return
	}
	f := os.NewFile(uintptr(ReadyFD), "govpn-daemon-ready")
	if f == nil {
		return
	}
	// reason 可能含换行/控制字符，先去掉 \r\n，防止破坏父进程按行解析的协议。
	reason = strings.ReplaceAll(strings.ReplaceAll(reason, "\r", ""), "\n", "")
	// 写错误忽略：父进程可能已退出导致 EPIPE；写完不主动 Close，
	// 避免 os.NewFile 包装 fd 的 finalizer 争议（父进程收到消息即返回）。
	_, _ = f.WriteString(kind + " " + reason + "\n")
}

// killAndCleanup 在 ready 等待失败（超时 / failed / 读错误）时终止子进程并清理残留。
// 注意：正常失败路径下子进程退出前已自行清理 state/PID，此处是父进程兜底；
// 调用 state.Clear 会让下次启动的"残留自愈"逻辑失效，这是为避免留下假连接状态而做的
// 可接受权衡。成功路径绝不调用本函数，也不调用 cmd.Wait()（子进程需继续常驻）。
func killAndCleanup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	// Wait 回收 zombie；子进程可能已自行退出，此时返回 *exec.ExitError 属预期，忽略。
	// 其余 Wait 错误同样不阻断后续 RemovePID / state.Clear（清理优先）。
	_, _ = cmd.Process.Wait()
	_ = RemovePID()
	state.Clear()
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
