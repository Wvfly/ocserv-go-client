//go:build windows
// +build windows

// Package daemon —— Windows 降级后台化：DETACHED_PROCESS 自重启 + 文件独占锁。
//
// 注意：os/exec.Cmd.ExtraFiles 在 Windows 不受支持，凭据改走一次性环境变量
// GOVPN_DAEMON_PAYLOAD（base64 JSON），子进程读取后立即 Unsetenv；
// argv 中仍无明文。生产推荐路径是 P1 的 svc 服务，本文件只保证机制可用。
//
// -D 后台启动的 ready 信号：父进程在本机命名管道上监听，子进程连接成功后
// 经 SignalChildReady -> childSignalPlatform 回写 "ready"；父进程带超时等待，
// 只有收到 ready 才报成功，失败/超时则 Kill + 清理 + 明确报错，杜绝"误报成功"。
package daemon

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/state"
)

// readyPipeEnvName 是父进程经一次性 env 传给子进程的 ready 回传管道名；
// 子进程读取后立即 Unsetenv，防止派生进程或日志泄漏管道名。
const readyPipeEnvName = "GOVPN_DAEMON_READY_PIPE"

// readyPipeSDDL 仅 SYSTEM 与管理员组可完全控制，防止普通用户伪造 ready 信号。
const readyPipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"

// childSignalPlatform 是 Windows 子进程侧的 ready/failed 回传实现，
// 由 daemon.go 的 SignalChildReady / SignalChildFailed 经 sync.Once 调用。
// 非 daemon 子进程（前台模式）由 IsChild 守卫；未设置管道名或任何管道错误
// 都被静默忽略，绝不因回传失败影响连接主流程。
func childSignalPlatform(kind, reason string) {
	// 与 Unix 侧一致的前台守卫：非 daemon 子进程一律 no-op。
	if !IsChild() {
		return
	}
	pipeName := os.Getenv(readyPipeEnvName)
	if pipeName == "" {
		return // 前台运行：无回传管道，no-op
	}
	// 一次性 env：读后立即清除（即便随后 Dial 失败也不留残留）。
	_ = os.Unsetenv(readyPipeEnvName)

	conn, err := winio.DialPipe(pipeName, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	// 单行帧协议：kind + 空格 + reason + 换行，与 Unix 侧 ReadyFD 写协议保持一致。
	// reason 中的换行压平为空格，避免伪造多行帧（ready 时 reason 为空，产出 "ready \n"）。
	_, _ = conn.Write([]byte(kind + " " + strings.ReplaceAll(reason, "\n", " ") + "\n"))
}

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

// Spawn 以 DETACHED_PROCESS + CREATE_NEW_PROCESS_GROUP 重新执行自身，
// 并等待子进程连接成功后经命名管道回写的 ready 信号。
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

	// 一次性 ready 回传管道：父 PID + 纳秒时间戳，避免多实例或重启后撞名。
	pipeName := fmt.Sprintf(`\\.\pipe\govpn-ready-%d-%d`, os.Getpid(), time.Now().UnixNano())
	ln, err := winio.ListenPipe(pipeName, &winio.PipeConfig{
		SecurityDescriptor: readyPipeSDDL,
		MessageMode:        true, // 一次 Write 对应一次 Read，帧不粘包
		InputBufferSize:    4096,
	})
	if err != nil {
		_ = logFile.Close()
		return 0, fmt.Errorf("daemon: 创建 ready 管道失败: %w", err)
	}
	defer ln.Close()

	// 子进程回报经缓冲 1 的 channel 交回父进程；Accept/读错误也回报 failed，
	// 由接收方用 ok 与 kind 双重判定，避免把异常误判为成功。
	readyCh := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			readyCh <- "failed 子进程异常退出"
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(DefaultReadyTimeout))
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			if line == "" {
				readyCh <- "failed 子进程异常退出"
			} else {
				readyCh <- "failed " + strings.TrimSpace(line)
			}
			return
		}
		readyCh <- line
	}()

	args := ChildArgs(os.Args[1:], ChildEnvFlagValue)
	cmd := newExecCommand(exe, args...)
	cmd.Env = append(os.Environ(), payloadEnvName+"="+encoded, readyPipeEnvName+"="+pipeName)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
	}
	cmd.Stdin = nil
	cmd.Stdout = logFile
	cmd.Stderr = logFile

	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		// ln 由 defer 关闭，Accept goroutine 随之退出。
		return 0, fmt.Errorf("daemon: 启动后台进程失败: %w", err)
	}
	_ = logFile.Close() // 日志 fd 已由子进程继承，父进程可关闭
	pid := cmd.Process.Pid

	// 只有收到子进程 ready 才算后台启动成功；失败/超时则强杀 + 清理 + 明确报错，
	// 彻底消除 cmd.Start() 成功但随后连接失败造成的"误报成功"。
	var failureReason string
	select {
	case msg, ok := <-readyCh:
		if !ok {
			failureReason = "子进程异常退出"
			break
		}
		kind := ""
		if fields := strings.Fields(msg); len(fields) > 0 {
			kind = fields[0]
		}
		switch kind {
		case "ready":
			if err := WritePID(pid); err != nil {
				// 与 Unix 侧 killAndCleanup 对称：PID 写入失败也必须强杀 + 清理，
				// 否则子进程已 state.Save 却没有 PID 文件 → status 谎报连接中、无法干净断开。
				failureReason = "写入 PID 文件失败: " + err.Error()
				break // 跳出 switch，落入下面统一的失败兜底清理
			}
			logger.WithStage(logger.StageCmd).Warnf("Windows 后台进程已连接 pid=%d（降级模式；生产建议 govpn service，P1）", pid)
			return pid, nil // 成功路径不调用 cmd.Wait()，子进程继续常驻
		case "failed":
			failureReason = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(msg), "failed"))
			if failureReason == "" {
				failureReason = "子进程回报连接失败"
			}
		default:
			failureReason = "子进程回报非法状态: " + strings.TrimSpace(msg)
		}
	case <-time.After(DefaultReadyTimeout):
		failureReason = fmt.Sprintf("等待后台连接就绪超时（%s）", DefaultReadyTimeout)
	}

	// 失败/超时兜底：强杀子进程并回收句柄（子进程已退出，忽略 *exec.ExitError），
	// 再清掉 PID 与连接状态，避免界面残留"已连接"假象。
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
	_ = RemovePID()
	_ = state.Clear() // 父进程兜底：子进程连接失败时可能来不及自行清理 state
	return 0, fmt.Errorf("daemon: 后台连接失败: %s", failureReason)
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
