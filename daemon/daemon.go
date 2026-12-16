// Package daemon 提供后台守护的平台无关公共 API。
//
// 设计（ARCHITECTURE_WEBUI §1.2.2/§2.1）：self re-exec 同一二进制 + 隐藏内部 flag，
// 凭据经匿名 fd（Unix）或一次性 env（Windows 降级，os/exec.ExtraFiles 不支持 Windows）
// 传递，**绝不进 argv**。平台相关实现严格放在 daemon_unix.go / daemon_windows.go。
package daemon

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/state"
)

const (
	// ChildFlagName 是子进程隐藏标记（不出现在 help）。
	ChildFlagName = "__govpn-daemon-child"
	// ChildFDFlagValue 表示凭据走 fd 3（Unix）。
	ChildFDFlagValue = "3"
	// ChildEnvFlagValue 表示凭据走一次性 env（Windows 降级）。
	ChildEnvFlagValue = "env"
	// payloadEnvName 是 Windows 降级路径传递序列化凭据的环境变量名。
	payloadEnvName = "GOVPN_DAEMON_PAYLOAD"
	// maxPayloadBytes 限制子进程配置读取上限，避免损坏/恶意输入耗尽内存。
	maxPayloadBytes = 1 << 20
	// DefaultReadyTimeout 是父进程等待子进程回写 ready 的上限。
	// 子进程连接成功（或明确失败）后经 IPC 回写，父进程收到才报成功；超时则 Kill + 清理 + 报错。
	DefaultReadyTimeout = 30 * time.Second
	// ReadyFD 是子进程 ready 写通道的 fd（fd3 仍是凭据读，见 ChildFDFlagValue）。
	ReadyFD = 4
	// daemonLockName / pidFileName / logFileName 均在 state 目录下。
	daemonLockName = "govpn.daemon.lock"
	pidFileName    = "govpn.pid"
	logFileName    = "govpn.log"
)

// ErrAlreadyRunning 表示已有 govpn 实例持有单实例锁（或 PID 仍存活）。
var ErrAlreadyRunning = errors.New("已有 govpn 实例在运行")

// 可注入变量：默认走真实系统调用，单测替换即可覆盖“绝对路径 / 裸名 / 获取失败”三种场景。
// 背景：Go 1.19+ 的 ErrDot 安全限制会拒绝执行“不含路径分隔符且在当前目录解析到”的可执行文件
// （cannot run executable found relative to current directory）。用户裸敲 govpn.exe 时
// os.Args[0] 恰为裸名，直接交给 exec.Command 会命中该限制，故 Spawn 必须改用绝对路径。
var (
	selfExecutable = os.Executable
	newExecCommand = exec.Command
	// childSignalOnce 保证子进程 ready/failed 只上报一次：
	// 自动重连可能经历多轮连接，但父进程只需首个终态信号（成功或失败）。
	childSignalOnce sync.Once
)

// resolveSelfExecutable 返回当前进程可执行文件的绝对路径，供 Spawn self re-exec 使用。
// 追加 filepath.Abs 归一化作为二次保险：即使注入源返回相对裸名，也绝不会把裸名交给
// exec.Command，从而彻底绕开 ErrDot（os.Executable() 真实返回值本就是绝对路径，此为 no-op）。
func resolveSelfExecutable() (string, error) {
	exe, err := selfExecutable()
	if err != nil {
		return "", fmt.Errorf("daemon: 获取自身可执行文件路径失败: %w", err)
	}
	absExe, err := filepath.Abs(exe)
	if err != nil {
		return "", fmt.Errorf("daemon: 归一化自身可执行文件路径失败: %w", err)
	}
	return absExe, nil
}

// Credentials 是需要通过私有通道传给子进程的敏感数据。
// Password 来自 --password-stdin，Token 来自 env/file/flag 注入结果。
type Credentials struct {
	Password string
	Token    string
}

// DaemonChildConfig 是匿名管道 / env 上传递的子进程启动配置。
// Cfg 来自 RedactedClone（Password/Token 已清空），真实凭据只在 Secret/Token 字段。
type DaemonChildConfig struct {
	Cfg    config.Config `json:"cfg"`
	Secret string        `json:"secret"` // 密码
	Token  string        `json:"token,omitempty"`
}

// BuildChildConfig 构造子进程配置：脱敏副本 + 独立凭据字段。
// 显式关闭 Cfg.Daemon，避免子进程再次 daemon 化（双重脱离）。
func BuildChildConfig(cfg *config.Config, creds Credentials) DaemonChildConfig {
	clone := config.Config{}
	if cfg != nil {
		clone = cfg.RedactedClone()
	}
	clone.Daemon = false
	return DaemonChildConfig{Cfg: clone, Secret: creds.Password, Token: creds.Token}
}

// childFlagValue 从参数列表中提取 `--__govpn-daemon-child=<value>`。
func childFlagValue(args []string) (string, bool) {
	prefix := "--" + ChildFlagName + "="
	for _, arg := range args {
		if strings.HasPrefix(arg, prefix) {
			return strings.TrimPrefix(arg, prefix), true
		}
	}
	return "", false
}

// IsChild 判断当前进程是否为 daemon 子进程。
func IsChild() bool {
	_, ok := childFlagValue(os.Args[1:])
	return ok
}

// UnderSystemd 检测 systemd 下发环境变量：此时由 systemd 管理生命周期，
// 不应再做 self re-exec + setsid 双重脱离。
func UnderSystemd() bool {
	return strings.TrimSpace(os.Getenv("INVOCATION_ID")) != ""
}

// ShouldDaemon 判断是否需要走 daemon 父进程分支。
func ShouldDaemon(cfg *config.Config) bool {
	return cfg != nil && cfg.Daemon && !IsChild() && !UnderSystemd()
}

// credentialFlagSpec 记录必须从子进程 argv 中剔除的敏感 flag。
// key 为 flag 名，value 表示是否还有一个分离的取值参数。
var credentialFlagSpec = map[string]bool{
	"--password":         true,
	"--password-stdin":   false,
	"--token":            true,
	"--token-file":       true,
	"--" + ChildFlagName: false,
}

// SanitizeChildArgs 剔除所有可能携带凭据或触发重复 daemon 化的 flag，
// 保证 re-exec 后子进程 argv 中没有密码/token（含 --password=xxx 与 --password xxx 两种形态）。
func SanitizeChildArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name := arg
		hasInlineValue := false
		if eq := strings.IndexByte(arg, '='); eq > 0 && strings.HasPrefix(arg, "--") {
			name = arg[:eq]
			hasInlineValue = true
		}
		takesValue, sensitive := credentialFlagSpec[name]
		if sensitive {
			if takesValue && !hasInlineValue && i+1 < len(args) {
				i++ // 跳过分离的取值参数
			}
			continue
		}
		out = append(out, arg)
	}
	return out
}

// ChildArgs 生成子进程完整参数：清理敏感 flag 后追加内部标记。
func ChildArgs(args []string, channel string) []string {
	out := SanitizeChildArgs(args)
	return append(out, "--"+ChildFlagName+"="+channel)
}

// EncodeChildConfig 序列化子进程配置为 JSON（供管道/env 共用）。
func EncodeChildConfig(cc DaemonChildConfig) ([]byte, error) {
	data, err := json.Marshal(cc)
	if err != nil {
		return nil, fmt.Errorf("daemon: 序列化子进程配置失败: %w", err)
	}
	return data, nil
}

// EncodeChildConfigForEnv 生成 Windows 降级路径使用的 base64 环境变量值。
func EncodeChildConfigForEnv(cc DaemonChildConfig) (string, error) {
	data, err := EncodeChildConfig(cc)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(data), nil
}

// DecodeChildConfig 反序列化并做基本校验。
func DecodeChildConfig(data []byte) (DaemonChildConfig, error) {
	var cc DaemonChildConfig
	if len(data) == 0 {
		return cc, fmt.Errorf("daemon: 子进程配置为空")
	}
	if len(data) > maxPayloadBytes {
		return cc, fmt.Errorf("daemon: 子进程配置超过 %d 字节", maxPayloadBytes)
	}
	if err := json.Unmarshal(data, &cc); err != nil {
		return cc, fmt.Errorf("daemon: 解析子进程配置失败: %w", err)
	}
	if strings.TrimSpace(cc.Cfg.Server) == "" {
		return cc, fmt.Errorf("daemon: 子进程配置缺少 server")
	}
	return cc, nil
}

// WriteChildConfig 把配置写入管道（供 Unix Spawn 使用）。
func WriteChildConfig(w io.Writer, cc DaemonChildConfig) error {
	data, err := EncodeChildConfig(cc)
	if err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("daemon: 写入子进程配置失败: %w", err)
	}
	return nil
}

// ReadChildConfigFromReader 从任意 reader 读取配置（单测可直接注入）。
func ReadChildConfigFromReader(r io.Reader) (DaemonChildConfig, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxPayloadBytes+1))
	if err != nil {
		return DaemonChildConfig{}, fmt.Errorf("daemon: 读取子进程配置失败: %w", err)
	}
	return DecodeChildConfig(data)
}

// ReadChildConfigFromFD 从继承的 fd（Unix 匿名管道写端的读侧，通常是 3）读取配置。
func ReadChildConfigFromFD(fd int) (DaemonChildConfig, error) {
	if fd < 3 {
		return DaemonChildConfig{}, fmt.Errorf("daemon: 非法凭据 fd %d", fd)
	}
	f := os.NewFile(uintptr(fd), "govpn-daemon-credentials")
	if f == nil {
		return DaemonChildConfig{}, fmt.Errorf("daemon: 凭据 fd %d 不可用", fd)
	}
	defer f.Close()
	return ReadChildConfigFromReader(f)
}

// ReadChildConfigFromEnv 从一次性 env 读取配置（Windows 降级路径），读取后立即清除。
func ReadChildConfigFromEnv() (DaemonChildConfig, error) {
	encoded := strings.TrimSpace(os.Getenv(payloadEnvName))
	if encoded == "" {
		return DaemonChildConfig{}, fmt.Errorf("daemon: 环境变量 %s 为空", payloadEnvName)
	}
	_ = os.Unsetenv(payloadEnvName)
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return DaemonChildConfig{}, fmt.Errorf("daemon: 解码子进程配置失败: %w", err)
	}
	return DecodeChildConfig(data)
}

// ReadChildConfig 按内部 flag 自动选择 fd（Unix）或 env（Windows）通道。
func ReadChildConfig() (DaemonChildConfig, error) {
	channel, ok := childFlagValue(os.Args[1:])
	if !ok {
		return DaemonChildConfig{}, fmt.Errorf("daemon: 当前进程不是 daemon 子进程")
	}
	if fd, err := strconv.Atoi(channel); err == nil {
		return ReadChildConfigFromFD(fd)
	}
	return ReadChildConfigFromEnv()
}

// PIDPath 返回 state 目录下的 PID 文件（可用 GOVPN_STATE_PATH 覆盖）。
func PIDPath() string { return filepath.Join(filepath.Dir(state.Path()), pidFileName) }

// StateDir 返回 state/PID/锁/日志共用的目录（可用 GOVPN_STATE_PATH 覆盖）。
func StateDir() string { return filepath.Dir(state.Path()) }

// DaemonLockPath 返回 daemon 单实例锁文件路径（与 state.Save 的 state.lock 分离）。
func DaemonLockPath() string { return filepath.Join(StateDir(), daemonLockName) }

// LogPath 返回 daemon 日志文件路径；未指定 --log-file 时用 state 目录下 govpn.log。
func LogPath(logFile string) string {
	if strings.TrimSpace(logFile) != "" {
		return logFile
	}
	return filepath.Join(StateDir(), logFileName)
}

// WritePID 原子写 PID 文件（先临时文件后 rename）。
func WritePID(pid int) error {
	if pid <= 0 {
		return fmt.Errorf("daemon: 非法 PID %d", pid)
	}
	path := PIDPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("daemon: 创建 state 目录失败: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(pid)+"\n"), 0o600); err != nil {
		return fmt.Errorf("daemon: 写 PID 临时文件失败: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("daemon: 提交 PID 文件失败: %w", err)
	}
	return nil
}

// ReadPID 读取 PID 文件；不存在时返回错误（调用方据此判定"未连接"）。
func ReadPID() (int, error) {
	data, err := os.ReadFile(PIDPath())
	if err != nil {
		return 0, fmt.Errorf("daemon: 读取 PID 文件失败: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("daemon: PID 文件内容非法: %q", strings.TrimSpace(string(data)))
	}
	return pid, nil
}

// RemovePID 删除 PID 文件（不存在视为成功，供 Close/disconnect 幂等调用）。
func RemovePID() error {
	err := os.Remove(PIDPath())
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("daemon: 删除 PID 文件失败: %w", err)
	}
	return nil
}

// SignalChildReady 由 daemon 子进程在连接成功后调用，经平台私有通道向父进程回写 "ready"。
// 非 daemon 子进程（前台模式）调用为安全 no-op；多次调用只有首次生效（childSignalOnce）。
func SignalChildReady() {
	childSignalOnce.Do(func() { childSignalPlatform("ready", "") })
}

// SignalChildFailed 由 daemon 子进程在连接失败后调用，经平台私有通道回写 "failed" + 原因。
// reason 建议先经 reconnect.ClassifyReason / SanitizeReason 归类脱敏后再传入。
// 非 daemon 子进程（前台模式）调用为安全 no-op；多次调用只有首次生效（childSignalOnce）。
func SignalChildFailed(reason string) {
	childSignalOnce.Do(func() { childSignalPlatform("failed", reason) })
}

// childSignalPlatform 是平台相关的实际回写实现，签名固定为：
//
//	childSignalPlatform(kind, reason string)
//
// kind 为 "ready" 或 "failed"，reason 为失败原因（ready 时为空串）。
// 由 daemon_unix.go（!windows，写 ReadyFD）与 daemon_windows.go（windows）分别实现；
// 两侧都必须以 `if !IsChild() { return }` 开头，保证前台调用为安全 no-op。
// 本文件只声明契约、不写实现（Go 函数体不能悬空，故以注释固定签名）。
//
// Spawn 与 AcquireInstanceLock 由 daemon_unix.go / daemon_windows.go 提供，
// 平台无关代码（cmd/connect.go）只依赖这些函数签名，不感知具体 OS。
