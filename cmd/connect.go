// Package cmd —— connect 子命令：绑定全部 flag、读取 stdin 密码、构造 Session 并执行连接。
package cmd

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/session"
)

// 密码提示文案：统一输出到 stderr，避免污染 stdout 的机器可读输出。
const (
	promptPassword         = "密码: "
	promptPasswordFallback = "请从 stdin 输入密码: "
)

// 终端探测与不回显读取抽成包级变量，便于单测注入（CI 中没有真实终端）。
var (
	isTerminal         = term.IsTerminal
	readPasswordNoEcho = term.ReadPassword
)

// connect 子命令的局部 flag 变量。
var (
	flagServer        string
	flagAuth          string
	flagUsername      string
	flagPassword      string
	flagPasswordStdin bool
	flagCert          string
	flagKey           string
	flagFingerprint   string
	flagDTLS          bool
	flagCAFile        string
	flagInsecure      bool
	flagMTU           int
	flagUserAgent     string
)

// connectCmd 是 connect 子命令。
var connectCmd = &cobra.Command{
	Use:   "connect",
	Short: "连接到 ocserv 网关并建立 VPN 隧道",
	RunE:  runConnect,
}

func init() {
	f := connectCmd.Flags()
	f.StringVarP(&flagServer, "server", "s", "", "网关地址 host[:port]，默认端口 443（必填）")
	f.StringVar(&flagAuth, "auth", "userpass", "认证方式：userpass | cert")
	f.StringVarP(&flagUsername, "username", "u", "", "用户名（userpass 方式必填）")
	f.StringVar(&flagPassword, "password", "", "明文密码（不安全：会进入进程列表/命令历史，建议改用 --password-stdin）")
	f.BoolVar(&flagPasswordStdin, "password-stdin", false, "从标准输入读取密码；无管道时交互式不回显输入")
	f.StringVar(&flagCert, "cert", "", "客户端证书 PEM 文件（cert 方式必填）")
	f.StringVar(&flagKey, "key", "", "客户端私钥 PEM 文件（cert 方式必填）")
	f.StringVarP(&flagFingerprint, "fingerprint", "f", "chrome", "TLS 指纹 profile：chrome | firefox")
	f.BoolVar(&flagDTLS, "dtls", false, "启用 DTLS 数据通道（P1，失败自动回退 CSTP）")
	f.StringVar(&flagCAFile, "ca-file", "", "自定义服务端 CA 证书（PEM）")
	f.BoolVar(&flagInsecure, "insecure", false, "跳过服务端证书校验（不推荐）")
	f.IntVar(&flagMTU, "mtu", config.DefaultMTU, "隧道 MTU")
	f.StringVar(&flagUserAgent, "useragent", config.DefaultUserAgent, "HTTP User-Agent（伪装 AnyConnect 客户端）")
}

// runConnect 组装配置并启动 Session。
func runConnect(cmd *cobra.Command, args []string) error {
	cfg := config.Default()
	cfg.Server = flagServer
	cfg.Auth = flagAuth
	cfg.Username = flagUsername
	cfg.CertFile = flagCert
	cfg.KeyFile = flagKey
	cfg.Fingerprint = flagFingerprint
	cfg.DTLS = flagDTLS
	cfg.CAFile = flagCAFile
	cfg.Insecure = flagInsecure
	cfg.MTU = flagMTU
	cfg.UserAgent = flagUserAgent
	cfg.Debug = debugFlag
	cfg.ConfigFile = configFileFlag

	if err := resolvePassword(cfg, flagPassword, flagPasswordStdin, readPasswordInteractive, os.Stdin); err != nil {
		return err
	}

	if err := cfg.Validate(); err != nil {
		return usageError(err)
	}
	logger.WithStage(logger.StageCmd).Debugf("连接参数: %s", cfg.Redacted())

	s := session.New(cfg)
	return s.Connect(cmd.Context())
}

// resolvePassword 依据 --password / --password-stdin 两个来源解析密码并写入 cfg。
// 优先级与约束：
//   - 两者同时给出 → 用法错误（退出码 2），且不写入任何密码；
//   - --password 非空 → 直接写入 cfg.Password；
//   - --password-stdin → 用 readFn 读取（管道按行 / 终端不回显）；
//   - 两者都未给出 → 保持 cfg.Password 为空，由认证层自行提示/报错（不改动认证流程）。
//
// readFn 与 stdin 可注入，便于单测覆盖各分支；读取到的密码绝不写入日志。
func resolvePassword(cfg *config.Config, plain string, useStdin bool, readFn func(io.Reader) (string, error), stdin io.Reader) error {
	if plain != "" && useStdin {
		return usageError(fmt.Errorf("--password 与 --password-stdin 不能同时使用"))
	}
	if plain != "" {
		cfg.Password = plain
		return nil
	}
	if !useStdin {
		return nil
	}
	pwd, err := readFn(stdin)
	if err != nil {
		return usageError(err)
	}
	if pwd == "" {
		return usageError(fmt.Errorf("--password-stdin 读取到空密码"))
	}
	cfg.Password = pwd
	return nil
}

// readPasswordInteractive 读取密码：stdin 是真实终端时打印提示并「不回显」读取；
// stdin 是管道/重定向时复用 readPasswordStdin 按行读取，保持原有行为不变。
// term.ReadPassword 在无终端的管道上会报错，因此必须先做 IsTerminal 判断，
// 不能无条件调用。不回显读取失败时回退到普通按行读取并输出 Warn，
// 避免在某些伪终端环境下完全不可用。
func readPasswordInteractive(r io.Reader) (string, error) {
	if f, ok := r.(*os.File); ok && isTerminal(int(f.Fd())) {
		fd := int(f.Fd())
		fmt.Fprint(os.Stderr, promptPassword)
		raw, err := readPasswordNoEcho(fd)
		fmt.Fprintln(os.Stderr)
		if err == nil {
			pwd := string(raw)
			if pwd == "" {
				return "", fmt.Errorf("--password-stdin 读取到空密码")
			}
			return pwd, nil
		}
		logger.WithStage(logger.StageCmd).Warnf("交互式不回显读取密码失败，回退到普通 stdin 读取: %v", err)
		fmt.Fprint(os.Stderr, promptPasswordFallback)
	}
	return readPasswordStdin(r)
}

// readPasswordStdin 从 stdin 读取一行密码并去除行尾换行，禁止回显/落盘。
func readPasswordStdin(r io.Reader) (string, error) {
	reader := bufio.NewReader(r)
	line, err := reader.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", fmt.Errorf("读取 stdin 密码失败: %w", err)
	}
	pwd := strings.TrimRight(line, "\r\n")
	if pwd == "" {
		return "", fmt.Errorf("--password-stdin 读取到空密码")
	}
	return pwd, nil
}
