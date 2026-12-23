// Package cmd —— connect 子命令：绑定全部 flag、读取 stdin 密码、构造 Session 并执行连接。
package cmd

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/daemon"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/reconnect"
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
	readTokenFile      = os.ReadFile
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
	// flagDNS 是可重复的自定义 DNS 服务器列表（cobra StringSliceVar）。
	flagDNS []string

	// v1.8 daemon / Web / 路由策略 flag。
	flagDaemon    bool
	flagWeb       bool
	flagListen    string
	flagPort      int
	flagToken     string
	flagTokenFile string
	flagLogFile   string
	flagRouteMode string
	// flagChildChannel 是 daemon 子进程私有标记（隐藏，不出现在 help）。
	flagChildChannel string

	// 自动重连 flag（T04 / Q1：默认开启，--no-auto-reconnect 显式关闭）。
	flagNoAutoReconnect         bool
	flagReconnectInitialBackoff int
	flagReconnectMaxBackoff     int
	flagReconnectMaxAttempts    int

	// ---- WebSocket 承载 CSTP flag（默认全部保持零回归）----
	flagWebSocket      bool
	flagWSPath         string
	flagWSQuery        string
	flagWSSubprotocol  string
	flagWSPingInterval int
	flagWSFallback     bool

	// flagALPN 控制 uTLS ClientHello 的 ALPN/ALPS 行为。
	flagALPN string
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
	f.StringSliceVar(&flagDNS, "dns", nil,
		"自定义 DNS 服务器，可重复；覆盖服务端下发值；非法项过滤并告警，全部非法回退服务端 DNS")

	// -D 是 daemon；-d 是全局 debug flag（root.go），大小写区分、可同时给出。
	f.BoolVarP(&flagDaemon, "daemon", "D", false, "后台守护：父进程启动常驻子进程并等待连接就绪（约 30s 超时）（systemd 下自动忽略）")
	f.BoolVar(&flagWeb, "web", false, "启用内置 Web 管理页（-D 时默认开启，可用 --web=false 关闭）")
	f.StringVar(&flagListen, "listen", config.DefaultWebListen, "Web 监听地址（默认仅回环 127.0.0.1；非回环不再强制 token，不配 token 则 Web 无鉴权、风险自担）")
	f.IntVar(&flagPort, "port", config.DefaultWebPort, "Web 监听端口（1..65535）")
	f.StringVar(&flagToken, "token", "", "Web Bearer token（不安全：会进入进程列表；建议 GOVPN_WEB_TOKEN 或 --token-file）")
	f.StringVar(&flagTokenFile, "token-file", "", "从 0600 权限文件读取 Web token（推荐）")
	f.StringVar(&flagLogFile, "log-file", "", "daemon 日志路径（默认 <state目录>/govpn.log）")
	f.StringVar(&flagRouteMode, "route-mode", config.DefaultRouteMode,
		"初始路由策略：global | global_exclude_lan | tunnel_only | custom（默认 tunnel_only，等价 v1.7）")

	// 内部子进程标记：必须注册，否则 Cobra 会在 RunE 之前报 unknown flag。
	f.StringVar(&flagChildChannel, daemon.ChildFlagName, "", "内部使用：daemon 子进程凭据通道")
	_ = f.MarkHidden(daemon.ChildFlagName)

	// ---- 自动重连（T04）：默认开启，--no-auto-reconnect 完全回退 v1.0 原路径 ----
	f.BoolVar(&flagNoAutoReconnect, "no-auto-reconnect", false,
		"关闭自动重连：给出后断线即退出，完全回退旧行为")
	f.IntVar(&flagReconnectInitialBackoff, "reconnect-initial-backoff",
		config.DefaultReconnectInitialBackoff, "自动重连退避初值（秒，默认 1）")
	f.IntVar(&flagReconnectMaxBackoff, "reconnect-max-backoff",
		config.DefaultReconnectMaxBackoff, "自动重连退避封顶（秒，默认 30）")
	f.IntVar(&flagReconnectMaxAttempts, "reconnect-max-attempts",
		config.DefaultReconnectMaxAttempts, "自动重连最大次数（1..100，不含首轮，默认 5）")

	// ---- WebSocket 承载 CSTP：默认关闭，不传时行为与改动前逐字一致 ----
	f.BoolVar(&flagWebSocket, "websocket", false, "使用原生 WebSocket 承载 CSTP（需服务端开启；失败按 --ws-fallback 降级）")
	f.StringVar(&flagWSPath, "ws-path", config.DefaultWSPath, "WebSocket 升级端点路径（默认 /socket.io/）")
	f.StringVar(&flagWSQuery, "ws-query", config.DefaultWSQuery, "WebSocket 升级 URL 查询串（默认 EIO=4&transport=websocket）")
	f.StringVar(&flagWSSubprotocol, "ws-subprotocol", config.DefaultWSSubprotocol, "WebSocket 子协议/版本标识（默认 chat.v1）")
	f.IntVar(&flagWSPingInterval, "ws-ping-interval", config.DefaultWSPingInterval, "WebSocket ping 间隔秒数（0..300，0=禁用，默认 25）")
	f.BoolVar(&flagWSFallback, "ws-fallback", true, "WebSocket 握手失败时降级到传统 CSTP CONNECT（默认 true）")
	f.StringVar(&flagALPN, "alpn", config.DefaultALPNMode,
		"TLS ALPN/ALPS 模式：browser（保留浏览器原版指纹，默认）| http1（强制 http/1.1，适配服务端套 CDN）")
}

// reconnectRun / sessionConnect 是可注入的分流执行点：单测用 fake 断言"是否走了重连路径"，
// 生产路径保持默认实现；关闭开关时的 sessionConnect 逐字保留 v1.0 原调用 session.New(cfg).Connect(ctx)。
var (
	reconnectRun   = reconnect.Run
	sessionConnect = func(ctx context.Context, cfg *config.Config) error { return session.New(cfg).Connect(ctx) }
)

// applyReconnectFlags 把 4 个 CLI flag 绑定到 cfg.Reconnect。
// --no-auto-reconnect 给出时 Enabled=false，runConnect 据此回退原路径。
func applyReconnectFlags(cfg *config.Config, noAuto bool, initial, maxBackoff, attempts int) {
	if cfg == nil {
		return
	}
	cfg.Reconnect.Enabled = !noAuto
	cfg.Reconnect.InitialBackoff = initial
	cfg.Reconnect.MaxBackoff = maxBackoff
	cfg.Reconnect.MaxAttempts = attempts
}

// applyWSFlags 把 6 个 WebSocket flag 写入 cfg。独立函数便于单测验证绑定，
// 且所有值均来自 cobra flag 默认值（与 config.Default() 一致），不传时零回归。
func applyWSFlags(cfg *config.Config, enabled bool, path, query, subprotocol string, pingInterval int, fallback bool) {
	if cfg == nil {
		return
	}
	cfg.WebSocket = enabled
	cfg.WSPath = path
	cfg.WSQuery = query
	cfg.WSSubprotocol = subprotocol
	cfg.WSPingInterval = pingInterval
	cfg.WSFallback = fallback
}

// connectWithReconnect 按 cfg.Reconnect.Enabled 分流连接执行路径：
//   - 开启（默认）：reconnect.Run —— 进程级自动重连循环（托管 Session）；
//   - 关闭（--no-auto-reconnect）：session.New(cfg).Connect(ctx) —— v1.0 原路径逐字保留。
//
// 前台与 daemon 子进程两个 Connect 调用点统一走本函数，保证开关语义一致。
func connectWithReconnect(ctx context.Context, cfg *config.Config) error {
	if cfg != nil && cfg.Reconnect.Enabled {
		return reconnectRun(ctx, cfg)
	}
	return sessionConnect(ctx, cfg)
}

// runConnect 组装配置并启动 Session；daemon 父进程只负责 spawn 后立即返回。
func runConnect(cmd *cobra.Command, args []string) error {
	// daemon 子进程：从私有通道读回脱敏配置与凭据，直接走连接流程。
	// 注意必须最先处理，避免子进程再次读 stdin / 重新 daemon 化。
	if daemon.IsChild() {
		child, err := daemon.ReadChildConfig()
		if err != nil {
			return err
		}
		cfg := &child.Cfg
		cfg.Password = child.Secret
		cfg.Token = child.Token
		logger.WithStage(logger.StageCmd).Debugf("daemon 子进程连接参数: %s", cfg.Redacted())
		// daemon 子进程的 cfg 来自 RedactedClone，Reconnect 配置随值拷贝一并携带；
		// 统一走分流函数：默认自动重连，--no-auto-reconnect（Enabled=false）回退原路径。
		err = connectWithReconnect(cmd.Context(), cfg)
		if err != nil {
			// 子进程连接失败：把归类脱敏后的原因经私有 fd 回写父进程，
			// 由父进程 Kill + 清理 + 明确报错，避免"误报成功"。
			daemon.SignalChildFailed(reconnect.SanitizeReason(reconnect.ClassifyReason(err)))
		}
		return err
	}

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
	// 自定义 DNS：flagDNS 为空时保持 nil（零值语义：使用服务端下发 DNS）。
	if len(flagDNS) > 0 {
		cfg.DNS = append([]string(nil), flagDNS...)
	}
	cfg.Debug = debugFlag
	cfg.ConfigFile = configFileFlag

	cfg.Daemon = flagDaemon
	// --web 未显式给出时，-D 默认开启内置 Web（前台默认关闭）。
	cfg.Web = flagWeb
	if flagDaemon && !cmd.Flags().Changed("web") {
		cfg.Web = true
	}
	cfg.Listen = flagListen
	cfg.Port = flagPort
	cfg.LogFile = flagLogFile
	cfg.RouteMode = flagRouteMode
	// 自动重连 flag 绑定：cfg 由 config.Default() 构造已带默认值，这里按 flag 覆盖。
	applyReconnectFlags(cfg, flagNoAutoReconnect, flagReconnectInitialBackoff,
		flagReconnectMaxBackoff, flagReconnectMaxAttempts)
	applyWSFlags(cfg, flagWebSocket, flagWSPath, flagWSQuery, flagWSSubprotocol,
		flagWSPingInterval, flagWSFallback)
	cfg.ALPNMode = flagALPN

	if err := resolveToken(cfg, flagToken, flagTokenFile, os.Getenv); err != nil {
		return err
	}
	if err := resolvePassword(cfg, flagPassword, flagPasswordStdin, readPasswordInteractive, os.Stdin); err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return usageError(err)
	}
	logger.WithStage(logger.StageCmd).Debugf("连接参数: %s", cfg.Redacted())

	// DNS 启动自愈：仅当持久记账的 PID 明确已退出（Gone）时恢复系统原始 DNS。
	// 与 session 内的 rp_filter/残留路由自愈并列；失败只告警，绝不阻断本次连接。
	recoverDNSOnStartup()

	// systemd 环境或显式非 daemon：直接前台连接（T05 会在此接入 Session 的 Web/PolicyManager）。
	if !daemon.ShouldDaemon(cfg) {
		return connectWithReconnect(cmd.Context(), cfg)
	}

	unlock, err := daemon.AcquireInstanceLock()
	if err != nil {
		return err
	}
	pid, err := daemon.Spawn(cfg, daemon.Credentials{Password: cfg.Password, Token: cfg.Token})
	unlock() // 单实例锁仅用于防止 spawn 竞态；常驻身份由 PID/state 承担
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "govpn 已在后台启动并连接成功（PID %d）；使用 govpn status 查看状态\n", pid)
	return nil
}

// resolveToken 按 env > token-file > 明文 flag 的优先级注入 Web token。
// 注入结果写入 cfg.Token；cfg.TokenFile 在读取成功后清空，避免与 T01 Validate 的
// "token/token-file 双来源冲突" 校验误判（Validate 只做显式冲突检测，不做注入）。
func resolveToken(cfg *config.Config, plain, tokenFile string, envLookup func(string) string) error {
	if cfg == nil {
		return usageError(fmt.Errorf("配置为空，无法注入 token"))
	}
	envToken := ""
	if envLookup != nil {
		envToken = strings.TrimSpace(envLookup("GOVPN_WEB_TOKEN"))
		if envToken == "" {
			envToken = strings.TrimSpace(envLookup("GVPN_TOKEN")) // 团队约定的别名
		}
	}
	plain = strings.TrimSpace(plain)
	tokenFile = strings.TrimSpace(tokenFile)

	switch {
	case envToken != "":
		cfg.Token = envToken
		cfg.TokenFile = ""
		if plain != "" || tokenFile != "" {
			logger.WithStage(logger.StageCmd).Warnf("环境变量 token 优先级最高，已忽略 --token/--token-file")
		}
	case tokenFile != "":
		if plain != "" {
			return usageError(fmt.Errorf("--token 与 --token-file 不能同时使用"))
		}
		data, err := readTokenFile(tokenFile)
		if err != nil {
			return usageError(fmt.Errorf("读取 --token-file 失败: %w", err))
		}
		token := strings.TrimSpace(string(data))
		if token == "" {
			return usageError(fmt.Errorf("--token-file 内容为空"))
		}
		cfg.Token = token
		cfg.TokenFile = ""
	case plain != "":
		cfg.Token = plain
		cfg.TokenFile = ""
		logger.WithStage(logger.StageCmd).Warnf("明文 --token 会暴露在进程列表，建议改用 GOVPN_WEB_TOKEN 或 --token-file")
	default:
		cfg.Token = ""
		cfg.TokenFile = ""
	}
	return nil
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
