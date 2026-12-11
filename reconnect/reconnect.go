// Package reconnect 实现自动重连的进程级编排：串行轮次循环、退避、状态发布，
// 以及 state/PID/信号入口的生命周期所有权。
//
// 依赖方向：reconnect -> session/web/state/daemon/disconnectsignal，反向无依赖；
// Session 只负责"单次连接"，重连决策全部在本包，绝不塞进 Session.Connect。
package reconnect

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/govpn/ocserv-go-client/auth"
	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/daemon"
	"github.com/govpn/ocserv-go-client/disconnectsignal"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/session"
	"github.com/govpn/ocserv-go-client/state"
	"github.com/govpn/ocserv-go-client/web"
)

const (
	// stage 是本包日志统一阶段标签，避免改动 logger 包的常量集合。
	stage = "reconnect"
	// maxLastErrorRunes 是写入 state / WebStatus 的 last_error 最大字符数。
	maxLastErrorRunes = 200
)

// ---- 哨兵错误（v1.1：含外部干预）----
var (
	// ErrAbnormalDisconnect 表示非用户主动的链路异常断开，可重连。
	ErrAbnormalDisconnect = errors.New("异常断线")
	// ErrUserDisconnect 表示用户主动断开（信号 / IPC / Session 判据），停止重连。
	ErrUserDisconnect = errors.New("用户主动断开")
	// ErrReconnectExhausted 表示重连次数耗尽，最终退出。
	ErrReconnectExhausted = errors.New("自动重连次数耗尽")
	// ErrExternalIntervention 表示 state 被 rescue/手工清除，视为用户干预，停止重连。
	ErrExternalIntervention = errors.New("连接状态被外部清除")
)

// ExhaustedError 是重连耗尽的终态错误：携带轮次数、根因与总耗时。
// errors.Is(err, ErrReconnectExhausted) 可判定；Unwrap 保留原错误链。
type ExhaustedError struct {
	Attempts int
	Cause    error
	Elapsed  time.Duration
}

// Error 返回包含次数与耗时的中文描述（根因已经脱敏）。
func (e *ExhaustedError) Error() string {
	if e == nil {
		return ErrReconnectExhausted.Error()
	}
	return fmt.Sprintf("%s：已尝试 %d 次，耗时 %s，原因: %s",
		ErrReconnectExhausted, e.Attempts, e.Elapsed.Round(time.Millisecond), SanitizeReason(ClassifyReason(e.Cause)))
}

// Unwrap 返回导致耗尽的原始错误。
func (e *ExhaustedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// Is 让 errors.Is 能把 ExhaustedError 判定为 ErrReconnectExhausted。
func (e *ExhaustedError) Is(target error) bool { return target == ErrReconnectExhausted }

// BackoffDuration 返回第 attempt 次失败后的退避时长：min(initial·2^(n-1), cap)。
// attempt 从 1 起；参数非法时回退默认值；提前检测饱和避免整数溢出；无 jitter。
func BackoffDuration(attempt int, cfg config.ReconnectConfig) time.Duration {
	initial := cfg.InitialBackoff
	if initial <= 0 {
		initial = config.DefaultReconnectInitialBackoff
	}
	capSec := cfg.MaxBackoff
	if capSec <= 0 {
		capSec = config.DefaultReconnectMaxBackoff
	}
	if capSec < initial {
		capSec = initial
	}
	if attempt < 1 {
		attempt = 1
	}
	seconds := initial
	for i := 1; i < attempt && seconds < capSec; i++ {
		// 提前饱和：seconds*2 会超过 cap 时直接取 cap，杜绝溢出。
		if seconds > capSec/2 {
			seconds = capSec
			break
		}
		seconds *= 2
	}
	if seconds > capSec {
		seconds = capSec
	}
	return time.Duration(seconds) * time.Second
}

// sanitizePatterns 按顺序应用：先处理 JSON 引号形态，再处理 key=value / key: value 形态，
// 最后单独处理 Authorization: Bearer <token>。全部为编译期常量，MustCompile 不会 panic。
var sanitizePatterns = []struct {
	re          *regexp.Regexp
	replacement string
}{
	// JSON 引号形态："token": "value" -> "token": "***"。
	{regexp.MustCompile(`(?i)"(password|passwd|pwd|token|cookie|webvpn|secret|credential|authorization)"\s*:\s*"[^"]*"`), `"$1": "***"`},
	// Bearer 形态必须先于通用 key=value 处理，否则只遮住 Bearer 一词。
	{regexp.MustCompile(`(?i)(^|[\s{(,\-:])(authorization\s*[:=]\s*)bearer\s+[^\s,;&"']+`), "${1}${2}Bearer ***"},
	// 通用形态要求关键词后面紧跟 : 或 =，前面是行首/空白/标点，
	// 避免把普通句子里的 "token 计数" 或 JSON 键的收尾引号误判为敏感值。
	{regexp.MustCompile(`(?i)(^|[\s{(,\-:])(password|passwd|pwd|token|cookie|webvpn|secret|credential)(\s*[:=]\s*)([^\s,;&"']+)`), "$1$2$3***"},
}

// authorizationFallbackPattern 处理不带 Bearer 前缀的 Authorization 值。
var authorizationFallbackPattern = regexp.MustCompile(`(?i)(^|[\s{(,\-:])(authorization)\s*[:=]\s*(bearer\s+)?[^\s,;&"']+`)

// SanitizeReason 把错误文案中的密码/token/cookie 等敏感值替换为 ***，并截断至 200 字符。
// 所有进入 state.LastError / WebStatus.LastError / 日志的错误文案都必须经过本函数。
func SanitizeReason(reason string) string {
	out := strings.TrimSpace(reason)
	if out == "" {
		return ""
	}
	for _, spec := range sanitizePatterns {
		out = spec.re.ReplaceAllString(out, spec.replacement)
	}
	// Authorization 不带 Bearer 前缀的兜底：若 Bearer 形态已脱敏，跳过避免二次替换出 "*** ***"。
	if !strings.Contains(strings.ToLower(out), "bearer ***") {
		out = authorizationFallbackPattern.ReplaceAllString(out, "${1}Authorization: Bearer ***")
	}
	runes := []rune(out)
	if len(runes) > maxLastErrorRunes {
		out = string(runes[:maxLastErrorRunes-3]) + "..."
	}
	return out
}

// ClassifyReason 把错误归类为简短中文原因，并统一脱敏。
// nil 返回空串；已知哨兵/context 错误使用固定文案，其余保留原错误文本。
func ClassifyReason(err error) string {
	if err == nil {
		return ""
	}
	var reason string
	switch {
	case errors.Is(err, ErrUserDisconnect):
		reason = ErrUserDisconnect.Error()
	case errors.Is(err, ErrExternalIntervention):
		reason = ErrExternalIntervention.Error()
	case errors.Is(err, ErrReconnectExhausted):
		reason = ErrReconnectExhausted.Error()
	case errors.Is(err, context.Canceled):
		reason = "连接被取消"
	case errors.Is(err, context.DeadlineExceeded):
		reason = "网络连接超时"
	case errors.Is(err, ErrAbnormalDisconnect):
		reason = ErrAbnormalDisconnect.Error()
	default:
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "timeout") || strings.Contains(lower, "timed out") {
			reason = "网络连接超时"
		} else {
			reason = err.Error()
		}
	}
	return SanitizeReason(reason)
}

// RemainingSeconds 按绝对时刻计算距下次重试的剩余秒数（向上取整，最小 0）。
// nextRetryAt 为空或格式非法返回 0；now 由调用方注入，便于纯函数表驱动单测。
func RemainingSeconds(nextRetryAt string, now time.Time) int {
	if strings.TrimSpace(nextRetryAt) == "" {
		return 0
	}
	deadline, err := time.Parse(time.RFC3339, nextRetryAt)
	if err != nil {
		return 0
	}
	remaining := deadline.Sub(now)
	if remaining <= 0 {
		return 0
	}
	secs := int64(remaining / time.Second)
	if remaining%time.Second != 0 {
		secs++
	}
	if secs > math.MaxInt32 {
		return math.MaxInt32
	}
	return int(secs)
}

// SessionLike 是 Runner 对 Session 的最小依赖，便于 fake 单测覆盖零网络场景。
// *session.Session 满足该接口（编译期断言）。
type SessionLike interface {
	Connect(ctx context.Context) error
	Close() error
	Snapshot() model.WebStatus
	Policy() model.PolicyViewDTO
	UserInitiated() bool
}

var _ SessionLike = (*session.Session)(nil)

// ---- 可注入点：单测用 fake 替换，生产代码保持默认实现 ----
// 注意：这些包级变量只应在测试中设置且不得并行修改；生产路径永不改写。
var (
	// newSessionFn 每轮新建 Session；托管模式传 true，沿用同一 cfg 引用（凭据复用、cookie 不复用）。
	newSessionFn = func(cfg *config.Config, managed bool) SessionLike {
		if managed {
			return session.New(cfg, session.Managed())
		}
		return session.New(cfg)
	}
	// signalNotify 在 Runner 入口注册进程级 SIGINT/SIGTERM 监听。
	signalNotify = signal.Notify
	// serveDisconnect 注册进程级断开 IPC（Unix no-op / Windows 命名管道）。
	serveDisconnect = disconnectsignal.Serve
	// afterFn 用于可中断的退避计时；生产为 time.After。
	afterFn = time.After
	// nowFn 是退避计时的当前时刻；单测可用假时钟快进，生产为 time.Now。
	nowFn = time.Now
	// state 相关注入点：测试可换成内存 fake，生产走真实文件。
	saveStateFn  = state.Save
	loadStateFn  = state.Load
	clearStateFn = state.Clear
	removePIDFn  = daemon.RemovePID
	// newStatusProviderFn 让单测可以观察 MarkReconnecting 的序号参数。
	newStatusProviderFn = func(cfg *config.Config) *StatusProvider { return NewStatusProvider(cfg) }
)

// Runner 是一次连接会话的进程级 supervisor：跨轮持有 Config、StatusProvider 与 rootCtx。
type Runner struct {
	cfg        *config.Config
	rootCtx    context.Context
	rootCancel context.CancelFunc
	provider   *StatusProvider
	startedAt  time.Time
}

// Run 启动自动重连循环。调用方应只在 cfg.Reconnect.Enabled 为 true 时调用；
// 关闭开关时由 CLI 直接回退到 session.New(cfg).Connect（v1.0 路径）。
//
// 监听器（signal + IPC）在本函数最开头注册，早于任何 state 写入，
// 两者都直接 rootCancel()，终止的是整轮循环而非当前 Session。
func Run(ctx context.Context, cfg *config.Config) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		return fmt.Errorf("reconnect: 配置为空")
	}
	rootCtx, rootCancel := context.WithCancel(ctx)
	defer rootCancel()

	// 1) 进程级信号接管，早于任何 state 写入。
	sigCh := make(chan os.Signal, 4)
	signalNotify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		select {
		case sig := <-sigCh:
			logger.WithStage(stage).Infof("收到信号 %s，终止重连循环", sig)
			rootCancel()
		case <-rootCtx.Done():
		}
	}()

	// 2) 进程级 IPC 接管（Unix no-op / Windows 命名管道），两者都终止整轮循环。
	stopIPC, err := serveDisconnect(os.Getpid(), func(reason string) {
		logger.WithStage(stage).Infof("收到断开请求(%s)，终止重连循环", reason)
		rootCancel()
	})
	if err != nil {
		return fmt.Errorf("reconnect: 启动断开监听失败: %w", err)
	}
	if stopIPC != nil {
		defer stopIPC()
	}

	provider := newStatusProviderFn(cfg)
	r := &Runner{cfg: cfg, rootCtx: rootCtx, rootCancel: rootCancel, provider: provider, startedAt: time.Now()}

	// 3) Web 跨轮常驻：只创建一次，Session 托管模式下不再重复绑定端口。
	if cfg.Web {
		srv, webErr := web.New(cfg.WebCfg(), provider, provider)
		if webErr != nil {
			return fmt.Errorf("reconnect: 启动 Web 服务失败: %w", webErr)
		}
		go func() {
			if e := srv.Start(rootCtx); e != nil {
				logger.WithStage(stage).Warnf("Web 服务异常退出: %v", e)
			}
		}()
		defer func() { _ = srv.Close() }()
	}

	runErr := r.runLoop()

	// 终态归档当前 Session 快照，页面最后轮询仍能看到最后一帧已知数据。
	provider.ArchiveAndClear()
	// 统一终态治理：用户中断 / 耗尽 / 外部干预 / 确定性失败短路（如认证失败）都清理
	// state 与 daemon PID，让间隙期 govpn disconnect 的 !Exists() 轮询能够结束，
	// 也避免认证失败退出后状态文件残留导致 status 谎报连接中。
	r.clearStateOnExit()
	if errors.Is(runErr, ErrReconnectExhausted) {
		provider.MarkFailed(ClassifyReason(runErr))
		var exhausted *ExhaustedError
		if errors.As(runErr, &exhausted) {
			logger.WithStage(stage).Errorf("自动重连放弃：%d 次重连，耗时 %s，原因: %s",
				exhausted.Attempts, exhausted.Elapsed.Round(time.Millisecond),
				SanitizeReason(ClassifyReason(exhausted.Cause)))
		}
	} else {
		provider.MarkDisconnected()
	}
	return runErr
}

// runLoop 严格按设计 §4.2 的十步时序执行串行轮次。
//
// 次数语义（用户裁决）：maxAttempts 表示"最多重连次数"，**不含首轮连接**。
// maxAttempts=5 时总 Connect 次数为 6（首轮 + 5 次重连），退避序列恰为
// 1/2/4/8/16 秒（累计 31 秒）；第 6 次连接（即第 5 次重连）失败后耗尽。
// attempt 从 1 起计数 Connect 轮次，因此 reconnectSeq == attempt（首轮失败后的
// 第一次重连序号为 1），直接用于 state/WebStatus 的"第 N/M 次重连"展示。
//
// 返回值：nil=用户主动终止；ErrUserDisconnect/ErrExternalIntervention=用户语义；
// ExhaustedError=次数耗尽；其它为防御性错误。
func (r *Runner) runLoop() error {
	maxAttempts := r.maxAttempts()
	started := time.Now()
	var lastErr error = ErrAbnormalDisconnect
	attempt := 0

	for {
		// 步 4a：进程级取消优先，覆盖退避间隙与 Connect 阻塞期。
		if r.rootCtx.Err() != nil {
			return nil
		}
		attempt++

		// 步 7：每轮开始校验 state 自洽（首轮尚无 state，跳过）。
		if attempt > 1 && !r.verifyStateSelfConsistency() {
			return ErrExternalIntervention
		}

		// 步 8：每轮新建 Session，沿用同一 cfg 引用；凭据复用但 cookie 每轮重取。
		sess := newSessionFn(r.cfg, true)
		r.provider.SetSession(sess)
		r.provider.MarkConnected() // 步 10：先发布 connected，Session 建链失败时下一步会覆盖
		r.writeConnectedState()

		// Session.Connect 的 defer Close 在托管模式下保留 state/PID。
		connErr := sess.Connect(r.rootCtx)

		// 步 4b–4d：四重用户意图判定。
		if r.rootCtx.Err() != nil {
			return nil
		}
		if sess.UserInitiated() || errors.Is(connErr, ErrUserDisconnect) {
			return ErrUserDisconnect
		}
		// 外部清除判定只在"曾经持有 state"之后生效：
		// 首轮可能在 state.Save 之前（TLS/认证失败）就返回，此时没有 state 可校验，
		// 由 writeReconnectingState 创建初始 state，而不是误判为 rescue 干预。
		if attempt > 1 && !r.verifyStateSelfConsistency() {
			return ErrExternalIntervention
		}
		// 步 4e（Q2 裁决）：确定性失败短路返回，绝不重试。
		// 认证失败（ErrAuthFailed/ErrMFAUnsupported）重试无意义且会触发服务端账号锁定；
		// 权限不足/平台不支持属于环境确定性错误，重试同样徒劳。
		// 位置在 connErr==nil 归一化之前：errors.Is(nil, ...) 恒为 false，nil 走原归一化路径，
		// 不受影响；非 nil 的确定性错误则原样（保留 %w 错误链）返回，供 cmd.exitCode 映射
		// 到正确退出码（ErrAuthFailed→ExitAuth=4 等），且不被包装成 ExhaustedError。
		// 短路返回后，Run() 的统一终态治理（provider.ArchiveAndClear + clearStateOnExit）仍会执行，
		// 清掉 state/PID，避免认证失败退出后 status 谎报连接中。
		if errors.Is(connErr, auth.ErrAuthFailed) || errors.Is(connErr, auth.ErrMFAUnsupported) ||
			errors.Is(connErr, platform.ErrNoPrivilege) || errors.Is(connErr, platform.ErrUnsupportedPlatform) {
			return connErr
		}
		if connErr == nil {
			// ctx 未取消却干净返回：没有用户意图，按异常掉线处理。
			connErr = ErrAbnormalDisconnect
		}
		lastErr = connErr

		// attempt=1 是首轮；只有 attempt > maxAttempts 才说明 5 次重连全部失败。
		if attempt > maxAttempts {
			break
		}

		// 步 5：紧接断线写 reconnecting state（绝对时刻，退避中不写盘）。
		// reconnectSeq 与 attempt 同值：首轮失败后的第一次重连编号为 1，
		// state/WebStatus 都展示"第 1/5 次"，与 T04/T05 的 N/M 语义一致。
		reconnectSeq := attempt
		reason := SanitizeReason(ClassifyReason(connErr))
		delay := BackoffDuration(reconnectSeq, r.cfg.Reconnect)
		r.writeReconnectingState(reconnectSeq, reason, delay)
		r.provider.MarkReconnecting(reconnectSeq, maxAttempts, reason, int(delay/time.Second))

		// 步 6：退避可被 rootCtx 打断；每秒更新内存倒计时，不写盘。
		if err := r.waitBackoff(delay); err != nil {
			return nil
		}
	}

	// Attempts 对外语义为"重连次数"，不含首轮：maxAttempts=5 时耗尽值为 5。
	return &ExhaustedError{Attempts: attempt - 1, Cause: lastErr, Elapsed: time.Since(started)}
}

// maxAttempts 返回有效最大"重连"次数（不含首轮），零值走默认（兼容未走 config.Default 的调用方）。
func (r *Runner) maxAttempts() int {
	if r.cfg == nil || r.cfg.Reconnect.MaxAttempts < 1 {
		return config.DefaultReconnectMaxAttempts
	}
	return r.cfg.Reconnect.MaxAttempts
}

// waitBackoff 在退避窗口内每秒刷新一次内存倒计时；rootCtx 取消立即返回。
func (r *Runner) waitBackoff(delay time.Duration) error {
	deadline := nowFn().Add(delay)
	for {
		remaining := deadline.Sub(nowFn())
		if remaining <= 0 {
			return nil
		}
		if remaining > time.Second {
			remaining = time.Second
		}
		timer := afterFn(remaining)
		select {
		case <-timer:
			// 仅刷新内存倒计时（由 StatusProvider 读取时现算），不写盘。
		case <-r.rootCtx.Done():
			return r.rootCtx.Err()
		}
	}
}

// writeConnectedState 在每轮开始时把 state 的链路字段恢复为 connected。
// 只在已有 state 时更新（首轮由 Session.Connect 负责首次落盘）；写失败只告警，不阻断连接。
func (r *Runner) writeConnectedState() {
	st, err := loadStateFn()
	if err != nil || st == nil {
		return
	}
	st.LinkStatus = state.LinkConnected
	st.ReconnectAttempt = 0
	st.ReconnectMaxAttempts = 0
	st.NextRetryAt = ""
	st.LastError = ""
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if saveErr := saveStateFn(st); saveErr != nil {
		logger.WithStage(stage).Warnf("写入 connected state 失败（不阻断连接）: %v", saveErr)
	}
}

// writeReconnectingState 在断线后立即写 reconnecting 状态，保留原 PID/Server 等信息。
// 写失败只告警：state 不可用时退回 v1.0 窗口语义，Web 仍然可用。
func (r *Runner) writeReconnectingState(attempt int, reason string, delay time.Duration) {
	now := time.Now()
	st, err := loadStateFn()
	if err != nil || st == nil {
		st = &state.ConnState{PID: os.Getpid(), Server: r.cfg.ServerAddr()}
	}
	if st.PID <= 0 {
		st.PID = os.Getpid()
	}
	st.LinkStatus = state.LinkReconnecting
	st.ReconnectAttempt = attempt
	st.ReconnectMaxAttempts = r.maxAttempts()
	st.NextRetryAt = now.Add(delay).UTC().Format(time.RFC3339)
	st.LastError = SanitizeReason(reason)
	st.UpdatedAt = now.UTC().Format(time.RFC3339)
	if saveErr := saveStateFn(st); saveErr != nil {
		logger.WithStage(stage).Warnf("写入 reconnecting state 失败（不阻断重连）: %v", saveErr)
	}
}

// verifyStateSelfConsistency 检查 state 是否仍存在且 PID 指向本进程。
// rescue --force / 手工清除后返回 false，Runner 按用户干预退出，绝不重建 state。
func (r *Runner) verifyStateSelfConsistency() bool {
	st, err := loadStateFn()
	if err != nil || st == nil {
		logger.WithStage(stage).Warnf("state 自洽校验失败：状态不可用 (%v)", err)
		return false
	}
	if st.PID != os.Getpid() {
		logger.WithStage(stage).Warnf("state 自洽校验失败：PID %d 与本进程 %d 不符", st.PID, os.Getpid())
		return false
	}
	return true
}

// clearStateOnExit 在最终退出时统一清理 state 与 daemon PID（幂等）。
func (r *Runner) clearStateOnExit() {
	if err := clearStateFn(); err != nil {
		logger.WithStage(stage).Warnf("最终清理 state 失败: %v", err)
	}
	if err := removePIDFn(); err != nil {
		logger.WithStage(stage).Warnf("最终清理 daemon PID 失败: %v", err)
	}
}
