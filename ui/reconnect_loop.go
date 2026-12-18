package ui

import (
	"context"
	"errors"
	"time"

	"github.com/govpn/ocserv-go-client/auth"
	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/reconnect"
)

// waitBackoffFn 是可中断退避的可注入点：生产为 time.After + select，
// 零网络单测替换为立即返回，避免真实等待 1/2/4/8/16 秒。
var waitBackoffFn = func(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// runSession 是一次 Connect 请求的后台 supervisor：建链前已发布 connected，
// Session.Connect 阻塞期即处于已连接态；Connect 返回（链路终止）后按用户意图
// 收敛为空闲，否则进入退避重连循环。
//
// 注意：Connect 返回不等于"连接成功"——返回即意味着链路已经结束。
func (m *Manager) runSession(ctx context.Context, cfg config.Config) {
	err := m.attemptConnect(ctx, cfg)
	// attemptConnect 已把 nil 归一为异常掉线；这里再防一道，确保永远不会把
	// "Connect 干净返回"误判成新一轮连接成功（与 reconnect.Runner 步 4e 对齐）。
	if err == nil {
		err = reconnect.ErrAbnormalDisconnect
	}
	if ctx.Err() != nil || errors.Is(err, reconnect.ErrUserDisconnect) {
		m.finishUserDisconnect()
		return
	}
	m.reconnectLoop(ctx, cfg, err)
}

// attemptConnect 执行完整的一轮连接与重新认证。
//
// 每轮都从 sessionCredentials 重新取一次密码注入 cfg.Password：凭据只在内存，
// 不存在"免密轻量重连"；任何一轮失败后 GUI 都可以投递新密码，下一轮立即生效。
//
// 关键时序（对齐 reconnect.Runner 的步 8/10）：Session.Connect 在链路存活期间
// 一直阻塞，只有断线才返回，因此必须在调用它之前发布 connected，否则桌面壳
// 的 /api/status 永远读不到 connected=true。建链失败时，后续的
// MarkReconnecting / MarkFailed / MarkDisconnected 会覆盖掉这次提前发布。
func (m *Manager) attemptConnect(ctx context.Context, cfg config.Config) error {
	password, ok := m.cred.Snapshot()
	if !ok {
		return errors.New("请先输入连接凭据")
	}
	roundCfg := cfg
	roundCfg.Password = password

	sess := m.newSessionFn(&roundCfg)
	if sess == nil {
		return errors.New("创建连接会话失败")
	}
	m.storeSession(sess) // 连接建立中的 Disconnect 也需要能拿到取消目标
	if !m.publishConnectedBeforeLink(ctx, sess) {
		// 发布窗口内已被取消/收口：不要再启动一轮注定无效的 Connect。
		return reconnect.ErrUserDisconnect
	}

	err := sess.Connect(ctx)
	// Connect 返回即链路终止。四重用户意图判定（对齐 reconnect.Runner）：
	// ctx 取消、Session 自报用户断开、ErrUserDisconnect 都收敛为用户语义；
	// 干净返回 nil 且无用户意图，则是异常掉线，绝不能当成新连接成功。
	if ctx.Err() != nil || sess.UserInitiated() || errors.Is(err, reconnect.ErrUserDisconnect) {
		return reconnect.ErrUserDisconnect
	}
	if err == nil {
		return reconnect.ErrAbnormalDisconnect
	}
	return err
}

// reconnectLoop 按指数退避重试，轮次从 1 计数，最多 rc.MaxAttempts 次重连。
// 每轮都完整调用 attemptConnect（含重新认证与建链前发布），不复用上一轮会话。
// maxAttempts 不含首轮：max=5 时总 Connect 次数为 6（首轮 + 5 次重连）。
func (m *Manager) reconnectLoop(ctx context.Context, cfg config.Config, firstErr error) {
	rc := cfg.ReconnectCfg() // max=0 等零值由 config 回退到默认值
	max := rc.MaxAttempts
	if max < 1 {
		max = config.DefaultReconnectMaxAttempts
	}
	reason := reconnect.ClassifyReason(firstErr)
	// 首轮失败就确定不可用（认证/权限/平台）时立即停止：与 reconnect.Run 的
	// 短路语义一致，绝不因等待退避而给出"还在重连"的假象。
	if isDeterministicFailure(firstErr) {
		m.failNow(firstErr)
		return
	}

	for attempt := 1; ; attempt++ {
		if ctx.Err() != nil {
			m.finishUserDisconnect()
			return
		}
		if !m.enterReconnecting(ctx) {
			return // Disconnect 已接管收口
		}
		delay := reconnect.BackoffDuration(attempt, rc)
		m.provider.MarkReconnecting(attempt, max, reason, int(delay.Seconds()))

		if !waitBackoffFn(ctx, delay) {
			m.finishUserDisconnect()
			return
		}
		err := m.attemptConnect(ctx, cfg)
		if err == nil {
			// 防御：即便注入点未来改动让 attemptConnect 返回 nil，Connect 返回
			// 依然只代表链路终止，必须归一为异常掉线继续循环，而不是再次发布成功。
			err = reconnect.ErrAbnormalDisconnect
		}
		reason = reconnect.ClassifyReason(err)
		if ctx.Err() != nil || errors.Is(err, reconnect.ErrUserDisconnect) {
			m.finishUserDisconnect()
			return
		}
		// 与 reconnect.Run 的确定性失败短路保持一致：认证失败/权限不足重试无意义，
		// 且会触发服务端账号锁定，直接发布失败终态覆盖此前提前发布的 connected。
		if isDeterministicFailure(err) {
			m.failNow(err)
			return
		}
		if attempt >= max {
			m.failNow(err)
			return
		}
	}
}

// isDeterministicFailure 判定是否应在首轮失败后立即停止而不是继续退避。
func isDeterministicFailure(err error) bool {
	return errors.Is(err, auth.ErrAuthFailed) ||
		errors.Is(err, auth.ErrMFAUnsupported) ||
		errors.Is(err, platform.ErrNoPrivilege) ||
		errors.Is(err, platform.ErrUnsupportedPlatform)
}
