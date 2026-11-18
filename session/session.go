// Package session 编排连接的全生命周期：权限预检 → uTLS 认证 → CSTP CONNECT →
// 可选 DTLS（失败回退 CSTP）→ TUN 配置 → 写状态 → 启动转发，并处理信号与资源清理。
package session

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/govpn/ocserv-go-client/auth"
	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/cstp"
	"github.com/govpn/ocserv-go-client/disconnectsignal"
	"github.com/govpn/ocserv-go-client/dtls"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/state"
	"github.com/govpn/ocserv-go-client/tlsutil"
	"github.com/govpn/ocserv-go-client/tunnel"
)

// Session 是连接的唯一资源 owner，所有创建的资源即时登记以便 Close 逆序清理。
type Session struct {
	cfg     *config.Config
	profile *tlsutil.FingerprintProfile
	tlsCfg  *tls.Config
	pf      platform.Platform
	tun     platform.TUNDevice
	control *cstp.CSTPTunnel
	data    tunnel.Tunnel
	authCli *http.Client
	stateOK bool

	cancel    context.CancelFunc
	closeOnce sync.Once
	closeErr  error
	sigMu     sync.Mutex
	sigStop   chan struct{}
}

// New 构造 Session。
func New(cfg *config.Config) *Session { return &Session{cfg: cfg} }

// startDisconnectListener 可注入，便于单测用 fake 替代真实 IPC。
// 生产构建下即 disconnectsignal.Serve（Unix 为空操作，Windows 为命名管道）。
// 平台差异全部封装在 disconnectsignal 包内，本包不出现任何平台判断分支。
var startDisconnectListener = disconnectsignal.Serve

// startDisconnectMonitor 启动断开监听，并把合法 shutdown 回调接到 s.cancel()。
// 返回的 stop 由 Connect 以 defer 调用；真实实现内部用 sync.Once 保证幂等，
// 可与 Close() / stopSignals() 的多次调用安全共存。
// 抽成私有方法仅为可测试性，不改变 Connect 的清理语义。
func (s *Session) startDisconnectMonitor() (stop func(), err error) {
	stop, err = startDisconnectListener(os.Getpid(), func(reason string) {
		logger.WithStage(logger.StageSession).Infof("收到断开请求(%s)，正在断开", reason)
		if s.cancel != nil {
			s.cancel()
		}
	})
	if err != nil {
		return nil, fmt.Errorf("session: 启动断开监听失败: %w", err)
	}
	if stop == nil {
		stop = func() {} // 防御性兜底：注入实现若返回 nil，defer 调用不应 panic
	}
	return stop, nil
}

// Connect 执行完整连接流程并阻塞至断开。任何失败路径都经 defer Close 兜底清理。
func (s *Session) Connect(ctx context.Context) error {
	defer func() {
		if err := s.Close(); err != nil {
			logger.WithStage(logger.StageSession).Warnf("清理时发生错误: %v", err)
		}
	}()

	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel

	// ★新机制：尽早启动断开监听（Unix 空操作；Windows 命名管道）。
	// 早于权限预检/TLS/网络，彻底消除"state 已写但管道未监听"的竞态窗口；
	// 任何后续失败都会走 defer Close，同时 stop() 关闭监听器。
	// 该监听与 watchSignals() 并存，二者只共享 s.cancel()，不复制任何清理逻辑。
	stopDisc, err := s.startDisconnectMonitor()
	if err != nil {
		return err
	}
	defer stopDisc()

	// 1) 权限预检。
	s.pf = platform.New()
	if err := s.pf.CheckPrivilege(); err != nil {
		return fmt.Errorf("session: 权限预检失败: %w", err)
	}
	logger.WithStage(logger.StageSession).Infof("平台 %s 权限检查通过", s.pf.Name())

	// 2) 指纹 profile 与 TLS 配置。
	profile, err := tlsutil.ResolveProfile(s.cfg.Fingerprint)
	if err != nil {
		return fmt.Errorf("session: 解析指纹失败: %w", err)
	}
	s.profile = profile
	s.tlsCfg, err = tlsutil.BuildTLSConfig(s.cfg)
	if err != nil {
		return fmt.Errorf("session: 构造 TLS 配置失败: %w", err)
	}
	if s.cfg.Auth == "cert" {
		cert, cerr := tls.LoadX509KeyPair(s.cfg.CertFile, s.cfg.KeyFile)
		if cerr != nil {
			return fmt.Errorf("session: 加载客户端证书失败: %w", cerr)
		}
		s.tlsCfg.Certificates = []tls.Certificate{cert}
	}
	logger.WithStage(logger.StageSession).Debugf("配置 %s", s.cfg.Redacted())

	// 3) 认证（GET / + Basic/表单，TLS 走同一指纹）。
	serverName := s.cfg.ServerName()
	baseURL := "https://" + s.cfg.ServerAddr()
	authCli := auth.NewHTTPClient(profile, s.tlsCfg, serverName)
	s.authCli = authCli
	authenticator, err := auth.New(s.cfg)
	if err != nil {
		return fmt.Errorf("session: 构造认证器失败: %w", err)
	}
	result, err := authenticator.Authenticate(runCtx, authCli, baseURL, s.cfg, auth.NewResponder())
	if err != nil {
		return fmt.Errorf("session: %s 认证失败: %w", authenticator.Name(), err)
	}
	logger.WithStage(logger.StageSession).Infof("认证成功（%s），取得 %d 个 cookie", authenticator.Name(), len(result.Cookies))
	// 只打印 cookie 名字，绝不打印 cookie 值（webvpn 值等同会话令牌）。
	logger.WithStage(logger.StageSession).Debugf("认证 cookie 名字: %v，cookie 头长度: %d",
		result.CookieNames(), len(result.CookieHeader))
	authCli.CloseIdleConnections()

	// 4) CSTP CONNECT 升级（另起一条同指纹 TLS 连接）。
	cstpConn, err := tlsutil.Dial(runCtx, s.cfg.ServerAddr(), serverName, profile, s.tlsCfg)
	if err != nil {
		return fmt.Errorf("session: 建立 CSTP TLS 连接失败: %w", err)
	}
	ct := cstp.NewCSTPTunnel(cstpConn, s.cfg.MTU)
	s.control = ct
	// 使用认证阶段拼接好的完整 Cookie 头，避免同名 webvpn 分块在此丢失。
	connectReq := cstp.BuildConnectRequestWithCookieHeader(baseURL, s.cfg, result.CookieHeader)
	resp, err := ct.DoConnect(connectReq)
	if err != nil {
		return fmt.Errorf("session: CSTP CONNECT 失败: %w", err)
	}
	tc, err := cstp.ParseConnectResponse(resp.Header)
	_ = resp.Body.Close()
	if err != nil {
		return fmt.Errorf("session: 解析 CONNECT 响应失败: %w", err)
	}
	logger.WithStage(logger.StageSession).Infof("CSTP 隧道建立成功: 本地 %s mtu=%d", tc.Info.Address, tc.Info.MTU)

	mtu := tc.Info.MTU
	// 5) 可选 DTLS：失败 Warn 并回退 CSTP，连接不中断。
	s.data = ct
	if s.cfg.DTLS && tc.DTLS != nil {
		dt, derr := dtls.Negotiate(runCtx, s.cfg.ServerAddr(), tc.DTLS, s.tlsCfg,
			config.DTLSHandshakeTimeout*time.Second)
		if derr != nil {
			logger.WithStage(logger.StageSession).Warnf("DTLS 协商失败，回退 CSTP: %v", derr)
		} else {
			s.data = dt
			logger.WithStage(logger.StageSession).Infof("DTLS 数据通道已启用")
		}
	}

	// 6) TUN 与网络配置。
	s.tun, err = s.pf.CreateTUN(config.DefaultTUNName, mtu)
	if err != nil {
		return fmt.Errorf("session: 创建 TUN 失败: %w", err)
	}
	if err := s.pf.ConfigureAddress(s.tun, tc.Info.Address, tc.Info.Netmask); err != nil {
		return fmt.Errorf("session: 配置地址失败: %w", err)
	}
	if err := s.pf.SetMTU(s.tun, mtu); err != nil {
		return fmt.Errorf("session: 配置 MTU 失败: %w", err)
	}
	if err := s.pf.AddRoutes(s.tun, tc.Routes); err != nil {
		return fmt.Errorf("session: 配置路由失败: %w", err)
	}
	if err := s.pf.SetDNS(tc.DNS); err != nil {
		return fmt.Errorf("session: 配置 DNS 失败: %w", err)
	}
	logger.WithStage(logger.StageSession).Infof("TUN %s 已就绪，开始数据转发", s.tun.Name())

	// 7) 写状态文件。
	st := &state.ConnState{
		PID:       os.Getpid(),
		Server:    s.cfg.ServerAddr(),
		LocalIP:   tc.Info.Address.String(),
		Tunnel:    s.data.Kind(),
		StartedAt: time.Now(),
		MTU:       mtu,
	}
	if err := state.Save(st); err != nil {
		return fmt.Errorf("session: 保存状态失败: %w", err)
	}
	s.stateOK = true

	// 8) 信号监听 + 转发循环（阻塞）。
	s.watchSignals()
	defer s.stopSignals()

	forwarder := tunnel.NewForwarder(s.tun, s.data, s.control, tc.DPDInterval)
	logger.WithStage(logger.StageSession).Infof("已连接（%s），数据通道 %s", st.Server, s.data.Kind())
	err = forwarder.Run(runCtx)
	if err != nil {
		return fmt.Errorf("session: 转发终止: %w", err)
	}
	logger.WithStage(logger.StageSession).Infof("连接已断开")
	return nil
}

// watchSignals 监听 SIGINT/SIGTERM，收到后触发 cancel 走统一清理流程。
func (s *Session) watchSignals() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	s.sigMu.Lock()
	s.sigStop = make(chan struct{})
	stop := s.sigStop
	s.sigMu.Unlock()

	go func() {
		select {
		case sig := <-ch:
			logger.WithStage(logger.StageSession).Infof("收到信号 %s，正在断开", sig)
			if s.cancel != nil {
				s.cancel()
			}
		case <-stop:
		}
		signal.Stop(ch)
		close(ch)
	}()
}

// stopSignals 通知信号 goroutine 退出，避免泄漏。
// 置 nil 保证幂等：Connect 的 defer 与 Close 都可能调用，重复 close 会 panic。
func (s *Session) stopSignals() {
	s.sigMu.Lock()
	stop := s.sigStop
	s.sigStop = nil
	s.sigMu.Unlock()
	if stop != nil {
		close(stop)
	}
}

// Close 是唯一的资源清理入口，幂等；逆序清理状态/转发资源/网络配置/连接。
func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		s.stopSignals()

		if s.stateOK {
			if err := state.Clear(); err != nil {
				s.closeErr = fmt.Errorf("session: 清除状态失败: %w", err)
			}
		}
		if s.data != nil {
			if err := s.data.Close(); err != nil && s.closeErr == nil {
				s.closeErr = fmt.Errorf("session: 关闭数据通道失败: %w", err)
			}
		}
		if s.control != nil {
			if err := s.control.Close(); err != nil && s.closeErr == nil {
				s.closeErr = fmt.Errorf("session: 关闭 CSTP 失败: %w", err)
			}
		}
		if s.authCli != nil {
			s.authCli.CloseIdleConnections()
		}
		if s.pf != nil {
			if err := s.pf.Restore(); err != nil && s.closeErr == nil {
				// forwarder.Run 为唤醒阻塞的 tun.Read 会提前关一次 TUN；
				// 这里的 Restore 又关一次，部分平台（如 linux/water）返回
				// os.ErrClosed / "file already closed"。这是同一 fd 的重复关闭，
				// 归一为成功，避免误报「清理时发生错误」（根治靠 platform 幂等，后续任务）。
				if errors.Is(err, os.ErrClosed) || strings.Contains(err.Error(), "already closed") {
					logger.WithStage(logger.StageSession).Debugf("TUN 已由转发器关闭，忽略重复关闭")
				} else {
					s.closeErr = fmt.Errorf("session: 平台恢复失败: %w", err)
				}
			}
		}
	})
	return s.closeErr
}
