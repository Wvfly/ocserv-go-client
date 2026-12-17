// Package web —— 内置 Web 管理页：标准库 net/http + go:embed，零新增依赖、单二进制交付。
package web

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/govpn/ocserv-go-client/config"
)

// appHTML 是单文件管理页（内联 CSS/JS/SVG，无外部资源），编译期嵌入二进制。
//
//go:embed app.html
var appHTML string

// Server 封装 http.Server 的生命周期；状态读取走 StateProvider，变更走 Controller。
type Server struct {
	httpSrv    *http.Server
	state      StateProvider
	controller Controller
	auth       *Authenticator
	addr       string

	// connectCtl 可选：连接生命周期控制器（ui-daemon 注入）。
	// 未注入（nil）时 /api/connect 与 /api/disconnect 返回 501。
	connectCtl ConnectController

	// themeCtl 可选：主题偏好控制器（ui-daemon 注入）。
	// 未注入（nil）时 /api/theme GET 返回默认 ink_blue，POST 不落盘只回显规范值。
	// 必须在 Start 之前通过 SetThemeController 注入，避免与请求处理并发写。
	themeCtl ThemeController

	done      chan struct{}
	closeOnce sync.Once

	// shutdownOnce 保证 RequestShutdown 只启动一次后台关闭，
	// 避免退出端点被重复调用时创建多个关闭 goroutine。
	shutdownOnce sync.Once
}

// New 构造 Web 服务。
//
// 安全说明：token 为空表示关闭鉴权，此时任何能访问监听地址的人都可无凭证操作 Web，
// 包括 --listen 0.0.0.0 等非回环地址——是否暴露完全由配置者自行决定并自担风险；
// 配置了 token（env/文件/flag 注入）则正常启用 Bearer/Cookie 鉴权。
func New(cfg config.WebConfig, state StateProvider, controller Controller) (*Server, error) {
	if state == nil || controller == nil {
		return nil, fmt.Errorf("Web 初始化失败: 状态提供器与策略控制器不能为空")
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, fmt.Errorf("Web 初始化失败: 端口 %d 不在 1..65535", cfg.Port)
	}
	listen := strings.TrimSpace(cfg.Listen)
	if listen == "" {
		listen = config.DefaultWebListen
	}
	token := strings.TrimSpace(cfg.Token)
	// token 为空即关闭鉴权；不再因非回环监听而强制拒绝启动，是否暴露由配置者自担风险。
	addr := net.JoinHostPort(listen, strconv.Itoa(cfg.Port))
	s := &Server{
		state:      state,
		controller: controller,
		auth:       NewAuthenticator(token),
		addr:       addr,
		done:       make(chan struct{}),
	}
	s.httpSrv = &http.Server{
		Addr:              addr,
		Handler:           s.auth.Middleware(s.routes()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s, nil
}

// NewWithConnect 在 New 基础上注入连接控制器（供 ui-daemon 使用）。
func NewWithConnect(cfg config.WebConfig, state StateProvider, controller Controller,
	connectCtl ConnectController) (*Server, error) {
	s, err := New(cfg, state, controller)
	if err != nil {
		return nil, err
	}
	s.connectCtl = connectCtl
	return s, nil
}

// SetThemeController 注入主题偏好控制器；须在 Start 之前调用。
// 传 nil 显式清空注入，端点回退到默认值/纯回显（无磁盘副作用）。
func (s *Server) SetThemeController(t ThemeController) {
	s.themeCtl = t
}

// Addr 返回实际监听地址（host:port）。
func (s *Server) Addr() string { return s.addr }

// Handler 返回包装了鉴权中间件的完整 handler，供 httptest 离线验证。
func (s *Server) Handler() http.Handler { return s.httpSrv.Handler }

// Start 启动 HTTP 服务；ctx 取消时自动优雅关闭。
// 正常关闭（ErrServerClosed）返回 nil，便于调用方区分异常。
func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("Web 监听 %s 失败（端口可能被占用）: %w", s.addr, err)
	}
	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-s.done:
		}
	}()
	if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("Web 服务异常: %w", err)
	}
	return nil
}

// Close 优雅关闭（5s 超时），幂等，可与 ctx 取消路径并发调用。
func (s *Server) Close() error {
	s.closeOnce.Do(func() { close(s.done) })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.httpSrv.Shutdown(ctx); err != nil {
		return fmt.Errorf("Web 服务关闭失败: %w", err)
	}
	return nil
}

// RequestShutdown 请求优雅停止 HTTP 服务，使阻塞中的 Start 返回，进而让调用方进程自然退出。
//
// 用途：桌面壳（普通权限）退出托盘时需要结束以管理员权限常驻的 ui-daemon；
// Windows 低完整性进程无法 Kill 高完整性进程，因此改为让后端自行退出。
//
// 幂等，可并发多次调用。关闭动作放入独立 goroutine：触发者通常是 handleQuit，
// 它正运行在 httpSrv.Serve 的某个活动请求连接上，而 Close 内部的 Shutdown 会
// 等待所有活动连接转为空闲；若同步等待会与当前请求自身形成互等，直到 5s 超时。
// 异步触发后当前 handler 可先写回响应、让连接转空闲，Shutdown 随即优雅完成。
func (s *Server) RequestShutdown() {
	s.shutdownOnce.Do(func() {
		go func() {
			_ = s.Close()
		}()
	})
}
