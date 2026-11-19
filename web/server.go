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

	done      chan struct{}
	closeOnce sync.Once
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
