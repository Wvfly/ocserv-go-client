// Package web —— token 认证、限流与监听地址回环判定。
// 安全约定：token 为空即关闭鉴权（任何人可访问），是否启用由配置者自行选择并自担风险。
package web

import (
	"crypto/subtle"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// tokenLimiter 是简易令牌桶：按 IP 限流，默认 60 req/min（每秒补 1 个，容量 60）。
type tokenLimiter struct {
	mu       sync.Mutex
	buckets  map[string]*bucket
	capacity int
	rate     float64 // tokens / second
	now      func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newTokenLimiter(capacity int, rate float64) *tokenLimiter {
	return &tokenLimiter{
		buckets:  make(map[string]*bucket),
		capacity: capacity,
		rate:     rate,
		now:      time.Now,
	}
}

// allow 判断该 IP 是否还可发起一次请求；首次访问从满桶开始。
func (l *tokenLimiter) allow(ip string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[ip]
	if !ok {
		b = &bucket{tokens: float64(l.capacity), last: now}
		l.buckets[ip] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > float64(l.capacity) {
			b.tokens = float64(l.capacity)
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Authenticator 负责 token 校验与限流；token 为空表示认证关闭（默认）。
type Authenticator struct {
	token   string
	limiter *tokenLimiter
}

// NewAuthenticator 创建认证器；WebCfg.Token 已由 T03 完成 env/file/flag 注入。
func NewAuthenticator(token string) *Authenticator {
	return newAuthenticator(token, newTokenLimiter(60, 1))
}

func newAuthenticator(token string, limiter *tokenLimiter) *Authenticator {
	return &Authenticator{token: token, limiter: limiter}
}

// Enabled 返回是否启用 token 校验。
func (a *Authenticator) Enabled() bool {
	return a != nil && strings.TrimSpace(a.token) != ""
}

// CheckToken 常量时间比较 token，防时序侧信道。
func (a *Authenticator) CheckToken(provided string) bool {
	if !a.Enabled() || provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(a.token)) == 1
}

// Middleware 对 /api/* 做鉴权；页面与 /api/auth、/api/login、/api/logout 探测端点放行。
func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.Enabled() || !needsAuth(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		if !a.limiter.allow(clientIP(r)) {
			w.Header().Set("Retry-After", "60")
			fail(w, http.StatusTooManyRequests, "请求过于频繁，请稍后再试")
			return
		}
		if a.checkRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		fail(w, http.StatusUnauthorized, "未授权：需要有效的 Bearer token")
	})
}

// checkRequest 支持 Bearer Header（主）与 httpOnly Cookie（登录态）。
func (a *Authenticator) checkRequest(r *http.Request) bool {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return a.CheckToken(strings.TrimSpace(auth[len("bearer "):]))
	}
	if c, err := r.Cookie(cookieName); err == nil && a.CheckToken(c.Value) {
		return true
	}
	return false
}

// needsAuth 判定路径是否需要鉴权。
func needsAuth(path string) bool {
	if !strings.HasPrefix(path, "/api/") {
		return false
	}
	switch path {
	case "/api/auth", "/api/login", "/api/logout":
		return false
	default:
		return true
	}
}

// clientIP 从 RemoteAddr 提取 IP（忽略端口），用于限流分桶。
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "unknown"
}

// IsLoopback 判断监听地址是否为回环（含 IPv4/IPv6/localhost）。
// 保留为通用判定工具供需要的调用方使用；是否启用鉴权与是否回环无关，
// 完全取决于是否配置了 token（token 为空即关闭鉴权，风险由使用者自担）。
func IsLoopback(listen string) bool {
	s := strings.ToLower(strings.TrimSpace(listen))
	if s == "" || s == "localhost" {
		return true
	}
	s = strings.Trim(s, "[]")
	ip := net.ParseIP(s)
	return ip != nil && ip.IsLoopback()
}
