// Package auth 实现 ocserv/AnyConnect 的认证层：用户名密码与客户端证书两种实现。
// 认证阶段的所有 TLS 连接必须经由 tlsutil.Dial 以保证指纹一致。
package auth

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/tlsutil"
)

var (
	// ErrAuthFailed 标记认证失败，供 cmd 映射为退出码 4。
	ErrAuthFailed = errors.New("authentication failed")
	// ErrMFAUnsupported 是本期 ChallengeResponder 默认返回的错误（MFA 扩展位）。
	ErrMFAUnsupported = errors.New("MFA/challenge 认证本期不支持")
)

// AuthResult 是认证成功的结果。
type AuthResult struct {
	// Cookies 是同名分块拼接后的 cookie 映射（兼容既有调用方）。
	Cookies map[string]string
	// CookieValues 保存所有同名 cookie 的原始分块值，按出现顺序排列。
	CookieValues CookieValues
	// CookieHeader 是拼接后的完整 Cookie 头字符串，供 CSTP CONNECT 直接使用。
	CookieHeader string
	// SessionID 是拼接后的完整 webvpn 值。
	SessionID string
}

// CookieNames 返回认证取得的 cookie 名字列表（排序）；只含名字，绝不含 cookie 值，可用于日志。
func (r *AuthResult) CookieNames() []string {
	if r == nil {
		return nil
	}
	names := make([]string, 0, len(r.Cookies))
	for name := range r.Cookies {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Challenge 描述服务端发起的二次认证质询。
type Challenge struct {
	Type    string // "totp" | "radius" | "pin" ...
	Message string
}

// ChallengeResponder 是 MFA 扩展位。本期默认实现返回 ErrMFAUnsupported。
type ChallengeResponder interface {
	Respond(ctx context.Context, ch *Challenge) (string, error)
}

// defaultResponder 是本期默认质询响应器：明确返回不支持，不 panic。
type defaultResponder struct{}

// Respond 实现 ChallengeResponder。
func (defaultResponder) Respond(ctx context.Context, ch *Challenge) (string, error) {
	return "", fmt.Errorf("%w: 收到 %q 质询: %s", ErrMFAUnsupported, ch.Type, ch.Message)
}

// NewResponder 返回默认的 ChallengeResponder。
func NewResponder() ChallengeResponder { return defaultResponder{} }

// Authenticator 统一认证接口。
type Authenticator interface {
	Name() string
	Authenticate(ctx context.Context, client *http.Client, baseURL string,
		cfg *config.Config, responder ChallengeResponder) (*AuthResult, error)
}

// New 是认证器工厂，按 cfg.Auth 选择实现。
func New(cfg *config.Config) (Authenticator, error) {
	switch cfg.Auth {
	case "userpass":
		return &userpassAuth{}, nil
	case "cert":
		return &certAuth{}, nil
	default:
		return nil, fmt.Errorf("auth: 不支持的认证方式 %q", cfg.Auth)
	}
}

// NewHTTPClient 构造认证用的 http.Client，其 DialTLSContext 统一走 tlsutil.Dial，
// 保证认证 TLS 握手与 CSTP 使用完全相同的 ClientHello 指纹。
func NewHTTPClient(profile *tlsutil.FingerprintProfile, tlsCfg *tls.Config, serverName string) *http.Client {
	transport := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return tlsutil.Dial(ctx, addr, serverName, profile, tlsCfg)
		},
	}
	return &http.Client{Transport: transport, Timeout: 0} // 超时由外部 ctx 控制
}

// 认证流程共享常量。
const (
	// webvpnCookieName 是 ocserv/Cisco AnyConnect 下发的最终 VPN 会话 cookie 名。
	// webvpncontext 只是认证中间态 SID；CONNECT 校验只认 webvpn。
	webvpnCookieName = "webvpn"
	// authFormPath 是 ocserv 处理登录表单 POST 的固定路径（源码宏 OC_LOGIN_FORM_START）。
	authFormPath = "/auth"
	// maxAuthPostAttempts 限制 /auth POST 次数，防止多步表单或质询导致无限循环。
	maxAuthPostAttempts = 3
)

// authHTTPResult 封装一次认证 HTTP 请求的响应、响应体与提取出的 cookie 结果。
type authHTTPResult struct {
	resp   *http.Response
	body   []byte
	result *AuthResult
}

// hasWebvpn 判断认证结果是否包含可用的 webvpn session cookie。
// 仅拿到 webvpncontext 不算成功——ocserv 会用 503 / no cookie found 拒绝 CONNECT。
func hasWebvpn(result *AuthResult) bool {
	return result != nil && strings.TrimSpace(result.Cookies[webvpnCookieName]) != ""
}

// cookieNamesFromMap 返回 cookie 名字的有序列表（只含名字，可安全用于日志与错误信息）。
func cookieNamesFromMap(cookies map[string]string) []string {
	names := make([]string, 0, len(cookies))
	for name := range cookies {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// webvpnMissingError 构造明确的失败信息，只列出实际拿到的 cookie 名字（绝不携带值）。
func webvpnMissingError(cookieNames []string) error {
	return fmt.Errorf("%w: 认证未取得 webvpn session cookie（仅得到 %v）", ErrAuthFailed, cookieNames)
}

// readAuthResponse 读取（最多 64KiB）并关闭响应体，提取 cookie 结果。
func readAuthResponse(resp *http.Response) *authHTTPResult {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()
	return &authHTTPResult{resp: resp, body: body, result: NewAuthResultFromResponse(resp)}
}

// doAuthGet 发起认证阶段 GET，统一注入 EffectiveUserAgent()。
// basic 为 true 时附带 Basic Auth 头。
func doAuthGet(ctx context.Context, client *http.Client, rawURL string,
	cfg *config.Config, basic bool) (*authHTTPResult, error) {
	if cfg == nil {
		cfg = &config.Config{}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: 构造 GET %s 请求失败: %v", ErrAuthFailed, rawURL, err)
	}
	if basic {
		req.SetBasicAuth(cfg.Username, cfg.Password)
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*")
	req.Header.Set("User-Agent", cfg.EffectiveUserAgent())

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: GET %s 请求失败: %v", ErrAuthFailed, rawURL, err)
	}
	return readAuthResponse(resp), nil
}

// doAuthPost 发起认证阶段 POST（ocserv 的 /auth 表单提交）。
// carried 是 GET 阶段取得的全部 cookie（尤其 webvpncontext），逐个通过 AddCookie
// 注入请求；ocserv 依靠 webvpncontext 关联认证会话，这是取得 webvpn 的前提。
// form 为 nil 时发送空 body（证书认证兜底用）。basic 控制是否附带 Basic Auth 头。
func doAuthPost(ctx context.Context, client *http.Client, rawURL string, cfg *config.Config,
	carried map[string]string, form url.Values, basic bool) (*authHTTPResult, error) {
	if cfg == nil {
		cfg = &config.Config{}
	}
	payload := ""
	if form != nil {
		payload = form.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, strings.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("%w: 构造 POST %s 请求失败: %v", ErrAuthFailed, rawURL, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*")
	if basic {
		req.SetBasicAuth(cfg.Username, cfg.Password)
	}
	req.Header.Set("User-Agent", cfg.EffectiveUserAgent())
	for name, value := range carried {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: POST %s 请求失败: %v", ErrAuthFailed, rawURL, err)
	}
	return readAuthResponse(resp), nil
}

// logAuthStep 记录单步认证：method、URL、响应 status、cookie 名字列表、是否取得 webvpn。
// 只打印 cookie 名字，绝不打印 cookie 值（webvpn 值等同会话令牌）。
func logAuthStep(method, rawURL string, step *authHTTPResult) {
	if step == nil || step.resp == nil {
		return
	}
	logger.WithStage(logger.StageAuth).Debugf(
		"认证步骤 method=%s url=%s status=%d cookies=%v hasWebvpn=%t",
		method, rawURL, step.resp.StatusCode, step.result.CookieNames(), hasWebvpn(step.result))
}
