// Package auth —— 客户端证书认证（P1）。
// 证书在 tlsutil.BuildTLSConfig 阶段通过 tls.LoadX509KeyPair 注入 tls.Config.Certificates；
// 本认证器负责取得 webvpn cookie：先 GET /，若只有 webvpncontext 则 POST /auth 兜底。
package auth

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/govpn/ocserv-go-client/config"
)

// certAuth 实现客户端证书认证。
type certAuth struct{}

// Name 返回认证方式名称。
func (a *certAuth) Name() string { return "cert" }

// Authenticate 先 GET /（客户端证书由 TLS 层提供）；若已直接取得 webvpn 则成功，
// 否则 POST baseURL+/auth（空表单，用户名由服务端从证书提取），携带 GET 阶段 cookie 兜底。
// 只有拿到 webvpn 才算成功，避免把 webvpncontext 中间态误判为会话。
func (a *certAuth) Authenticate(ctx context.Context, client *http.Client, baseURL string,
	cfg *config.Config, responder ChallengeResponder) (*AuthResult, error) {

	if cfg == nil {
		cfg = &config.Config{}
	}
	if responder == nil {
		responder = NewResponder()
	}
	base := strings.TrimRight(baseURL, "/")
	rootURL := base + "/"
	authURL := base + authFormPath

	// 第 1 步：GET /。
	getStep, err := doAuthGet(ctx, client, rootURL, cfg, false)
	if err != nil {
		return nil, err
	}
	logAuthStep(http.MethodGet, rootURL, getStep)

	if hasWebvpn(getStep.result) {
		return getStep.result, nil
	}

	// 第 2 步：POST /auth 兜底，空表单 + 携带 GET 阶段 cookie。
	carried := make(map[string]string, len(getStep.result.Cookies))
	for name, value := range getStep.result.Cookies {
		carried[name] = value
	}
	postStep, perr := doAuthPost(ctx, client, authURL, cfg, carried, url.Values{}, false)
	if perr != nil {
		return nil, perr
	}
	logAuthStep(http.MethodPost, authURL, postStep)

	if ch := detectChallenge(postStep.resp, postStep.body); ch != nil {
		if _, rerr := responder.Respond(ctx, ch); rerr != nil {
			return nil, rerr
		}
	}

	if hasWebvpn(postStep.result) {
		return postStep.result, nil
	}
	return nil, webvpnMissingError(cookieNamesFromMap(carried))
}
