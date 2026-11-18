// Package auth —— 用户名密码认证（Basic GET + ocserv 两阶段表单 POST）。
package auth

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/govpn/ocserv-go-client/config"
)

// userpassAuth 实现用户名密码认证。
type userpassAuth struct{}

// Name 返回认证方式名称。
func (a *userpassAuth) Name() string { return "userpass" }

// Authenticate 实现 ocserv 的两阶段密码认证：
//  1. GET /（带 Basic Auth）取得登录页与 webvpncontext 中间态 cookie；
//  2. 若 GET 已直接下发 webvpn（兼容纯 Basic Auth 服务端），立即成功；
//  3. 否则 POST baseURL+/auth，携带 webvpncontext 提交用户名/密码，
//     只有从响应取得真正的 webvpn session cookie 才算成功。
//
// 仅拿到 webvpncontext 一律不算成功——这正是 ocserv CONNECT 返回
// 503 / "no cookie found" 的根本原因（webvpncontext 只是认证 SID）。
func (a *userpassAuth) Authenticate(ctx context.Context, client *http.Client, baseURL string,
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

	// 第 1 步：GET / 收集 webvpncontext。
	getStep, err := doAuthGet(ctx, client, rootURL, cfg, true)
	if err != nil {
		return nil, err
	}
	logAuthStep(http.MethodGet, rootURL, getStep)

	// 兼容：Basic Auth 直接下发 webvpn 的服务端，无需走表单 POST。
	if hasWebvpn(getStep.result) {
		return getStep.result, nil
	}

	// GET 阶段若直接出现二次质询，先取答案带入第一次 POST。
	answer := ""
	if ch := detectChallenge(getStep.resp, getStep.body); ch != nil {
		answer, err = responder.Respond(ctx, ch)
		if err != nil {
			return nil, err
		}
	}

	// 第 2 步：POST /auth，携带第 1 步拿到的所有 cookie（尤其 webvpncontext）。
	carried := make(map[string]string, len(getStep.result.Cookies))
	for name, value := range getStep.result.Cookies {
		carried[name] = value
	}

	for attempt := 0; attempt < maxAuthPostAttempts; attempt++ {
		form := url.Values{}
		form.Set("username", cfg.Username)
		form.Set("password", cfg.Password)
		form.Set("submit", "Login")
		if answer != "" {
			form.Set("answer", answer)
		}

		postStep, perr := doAuthPost(ctx, client, authURL, cfg, carried, form, true)
		if perr != nil {
			return nil, perr
		}
		logAuthStep(http.MethodPost, authURL, postStep)

		// 拿到 webvpn 才是真正的认证成功。
		if hasWebvpn(postStep.result) {
			return postStep.result, nil
		}

		// POST 可能刷新 webvpncontext，合并进后续请求保持会话关联。
		carried = MergeCookies(carried, postStep.result.Cookies)

		// 二次质询：取新答案后再 POST 一次；答案不变则停止，避免空转。
		if ch := detectChallenge(postStep.resp, postStep.body); ch != nil {
			newAnswer, rerr := responder.Respond(ctx, ch)
			if rerr != nil {
				return nil, rerr
			}
			if newAnswer == answer {
				break
			}
			answer = newAnswer
			continue
		}

		// 多步表单：响应体仍是登录/密码表单但无 webvpn，继续下一次 POST。
		if looksLikeLoginForm(postStep.body) {
			continue
		}
		break
	}

	return nil, webvpnMissingError(cookieNamesFromMap(carried))
}

// looksLikeLoginForm 判断响应体是否仍是登录/密码表单（多步认证场景）。
func looksLikeLoginForm(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	text := strings.ToLower(string(body))
	if !strings.Contains(text, "<form") {
		return false
	}
	return strings.Contains(text, "password") ||
		strings.Contains(text, "username") ||
		strings.Contains(text, "authgroup")
}

// detectChallenge 识别服务端二次认证质询形态：X-Reason 头或 body 中的 challenge 关键字。
func detectChallenge(resp *http.Response, body []byte) *Challenge {
	if resp == nil {
		return nil
	}
	if reason := resp.Header.Get("X-Reason"); reason != "" {
		return &Challenge{Type: "x-reason", Message: reason}
	}
	if resp.StatusCode == http.StatusUnauthorized {
		text := strings.ToLower(string(body))
		if strings.Contains(text, "challenge") || strings.Contains(text, "type=auth") || strings.Contains(text, "otp") {
			return &Challenge{Type: "form", Message: "服务端返回二次认证表单"}
		}
	}
	return nil
}
