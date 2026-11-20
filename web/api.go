// Package web —— 内置 Web 管理页的 REST API 层。
//
// 依赖倒置：本包只依赖 model DTO 与下面两个接口，由 T05 的 Session/PolicyManager 注入实现，
// 绝不 import session / policy / platform，避免依赖环。
package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/govpn/ocserv-go-client/model"
)

// StateProvider 提供只读状态快照（Session 进程内 atomic.Value）。
type StateProvider interface {
	Snapshot() model.WebStatus
	Policy() model.PolicyViewDTO
}

// Controller 提供策略与路由的变更入口（T05 的 PolicyManager 实现）。
type Controller interface {
	ApplyPolicy(ctx context.Context, mode string, sshConfirmed bool) model.ApplyResultDTO
	AddRoute(ctx context.Context, cidr string) model.ApplyResultDTO
	DelRoute(ctx context.Context, cidr string) model.ApplyResultDTO
	AddLANExclude(ctx context.Context, cidr string) model.ApplyResultDTO
	DelLANExclude(ctx context.Context, cidr string) model.ApplyResultDTO
}

const (
	contentTypeJSON = "application/json; charset=utf-8"
	cookieName      = "govpn_token"
)

// writeEnvelope 统一 {code,data,message} 响应；code=0 成功，失败用 HTTP 状态码。
func writeEnvelope(w http.ResponseWriter, httpStatus int, data any, message string) {
	w.Header().Set("Content-Type", contentTypeJSON)
	w.WriteHeader(httpStatus)
	code := 0
	if httpStatus >= http.StatusBadRequest {
		code = httpStatus
	}
	_ = json.NewEncoder(w).Encode(model.APIEnvelope{Code: code, Data: data, Message: message})
}

// fail 输出中文错误 envelope。
func fail(w http.ResponseWriter, status int, message string) {
	writeEnvelope(w, status, nil, message)
}

// decodeJSON 严格解析请求体（未知字段容忍，类型错误报错）。
func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("请求体 JSON 非法: %w", err)
	}
	return nil
}

// requireMethod 校验 HTTP 方法（不使用 Go 1.22+ 的 method pattern，保持 go 1.21 兼容）。
func requireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method != method {
		w.Header().Set("Allow", method)
		fail(w, http.StatusMethodNotAllowed, "仅支持 "+method+" 方法")
		return false
	}
	return true
}

// routes 返回已注册 API handler（不含鉴权中间件，由 Server 包装）。
func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/auth", s.handleAuthEnabled)
	mux.HandleFunc("/api/login", s.handleLogin)
	mux.HandleFunc("/api/logout", s.handleLogout)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/routes", s.handleRoutes)
	mux.HandleFunc("/api/routes/", s.handleDelRoute)
	mux.HandleFunc("/api/lan-excludes", s.handleLANExcludes)
	mux.HandleFunc("/api/lan-excludes/", s.handleDelLANExclude)
	mux.HandleFunc("/api/policy", s.handleApplyPolicy)
	mux.HandleFunc("/api/apply", s.handleApply)
	return mux
}

// handleRoutes 分发 GET /api/routes（列表）与 POST /api/routes（新增）。
func (s *Server) handleRoutes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.handleGetRoutes(w, r)
	case http.MethodPost:
		s.handleAddRoute(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		fail(w, http.StatusMethodNotAllowed, "仅支持 GET/POST 方法")
	}
}

// handleIndex 返回 go:embed 内联的单文件页面。
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(appHTML))
}

// handleAuthEnabled 前端探测是否需要 token（不鉴权）。
func (s *Server) handleAuthEnabled(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}

	writeEnvelope(w, http.StatusOK, map[string]bool{"enabled": s.auth.Enabled()}, "ok")
}

// handleLogin 用 token 换取 httpOnly Cookie；错误 token 返回 401。
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}

	var req struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.auth.Enabled() {
		writeEnvelope(w, http.StatusOK, map[string]bool{"enabled": false}, "无需登录")
		return
	}
	if !s.auth.CheckToken(req.Token) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		fail(w, http.StatusUnauthorized, "token 无效")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    req.Token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeEnvelope(w, http.StatusOK, map[string]bool{"enabled": true}, "登录成功")
}

// handleLogout 清除登录 Cookie（幂等）。
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	writeEnvelope(w, http.StatusOK, nil, "已退出")
}

// handleStatus 返回连接状态快照。
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}

	writeEnvelope(w, http.StatusOK, s.state.Snapshot(), "ok")
}

// handleGetRoutes 返回当前策略与规则视图。
func (s *Server) handleGetRoutes(w http.ResponseWriter, r *http.Request) {
	writeEnvelope(w, http.StatusOK, s.state.Policy(), "ok")
}

// handleApplyPolicy 切换策略；global 类必须 SSHConfirmed=true（服务端二次确认）。
func (s *Server) handleApplyPolicy(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}

	var req struct {
		Mode         string `json:"mode"`
		SSHConfirmed bool   `json:"sshConfirmed"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	switch mode {
	case ModeGlobal, ModeGlobalExcludeLAN, ModeGlobalExcludeCustom, ModeTunnelOnly, ModeCustom:
	default:
		fail(w, http.StatusBadRequest, fmt.Sprintf("未知路由策略 %q", req.Mode))
		return
	}
	if isGlobalishMode(mode) && !req.SSHConfirmed {
		fail(w, http.StatusBadRequest, "高危全局策略必须确认 SSH 回包保护（sshConfirmed=true）")
		return
	}
	result := s.controller.ApplyPolicy(r.Context(), mode, req.SSHConfirmed)
	writeEnvelope(w, http.StatusOK, result, result.Message)
}

// handleAddRoute 增加自定义路由；严格校验 CIDR 并拒绝 0.0.0.0/0（H1 红线）。
func (s *Server) handleAddRoute(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CIDR string `json:"cidr"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	canonical, err := validateRouteCIDR(req.CIDR)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	result := s.controller.AddRoute(r.Context(), canonical)
	writeEnvelope(w, http.StatusOK, result, result.Message)
}

// handleDelRoute 删除路由；CIDR 在 URL 中转义传入。
func (s *Server) handleDelRoute(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodDelete) {
		return
	}

	raw := strings.TrimPrefix(r.URL.Path, "/api/routes/")
	cidr, err := url.PathUnescape(raw)
	if err != nil {
		fail(w, http.StatusBadRequest, "CIDR URL 转义非法")
		return
	}
	canonical, err := validateRouteCIDR(cidr)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	result := s.controller.DelRoute(r.Context(), canonical)
	writeEnvelope(w, http.StatusOK, result, result.Message)
}

// handleLANExcludes 分发 GET /api/lan-excludes（当前策略视图）与 POST（新增 LAN 例外）。
func (s *Server) handleLANExcludes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.handleGetRoutes(w, r)
	case http.MethodPost:
		s.handleAddLANExclude(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		fail(w, http.StatusMethodNotAllowed, "仅支持 GET/POST 方法")
	}
}

// handleAddLANExclude 新增 LAN 例外；复用 validateRouteCIDR 拒绝 0.0.0.0/0 与 IPv6（H1 红线）。
func (s *Server) handleAddLANExclude(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CIDR string `json:"cidr"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	canonical, err := validateRouteCIDR(req.CIDR)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	result := s.controller.AddLANExclude(r.Context(), canonical)
	writeEnvelope(w, http.StatusOK, result, result.Message)
}

// handleDelLANExclude 删除 LAN 例外；CIDR 在 URL 中转义传入。
func (s *Server) handleDelLANExclude(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodDelete) {
		return
	}

	raw := strings.TrimPrefix(r.URL.Path, "/api/lan-excludes/")
	cidr, err := url.PathUnescape(raw)
	if err != nil {
		fail(w, http.StatusBadRequest, "CIDR URL 转义非法")
		return
	}
	canonical, err := validateRouteCIDR(cidr)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	result := s.controller.DelLANExclude(r.Context(), canonical)
	writeEnvelope(w, http.StatusOK, result, result.Message)
}

// handleApply 提交当前草稿：以当前策略重新应用（Controller 侧幂等）。
func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}

	view := s.state.Policy()
	mode := strings.ToLower(strings.TrimSpace(string(view.Mode)))
	if mode == "" {
		mode = ModeTunnelOnly
	}
	result := s.controller.ApplyPolicy(r.Context(), mode, true)
	writeEnvelope(w, http.StatusOK, result, result.Message)
}

// validateRouteCIDR 规范化 CIDR；默认路由与 IPv6 一律拒绝（本批策略仅 IPv4）。
func validateRouteCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("CIDR 不能为空")
	}
	_, network, err := net.ParseCIDR(s)
	if err != nil || network == nil {
		return "", fmt.Errorf("CIDR %q 非法", raw)
	}
	ones, bits := network.Mask.Size()
	if ones == 0 && bits == 32 {
		return "", fmt.Errorf("禁止操作默认路由 0.0.0.0/0（保护 SSH，请使用全局策略）")
	}
	if bits != 32 {
		return "", fmt.Errorf("本期仅支持 IPv4 路由，%q 不受支持", raw)
	}
	return network.String(), nil
}

// 四种策略字符串（与 config/policy 常量一致，web 不 import 业务包）。
const (
	ModeGlobal              = "global"
	ModeGlobalExcludeLAN    = "global_exclude_lan"
	ModeGlobalExcludeCustom = "global_exclude_custom"
	ModeTunnelOnly          = "tunnel_only"
	ModeCustom              = "custom"
)

// isGlobalishMode 判断是否需要 SSH 高危二次确认的 global 类策略。
func isGlobalishMode(mode string) bool {
	return mode == ModeGlobal || mode == ModeGlobalExcludeLAN || mode == ModeGlobalExcludeCustom
}
