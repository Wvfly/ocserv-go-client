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
// DNS 视图也走只读快照：Web 不直接读系统 DNS，也不反向依赖 platform/session。
type StateProvider interface {
	Snapshot() model.WebStatus
	Policy() model.PolicyViewDTO
	DNS() model.DNSViewDTO
}

// Controller 提供策略、路由与 DNS 的变更入口（Session / reconnect.StatusProvider 实现）。
// DNS 变更是即时生效语义：连接保持，不需要重连。
type Controller interface {
	ApplyPolicy(ctx context.Context, mode string, sshConfirmed bool) model.ApplyResultDTO
	AddRoute(ctx context.Context, cidr string) model.ApplyResultDTO
	DelRoute(ctx context.Context, cidr string) model.ApplyResultDTO
	AddLANExclude(ctx context.Context, cidr string) model.ApplyResultDTO
	DelLANExclude(ctx context.Context, cidr string) model.ApplyResultDTO
	SetDNS(ctx context.Context, servers []string) model.DNSApplyResultDTO
	ResetDNS(ctx context.Context) model.DNSApplyResultDTO
}

// ConnectController 提供连接生命周期入口，由常驻管理后端（ui.Manager）实现。
// 与 web.Controller 分离：Session 已有 Connect(ctx) error，签名冲突。
type ConnectController interface {
	Connect(ctx context.Context, req model.ConnectRequestDTO) model.ConnectResultDTO
	Disconnect(ctx context.Context) model.DisconnectResultDTO
}

// ThemeController 提供主题偏好读写入口，由常驻管理后端（ui.Manager）实现。
// 与 web.Controller 分离：主题是桌面壳外观状态，不属于策略/路由/DNS 控制面。
type ThemeController interface {
	GetTheme() model.ThemeDTO
	SetTheme(theme string) model.ThemeDTO
}

const (
	contentTypeJSON = "application/json; charset=utf-8"
	cookieName      = "govpn_token"
	// maxDNSServers 与 config.Config.DNS 的护栏一致：单次最多 16 个 IPv4 服务器。
	maxDNSServers = 16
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

// requireMethodOneOf 校验多个允许方法，复用 requireMethod 的 405 envelope 约定。
func requireMethodOneOf(w http.ResponseWriter, r *http.Request, methods ...string) bool {
	for _, method := range methods {
		if r.Method == method {
			return true
		}
	}
	w.Header().Set("Allow", strings.Join(methods, ", "))
	fail(w, http.StatusMethodNotAllowed, "仅支持 "+strings.Join(methods, "/")+" 方法")
	return false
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
	mux.HandleFunc("/api/dns", s.handleDNS)
	mux.HandleFunc("/api/dns/reset", s.handleDNSReset)
	mux.HandleFunc("/api/policy", s.handleApplyPolicy)
	mux.HandleFunc("/api/apply", s.handleApply)
	mux.HandleFunc("/api/connect", s.handleConnect)
	mux.HandleFunc("/api/disconnect", s.handleDisconnect)
	mux.HandleFunc("/api/theme", s.handleTheme)
	mux.HandleFunc("/api/quit", s.handleQuit)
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

// dnsSetRequest 是 POST /api/dns 的请求体；json tag 与前端发送字段保持一致。
type dnsSetRequest struct {
	Servers []string `json:"servers"`
}

// decodeDNSSetRequest 严格解析 DNS 请求体：未知字段与多余 JSON 值一律拒绝。
// 与现有 decodeJSON 的"未知字段容忍"不同，DNS 是高频即时变更入口，
// 多写的键（如 serverz）必须显式报错，避免被静默忽略后误当作空列表回退。
// 注意：encoding/json 对已知键按大小写不敏感匹配，"Servers" 仍会命中 servers。
func decodeDNSSetRequest(r *http.Request) (dnsSetRequest, error) {
	var req dnsSetRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, fmt.Errorf("请求体 JSON 非法: %w", err)
	}
	if dec.More() {
		return req, fmt.Errorf("请求体只能包含一个 JSON 对象")
	}
	return req, nil
}

// normalizeDNSServers 只保留合法 IPv4 并统计被丢弃的项。
// 服务端 Controller 侧仍会用 DNSEffective 再过滤一次，这里是请求体基本护栏，
// 避免明显非 IP 的字符串一路传到平台层。
func normalizeDNSServers(raw []string) (valid []string, invalid int) {
	valid = make([]string, 0, len(raw))
	for _, item := range raw {
		ip := net.ParseIP(strings.TrimSpace(item))
		if ip == nil || ip.To4() == nil {
			invalid++
			continue
		}
		valid = append(valid, ip.String())
	}
	return valid, invalid
}

// handleDNS 分发 GET /api/dns（当前视图）与 POST /api/dns（即时设置）。
func (s *Server) handleDNS(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeEnvelope(w, http.StatusOK, s.state.DNS(), "ok")
	case http.MethodPost:
		s.handleSetDNS(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		fail(w, http.StatusMethodNotAllowed, "仅支持 GET/POST 方法")
	}
}

// handleSetDNS 即时设置 DNS：空数组表示回退服务端下发 DNS（连接保持）。
// 非法 IPv4 被过滤并在 message 中告警；全部非法时把结果标为 fallback。
func (s *Server) handleSetDNS(w http.ResponseWriter, r *http.Request) {
	req, err := decodeDNSSetRequest(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.Servers) > maxDNSServers {
		fail(w, http.StatusBadRequest, fmt.Sprintf("DNS 服务器最多 %d 项", maxDNSServers))
		return
	}

	valid, invalid := normalizeDNSServers(req.Servers)
	result := s.controller.SetDNS(r.Context(), valid)
	if invalid > 0 {
		warning := fmt.Sprintf("已忽略 %d 项非法 IPv4 DNS", invalid)
		if len(valid) == 0 && result.Status != "failed" {
			// 用户传了内容但全部非法：按设计回退服务端 DNS，并显式标注 fallback。
			result.Status = "fallback"
			warning = "DNS 项全部非法，已回退服务端 DNS"
		}
		result.Message = warning + "；" + result.Message
	}
	// 与既有 handleLANExcludes 一致：Controller 结果（含 failed）走 HTTP 200 + envelope message。
	writeEnvelope(w, http.StatusOK, result, result.Message)
}

// handleDNSReset 主动回退系统原始 DNS（连接保持，下一轮重连会按配置重新应用）。
func (s *Server) handleDNSReset(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	result := s.controller.ResetDNS(r.Context())
	writeEnvelope(w, http.StatusOK, result, result.Message)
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

// handleConnect 发起连接：请求体刻意不含任何凭据（密码走独立 IPC），
// route_mode 规范化后必须落在既有五种策略常量内（空值交给后端使用默认策略）。
func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	if s.connectCtl == nil {
		fail(w, http.StatusNotImplemented, "当前模式未启用连接控制")
		return
	}

	var req model.ConnectRequestDTO
	if err := decodeJSON(r, &req); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.RouteMode))
	if mode != "" {
		switch mode {
		case ModeGlobal, ModeGlobalExcludeLAN, ModeGlobalExcludeCustom, ModeTunnelOnly, ModeCustom:
		default:
			fail(w, http.StatusBadRequest, fmt.Sprintf("未知路由策略 %q", req.RouteMode))
			return
		}
	}
	req.RouteMode = mode

	result := s.connectCtl.Connect(r.Context(), req)
	writeEnvelope(w, http.StatusOK, result, result.Message)
}

// handleDisconnect 断开当前连接（连接保持语义由 ConnectController 实现）。
func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	if s.connectCtl == nil {
		fail(w, http.StatusNotImplemented, "当前模式未启用连接控制")
		return
	}

	result := s.connectCtl.Disconnect(r.Context())
	writeEnvelope(w, http.StatusOK, result, result.Message)
}

// handleQuit 请求 Web 服务优雅停止，使 Start 返回、ui-daemon 进程自然退出。
//
// 安全边界：与现有端点一致——依赖 Server 的本机回环监听 + 可选 token 鉴权
// （token 为空即关闭鉴权，由 Authenticator 中间件统一拦截 /api/*）。
// 此端点仅用于桌面壳本地退出提权后端；若在非回环地址部署，务必配置 token 保护，
// 否则任何能访问该地址者都可令服务停止。
//
// 权衡：本端点全局注册（含普通 CLI --web 模式），不区分 ui-daemon / CLI。
// CLI 用户以 Ctrl+C 退出，端点存在但无害，且均属本机本地操作；
// 若按模式拆分反而需要额外注入开关，收益不足，故保持简单。
func (s *Server) handleQuit(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	s.RequestShutdown()
	writeEnvelope(w, http.StatusOK, struct{}{}, "ok")
}

// web 包不 import ui（保持依赖方向），主题四值白名单在此独立定义；
// 与 ui.DefaultTheme / ui.ValidTheme 一致，由契约测试守护两边不漂移。
const webDefaultTheme = "ink_blue"

func validWebTheme(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "ink_blue", "terracotta", "sage", "charcoal":
		return true
	default:
		return false
	}
}

// handleTheme 读写桌面壳主题偏好：GET 未注入控制器时返回默认深墨蓝；
// POST 只接受四值白名单，非法值 400（不调用控制器、不落盘）。
func (s *Server) handleTheme(w http.ResponseWriter, r *http.Request) {
	if !requireMethodOneOf(w, r, http.MethodGet, http.MethodPost) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		if s.themeCtl == nil {
			writeEnvelope(w, http.StatusOK, model.ThemeDTO{Theme: webDefaultTheme}, "ok")
			return
		}
		writeEnvelope(w, http.StatusOK, s.themeCtl.GetTheme(), "ok")
	case http.MethodPost:
		var req struct {
			Theme string `json:"theme"`
		}
		if err := decodeJSON(r, &req); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		theme := strings.ToLower(strings.TrimSpace(req.Theme))
		if !validWebTheme(theme) {
			fail(w, http.StatusBadRequest, fmt.Sprintf("未知主题 %q", req.Theme))
			return
		}
		var result model.ThemeDTO
		if s.themeCtl == nil {
			// 未注入控制器：规范值回显但不落盘，保持无副作用。
			result = model.ThemeDTO{Theme: theme}
		} else {
			result = s.themeCtl.SetTheme(theme)
		}
		writeEnvelope(w, http.StatusOK, result, "ok")
	}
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
