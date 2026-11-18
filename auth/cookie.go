// Package auth —— webvpn cookie 工具：解析、规范化与请求注入。
package auth

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// cookieAttributes 是 Set-Cookie 中的标准属性名。
// 某些服务端会把多个 cookie 用 "; " 串在同一条 Set-Cookie 头里，
// 原始解析时必须排除这些属性，否则 Path=/ 之类会被误判为 cookie。
var cookieAttributes = map[string]bool{
	"path":        true,
	"domain":      true,
	"expires":     true,
	"max-age":     true,
	"secure":      true,
	"httponly":    true,
	"samesite":    true,
	"version":     true,
	"comment":     true,
	"priority":    true,
	"partitioned": true,
}

// CookieValues 保存一个响应中所有 Set-Cookie 的值，按名字分组并保持出现顺序。
// ocserv / Cisco AnyConnect 的 webvpn 会话 cookie 可能分块下发：
// 服务端发出多个同名 webvpn Set-Cookie，每片是完整值的一段，
// 客户端必须按出现顺序拼接，不能用后者覆盖前者。
type CookieValues map[string][]string

// splitCookieSegments 按分号切分单条 Set-Cookie 头，但忽略双引号内的分号，
// 使形如 `webvpn="P1;P2"; Path=/` 的引号值保持完整。
func splitCookieSegments(raw string) []string {
	segments := make([]string, 0, 4)
	start := 0
	inQuote := false
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '"':
			inQuote = !inQuote
		case ';':
			if !inQuote {
				segments = append(segments, raw[start:i])
				start = i + 1
			}
		}
	}
	return append(segments, raw[start:])
}

// ExtractCookieValues 从响应中提取所有 cookie 值（同名累加，不覆盖）。
//
// 严格以原始 Set-Cookie 头的字节出现顺序为准，一次遍历重建每个名字的值列表：
// 这样打包行 `webvpn=P1; webvpn=P2; Path=/` 中的 P1、P2 会排在后续独立行
// `Set-Cookie: webvpn=P3` 的 P3 之前，拼接结果为 P1P2P3，而不是 P1P3P2。
//
// net/http 的标准解析仅作兜底：只有当某名字在原始扫描中完全没出现时才补充，
// 避免把晚到的值追加到已建立顺序的末尾而破坏顺序契约。
func ExtractCookieValues(resp *http.Response) CookieValues {
	out := make(CookieValues)
	if resp == nil {
		return out
	}

	// 一次遍历原始头，严格按字节顺序 append；按值去重不影响既有顺序。
	for _, raw := range resp.Header.Values("Set-Cookie") {
		for _, segment := range splitCookieSegments(raw) {
			segment = strings.TrimSpace(segment)
			eq := strings.IndexByte(segment, '=')
			if eq <= 0 {
				continue
			}
			name := strings.TrimSpace(segment[:eq])
			if name == "" || cookieAttributes[strings.ToLower(name)] {
				continue
			}
			value := strings.Trim(strings.TrimSpace(segment[eq+1:]), `"`)
			if containsValue(out[name], value) {
				continue
			}
			out[name] = append(out[name], value)
		}
	}

	// 标准解析兜底：仅在原始扫描未产生该名字的任何值时补充。
	for _, c := range resp.Cookies() {
		if c.Name == "" || len(out[c.Name]) > 0 {
			continue
		}
		out[c.Name] = append(out[c.Name], c.Value)
	}
	return out
}

// containsValue 判断 values 中是否已有 value，用于原始头兜底时去重。
func containsValue(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

// JoinCookieValues 把同名 cookie 的多个分块按顺序拼接为完整值。
// ocserv 的 webvpn 分块值不带分隔符，直接按 Set-Cookie 出现顺序拼接。
func JoinCookieValues(values []string) string {
	return strings.Join(values, "")
}

// CookieNames 返回响应中出现的 cookie 名字列表（排序去重），只含名字，可用于日志。
func CookieNames(resp *http.Response) []string {
	if resp == nil {
		return nil
	}
	seen := make(map[string]bool)
	names := make([]string, 0, len(resp.Cookies()))
	for _, c := range resp.Cookies() {
		if c.Name == "" || seen[c.Name] {
			continue
		}
		seen[c.Name] = true
		names = append(names, c.Name)
	}
	sort.Strings(names)
	return names
}

// NormalizeCookies 把 cookie 映射规范为稳定的 Cookie 头字符串（按 key 排序，便于调试比对）。
func NormalizeCookies(cookies map[string]string) string {
	if len(cookies) == 0 {
		return ""
	}
	keys := make([]string, 0, len(cookies))
	for k := range cookies {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%s", k, cookies[k]))
	}
	return strings.Join(parts, "; ")
}

// InjectCookies 将 cookie 映射写入请求的 Cookie 头。
func InjectCookies(req *http.Request, cookies map[string]string) {
	if len(cookies) == 0 {
		return
	}
	req.Header.Set("Cookie", NormalizeCookies(cookies))
}

// ExtractCookies 从响应中提取 Set-Cookie 到映射。
// 与旧版不同：同名 cookie 的所有分块会被拼接（而非后者覆盖前者），
// 保证 webvpn 会话值完整；Cookie 头由 NewAuthResultFromResponse 统一生成。
func ExtractCookies(resp *http.Response) map[string]string {
	cookies, _, _ := ExtractCookiesForAuth(resp)
	return cookies
}

// ExtractCookiesForAuth 一次性生成认证所需的三种 cookie 表达：
//   - cookies：同名分块已拼接的 name=value 映射（兼容旧调用方）；
//   - values：原始分块值，按名字分组保序（诊断与后续扩展用）；
//   - header：可直接写入 Cookie 头的完整字符串。
func ExtractCookiesForAuth(resp *http.Response) (map[string]string, CookieValues, string) {
	values := ExtractCookieValues(resp)
	cookies := make(map[string]string, len(values))
	for name, parts := range values {
		cookies[name] = JoinCookieValues(parts)
	}
	return cookies, values, NormalizeCookies(cookies)
}

// NewAuthResultFromResponse 从认证响应构造 AuthResult，统一处理分块 cookie。
// SessionID 取拼接后的完整 webvpn 值，避免只拿到最后一段。
func NewAuthResultFromResponse(resp *http.Response) *AuthResult {
	cookies, values, header := ExtractCookiesForAuth(resp)
	return &AuthResult{
		Cookies:      cookies,
		CookieValues: values,
		CookieHeader: header,
		SessionID:    cookies["webvpn"],
	}
}

// MergeCookies 合并多份 cookie 映射，后者覆盖前者。
func MergeCookies(dst map[string]string, src map[string]string) map[string]string {
	if dst == nil {
		dst = make(map[string]string)
	}
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
