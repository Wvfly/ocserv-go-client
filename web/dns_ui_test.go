// DNS 配置卡片 UI 的静态回归测试（仿照 lan_exclude_ui_test.go）：
// 后端 DNSViewDTO / DNSApplyResultDTO 全是 snake_case，内联页面的元素 id、
// renderDNS/applyDNS/resetDNS 三个函数与 refreshAll 接线缺一不可。
// 本测试只扫描 app.html 源码，不启动浏览器、不启动服务。
package web

import (
	"regexp"
	"strings"
	"testing"
)

// TestDNSUIWiring 断言页面完整接通 DNS 卡片：展示位 + 输入框/按钮 +
// 三个 JS 函数 + 端点调用 + refreshAll 汇总刷新。
func TestDNSUIWiring(t *testing.T) {
	html := readAppHTML(t)

	// DOM 控件与展示位（契约元素 id，前端/测试/文档三处共用同一组名字）。
	for _, id := range []string{
		"dnsServersInput", "dnsApplyBtn", "dnsResetBtn",
		"dnsCurrent", "dnsSource", "dnsBackup",
	} {
		if !strings.Contains(html, `id="`+id+`"`) {
			t.Errorf("app.html 缺少 DNS 元素 id=%q", id)
		}
	}
	for _, want := range []string{
		"DNS 配置",
		"即时生效 · 连接保持",
		"function renderDNS(dnsView)",
		"function applyDNS()",
		"function resetDNS()",
		`api("/api/dns", {method:"POST"`,
		`api("/api/dns/reset", {method:"POST"`,
		"恢复系统原始 DNS？连接会保持",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("app.html 缺少 DNS UI 要素 %q", want)
		}
	}

	// refreshAll 必须单独拉取 DNS 且失败时不抛错（占位即可），
	// 否则 DNS 接口异常会把整页误判成"未连接"。
	refresh := mustExtractFuncBody(t, html,
		regexp.MustCompile(`function\s+refreshAll\s*\(\s*\)\s*\{`), "refreshAll")
	if !strings.Contains(refresh, `api("/api/dns")`) {
		t.Error("refreshAll() 未 GET /api/dns：DNS 展示不会随状态刷新")
	}
	if !strings.Contains(refresh, "renderDNS(") || !strings.Contains(refresh, ".catch(") {
		t.Error("refreshAll() 未调用 renderDNS 或未处理 DNS 拉取失败")
	}

	// renderDNS 必须按 snake_case 读取全部关键字段。
	render := mustExtractFuncBody(t, html,
		regexp.MustCompile(`function\s+renderDNS\s*\(\s*dnsView\s*\)\s*\{`), "renderDNS")
	for _, field := range []string{
		"dnsView.servers", "dnsView.source", "dnsView.custom",
		"dnsView.server", "dnsView.backup_exists", "dnsView.backup_saved_at",
	} {
		if !strings.Contains(render, field) {
			t.Errorf("renderDNS() 未读取 snake_case 字段 %q", field)
		}
	}
	if !strings.Contains(render, ".join(\", \")") {
		t.Error("renderDNS() 未把 DNS 数组 join 成展示串")
	}

	// applyDNS 按逗号/空格拆分输入框，且空数组透传（回退服务端 DNS）。
	applyFn := mustExtractFuncBody(t, html,
		regexp.MustCompile(`function\s+applyDNS\s*\(\s*\)\s*\{`), "applyDNS")
	if !strings.Contains(applyFn, `split(/[,\s]+/)`) {
		t.Error("applyDNS() 未按逗号/空格拆分 DNS 输入")
	}
	if !strings.Contains(applyFn, "body:{servers:parts}") {
		t.Error("applyDNS() 未按 {servers:[...]} 提交请求体")
	}

	// resetDNS 必须有确认提示，避免误恢复系统 DNS。
	// 用 uiConfirm 而非 window.confirm：WKWebView 不实现原生 JS 面板，会挂起/失效。
	resetFn := mustExtractFuncBody(t, html,
		regexp.MustCompile(`function\s+resetDNS\s*\(\s*\)\s*\{`), "resetDNS")
	if !strings.Contains(resetFn, "uiConfirm(") {
		t.Error("resetDNS() 缺少二次确认（应为自定义弹窗 uiConfirm）")
	}

	// 事件绑定，防止函数定义了却没有挂到按钮上。
	for _, binding := range []string{
		`$("dnsApplyBtn").addEventListener("click", applyDNS)`,
		`$("dnsResetBtn").addEventListener("click", resetDNS)`,
	} {
		if !strings.Contains(html, binding) {
			t.Errorf("app.html 缺少 DNS 事件绑定 %q", binding)
		}
	}
}

// TestDNSUIViewNoPascalCase 禁止 DNS 字段以 PascalCase 读取（与 contract_test.go 双保险）。
func TestDNSUIViewNoPascalCase(t *testing.T) {
	html := readAppHTML(t)
	re := regexp.MustCompile(`\bdnsView\.[A-Z][A-Za-z0-9_]*`)
	for _, hit := range re.FindAllString(html, -1) {
		t.Errorf("app.html 存在错误的 DNS 字段读取 %q：后端 json tag 为 snake_case", hit)
	}
}
