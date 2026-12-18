// 自定义弹窗守护测试（macOS 桌面壳 WKWebView 交互失效 bug）：
// 桌面壳用 Wails v3 的 WKWebView，Wails 只实现了 file input / 摄像头权限的
// UIDelegate，没有实现 JS 的 confirm/alert/prompt 面板。WKWebView 在宿主未实现
// 该 delegate 时，window.confirm() 会挂起 JS 线程或静默返回 false——策略切换
// （app.html 的 selectStrategy）依赖 confirm，导致桌面壳里切全局策略走不到
// /api/policy 请求，而系统浏览器（自带弹窗实现）里同样的页面却能切换成功。
//
// 修复：把 4 处原生弹窗（token prompt、DNS 恢复、LAN 删除、策略切换）全部
// 替换为页面内 Promise 化的自定义弹窗 uiConfirm/uiPrompt，统一所有 WebView 宿主。
//
// 本测试静态扫描 app.html：① 真实代码区不得再出现 window.confirm/alert/prompt
// 调用；② 自定义弹窗的函数/ DOM / 事件绑定齐全；③ 4 处业务调用点都已改为
// uiConfirm/uiPrompt。不依赖浏览器，纯标准库。
package web

import (
	"regexp"
	"strings"
	"testing"
)

// nativeDialogCall 匹配真实的原生弹窗调用（window.confirm(...) / confirm(...) 等）。
// 用 \b 词边界避免匹配到 uiConfirm 这类自定义函数。
var nativeDialogCall = regexp.MustCompile(`\b(window\.)?(confirm|alert|prompt)\s*\(`)

// TestAppHTMLNoNativeDialogs 断言 app.html 的真实脚本代码中不再调用原生弹窗。
// 注释里为说明背景而提到的 "window.confirm/prompt" 不算（先剥离 // 行注释）。
func TestAppHTMLNoNativeDialogs(t *testing.T) {
	html := readAppHTML(t)
	code := stripLineComments(html)
	// showModal 开头的注释块是 /* ... */ 多行注释，也可能含 window.confirm 字样，
	// 这里只关心调用点：逐个匹配并排除出现在 /* */ 注释内的命中。
	for _, m := range nativeDialogCall.FindAllStringIndex(code, -1) {
		if insideBlockComment(code, m[0]) {
			continue
		}
		line := strings.Count(code[:m[0]], "\n") + 1
		t.Errorf("app.html 第 %d 行仍有原生弹窗调用 %q：WKWebView 会挂起或失效，必须用 uiConfirm/uiPrompt",
			line, code[m[0]:m[1]])
	}
}

// insideBlockComment 判断 pos 是否位于 /* ... */ 块注释内部。
// 逐字符统计 /* 与 */ 的成对开关，简单可靠（app.html 无嵌套块注释）。
func insideBlockComment(s string, pos int) bool {
	in := false
	for i := 0; i+1 < pos; i++ {
		if !in && s[i] == '/' && s[i+1] == '*' {
			in = true
			i++
		} else if in && s[i] == '*' && s[i+1] == '/' {
			in = false
			i++
		}
	}
	return in
}

// TestAppHTMLCustomModalWired 断言自定义弹窗的函数、DOM、事件绑定齐全。
func TestAppHTMLCustomModalWired(t *testing.T) {
	html := readAppHTML(t)
	for _, want := range []string{
		"function showModal(message, opts)",
		"function uiConfirm(message, opts)",
		"function uiPrompt(message, opts)",
		"function closeModal(value)",
		"function modalKeyHandler(e)",
		`id="modalRoot"`,
		`id="modalOk"`,
		`id="modalCancel"`,
		`id="modalInput"`,
		`$("modalOk").addEventListener("click"`,
		`$("modalCancel").addEventListener("click"`,
		`document.addEventListener("keydown", modalKeyHandler, true)`,
		"new Promise(resolve=>",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("app.html 缺少自定义弹窗要素 %q", want)
		}
	}
}

// TestAppHTMLDialogCallSitesMigrated 断言 4 处业务调用点都已改用自定义弹窗，
// 且策略切换的 /api/policy 请求在确认回调内（不再依赖同步 confirm 返回值）。
func TestAppHTMLDialogCallSitesMigrated(t *testing.T) {
	html := readAppHTML(t)

	// token 登录：uiPrompt 后 .then 内提交 /api/login
	if !strings.Contains(html, `uiPrompt("需要 Web 管理 token"`) {
		t.Error("token 登录未改用 uiPrompt")
	}
	// DNS 恢复、LAN 删除、策略切换三处 uiConfirm
	if n := strings.Count(html, "uiConfirm("); n < 3 {
		t.Errorf("uiConfirm 调用点不足 3 处（DNS 恢复 / LAN 删除 / 策略切换），实际 %d", n)
	}

	// 策略切换：确认回调里调用 sendPolicy(true)，且 cancel 回滚 selectedCard
	pv := stripLineComments(mustExtractFuncBody(t, html,
		regexp.MustCompile(`function\s+selectStrategy\s*\(\s*key\s*\)\s*\{`), "selectStrategy"))
	for _, want := range []string{
		"uiConfirm(",
		"sendPolicy(true)",
		"selectedCard = null",
		`api("/api/policy"`,
	} {
		if !strings.Contains(pv, want) {
			t.Errorf("selectStrategy() 缺少策略切换确认链路要素 %q", want)
		}
	}
}

// TestModalRootUsesExplicitEdges 守护 macOS 10.13 WKWebView(Safari 11) 兼容性：
// #modalRoot 必须用显式 top/right/bottom/left 定位，不能只靠 inset 简写
// （Safari 14.1+ 才支持）。否则遮罩塌缩、按钮点不到、确认弹窗 Promise 永不 resolve，
// 表现为"桌面壳切全局策略不弹窗且切不过去"。
func TestModalRootUsesExplicitEdges(t *testing.T) {
	html := readAppHTML(t)
	// 提取 #modalRoot 规则块（从选择器到首个 }）。
	loc := strings.Index(html, "#modalRoot{")
	if loc < 0 {
		t.Fatal("app.html 未找到 #modalRoot 规则")
	}
	end := strings.Index(html[loc:], "}")
	if end < 0 {
		t.Fatal("app.html 的 #modalRoot 规则缺少结束花括号")
	}
	block := html[loc : loc+end+1]
	for _, edge := range []string{"top:0", "right:0", "bottom:0", "left:0"} {
		if !strings.Contains(block, edge) {
			t.Errorf("#modalRoot 缺少显式定位 %q：macOS 10.13 WKWebView 不支持 inset 简写，遮罩会塌缩导致全局策略确认框点不到", edge)
		}
	}
}

// TestModalHasTimeoutFallback 守护弹窗超时兜底：showModal 必须设置 8 秒自动取消，
// 防止任何 WebView 宿主把弹窗渲染异常时策略切换永久挂起。
func TestModalHasTimeoutFallback(t *testing.T) {
	html := readAppHTML(t)
	body := stripLineComments(mustExtractFuncBody(t, html,
		regexp.MustCompile(`function\s+showModal\s*\(\s*message\s*,\s*opts\s*\)\s*\{`), "showModal"))
	if !strings.Contains(body, "modalTimer = setTimeout(()=>closeModal(null), 8000)") {
		t.Error("showModal() 缺少 8 秒超时兜底：弹窗不可见时策略切换会永久挂起")
	}
	closeBody := stripLineComments(mustExtractFuncBody(t, html,
		regexp.MustCompile(`function\s+closeModal\s*\(\s*value\s*\)\s*\{`), "closeModal"))
	if !strings.Contains(closeBody, "clearTimeout(modalTimer)") {
		t.Error("closeModal() 未清除超时定时器：取消/确认后定时器仍会误触发")
	}
}

// TestStrategyHighlightFollowsBackendMode 守护"高亮只随后端真实 mode"：
// 提交成功/取消/失败三条路径都必须清掉 selectedCard，避免两个页面实例各维护
// 点击记录而分叉（历史 bug：切回仅隧道后 web 仍高亮全局、桌面再也切不到全局的假象）。
func TestStrategyHighlightFollowsBackendMode(t *testing.T) {
	html := readAppHTML(t)
	pv := stripLineComments(mustExtractFuncBody(t, html,
		regexp.MustCompile(`function\s+selectStrategy\s*\(\s*key\s*\)\s*\{`), "selectStrategy"))
	// 短路判断必须在设置 selectedCard 之前，否则"点了没切也高亮"。
	shortIdx := strings.Index(pv, "applyMode === (policyView && policyView.mode)")
	selIdx := strings.Index(pv, "selectedCard = key")
	if shortIdx < 0 || selIdx < 0 {
		t.Fatal("selectStrategy() 缺少短路判断或 selectedCard 设置")
	}
	if shortIdx > selIdx {
		t.Error("selectStrategy() 必须先在目标 mode 等于后端当前 mode 时短路，再设置 selectedCard 高亮")
	}
	// currentMode() 只以后端 policyView/status 为准，不含 selectedCard。
	cm := stripLineComments(mustExtractFuncBody(t, html,
		regexp.MustCompile(`function\s+currentMode\s*\(\s*\)\s*\{`), "currentMode"))
	if strings.Contains(cm, "selectedCard") {
		t.Error("currentMode() 不应引用 selectedCard：高亮事实源必须是后端真实 mode")
	}
	for _, want := range []string{"policyView && policyView.mode", "status && status.mode"} {
		if !strings.Contains(cm, want) {
			t.Errorf("currentMode() 缺少后端 mode 来源 %q", want)
		}
	}
}
