package credential

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// cssDeclarations 把 cssRule 返回的 CSS 规则拆成精确声明集合（键为 "属性:值"）。
// 用集合精确匹配替代 strings.Contains，避免 "height:100%" 被 "min-height:100%"
// 子串误满足，从而能抓住删除单条声明的变异。
func cssDeclarations(rule string) map[string]bool {
	decls := make(map[string]bool)
	open := strings.Index(rule, "{")
	if open < 0 {
		return decls
	}
	body := strings.TrimSuffix(strings.TrimSpace(rule[open+1:]), "}")
	for _, part := range strings.Split(body, ";") {
		part = strings.TrimSpace(part)
		if part != "" {
			decls[part] = true
		}
	}
	return decls
}

// TestLoginPageScrollContainerCSS 守护主登录窗与凭据弹窗共享 HTML 的显式滚动容器：
// html/body 固定为视口高度并禁止页面自身滚动，.wrap 以 height:100% + overflow-y:auto
// 承接超出的高级参数内容，确保两种窗口在内容超过视口时都出现纵向滚动条。
// macOS 10.13 Safari 11 不支持 inset:0，故禁止使用该属性；也不引入外部资源。
func TestLoginPageScrollContainerCSS(t *testing.T) {
	for name, htmlText := range map[string]string{
		"主窗口":  RenderLoginHTML(),
		"凭据弹窗": renderDialogHTML(localPrefs{}),
	} {
		t.Run(name, func(t *testing.T) {
			rootRule := cssRule(htmlText, "html,body")
			root := cssDeclarations(rootRule)
			// height:100% 与 min-height:100% 必须同时存在，缺一即 FAIL。
			for _, decl := range []string{"height:100%", "min-height:100%", "margin:0", "overflow:hidden"} {
				if !root[decl] {
					t.Errorf("html,body 缺少精确声明 %q，页面无法固定视口高度: %s", decl, rootRule)
				}
			}

			wrapRule := cssRule(htmlText, ".wrap")
			wrap := cssDeclarations(wrapRule)
			for _, decl := range []string{
				"display:block", "height:100%", "overflow-y:auto",
				"overscroll-behavior:contain", "padding:14px 16px",
			} {
				if !wrap[decl] {
					t.Errorf(".wrap 缺少精确声明 %q，内容超长时无法可靠滚动: %s", decl, wrapRule)
				}
			}
			for _, forbidden := range []string{"inset:0", "min-height:100vh", "max-height:100vh"} {
				if strings.Contains(htmlText, forbidden) {
					t.Errorf("登录 HTML 含不兼容或全屏残留 %q", forbidden)
				}
			}
			for _, external := range []string{"<link", `src="http`, `/wails/runtime.js`} {
				if strings.Contains(htmlText, external) {
					t.Errorf("登录 HTML 不应引用外部资源 %q", external)
				}
			}
		})
	}
}

// TestLoginMainExpandedHeightCapped 守护主窗口展开高度不超过 640（与凭据弹窗一致），
// 且仍保留 govpn:size:440:<h> 的消息契约，避免主登录窗被撑到 900px。
func TestLoginMainExpandedHeightCapped(t *testing.T) {
	mainHTML := RenderLoginHTML()
	reHeight := regexp.MustCompile(`advanced\.open\s*\?\s*(\d+)\s*:\s*(\d+)`)
	match := reHeight.FindStringSubmatch(mainHTML)
	if len(match) != 3 {
		t.Fatalf("未找到高级参数展开高度表达式 advanced.open ? <h> : <h>")
	}
	expanded, err := strconv.Atoi(match[1])
	if err != nil {
		t.Fatalf("解析展开高度失败: %v", err)
	}
	collapsed, err := strconv.Atoi(match[2])
	if err != nil {
		t.Fatalf("解析折叠高度失败: %v", err)
	}
	if expanded > 640 {
		t.Errorf("主窗口展开高度 = %d，超过上限 640，页面会过长", expanded)
	}
	if expanded != 640 || collapsed != 540 {
		t.Errorf("主窗口高度 = %d/%d，期望展开 640、折叠 540", expanded, collapsed)
	}

	reWidth := regexp.MustCompile(`var w\s*=\s*(\d+)\s*;`)
	widthMatch := reWidth.FindStringSubmatch(mainHTML)
	if len(widthMatch) != 2 || widthMatch[1] != "440" {
		t.Errorf("主窗口尺寸消息宽度应为 440，实际 %v", widthMatch)
	}
	if !strings.Contains(mainHTML, `"govpn:size:" + w + ":" + h`) {
		t.Error("主窗口登录页未通过 govpn:size: 下发尺寸")
	}
}

// TestLoginDialogDoesNotResizeMainWindow 守护凭据弹窗不产生 govpn:size: 消息：
// 尺寸桥接必须位于 data-window === "main" 的守卫块内，弹窗标记 data-window="dialog"。
func TestLoginDialogDoesNotResizeMainWindow(t *testing.T) {
	const guard = `if (document.body.getAttribute("data-window") === "main") {`
	mainHTML := RenderLoginHTML()
	dialogHTML := renderDialogHTML(localPrefs{})

	if !strings.Contains(mainHTML, `data-window="main"`) {
		t.Error("主窗口登录页应标记 data-window=\"main\"")
	}
	if !strings.Contains(dialogHTML, `data-window="dialog"`) {
		t.Error("凭据弹窗应标记 data-window=\"dialog\"")
	}
	if !strings.Contains(dialogHTML, guard) {
		t.Error("凭据弹窗 HTML 缺少 main 窗口守卫，展开高级参数会误改状态窗尺寸")
	}

	const sizeToken = "govpn:size:"
	if strings.Count(mainHTML, sizeToken) != 1 || strings.Index(mainHTML, sizeToken) < strings.Index(mainHTML, guard) {
		t.Error("主窗口尺寸消息必须且只能出现在 main 守卫块内")
	}
	if strings.Count(dialogHTML, sizeToken) != 1 || strings.Index(dialogHTML, sizeToken) < strings.Index(dialogHTML, guard) {
		t.Error("凭据弹窗不得在 main 守卫块外产生 govpn:size: 消息")
	}
}

// TestLoginScrollFixPreservesExistingContracts 守护滚动容器改造未影响偏好回填、
// HTML 转义与登录失败提示条等既有行为，主窗口与凭据弹窗两种模式均需保持。
func TestLoginScrollFixPreservesExistingContracts(t *testing.T) {
	prefs := localPrefs{
		Server:   `"><script>alert(1)</script>`,
		Username: `a"b`,
		Remember: false,
	}
	for name, htmlText := range map[string]string{
		"主窗口":  renderDialogHTMLWithWindow(prefs, "main"),
		"凭据弹窗": renderDialogHTML(prefs),
	} {
		t.Run(name, func(t *testing.T) {
			if strings.Contains(htmlText, `<script>alert(1)</script>`) {
				t.Error("偏好值未经过 HTML 转义")
			}
			if !strings.Contains(htmlText, `value="&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"`) {
				t.Error("服务端地址偏好回填值未按 HTML 转义写入")
			}
			if !strings.Contains(htmlText, `value="a&#34;b"`) {
				t.Error("用户名偏好回填值未按 HTML 转义写入")
			}
			if !strings.Contains(htmlText, `<input id="remember" type="checkbox">`) {
				t.Error("未记住凭据时不应回填勾选态")
			}
			for _, token := range []string{
				`id="loginError"`, `class="login-error"`, `function clearLoginError()`,
				`window.wails.Events.On`, `"govpn:login-error"`, `id="advanced"`,
			} {
				if !strings.Contains(htmlText, token) {
					t.Errorf("登录失败提示条或高级参数契约缺失 %q", token)
				}
			}
			if n := strings.Count(htmlText, `clearLoginError();`); n < 2 {
				t.Errorf("clearLoginError() 调用次数 = %d，期望 >=2", n)
			}
		})
	}
}
