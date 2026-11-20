// 局域网例外管理 UI 的静态回归测试：
// 后端 DTO（PolicyViewDTO.LANExcludes -> json:"lan_excludes"）与内联页面之间的
// 契约必须完整：新卡片、增删端点、控件与 snake_case 读取缺一不可。
// 本测试只扫描 app.html 源码，不启动浏览器、不启动服务。
package web

import (
	"regexp"
	"strings"
	"testing"
)

// TestLANExcludeUIWiring 断言页面完整接通 LAN 例外管理链路：
// 自定义卡（独立 mode=global_exclude_custom）→ 增删 API → 表格/输入控件
// → 从 policyView.lan_excludes（snake_case）渲染，固定版卡不可编辑。
func TestLANExcludeUIWiring(t *testing.T) {
	html := readAppHTML(t)
	for _, want := range []string{
		// 独立 mode：固定版与自定义版分卡提交
		"global_exclude_custom",
		"全局路由排除自定义",
		`mode === "global_exclude_custom" && !!(status && status.connected)`,
		"selectedCard",
		`const ORDER = ["global_exclude_custom","global_exclude_lan","tunnel_only","custom"]`,
		// LAN 例外明细与新增控件
		"lanExcludeBody",
		"lanCidrInput",
		"lanAddBtn",
		"function renderLANExcludes()",
		"function addLANExclude()",
		"暂无局域网例外",
		"物理网卡 (GW)",
		// P1：删空护栏保留，但最后一条必须给出明确提示
		"删除后将自动恢复默认三段",
		// 增删端点调用（POST 新增 / DELETE 删除）
		`api("/api/lan-excludes", {method:"POST"`,
		`api("/api/lan-excludes/"+encodeURIComponent(cidr), {method:"DELETE"})`,
		// 后端字段读取必须是 snake_case
		"policyView.lan_excludes",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("app.html 缺少 LAN 例外 UI 要素 %q", want)
		}
	}

	// 高亮跟随 selectedCard / mode，且 refreshAll() 必须一并刷新 LAN 例外表格。
	refresh := mustExtractFuncBody(t, html,
		regexp.MustCompile(`function\s+refreshAll\s*\(\s*\)\s*\{`), "refreshAll")
	if !strings.Contains(refresh, "renderLANExcludes()") {
		t.Error("refreshAll() 未调用 renderLANExcludes()：增删 LAN 例外后页面不会同步更新")
	}
	render := mustExtractFuncBody(t, html,
		regexp.MustCompile(`function\s+renderStrategies\s*\(\s*\)\s*\{`), "renderStrategies")
	if !strings.Contains(render, "selectedCard") {
		t.Error("renderStrategies() 未使用 selectedCard：点击卡片后高亮不会跟随")
	}
	selectFn := mustExtractFuncBody(t, html,
		regexp.MustCompile(`function\s+selectStrategy\s*\(\s*key\s*\)\s*\{`), "selectStrategy")
	if !strings.Contains(selectFn, "selectedCard = key") {
		t.Error("selectStrategy() 未记录点击的卡片")
	}
	if !strings.Contains(selectFn, `applyMode === "global_exclude_custom"`) {
		t.Error("selectStrategy() 未把自定义版视为高危策略（缺少 SSH 二次确认）")
	}
	// 固定版按钮在 renderLANExcludes 中必须禁用，防止误删固定三段。
	lanRender := mustExtractFuncBody(t, html,
		regexp.MustCompile(`function\s+renderLANExcludes\s*\(\s*\)\s*\{`), "renderLANExcludes")
	if !strings.Contains(lanRender, "editable?'':' disabled'") {
		t.Error("renderLANExcludes() 未按 isLANEditable 禁用固定版删除按钮")
	}

	// 问题3 前端根因守护：自定义卡不得再用 applyMode 复用固定版 mode，
	// 否则点固定版时 applyMode===policyView.mode 会短路，不发 API、后端无机会重置三段。
	customCardRe := regexp.MustCompile(`(?s)global_exclude_custom:\s*\{.*?\n    \},`)
	customCard := customCardRe.FindString(html)
	if customCard == "" {
		t.Fatal("无法定位 global_exclude_custom 卡片定义")
	}
	if strings.Contains(customCard, "applyMode") {
		t.Error("自定义卡仍有 applyMode 覆盖：两卡会共用 mode，点固定版被前端短路不发请求")
	}
}
