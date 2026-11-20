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
// 新策略卡（含 applyMode 映射与 selectedCard 高亮）→ 增删 API → 表格/输入控件
// → 从 policyView.lan_excludes（snake_case）渲染。
func TestLANExcludeUIWiring(t *testing.T) {
	html := readAppHTML(t)
	for _, want := range []string{
		// 新卡片与 mode 复用
		"global_exclude_custom",
		"全局路由排除自定义",
		`applyMode:"global_exclude_lan"`,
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

	// 两张 global 卡共用同一 mode：高亮必须由 selectedCard 决定，
	// 且 refreshAll() 必须一并刷新 LAN 例外表格（否则增删后页面不同步）。
	refresh := mustExtractFuncBody(t, html,
		regexp.MustCompile(`function\s+refreshAll\s*\(\s*\)\s*\{`), "refreshAll")
	if !strings.Contains(refresh, "renderLANExcludes()") {
		t.Error("refreshAll() 未调用 renderLANExcludes()：增删 LAN 例外后页面不会同步更新")
	}
	render := mustExtractFuncBody(t, html,
		regexp.MustCompile(`function\s+renderStrategies\s*\(\s*\)\s*\{`), "renderStrategies")
	if !strings.Contains(render, "selectedCard") {
		t.Error("renderStrategies() 未使用 selectedCard：两张 global 卡会同时高亮")
	}
	selectFn := mustExtractFuncBody(t, html,
		regexp.MustCompile(`function\s+selectStrategy\s*\(\s*key\s*\)\s*\{`), "selectStrategy")
	if !strings.Contains(selectFn, "selectedCard = key") {
		t.Error("selectStrategy() 未记录点击的卡片")
	}
	if !strings.Contains(selectFn, "applyMode") {
		t.Error("selectStrategy() 未按 applyMode 提交，global_exclude_custom 无法复用 global_exclude_lan")
	}
}
