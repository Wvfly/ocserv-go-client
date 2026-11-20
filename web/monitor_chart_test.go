// 实时监控显示层回归测试（历史多次复发的"数字在变但折线空白"bug）：
// renderCharts() 负责把 down/up 数组画成 SVG 折线（设置 lineDown/lineUp/
// areaDown/areaUp 的 points）。历史代码里它只在 initCharts() 初始化时被调用
// 一次——那时 down/up 为空，画的是空线；sampleTraffic() 每 2s 采样、push 数据、
// 更新 vDown/vUp 数字，却从不重绘，导致 SVG points 永远停在初始空值，
// 图表只有坐标网格而没有曲线。
//
// 本测试用标准 testing 包静态扫描 app.html：花括号计数提取 sampleTraffic()
// 的完整函数体，断言其中必须包含对 renderCharts() 的真实调用。删掉该行的
// 旧代码会让本测试失败（有捕获力）。不依赖浏览器、不启动服务。
package web

import (
	"regexp"
	"strings"
	"testing"
)

// sampleTrafficFuncStart 匹配 sampleTraffic 函数定义的起始处（含左花括号）。
var sampleTrafficFuncStart = regexp.MustCompile(`function\s+sampleTraffic\s*\(\s*\)\s*\{`)

// extractBracedBody 从 startBrace 指向的左花括号开始，用花括号计数提取到
// 与之匹配的右花括号，返回完整函数体（含最外层花括号）。提取失败返回空串。
func extractBracedBody(src string, startBrace int) string {
	if startBrace < 0 || startBrace >= len(src) || src[startBrace] != '{' {
		return ""
	}
	depth := 0
	for i := startBrace; i < len(src); i++ {
		switch src[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return src[startBrace : i+1]
			}
		}
	}
	return ""
}

// containsCall 检查代码文本中是否存在对 funcName 的真实调用（忽略 // 行注释）。
// 忽略注释可防止"仅在注释里提到 renderCharts( 但删掉真实调用"绕过断言。
func containsCall(code, funcName string) bool {
	call := funcName + "("
	for _, line := range strings.Split(code, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		if strings.Contains(line, call) {
			return true
		}
	}
	return false
}

// TestSampleTrafficRedrawsCharts 断言 sampleTraffic() 采样后调用 renderCharts() 重绘折线。
// 这是"数字更新但折线不画"显示层 bug 的直接回归防护：只有 down/up 数组增长
// 而不重绘，SVG 的 points 永远停留在 initCharts() 时的空值，用户看到空白图表。
func TestSampleTrafficRedrawsCharts(t *testing.T) {
	html := readAppHTML(t)

	loc := sampleTrafficFuncStart.FindStringIndex(html)
	if loc == nil {
		t.Fatal("app.html 未找到 function sampleTraffic(){...} 定义")
	}
	// loc[1] 为匹配结束处（exclusive），其前一字符即为函数体的左花括号。
	body := extractBracedBody(html, loc[1]-1)
	if body == "" {
		t.Fatal("app.html 的 sampleTraffic() 花括号不匹配，无法提取函数体")
	}
	if !containsCall(body, "renderCharts") {
		t.Error("sampleTraffic() 函数体内未调用 renderCharts()：采样后必须重绘，否则数字更新但折线不画")
	}
}

// TestLatencyChartUsesLiveDPDRTT 断言延迟图用后端 latency_ms 的真实数据绘制，
// 而非写死空 points /「暂无数据源」；量程自适应与当前值读数一并守护。
func TestLatencyChartUsesLiveDPDRTT(t *testing.T) {
	html := readAppHTML(t)
	for _, want := range []string{
		"status.latency_ms",
		"lat.push(latency)",
		"pts(G2,lat)",
		"area(G2,lat)",
		"ensureLatencyScale()",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("app.html 缺少延迟真实数据链路 %q", want)
		}
	}
	// 历史骨架里写死的占位文案不得残留（monitorState 与 renderCharts 注释各一处）。
	if strings.Contains(html, "延迟暂无数据源") {
		t.Error("app.html 仍保留「延迟暂无数据源」的写死逻辑")
	}
}

// ---- 「隧道流量封顶在 8」回归测试 ----
// 用户真机实测 20M+ 但 Web 监控 Y 轴封顶 8、曲线平顶、速率数字也显示 8：
// 根因是 sampleTraffic() 在采样阶段就 clamp(..., 0, G1.max) 截断了真实速率，
// 且 G1.max 写死为 8 无任何自适应。修复后采样只保下界，量程交给显示层扩容。

var (
	renderChartsFuncStart   = regexp.MustCompile(`function\s+renderCharts\s*\(\s*\)\s*\{`)
	initChartsFuncStart     = regexp.MustCompile(`function\s+initCharts\s*\(\s*\)\s*\{`)
	ensureTrafficScaleStart = regexp.MustCompile(`function\s+ensureTrafficScale\s*\(\s*\)\s*\{`)
	lowerBoundOnlyRate      = regexp.MustCompile(`Math\.max\s*\(\s*0\s*,`)
)

// stripLineComments 去掉 // 行注释后再断言，防止注释里提到 G1.max、Math.max 等
// 字样造成误判，与 containsCall 一致只检查真实代码。
func stripLineComments(code string) string {
	var b strings.Builder
	for _, line := range strings.Split(code, "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// mustExtractFuncBody 按函数签名正则定位并提取函数体，失败直接让测试终止。
func mustExtractFuncBody(t *testing.T, html string, sig *regexp.Regexp, name string) string {
	t.Helper()
	loc := sig.FindStringIndex(html)
	if loc == nil {
		t.Fatalf("app.html 未找到 function %s(){...} 定义", name)
	}
	body := extractBracedBody(html, loc[1]-1)
	if body == "" {
		t.Fatalf("app.html 的 %s() 花括号不匹配，无法提取函数体", name)
	}
	return body
}

// TestSampleTrafficKeepsRealRate 守护根因：采样阶段不得把速率上界钉死在绘图量程。
// 一旦有人改回 clamp(..., 0, G1.max)，采样代码会重新引用 G1.max 且丢失 Math.max(0, 形式，本测试立即失败。
func TestSampleTrafficKeepsRealRate(t *testing.T) {
	html := readAppHTML(t)
	code := stripLineComments(mustExtractFuncBody(t, html, sampleTrafficFuncStart, "sampleTraffic"))

	// 采样函数不得引用绘图量程上界：任何 clamp/Math.min 到 G1.max 的写法都会截断真实速率。
	if strings.Contains(code, "G1.max") {
		t.Error("sampleTraffic() 仍引用 G1.max：采样必须保留真实速率，量程只在绘制时扩容")
	}
	// 只保下界，防止 rx/tx 计数器回退时算出一个负速率。
	if !lowerBoundOnlyRate.MatchString(code) {
		t.Error("sampleTraffic() 速率计算应含 Math.max(0, ...) 只保下界的形式")
	}
	for _, want := range []string{
		"const d = Math.max(0, (rx-lastRX)*8/1e6/dt)",
		"const u = Math.max(0, (tx-lastTX)*8/1e6/dt)",
	} {
		if !strings.Contains(code, want) {
			t.Errorf("sampleTraffic() 缺少真实速率计算 %q", want)
		}
	}
}

// TestTrafficChartScaleAdapts 守护流量图量程自适应：峰值超过当前上限时逐级翻倍
// 并重建坐标轴，且扩容必须发生在绘制 G1 曲线之前，否则本轮高点仍被 py() 削平。
// 量程只升不降，与延迟图 ensureLatencyScale() 同策略，避免历史点越界与刻度抖动。
func TestTrafficChartScaleAdapts(t *testing.T) {
	html := readAppHTML(t)
	for _, sig := range []string{
		"function trafficTicks(max)",
		"function ensureTrafficScale()",
	} {
		if !strings.Contains(html, sig) {
			t.Errorf("app.html 缺少流量图量程自适应函数 %q", sig)
		}
	}
	body := stripLineComments(mustExtractFuncBody(t, html, ensureTrafficScaleStart, "ensureTrafficScale"))
	for _, want := range []string{
		"for(const v of down)",
		"for(const v of up)",
		"while(peak > max && max < 102400)",
		"max *= 2",
		"G1.max = max",
		"trafficTicks(G1.max)",
		`buildAxes(G1, $("svgTraffic"), $("chartTraffic")`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("ensureTrafficScale() 缺少量程自适应要素 %q", want)
		}
	}
	rc := stripLineComments(mustExtractFuncBody(t, html, renderChartsFuncStart, "renderCharts"))
	scaleIdx := strings.Index(rc, "ensureTrafficScale()")
	lineIdx := strings.Index(rc, "pts(G1,down)")
	if scaleIdx < 0 {
		t.Error("renderCharts() 未调用 ensureTrafficScale()：流量图无法随真实速率扩容")
	} else if lineIdx < 0 {
		t.Error("renderCharts() 未绘制 pts(G1,down)：原有重绘能力回退")
	} else if scaleIdx > lineIdx {
		t.Error("renderCharts() 必须在绘制 G1 曲线之前调用 ensureTrafficScale()")
	}
}

// TestTrafficChartInitialTicksUseHelper 断言 initCharts 用 trafficTicks(G1.max)
// 生成初始刻度，不再写死 8/6/4/2/0，保证初始刻度与扩容后刻度同一来源。
func TestTrafficChartInitialTicksUseHelper(t *testing.T) {
	html := readAppHTML(t)
	body := stripLineComments(mustExtractFuncBody(t, html, initChartsFuncStart, "initCharts"))
	if !strings.Contains(body, "trafficTicks(G1.max)") {
		t.Error("initCharts() 应使用 trafficTicks(G1.max) 生成流量图初始刻度")
	}
	if strings.Contains(body, `{v:8,label:"8"}`) {
		t.Error("initCharts() 仍写死 8 Mbps 刻度：量程必须与自适应逻辑同源")
	}
}
