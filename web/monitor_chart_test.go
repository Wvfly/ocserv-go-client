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
