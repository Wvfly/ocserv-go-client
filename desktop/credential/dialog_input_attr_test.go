package credential

import (
	"regexp"
	"strings"
	"testing"
)

// inputTagRE 匹配渲染结果中一个完整的 <input ...> 开始标签。
// renderDialogHTMLWithWindow 对用户值统一走 html.EscapeString，"<" 与 ">"
// 均被转义为实体，故用 [^>]* 匹配属性区不会因值中的尖括号提前截断。
var inputTagRE = regexp.MustCompile(`(?is)<input\b[^>]*>`)

// namedAttrRE 从标签中抽取所有形如 name="value" 的属性，属性名大小写不敏感。
// 只需覆盖带值的属性：被测的三个纠正属性与 type/id/autocomplete 均带值。
var namedAttrRE = regexp.MustCompile(`([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*"([^"]*)"`)

// parseInputAttrs 把单个 input 标签的属性解析为「小写属性名 -> 值」映射。
func parseInputAttrs(tag string) map[string]string {
	attrs := make(map[string]string)
	for _, match := range namedAttrRE.FindAllStringSubmatch(tag, -1) {
		attrs[strings.ToLower(match[1])] = match[2]
	}
	return attrs
}

// requiredTextInputIDs 是必须具备输入纠正属性的文本框清单。测试逐一核验这些
// id 都真实出现在渲染结果中，避免将来 input 被误删后测试变成"空跑通过"。
var requiredTextInputIDs = []string{
	"server", "username", "password", "userAgent",
	"mtu", "certFile", "keyFile", "caFile",
	"reconnectInitialBackoff", "reconnectMaxBackoff", "reconnectMaxAttempts",
	"dns", "wsPath", "wsQuery", "wsSubprotocol", "wsPingInterval",
}

// correctionAttrs 是 macOS WKWebView 必须显式关闭的三项输入改写能力。
// 这里使用字面量而非被测文件里的 inputTextCorrectionAttrs 常量，确保把常量
// 改坏（例如删掉其中一项）会被本测试捕获，而不是与被测实现"同错同对"。
var correctionAttrs = []struct{ name, value string }{
	{"autocapitalize", "off"},
	{"autocorrect", "off"},
	{"spellcheck", "false"},
}

// TestRenderedInputsDisableTextAutocorrection 逐 input 标签校验：凡是
// type=text/password/number 的输入框，都必须同时带齐三项关闭属性且取值正确。
func TestRenderedInputsDisableTextAutocorrection(t *testing.T) {
	rendered := renderDialogHTMLWithWindow(localPrefs{}, "dialog")
	tags := inputTagRE.FindAllString(rendered, -1)
	if len(tags) == 0 {
		t.Fatal("渲染结果中没有任何 <input> 标签，测试无法校验")
	}

	validated := make(map[string]bool)
	for _, tag := range tags {
		attrs := parseInputAttrs(tag)
		typ := strings.ToLower(attrs["type"])
		if typ != "text" && typ != "password" && typ != "number" {
			continue // checkbox / select 等不在此约束内
		}
		id := attrs["id"]
		for _, want := range correctionAttrs {
			got, ok := attrs[want.name]
			if !ok {
				t.Errorf("input#%s (type=%s) 缺少 %s 属性；标签：%s", id, typ, want.name, tag)
				continue
			}
			if got != want.value {
				t.Errorf("input#%s (type=%s) 的 %s=%q，期望 %q；标签：%s", id, typ, want.name, got, want.value, tag)
			}
		}
		validated[id] = true
	}

	for _, id := range requiredTextInputIDs {
		if !validated[id] {
			t.Errorf("期望渲染并校验 input#%s，但未找到该文本框（测试覆盖不完整）", id)
		}
	}
}

// TestRenderedInputAutocompleteValuesPreserved 守护 autocomplete 语义值不被
// 本次属性补充顺手改写：server=off、username=username、password=current-password。
func TestRenderedInputAutocompleteValuesPreserved(t *testing.T) {
	rendered := renderDialogHTMLWithWindow(localPrefs{}, "dialog")
	want := map[string]string{
		"server":   "off",
		"username": "username",
		"password": "current-password",
	}
	for id, expected := range want {
		tag := findInputTagByID(t, rendered, id)
		attrs := parseInputAttrs(tag)
		if got := attrs["autocomplete"]; got != expected {
			t.Errorf("input#%s 的 autocomplete=%q，期望 %q；标签：%s", id, got, expected, tag)
		}
	}
}

// findInputTagByID 在渲染结果中定位指定 id 的 input 标签，找不到则令测试失败。
func findInputTagByID(t *testing.T, rendered, id string) string {
	t.Helper()
	for _, tag := range inputTagRE.FindAllString(rendered, -1) {
		if parseInputAttrs(tag)["id"] == id {
			return tag
		}
	}
	t.Fatalf("渲染结果中未找到 id=%q 的 input 标签", id)
	return ""
}
