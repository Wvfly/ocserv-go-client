// T04 XSS 防护回归测试（QA 独立补强）：
//  1) 服务端 JSON  envelope 必须对 HTML 敏感字符做转义（json.Encoder 默认 EscapeHTML）；
//  2) 内联页面必须定义 escapeHtml，并覆盖 & < > " ' 五个危险字符；
//  3) 所有来自 API 的动态字段在写入 innerHTML 时必须经 escapeHtml 包裹，
//     且不得出现裸拼接（服务端数据是唯一不可信来源）。
//
// 仅用标准 testing 包，不改 go.mod。
package web

import (
	"net/http"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
)

// TestEnvelopeEscapesHTML 验证 /api/status 返回的 JSON 对 XSS 负载做 Unicode 转义，
// 浏览器解析为字符串而非可执行标签——服务端侧的反 XSS 防线。
func TestEnvelopeEscapesHTML(t *testing.T) {
	st := &fakeState{status: model.WebStatus{
		Connected: true,
		Server:    `<script>alert("xss")</script>`,
		LocalIP:   `10.0.0.1'"><img src=x onerror=alert(1)>`,
	}}
	srv, err := New(config.WebConfig{Listen: "127.0.0.1", Port: 8300}, st, &fakeController{})
	if err != nil {
		t.Fatalf("New() 失败: %v", err)
	}
	rec := doRequest(t, srv.Handler(), http.MethodGet, "/api/status", "", "")
	body := rec.Body.String()
	// XSS 的必要条件是原始标签起始符 < > 进入 HTML 解析上下文；
	// 纯文本 "onerror=" 本身无害，json.Encoder 会把 < > & 转成 \u003c 等。
	for _, raw := range []string{"<script>", "<img", "<", ">"} {
		if strings.Contains(body, raw) {
			t.Errorf("JSON 响应泄漏原始 HTML 片段 %q（应被转义）: %s", raw, body)
		}
	}
	for _, esc := range []string{`\u003c`, `\u003e`} {
		if !strings.Contains(body, esc) {
			t.Errorf("JSON 响应未见 Unicode HTML 转义 %q: %s", esc, body)
		}
	}
}

// TestAppHTMLEscapeHtmlCoverage 静态守护内联页面 escapeHtml 实现的完整性。
func TestAppHTMLEscapeHtmlCoverage(t *testing.T) {
	if !strings.Contains(appHTML, "function escapeHtml") {
		t.Fatal("页面缺少 escapeHtml 函数定义")
	}
	for _, entity := range []string{"&amp;", "&lt;", "&gt;", "&quot;", "&#39;"} {
		if !strings.Contains(appHTML, entity) {
			t.Errorf("escapeHtml 未转义实体 %q（& < > \" ' 必须全覆盖）", entity)
		}
	}
}

// TestAppHTMLDynamicFieldsEscaped 验证服务端下发的动态字段写入 innerHTML 时经 escapeHtml 包裹。
// 这些字段是页面唯一不可信数据来源，漏转义即为存储型 XSS 注入点。
func TestAppHTMLDynamicFieldsEscaped(t *testing.T) {
	for _, safe := range []string{
		"escapeHtml(r.CIDR)",       // 路由 CIDR（规则表 + 生效表）
		"escapeHtml(viaText(r))",   // via 文案
		"escapeHtml(label.text)",   // origin 文案
		"escapeHtml(fmtBytes(",     // 流量字节格式化
	} {
		if !strings.Contains(appHTML, safe) {
			t.Errorf("页面缺少对动态字段的转义调用 %q", safe)
		}
	}
	// 裸拼接检测：路由对象的字段不得直接拼进 innerHTML（须经 escapeHtml）。
	for _, unsafe := range []string{
		"+r.CIDR", "+r.Via", "+r.Origin", "+status.Server", "+status.LocalIP",
	} {
		if strings.Contains(appHTML, unsafe) {
			t.Errorf("检测到未转义的动态字段拼接 %q", unsafe)
		}
	}
}
