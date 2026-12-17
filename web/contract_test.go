// 前后端字段契约回归测试：
// 后端 DTO（model/model.go）的 json tag 全部为 snake_case，而内联管理页曾以
// PascalCase 读取这些字段（如 status.Connected），导致浏览器里全部得到
// undefined —— 明明 /api/status 返回 connected:true，页面却显示"未连接"。
//
// 本测试用标准 testing 包静态扫描 app.html，禁止错误字段名再次混入，
// 并正向断言关键 snake_case 字段确实被读取。不依赖浏览器、不启动服务。
package web

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// forbiddenFieldRead 描述一类被禁止的前端属性读取模式。
type forbiddenFieldRead struct {
	name    string
	pattern *regexp.Regexp
}

// forbiddenFieldReads 汇总所有已知的"前端 PascalCase / 后端 snake_case"错位模式。
// 与 model.WebStatus / model.PolicyViewDTO / model.RouteView 的 json tag 一一对应。
var forbiddenFieldReads = []forbiddenFieldRead{
	{
		name: "WebStatus 字段",
		pattern: regexp.MustCompile(
			`\bstatus\.(?:Connected|Server|LocalIP|Tunnel|MTU|UptimeSec|RXBytes|TXBytes|LatencyMS|Mode|ApplyStatus|Routes|Status|ReconnectAttempt|ReconnectMaxAttempts|NextRetryInSec|LastError)\b`),
	},
	{
		name:    "PolicyViewDTO 字段",
		pattern: regexp.MustCompile(`\bpolicyView\.[A-Z][A-Za-z0-9_]*`),
	},
	{
		name: "RouteView 字段",
		pattern: regexp.MustCompile(
			`\b(?:r|rule|target|route)\.(?:CIDR|Via|Origin|Deleted|Active)\b`),
	},
	{
		name:    "DNSViewDTO 字段",
		pattern: regexp.MustCompile(`\bdnsView\.[A-Z][A-Za-z0-9_]*`),
	},
}

// requiredSnakeCaseFields 是页面必须读取的关键后端字段（防止页面被误改到完全不取数）。
var requiredSnakeCaseFields = []string{
	"status.connected",
	"status.server",
	"status.local_ip",
	"status.tunnel",
	"status.mtu",
	"status.uptime_sec",
	"status.rx_bytes",
	"status.tx_bytes",
	"status.latency_ms",
	"status.mode",
	"status.apply_status",
	"status.routes",
	// 自动重连链路元数据（v1.1）：5 个 snake_case 字段必须被页面读取。
	"status.status",
	"status.reconnect_attempt",
	"status.reconnect_max_attempts",
	"status.next_retry_in_sec",
	"status.last_error",
	"policyView.mode",
	"policyView.apply_status",
	"policyView.rules",
	"policyView.lan_excludes",
	"r.cidr",
	"r.via",
	"r.origin",
	"r.deleted",
	"r.active",
	// DNSViewDTO（GET /api/dns）：字段全 snake_case，前端不得读成 PascalCase。
	"dnsView.servers",
	"dnsView.source",
	"dnsView.custom",
	"dnsView.server",
	"dnsView.backup_exists",
	"dnsView.backup_saved_at",
}

// readAppHTML 读取go:embed 同源的页面源文件；go test 的工作目录即包目录。
func readAppHTML(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("app.html")
	if err != nil {
		t.Fatalf("读取 app.html 失败: %v", err)
	}
	return string(data)
}

// TestAppHTMLNoPascalCaseBackendFields 禁止前端以 PascalCase 读取后端 DTO 字段。
func TestAppHTMLNoPascalCaseBackendFields(t *testing.T) {
	html := readAppHTML(t)
	for _, check := range forbiddenFieldReads {
		for _, hit := range check.pattern.FindAllString(html, -1) {
			t.Errorf("app.html 存在错误的字段读取 %q（%s）：后端 json tag 为 snake_case，此读取将得到 undefined",
				hit, check.name)
		}
	}
}

// TestAppHTMLRequiredSnakeCaseFields 正向断言所有关键字段都以 snake_case 读取。
func TestAppHTMLRequiredSnakeCaseFields(t *testing.T) {
	html := readAppHTML(t)
	for _, field := range requiredSnakeCaseFields {
		if !strings.Contains(html, field) {
			t.Errorf("app.html 未读取后端字段 %q（可能遗漏或拼写错误）", field)
		}
	}
}

// readWebSource 读取包内 Go 源文件（go test 工作目录即包目录）。
func readWebSource(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", name, err)
	}
	return string(data)
}

// TestDNSEndpointsContract 守护 DNS 三端点：后端必须注册、前端必须调用，
// 防止 go:embed 页面与 API 路由单边漂移。
func TestDNSEndpointsContract(t *testing.T) {
	api := readWebSource(t, "api.go")
	html := readAppHTML(t)
	for _, endpoint := range []string{"/api/dns", "/api/dns/reset"} {
		if !strings.Contains(api, `"`+endpoint+`"`) {
			t.Errorf("api.go 未注册端点 %q", endpoint)
		}
	}
	for _, call := range []string{
		`api("/api/dns")`,
		`api("/api/dns", {method:"POST"`,
		`api("/api/dns/reset", {method:"POST"`,
	} {
		if !strings.Contains(html, call) {
			t.Errorf("app.html 未调用 DNS 端点 %q", call)
		}
	}
}

// TestConnectEndpointsContract 守护连接控制两端点：后端必须注册；
// 「断开」仍由页面直接 POST /api/disconnect（连接改走桌面壳凭据弹窗，见下一用例）。
func TestConnectEndpointsContract(t *testing.T) {
	api := readWebSource(t, "api.go")
	html := readAppHTML(t)
	for _, endpoint := range []string{"/api/connect", "/api/disconnect"} {
		if !strings.Contains(api, `"`+endpoint+`"`) {
			t.Errorf("api.go 未注册端点 %q", endpoint)
		}
	}
	if !strings.Contains(html, `api("/api/disconnect", {method:"POST"`) {
		t.Errorf("app.html 未调用断开端点 %q", `api("/api/disconnect", {method:"POST"`)
	}
}

// TestConnectUsesShellCredentialDialog 守护页面「连接」与桌面壳凭据弹窗的契约：
// 必须经 Wails 桥接发 govpn:ui-connect，且不得再用空 body 直 POST /api/connect
// （那会绕过凭据输入，必然因缺凭据失败）。
func TestConnectUsesShellCredentialDialog(t *testing.T) {
	html := readAppHTML(t)
	for _, token := range []string{
		`window._wails.invoke`,
		`govpn:ui-connect`,
	} {
		if !strings.Contains(html, token) {
			t.Errorf("app.html 缺少桌面壳凭据弹窗桥接标识 %q", token)
		}
	}
	// 宽松匹配 /api/connect 后紧跟含空 body:{} 的调用，避免误伤其它 POST。
	if regexp.MustCompile(`api\("/api/connect"[^)\n]*body:\{\}`).MatchString(html) {
		t.Errorf("app.html 仍以空 body 直接 POST /api/connect，会绕过凭据弹窗导致连接失败")
	}
}

// TestStatusPageFadeInContract 守护状态页入场淡入动画：
// 桌面壳切页时先让登录页遮罩淡入，再加载状态页；状态页必须自带淡入动画
// 才能与暖白背景无缝衔接，否则会看到"从左上角刷出"的突兀感。
func TestStatusPageFadeInContract(t *testing.T) {
	html := readAppHTML(t)
	for _, token := range []string{
		"@keyframes govpnPageIn",
		"animation:govpnPageIn",
	} {
		if !strings.Contains(html, token) {
			t.Errorf("app.html 缺少状态页淡入契约标识 %q", token)
		}
	}
}
