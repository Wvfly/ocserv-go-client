package main

import (
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/desktop/api"
)

// wailsBaseURL 复刻 Wails v3.1.0 Windows 构建下 assetserver 的 baseURL。
// GetStartURL 会以它为基准 Parse 传入的 URL：绝对 http URL 被原样返回，
// 相对路径则被改写成 wails.localhost 的 asset 内部地址。
var wailsBaseURL = url.URL{Scheme: "http", Host: "wails.localhost"}

// TestStatusPageURLIsAbsolute 守护「base + "/"」拼接结果必须是绝对 http URL。
// 这是 watchStatusPage→SetURL→GetStartURL 链路能加载到真实管理页的前提。
func TestStatusPageURLIsAbsolute(t *testing.T) {
	base := api.BaseURL(8300)
	got := statusPageURL(base)
	want := "http://127.0.0.1:8300/"
	if got != want {
		t.Fatalf("statusPageURL(%q) = %q, 期望 %q", base, got, want)
	}

	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatalf("url.Parse(%q) 失败: %v", got, err)
	}
	if parsed.Scheme != "http" || parsed.Host != "127.0.0.1:8300" || parsed.Path != "/" {
		t.Fatalf("状态页 URL 不是期望的绝对地址: scheme=%q host=%q path=%q",
			parsed.Scheme, parsed.Host, parsed.Path)
	}
}

// TestGetStartURLKeepsExternalHTTP 复刻 Wails GetStartURL 的解析行为：
// 绝对 http URL（如 base+"/"）必须原样返回，不能被错误改写成 asset 内部地址。
func TestGetStartURLKeepsExternalHTTP(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"状态页根路径", "http://127.0.0.1:8300/", "http://127.0.0.1:8300/"},
		{"无尾斜杠基址", "http://127.0.0.1:8300", "http://127.0.0.1:8300"},
		{"状态页拼接结果", statusPageURL(api.BaseURL(8300)), "http://127.0.0.1:8300/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := wailsBaseURL.Parse(tc.in)
			if err != nil {
				t.Fatalf("Parse(%q) 失败: %v", tc.in, err)
			}
			if got := parsed.String(); got != tc.want {
				t.Fatalf("GetStartURL(%q) = %q, 期望 %q（外部 http URL 应原样返回）",
					tc.in, got, tc.want)
			}
		})
	}
}

// TestGetStartURLRewritesRelativePath 是反向守护：确认相对路径确实会被改写到
// wails.localhost，反证上面的绝对 URL 用例不是"恰好通过"的空测试。
func TestGetStartURLRewritesRelativePath(t *testing.T) {
	parsed, err := wailsBaseURL.Parse("/api/status")
	if err != nil {
		t.Fatalf("Parse 失败: %v", err)
	}
	if got, want := parsed.String(), "http://wails.localhost/api/status"; got != want {
		t.Fatalf("相对路径解析 = %q, 期望 %q", got, want)
	}
}

// appSource 读取 app.go 源码，供切页顺序静态契约守护。
func appSource(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("无法定位测试文件")
	}
	// 测试文件是 app_switch_test.go，目标源码是同目录的 app.go。
	data, err := os.ReadFile(filepath.Join(filepath.Dir(file), "app.go"))
	if err != nil {
		t.Fatalf("读取 app.go 失败: %v", err)
	}
	return string(data)
}

// TestSwitchToStatusPageOrder 守护平滑切页的关键顺序，防止回归成"从左上角刷出"：
//  1. ExecJS 遮罩淡入必须存在；
//  2. SetSize 必须在 Center 之前（否则居中按旧尺寸算，状态窗偏离屏幕中心）；
//  3. SetURL 独立放在淡入等待之后（两段式，避免与尺寸动画叠加撕裂）。
func TestSwitchToStatusPageOrder(t *testing.T) {
	src := appSource(t)
	if !strings.Contains(src, "s.window.ExecJS(veilOnJS)") {
		t.Error("切页缺少登录页遮罩淡入 ExecJS")
	}
	setSize := strings.Index(src, "s.window.SetSize(statusWindowWidth, statusWindowHeight)")
	center := strings.Index(src, "s.window.Center()")
	setURL := strings.Index(src, "s.window.SetURL(statusPageURL(base))")
	if setSize < 0 || center < 0 || setURL < 0 {
		t.Fatalf("切页关键调用缺失: SetSize=%d Center=%d SetURL=%d", setSize, center, setURL)
	}
	if !(setSize < center) {
		t.Error("Center 必须在 SetSize 之后调用，否则居中按小窗尺寸计算")
	}
	if !(center < setURL) {
		t.Error("Center 必须在 SetURL 之前完成")
	}
	if !strings.Contains(src, "switchFadeWaitFn(statusSwitchFade)") {
		t.Error("切页缺少淡入等待，SetURL 会与尺寸动画叠加")
	}
}

// TestVeilJSIsSelfContained 守护遮罩 JS 自包含：
// 即使登录页未预置遮罩元素，也要能自行创建，保证共用 HTML 的凭据弹窗不报错。
func TestVeilJSIsSelfContained(t *testing.T) {
	if !strings.Contains(veilOnJS, "getElementById('govpn-veil')") ||
		!strings.Contains(veilOnJS, "createElement('div')") ||
		!strings.Contains(veilOnJS, "opacity='1'") {
		t.Error("遮罩 JS 必须能自创建覆盖层并淡入到不透明")
	}
}
