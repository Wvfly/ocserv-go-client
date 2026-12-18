package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMacPlistsDeclareHiDPI 守护两个 mac Info.plist 都必须显式声明高分屏支持。
// 缺 NSHighResolutionCapable 会让 app 在 Retina 上落入 magnified mode：
// 1x backing store 被系统插值放大到 2x，导致登录页与状态页整体发虚（图标/边框/文字全糊）。
// Wails 官方模板 Info.plist.tmpl 默认带此键，项目手写 plist 曾漏掉，故用契约测试守护。
func TestMacPlistsDeclareHiDPI(t *testing.T) {
	for _, name := range []string{"Info.plist", "Info-legacy.plist"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(".", name)
			buf, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("读取 %s 失败: %v", name, err)
			}
			content := string(buf)
			for _, key := range []string{"NSHighResolutionCapable", "NSPrincipalClass"} {
				want := "<key>" + key + "</key>"
				if !strings.Contains(content, want) {
					t.Errorf("%s 缺少 <%s>：Retina 屏上会落入 magnified mode 导致整体发虚", name, key)
				}
			}
			// NSHighResolutionCapable 必须为真值，不能是 false。
			if strings.Contains(content, "<key>NSHighResolutionCapable</key>\n\t<string>false</string>") {
				t.Error("NSHighResolutionCapable 不能为 false，否则 Retina 上整体发糊")
			}
		})
	}
}
