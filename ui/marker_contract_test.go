package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMarkerContractMatchesDesktopAttach 守护跨 module 的 attach 标记契约：
// 提权后端 ui-daemon 写标记（本包 ui/marker.go），桌面壳 desktop/attach 读标记。
// 两侧必须就「文件名 + JSON 字段」达成一致，否则 GUI 永远 attach 不上 daemon，
// 而这是纯静态可检的——无需真机、无需提权即可拦截漂移。
func TestMarkerContractMatchesDesktopAttach(t *testing.T) {
	// 从 ui 包向上找到仓库根，再进入 desktop/attach/attach.go。
	// go test 工作目录是包目录（<root>/ui），故上一级即仓库根。
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("解析仓库根失败: %v", err)
	}
	attachPath := filepath.Join(root, "desktop", "attach", "attach.go")
	data, err := os.ReadFile(attachPath)
	if err != nil {
		t.Fatalf("读取 desktop/attach/attach.go 失败（契约另一侧缺失）: %v", err)
	}
	attach := string(data)

	// 1. 文件名一致：attach 侧必须出现与 markerFile 相同的文件名常量。
	if !strings.Contains(attach, `"`+markerFile+`"`) {
		t.Errorf("attach.go 未使用与 ui.markerFile 一致的标记文件名 %q —— GUI 将 attach 不到 daemon", markerFile)
	}

	// 2. 四个 JSON 字段 snake_case 一致（BackendInfo 结构体）。
	for _, field := range []string{"pid", "listen", "port", "started_at"} {
		if !strings.Contains(attach, `json:"`+field+`"`) {
			t.Errorf("attach.go 缺少标记字段 json:%q", field)
		}
	}
	// 本侧的 Marker 结构体同样必须带齐这四字段。
	markerSrc, err := os.ReadFile("marker.go")
	if err != nil {
		t.Fatalf("读取 marker.go 失败: %v", err)
	}
	for _, field := range []string{"pid", "listen", "port", "started_at"} {
		if !strings.Contains(string(markerSrc), `json:"`+field+`"`) {
			t.Errorf("ui/marker.go 缺少标记字段 json:%q", field)
		}
	}
}
