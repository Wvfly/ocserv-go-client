package credential

import (
	"encoding/json"
	"html"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
)

// TestBuildConnectBodyALPNModeThreeState 验证三态下发：
// browser / http1 / 显式空串都必须是非 nil 指针，显式空串不被 omitempty 吞掉。
func TestBuildConnectBodyALPNModeThreeState(t *testing.T) {
	for _, mode := range []string{config.ALPNModeBrowser, config.ALPNModeHTTP1, ""} {
		t.Run("mode="+mode, func(t *testing.T) {
			body := buildConnectBody(Credentials{ALPNMode: mode}, localPrefs{})
			if body.ALPNMode == nil {
				t.Fatal("ALPNMode 指针不应为 nil（必须无条件下发）")
			}
			if *body.ALPNMode != mode {
				t.Errorf("body.ALPNMode = %q, 期望 %q", *body.ALPNMode, mode)
			}
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("序列化 body 失败: %v", err)
			}
			var decoded map[string]json.RawMessage
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("解析 body 失败: %v", err)
			}
			if got := string(decoded["alpn_mode"]); got != `"`+mode+`"` {
				t.Errorf("body.alpn_mode = %s, 期望 %q: %s", got, mode, raw)
			}
			var dto model.ConnectRequestDTO
			if err := json.Unmarshal(raw, &dto); err != nil {
				t.Fatalf("解码 ConnectRequestDTO 失败: %v", err)
			}
			if dto.ALPNMode == nil || *dto.ALPNMode != mode {
				t.Errorf("DTO.ALPNMode = %v, 期望 %q", dto.ALPNMode, mode)
			}
		})
	}
}

// TestFillFromPrefsALPNModeNormalizationOnly 验证 fillFromPrefs 只做 trim，
// 绝不从 prefs 回填（登录页初值已渲染一次，提交即完整意图）。
func TestFillFromPrefsALPNModeNormalizationOnly(t *testing.T) {
	c := Credentials{ALPNMode: "  http1  "}
	prefs := localPrefs{ALPNMode: config.ALPNModeBrowser}
	fillFromPrefs(&c, prefs)
	if c.ALPNMode != config.ALPNModeHTTP1 {
		t.Errorf("表单 ALPNMode 应仅 trim 而非被偏好覆盖: %q", c.ALPNMode)
	}
	blank := Credentials{}
	fillFromPrefs(&blank, localPrefs{ALPNMode: config.ALPNModeHTTP1})
	if blank.ALPNMode != "" {
		t.Errorf("显式清空 ALPNMode 不应被偏好复活: %q", blank.ALPNMode)
	}
	body := buildConnectBody(blank, localPrefs{ALPNMode: config.ALPNModeHTTP1})
	if body.ALPNMode == nil || *body.ALPNMode != "" {
		t.Errorf("显式清空应下发空串指针，实际 %v", body.ALPNMode)
	}
}

// TestRenderedALPNModeInitialSelection 验证登录页下拉框初值来自 prefs 且做 HTML 转义。
func TestRenderedALPNModeInitialSelection(t *testing.T) {
	cases := []struct {
		name    string
		prefs   localPrefs
		wantSel string
		wantNot string
	}{
		{
			name:    "默认选中 browser",
			prefs:   localPrefs{},
			wantSel: `<option value="browser" selected>`,
		},
		{
			name:    "偏好 http1 选中 http1",
			prefs:   localPrefs{ALPNMode: config.ALPNModeHTTP1},
			wantSel: `<option value="http1" selected>`,
		},
		{
			name:    "偏好 browser 选中 browser",
			prefs:   localPrefs{ALPNMode: config.ALPNModeBrowser},
			wantSel: `<option value="browser" selected>`,
			wantNot: `<option value="http1" selected>`,
		},
		{
			name:    "恶意偏好值被 HTML 转义",
			prefs:   localPrefs{ALPNMode: `" onmouseover="alert(1)`},
			wantNot: `" onmouseover="alert(1)`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rendered := renderDialogHTMLWithWindow(tc.prefs, "dialog")
			if !strings.Contains(rendered, `<select id="alpnMode"`) {
				t.Fatal("登录页缺少 select#alpnMode")
			}
			if tc.wantSel != "" && !strings.Contains(rendered, tc.wantSel) {
				t.Errorf("登录页缺少初始选中态 %q", tc.wantSel)
			}
			if tc.wantNot != "" && strings.Contains(rendered, tc.wantNot) {
				t.Errorf("登录页不应出现 %q", tc.wantNot)
			}
			if tc.prefs.ALPNMode != "" && !strings.Contains(rendered, html.EscapeString(tc.prefs.ALPNMode)) {
				t.Error("偏好值未以 HTML 转义形式出现")
			}
		})
	}
}

// TestRenderedALPNModePayloadKey 守护 JS payload() 回传 alpn_mode 键。
func TestRenderedALPNModePayloadKey(t *testing.T) {
	rendered := renderDialogHTMLWithWindow(localPrefs{}, "dialog")
	if !strings.Contains(rendered, `alpn_mode: val("alpnMode")`) {
		t.Error("登录页 JS payload() 缺少 alpn_mode: val(\"alpnMode\")")
	}
}

// TestRememberedFieldsALPNModeSymmetry 验证记住/清空对称性：
// 写入 prefs、零值删键、取消记住清键三段共用 rememberedFields["alpn_mode"]。
func TestRememberedFieldsALPNModeSymmetry(t *testing.T) {
	extract, ok := rememberedFields["alpn_mode"]
	if !ok {
		t.Fatal("rememberedFields 缺少 alpn_mode")
	}
	creds := Credentials{ALPNMode: config.ALPNModeHTTP1}
	if got := extract(creds); got != config.ALPNModeHTTP1 {
		t.Errorf("rememberedFields[alpn_mode] = %v, 期望 http1", got)
	}
	stored := make(map[string]json.RawMessage)
	if err := applyRememberFields(stored, creds); err != nil {
		t.Fatalf("写入偏好失败: %v", err)
	}
	if got := string(stored["alpn_mode"]); got != `"http1"` {
		t.Errorf("prefs[alpn_mode] = %s, 期望 \"http1\"", got)
	}
	if err := applyRememberFields(stored, Credentials{}); err != nil {
		t.Fatalf("重写空偏好失败: %v", err)
	}
	if _, ok := stored["alpn_mode"]; ok {
		t.Error("ALPNMode 归零后应删除 prefs[alpn_mode]")
	}
	stored["alpn_mode"] = json.RawMessage(`"http1"`)
	clearRememberedFields(stored)
	if _, ok := stored["alpn_mode"]; ok {
		t.Error("取消记住凭据时应删除 alpn_mode")
	}
}

// TestLoadPrefsTrimsALPNMode 验证偏好读取时 trim ALPNMode。
func TestLoadPrefsTrimsALPNMode(t *testing.T) {
	oldPathFn := prefsPathFn
	dir := t.TempDir()
	prefsPathFn = func() string { return filepath.Join(dir, "prefs.json") }
	defer func() { prefsPathFn = oldPathFn }()

	if err := os.WriteFile(prefsPathFn(), []byte(`{"alpn_mode":"  http1  "}`), 0o600); err != nil {
		t.Fatalf("写入偏好文件失败: %v", err)
	}
	if got := loadPrefs().ALPNMode; got != config.ALPNModeHTTP1 {
		t.Errorf("loadPrefs().ALPNMode = %q, 期望 http1", got)
	}
}
