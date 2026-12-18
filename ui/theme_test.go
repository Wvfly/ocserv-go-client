package ui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
)

func TestThemeDefaultsValidationAndLoadFallback(t *testing.T) {
	dir := useTempConfigDir(t)
	if DefaultTheme != "ink_blue" || DefaultPrefs().Theme != DefaultTheme {
		t.Fatalf("默认主题应为深墨蓝 ink_blue: const=%q prefs=%q", DefaultTheme, DefaultPrefs().Theme)
	}

	for _, tc := range []struct {
		in    string
		want  string
		valid bool
	}{
		{"ink_blue", "ink_blue", true},
		{"TERRACOTTA", "terracotta", true},
		{"  sage  ", "sage", true},
		{"charcoal", "charcoal", true},
		{"bogus", DefaultTheme, false},
		{"", DefaultTheme, false},
		{"ink-blue", DefaultTheme, false},
	} {
		if got := ValidTheme(tc.in); got != tc.valid {
			t.Errorf("ValidTheme(%q) = %v, 期望 %v", tc.in, got, tc.valid)
		}
		if got := NormalizeTheme(tc.in); got != tc.want {
			t.Errorf("NormalizeTheme(%q) = %q, 期望 %q", tc.in, got, tc.want)
		}
	}

	// 磁盘上的非法/空值一律回退默认，不能污染桌面壳主题。
	path := filepath.Join(dir, "govpn", "prefs.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ raw, want string }{
		{`{"theme":"bogus"}`, DefaultTheme},
		{`{"theme":"sage"}`, "sage"},
		{`{"theme":" Terracotta "}`, "terracotta"},
		{`{}`, DefaultTheme},
	} {
		if err := os.WriteFile(path, []byte(tc.raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := LoadPrefs().Theme; got != tc.want {
			t.Errorf("LoadPrefs(%s).Theme = %q, 期望 %q", tc.raw, got, tc.want)
		}
	}
}

func TestManagerThemeRoundTrip(t *testing.T) {
	dir := useTempConfigDir(t)
	m := NewManager(*config.Default(), 1)
	if got := m.GetTheme().Theme; got != DefaultTheme {
		t.Fatalf("初始主题 = %q, 期望 %q", got, DefaultTheme)
	}

	for _, theme := range []string{"terracotta", "sage", "charcoal", "ink_blue"} {
		if got := m.SetTheme(theme); got.Theme != theme {
			t.Errorf("SetTheme(%q) = %+v", theme, got)
		}
		if got := m.GetTheme().Theme; got != theme {
			t.Errorf("GetTheme 往返 = %q, 期望 %q", got, theme)
		}
	}

	// 另一个 Manager 实例重新读盘，验证与桌面壳写入的最终一致性。
	m2 := NewManager(*config.Default(), 2)
	if got := m2.GetTheme().Theme; got != "ink_blue" {
		t.Errorf("跨实例读盘 = %q, 期望 ink_blue", got)
	}
	if got := m.SetTheme("bogus"); got.Theme != DefaultTheme {
		t.Errorf("非法主题应回退默认: %+v", got)
	}
	if got := m2.GetTheme().Theme; got != DefaultTheme {
		t.Errorf("新值应被另一实例读到: %q", got)
	}

	// 落盘字段 snake_case，且仍无 password 字段。
	data, err := os.ReadFile(filepath.Join(dir, "govpn", "prefs.json"))
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if raw["theme"] != DefaultTheme {
		t.Errorf("落盘 theme = %v, 期望 %q", raw["theme"], DefaultTheme)
	}
	if _, ok := raw["password"]; ok {
		t.Error("偏好文件不得包含 password 字段")
	}
}
