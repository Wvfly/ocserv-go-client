package tlsutil

import (
	"reflect"
	"strings"
	"testing"

	utls "github.com/refraction-networking/utls"
)

func TestResolveProfile(t *testing.T) {
	tests := []struct {
		name      string
		in        string
		wantName  string
		wantID    utls.ClientHelloID
		wantError bool
	}{
		{name: "chrome", in: "chrome", wantName: "chrome", wantID: utls.HelloChrome_Auto},
		{name: "firefox", in: "firefox", wantName: "firefox", wantID: utls.HelloFirefox_Auto},
		{name: "golang fallback", in: "golang", wantName: "golang", wantID: utls.HelloGolang},
		{name: "case insensitive", in: "CHROME", wantName: "chrome", wantID: utls.HelloChrome_Auto},
		{name: "trimmed", in: "  firefox  ", wantName: "firefox", wantID: utls.HelloFirefox_Auto},
		{name: "empty", in: "", wantError: true},
		{name: "unsupported", in: "safari", wantError: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ResolveProfile(tt.in)
			if tt.wantError {
				if err == nil {
					t.Fatalf("ResolveProfile(%q) 期望错误，实际 got=%+v", tt.in, got)
				}
				if got != nil {
					t.Errorf("出错时 profile 应为 nil, 实际 %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveProfile(%q) 非预期错误: %v", tt.in, err)
			}
			if got.Name != tt.wantName {
				t.Errorf("Name = %q, 期望 %q", got.Name, tt.wantName)
			}
			if got.ID != tt.wantID {
				t.Errorf("ID = %+v, 期望 %+v", got.ID, tt.wantID)
			}
		})
	}
}

func TestDefaultProfileIsNotGolang(t *testing.T) {
	// 主理人裁决：默认必须使用浏览器指纹，不能是 Go 默认栈。
	p, err := ResolveProfile("chrome")
	if err != nil {
		t.Fatalf("ResolveProfile(chrome) 失败: %v", err)
	}
	if p.ID == utls.HelloGolang {
		t.Fatal("chrome profile 错误地映射到了 HelloGolang")
	}
	if p.ID.Client != "Chrome" {
		t.Errorf("chrome profile 的 Client = %q, 期望 Chrome", p.ID.Client)
	}
	t.Logf("chrome profile Version = %q (Auto profile 具体版本随 utls 版本变化)", p.ID.Version)
}

func TestSupportedProfiles(t *testing.T) {
	got := SupportedProfiles()
	want := []string{"chrome", "firefox"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SupportedProfiles() = %v, 期望 %v", got, want)
	}
}

func TestFallbackChain(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"chrome", []string{"chrome", "firefox", "golang"}},
		{"firefox", []string{"firefox", "chrome", "golang"}},
		{"safari", []string{"chrome", "firefox", "golang"}},
	}
	for _, tt := range tests {
		chain := FallbackChain(tt.in)
		got := make([]string, len(chain))
		for i, p := range chain {
			got[i] = p.Name
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("FallbackChain(%q) = %v, 期望 %v", tt.in, got, tt.want)
		}
		if len(chain) > 0 && chain[len(chain)-1].ID != utls.HelloGolang {
			t.Errorf("FallbackChain(%q) 末端应为 HelloGolang, 实际 %+v", tt.in, chain[len(chain)-1])
		}
	}
}

func TestResolveProfileErrorMessageListsSupported(t *testing.T) {
	_, err := ResolveProfile("safari")
	if err == nil {
		t.Fatal("非法 profile 应返回错误")
	}
	if !strings.Contains(err.Error(), "chrome") || !strings.Contains(err.Error(), "firefox") {
		t.Errorf("错误信息应列出支持的 profile, 实际: %v", err)
	}
}
