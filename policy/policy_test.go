// T01 策略纯逻辑单测：四种模式校验、默认路由红线、LAN 默认值、CIDR 规范化。
package policy

import (
	"net"
	"strings"
	"testing"
)

func TestParseMode(t *testing.T) {
	cases := []struct {
		in      string
		want    RouteMode
		wantErr bool
	}{
		{in: "", want: ModeTunnelOnly},
		{in: "  ", want: ModeTunnelOnly},
		{in: "GLOBAL", want: ModeGlobal},
		{in: " global_exclude_lan ", want: ModeGlobalExcludeLAN},
		{in: "tunnel_only", want: ModeTunnelOnly},
		{in: "custom", want: ModeCustom},
		{in: "bogus", want: ModeTunnelOnly, wantErr: true},
	}
	for _, tc := range cases {
		got, err := ParseMode(tc.in)
		if got != tc.want {
			t.Errorf("ParseMode(%q) = %q, 期望 %q", tc.in, got, tc.want)
		}
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseMode(%q) err = %v, wantErr=%t", tc.in, err, tc.wantErr)
		}
	}
}

func TestValidatePolicyFourModes(t *testing.T) {
	tests := []struct {
		name string
		p    Policy
	}{
		{
			name: "tunnel_only",
			p: Policy{
				Mode:  ModeTunnelOnly,
				Rules: []RouteRule{{CIDR: "10.10.5.0/24", Via: ViaTunnel, Origin: OriginServer}},
			},
		},
		{
			name: "custom",
			p: Policy{
				Mode: ModeCustom,
				Rules: []RouteRule{
					{CIDR: "10.10.5.0/24", Origin: OriginServer},
					{CIDR: "192.168.77.0/24", Via: ViaTunnel, Origin: OriginUser},
				},
			},
		},
		{
			name: "global needs confirmation",
			p: Policy{
				Mode: ModeGlobal, SSHConfirmed: true,
				Rules: []RouteRule{{CIDR: "10.10.5.0/24", Origin: OriginServer}},
			},
		},
		{
			name: "global_exclude_lan needs confirmation",
			p: Policy{
				Mode: ModeGlobalExcludeLAN, SSHConfirmed: true,
				LANExcludes: DefaultLANExcludes(),
			},
		},
		{
			name: "empty policy falls back to tunnel_only",
			p:    Policy{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := tt.p
			if err := ValidatePolicy(&p); err != nil {
				t.Fatalf("ValidatePolicy() 非预期错误: %v", err)
			}
			if p.Mode == "" {
				t.Error("校验后 Mode 应有值")
			}
			for _, r := range p.Rules {
				if _, _, err := net.ParseCIDR(r.CIDR); err != nil {
					t.Errorf("规则 CIDR 未规范化: %q", r.CIDR)
				}
			}
		})
	}
}

// TestValidatePolicyRejectsDefaultForNonGlobal 守护红线：非 global 策略禁止默认路由。
func TestValidatePolicyRejectsDefaultForNonGlobal(t *testing.T) {
	for _, mode := range []RouteMode{ModeTunnelOnly, ModeCustom, ""} {
		p := Policy{
			Mode:  mode,
			Rules: []RouteRule{{CIDR: "0.0.0.0/0", Via: ViaTunnel, Origin: OriginUser}},
		}
		err := ValidatePolicy(&p)
		if err == nil || !strings.Contains(err.Error(), "0.0.0.0/0") {
			t.Errorf("mode=%q 应拒绝默认路由, 实际 err=%v", mode, err)
		}
	}
}

func TestValidatePolicySSHConfirmation(t *testing.T) {
	for _, mode := range []RouteMode{ModeGlobal, ModeGlobalExcludeLAN} {
		p := Policy{Mode: mode}
		err := ValidatePolicy(&p)
		if err == nil || !strings.Contains(err.Error(), "ssh_confirmed") {
			t.Errorf("mode=%q 未确认 SSH 应被拒, 实际 err=%v", mode, err)
		}
		p.SSHConfirmed = true
		if err := ValidatePolicy(&p); err != nil {
			t.Errorf("mode=%q 已确认应通过, 实际 err=%v", mode, err)
		}
	}
}

func TestValidatePolicyRejectsInvalidInput(t *testing.T) {
	if err := ValidatePolicy(nil); err == nil {
		t.Error("ValidatePolicy(nil) 应返回错误")
	}

	tests := []struct {
		name string
		p    Policy
		want string
	}{
		{name: "bad cidr", p: Policy{Rules: []RouteRule{{CIDR: "not-a-cidr"}}}, want: "CIDR"},
		{name: "duplicate canonical rule", p: Policy{Rules: []RouteRule{{CIDR: "10.0.0.0/8"}, {CIDR: "10.1.2.0/8"}}}, want: "重复"},
		{name: "bad via", p: Policy{Rules: []RouteRule{{CIDR: "10.0.0.0/8", Via: "wifi"}}}, want: "via"},
		{name: "bad origin", p: Policy{Rules: []RouteRule{{CIDR: "10.0.0.0/8", Origin: "hacker"}}}, want: "origin"},
		{name: "bad lan exclude", p: Policy{LANExcludes: []string{"oops/8"}}, want: "LAN"},
		{name: "default lan exclude", p: Policy{LANExcludes: []string{"0.0.0.0/0"}}, want: "默认路由"},
		{name: "ipv6 lan exclude", p: Policy{LANExcludes: []string{"fc00::/7"}}, want: "仅支持 IPv4"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := tt.p
			err := ValidatePolicy(&p)
			if err == nil {
				t.Fatalf("期望错误, 实际 nil")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %q, 期望包含 %q", err, tt.want)
			}
		})
	}

	// 不同网段的重复 CIDR 不应误报；被标记删除的规则不参与去重。
	ok := Policy{Rules: []RouteRule{
		{CIDR: "10.0.0.0/8"},
		{CIDR: "192.168.0.0/16"},
		{CIDR: "10.0.0.0/8", Deleted: true},
	}}
	if err := ValidatePolicy(&ok); err != nil {
		t.Errorf("合法规则集被误拒: %v", err)
	}
}

func TestValidatePolicyNormalizesCIDR(t *testing.T) {
	p := Policy{
		Mode:        ModeTunnelOnly,
		Rules:       []RouteRule{{CIDR: "10.0.0.5/8"}},
		LANExcludes: []string{"192.168.1.1/16"},
	}
	if err := ValidatePolicy(&p); err != nil {
		t.Fatalf("ValidatePolicy() 失败: %v", err)
	}
	if p.Rules[0].CIDR != "10.0.0.0/8" {
		t.Errorf("规则 CIDR 未规范化: %q", p.Rules[0].CIDR)
	}
	if p.LANExcludes[0] != "192.168.0.0/16" {
		t.Errorf("LAN 例外未规范化: %q", p.LANExcludes[0])
	}
}

func TestDefaultLANExcludesAndIsDefaultV4(t *testing.T) {
	lan := DefaultLANExcludes()
	want := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	if len(lan) != len(want) {
		t.Fatalf("DefaultLANExcludes() = %v, 期望 %v", lan, want)
	}
	for i := range want {
		if lan[i] != want[i] {
			t.Errorf("DefaultLANExcludes()[%d] = %q, 期望 %q", i, lan[i], want[i])
		}
	}
	// 返回值是新切片：调用方修改不应污染后续调用。
	lan[0] = "changed/8"
	if DefaultLANExcludes()[0] != want[0] {
		t.Error("DefaultLANExcludes 返回了共享切片")
	}

	defaults := []string{"0.0.0.0/0", " 0.0.0.0/0 "}
	for _, cidr := range defaults {
		if !IsDefaultV4(cidr) {
			t.Errorf("IsDefaultV4(%q) 应为 true", cidr)
		}
	}
	for _, cidr := range []string{"10.0.0.0/8", "0.0.0.0/32", "::/0", "garbage", ""} {
		if IsDefaultV4(cidr) {
			t.Errorf("IsDefaultV4(%q) 应为 false", cidr)
		}
	}
}
