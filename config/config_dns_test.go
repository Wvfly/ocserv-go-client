package config

import (
	"net"
	"strings"
	"testing"
)

// ipStrings 把 net.IP 列表转成便于比对的字符串列表。
func ipStrings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

func assertStringSlice(t *testing.T, label string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s = %v, want %v", label, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s[%d] = %q, want %q", label, i, got[i], want[i])
		}
	}
}

// TestDNSEffective 表驱动覆盖 DNSEffective 的全部决策分支。
func TestDNSEffective(t *testing.T) {
	serverIPs := []net.IP{net.ParseIP("10.0.0.53"), net.ParseIP("10.0.0.54")}
	serverSearch := []string{"corp.example.com"}

	cases := []struct {
		name         string
		dns          []string
		wantIPs      []string
		wantWarnings bool
	}{
		{
			name:    "自定义全合法",
			dns:     []string{"8.8.8.8", "1.1.1.1"},
			wantIPs: []string{"8.8.8.8", "1.1.1.1"},
		},
		{
			name:         "部分非法过滤",
			dns:          []string{"8.8.8.8", "not-an-ip", "1.1.1.1"},
			wantIPs:      []string{"8.8.8.8", "1.1.1.1"},
			wantWarnings: true,
		},
		{
			name:         "IPv6 视为非法并过滤",
			dns:          []string{"2001:db8::1", "8.8.8.8"},
			wantIPs:      []string{"8.8.8.8"},
			wantWarnings: true,
		},
		{
			name:         "全部非法回退服务端",
			dns:          []string{"bad", "999.999.999.999"},
			wantIPs:      []string{"10.0.0.53", "10.0.0.54"},
			wantWarnings: true,
		},
		{
			// 设计 §8：空 = 未配置 = 正常路径 source=server，不是回退，不得有 warning。
			name:    "空配置回退服务端且无告警",
			dns:     nil,
			wantIPs: []string{"10.0.0.53", "10.0.0.54"},
		},
		{
			name:    "非 nil 空切片同样无告警",
			dns:     []string{},
			wantIPs: []string{"10.0.0.53", "10.0.0.54"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{DNS: tc.dns}
			ips, search, warnings := cfg.DNSEffective(serverIPs, serverSearch)
			assertStringSlice(t, "ips", ipStrings(ips), tc.wantIPs)
			assertStringSlice(t, "search", search, serverSearch)
			if tc.wantWarnings && len(warnings) == 0 {
				t.Fatal("应产生 warning, got none")
			}
			if !tc.wantWarnings && len(warnings) != 0 {
				t.Fatalf("不应产生 warning, got %v", warnings)
			}
		})
	}
}

// TestDNSEffectiveTruncation 验证自定义 DNS 超过上限时截断并告警。
func TestDNSEffectiveTruncation(t *testing.T) {
	dns := make([]string, 0, MaxDNSServers+3)
	for i := 0; i < MaxDNSServers+3; i++ {
		dns = append(dns, "8.8.8.8")
	}
	cfg := &Config{DNS: dns}
	ips, _, warnings := cfg.DNSEffective(nil, nil)
	if len(ips) != MaxDNSServers {
		t.Fatalf("超出上限应截断到 %d 项, got %d", MaxDNSServers, len(ips))
	}
	found := false
	for _, w := range warnings {
		if strings.Contains(w, "截断") || strings.Contains(w, "上限") {
			found = true
		}
	}
	if !found {
		t.Fatalf("截断应产生告警, got %v", warnings)
	}
}

// TestDNSEffectiveNilReceiver 验证 nil 接收者安全回退服务端值且无告警（空配置正常路径）。
func TestDNSEffectiveNilReceiver(t *testing.T) {
	var cfg *Config
	serverIPs := []net.IP{net.ParseIP("10.0.0.53")}
	ips, search, warnings := cfg.DNSEffective(serverIPs, []string{"corp.local"})
	assertStringSlice(t, "ips", ipStrings(ips), []string{"10.0.0.53"})
	assertStringSlice(t, "search", search, []string{"corp.local"})
	if len(warnings) != 0 {
		t.Fatalf("nil 接收者属于未配置正常路径，不应有 warning: %v", warnings)
	}
}

// TestDNSValidateCountGuard 验证 Validate 只做数量护栏，非法 IP 不报错。
func TestDNSValidateCountGuard(t *testing.T) {
	c := validConfig()
	c.DNS = []string{"not-an-ip"}
	if err := c.Validate(); err != nil {
		t.Fatalf("非法 DNS 不应被 Validate 拒绝（应回退）: %v", err)
	}

	c.DNS = make([]string, MaxDNSServers)
	for i := range c.DNS {
		c.DNS[i] = "8.8.8.8"
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("%d 项 DNS 应通过 Validate: %v", MaxDNSServers, err)
	}

	c.DNS = append(c.DNS, "1.1.1.1")
	if err := c.Validate(); err == nil {
		t.Fatalf("超过 %d 项应报参数错误", MaxDNSServers)
	}
}

// TestDNSZeroValueAndDefaultCompat 零值 DNS 完全兼容旧配置。
func TestDNSZeroValueAndDefaultCompat(t *testing.T) {
	if got := Default().DNS; got != nil {
		t.Fatalf("Default().DNS 应保持 nil, got %v", got)
	}
	zero := Config{}
	if zero.DNS != nil {
		t.Fatal("零值 Config.DNS 应为 nil")
	}
	if err := (&Config{}).Validate(); err == nil {
		t.Fatal("空 Config 仍应因缺少 server 被 Validate 拒绝（旧行为不变）")
	}
}

// TestRedactedIncludesDNS 验证脱敏摘要包含非敏感的 DNS 列表且不泄露凭据。
func TestRedactedIncludesDNS(t *testing.T) {
	c := validConfig()
	c.Password = "super-secret-password"
	c.Token = "super-secret-token"
	c.DNS = []string{"8.8.8.8", "1.1.1.1"}
	red := c.Redacted()
	if !strings.Contains(red, "dns=[8.8.8.8,1.1.1.1]") {
		t.Fatalf("Redacted() = %q，应包含 dns 列表", red)
	}
	for _, leak := range []string{"super-secret-password", "super-secret-token"} {
		if strings.Contains(red, leak) {
			t.Errorf("Redacted() 泄露了敏感值 %q", leak)
		}
	}

	clone := c.RedactedClone()
	if len(clone.DNS) != 2 || clone.DNS[0] != "8.8.8.8" {
		t.Fatalf("RedactedClone 应携带 DNS: %v", clone.DNS)
	}
}
