// 只读路由反查：纯解析函数的跨平台单测（无 build tag）。
// 覆盖 Windows netsh show route 输出 + CIDR 规范化 + 能力探测降级。
package platform

import (
	"reflect"
	"testing"
)

func TestParseNetshRouteCIDRs(t *testing.T) {
	out := "Publish  Type      Destination      Metric  NextHop\r\n" +
		"Yes      Manual    0.0.0.0/0         1       On-link\r\n" +
		"Yes      Manual    10.10.5.0/24      256     On-link\r\n" +
		"Yes      Manual    192.168.1.1/32    256     192.168.1.1\r\n" +
		"Yes      Manual    10.0.0.0/8        256     On-link\r\n"
	got := parseNetshRouteCIDRs(out)
	want := map[string]bool{
		"0.0.0.0/0":      true,
		"10.10.5.0/24":   true,
		"192.168.1.1/32": true,
		"10.0.0.0/8":     true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("netsh 路由 CIDR 解析不符\n got=%v\nwant=%v", got, want)
	}
	// 存在/不存在判定：用户现象里的 0.0.0.0/0 必须能被查到。
	if !got["0.0.0.0/0"] {
		t.Fatal("默认路由 0.0.0.0/0 应在集合中")
	}
	if got["172.16.0.0/12"] {
		t.Fatal("未出现的 CIDR 不应被标记为存在")
	}
	// On-link 与 via 网关两种形态都要解析为「目标网段存在」。
	if !got["10.10.5.0/24"] || !got["192.168.1.1/32"] {
		t.Fatal("on-link 与 via 网关形态都应识别")
	}
}

func TestParseNetshRouteCIDRsLegacyAndNormalization(t *testing.T) {
	// 旧式 route print 两列写法（无 CIDR token）：Destination + Mask。
	// 同时验证非规范 CIDR（主机位带 1）会归一到网络地址。
	out := "0.0.0.0        0.0.0.0        192.168.1.1    192.168.1.5    25\n" +
		"10.10.5.1/24   256            On-link\n"
	got := parseNetshRouteCIDRs(out)
	if !got["0.0.0.0/0"] {
		t.Fatalf("旧式两列默认路由应合成为 0.0.0.0/0, got=%v", got)
	}
	if !got["10.10.5.0/24"] {
		t.Fatalf("非规范 CIDR 应归一化为 10.10.5.0/24, got=%v", got)
	}
	// 非法掩码（非连续）不得合成 CIDR。
	bad := parseNetshRouteCIDRs("10.0.0.0 255.0.255.0 192.168.1.1\n")
	if len(bad) != 0 {
		t.Fatalf("非连续掩码应被忽略, got=%v", bad)
	}
}

func TestCanonicalCIDR(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"0.0.0.0/0", "0.0.0.0/0", true},
		{" 10.10.5.1/24 ", "10.10.5.0/24", true},
		{"", "", false},
		{"not-a-cidr", "", false},
		{"::/0", "", false}, // IPv6 不在本期范围
	}
	for _, tc := range cases {
		got, ok := canonicalCIDR(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("canonicalCIDR(%q) = (%q,%v), want (%q,%v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// noInspector 只实现空接口，用于验证 AsRouteInspector 的类型断言降级。
type noInspector struct{}

func TestAsRouteInspector(t *testing.T) {
	if ins, ok := AsRouteInspector(nil); ok || ins != nil {
		t.Fatal("nil 应安全降级")
	}
	if ins, ok := AsRouteInspector(&noInspector{}); ok || ins != nil {
		t.Fatal("未实现 RouteInspector 的平台应安全降级")
	}
	fake := &fakeInspectorForProbe{cidrs: map[string]bool{"0.0.0.0/0": true}}
	ins, ok := AsRouteInspector(fake)
	if !ok || ins == nil || !ins.ActiveRouteCIDRs()["0.0.0.0/0"] {
		t.Fatal("实现 RouteInspector 的平台应被正确识别")
	}
}

type fakeInspectorForProbe struct{ cidrs map[string]bool }

func (f *fakeInspectorForProbe) ActiveRouteCIDRs() map[string]bool { return f.cidrs }
