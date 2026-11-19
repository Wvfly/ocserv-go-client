//go:build windows
// +build windows

// Package platform —— LAN 例外掩码残留 bugfix 回归测试（真机现象：192.168.0.0/8 残留
// 导致期望的 192.168.0.0/16 被“对象已存在”幂等逻辑跳过）。
//
// 覆盖：残留清理精确落地、精确 CIDR 幂等跳过、用户手工同 CIDR 不误删、
// 默认路由绝不删除、不同网关不删、只读不可用降级、删除失败保守跳过，
// 以及纯解析/判据的单测。
package platform

import (
	"errors"
	"net"
	"strings"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/govpn/ocserv-go-client/model"
)

// gbkEEXIST 返回中文 GBK 编码的“对象已存在”，贴合真实 netsh 输出与解码链路。
func gbkEEXIST(t *testing.T) []byte {
	t.Helper()
	b, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("对象已存在。"))
	if err != nil {
		t.Fatalf("构造 GBK 输出失败: %v", err)
	}
	return b
}

// lanMaskPlatform 构造已缓存物理网关的接口平台，使 ExcludeRoutes 的 via=10.88.36.1、iface=6。
func lanMaskPlatform() *windowsPlatform {
	return &windowsPlatform{
		devName:       "govpn0",
		excludedGW:    net.ParseIP("10.88.36.1").To4(),
		excludedIface: "6",
	}
}

// lanExcludePlan 构造仅含一条 LAN 例外（无默认路由）的计划，避免 findPhysicalGateway/netstat 干扰。
func lanExcludePlan(cidr string) *RoutePlan {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		panic("bad test cidr: " + cidr)
	}
	return &RoutePlan{
		RequestedMode: ModeGlobalExcludeLAN,
		ExcludeRoutes: []model.Route{{Dest: *n}},
	}
}

// TestLANExcludeStaleWideMaskReconciled 核心回归：系统有 /8（同接口同网关）、无 /16，
// add /16 报“对象已存在”。修复后必须删掉 /8 再重试 add，使 /16 精确落地。
func TestLANExcludeStaleWideMaskReconciled(t *testing.T) {
	p := lanMaskPlatform()
	var calls []string
	addAttempts := 0
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		switch {
		case strings.Contains(joined, "show route"):
			return []byte("Publish  Type     Destination      Metric  NextHop\n" +
				"Yes      Manual   0.0.0.0/0         1       On-link\n" +
				"Yes      Manual   192.168.0.0/8     256     10.88.36.1\n"), nil
		case strings.Contains(joined, "add route 192.168.0.0/16"):
			addAttempts++
			if addAttempts == 1 {
				return gbkEEXIST(t), errors.New("exit status 1")
			}
			return nil, nil
		case strings.Contains(joined, "delete route"):
			return nil, nil
		}
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	if err := p.ApplyPlan(lanExcludePlan("192.168.0.0/16")); err != nil {
		t.Fatalf("ApplyPlan 失败: %v", err)
	}
	deletedWide := false
	for _, c := range calls {
		if strings.Contains(c, "delete route 192.168.0.0/8") &&
			strings.Contains(c, "10.88.36.1") && strings.Contains(c, "6") {
			deletedWide = true
		}
	}
	if !deletedWide {
		t.Fatalf("应删除掩码更宽的残留 /8（带本次接口和网关）, calls=%v", calls)
	}
	if addAttempts < 2 {
		t.Fatalf("删除残留后应重试 add /16, attempts=%d, calls=%v", addAttempts, calls)
	}
	if got := p.ApplyWarnings(); len(got) != 0 {
		t.Fatalf("成功落地不应产生警告, got=%v", got)
	}
	// 精确 /16 应登记供 ClearPlan 清理。
	found := false
	for _, rs := range p.planRoutes() {
		if rs.Dest.String() == "192.168.0.0/16" {
			found = true
		}
	}
	if !found {
		t.Fatalf("精确 /16 应登记供清理, routes=%v", p.planRoutes())
	}
}

// TestLANExcludeExactCIDRIdempotent 期望 /16 已精确存在（含用户手工添加）→ 幂等跳过，
// 既不删除也不报错，且不产生警告。
func TestLANExcludeExactCIDRIdempotent(t *testing.T) {
	p := lanMaskPlatform()
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.Contains(joined, "show route") {
			return []byte("Publish  Type     Destination       Metric  NextHop\n" +
				"Yes      Manual   192.168.0.0/16     256     10.88.36.1\n"), nil
		}
		if strings.Contains(joined, "add route 192.168.0.0/16") {
			return gbkEEXIST(t), errors.New("exit status 1")
		}
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	if err := p.ApplyPlan(lanExcludePlan("192.168.0.0/16")); err != nil {
		t.Fatalf("精确 CIDR 已存在应幂等成功: %v", err)
	}
	for _, c := range calls {
		if strings.Contains(c, "delete route") {
			t.Fatalf("精确 CIDR 命中不得删除任何路由, calls=%v", calls)
		}
	}
	if got := p.ApplyWarnings(); len(got) != 0 {
		t.Fatalf("幂等命中不应产生警告, got=%v", got)
	}
}

// TestLANExcludeDefaultRouteNeverStale 默认路由 0.0.0.0/0（即便同网关）绝不能被当残留删除；
// 找不到可确认残留时应保守告警跳过，而不是强行 add 或删除。
func TestLANExcludeDefaultRouteNeverStale(t *testing.T) {
	p := lanMaskPlatform()
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.Contains(joined, "show route") {
			return []byte("Publish  Type     Destination    Metric  NextHop\n" +
				"Yes      Manual   0.0.0.0/0       1       10.88.36.1\n"), nil
		}
		if strings.Contains(joined, "add route 192.168.0.0/16") {
			return gbkEEXIST(t), errors.New("exit status 1")
		}
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	if err := p.ApplyPlan(lanExcludePlan("192.168.0.0/16")); err != nil {
		t.Fatalf("保守跳过不应让 ApplyPlan 失败: %v", err)
	}
	for _, c := range calls {
		if strings.Contains(c, "delete route 0.0.0.0/0") || strings.Contains(c, "delete route") {
			t.Fatalf("默认路由绝不可被删除, calls=%v", calls)
		}
	}
	if got := p.ApplyWarnings(); len(got) == 0 {
		t.Fatal("无法确认归属时应产生保守告警")
	}
}

// TestLANExcludeDifferentGatewayNotStale 掩码更宽但网关不同（不同网关/不同物理接口）的
// 路由一律不删，避免误删他人路由。
func TestLANExcludeDifferentGatewayNotStale(t *testing.T) {
	p := lanMaskPlatform()
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.Contains(joined, "show route") {
			return []byte("Publish  Type     Destination      Metric  NextHop\n" +
				"Yes      Manual   192.168.0.0/8     256     192.168.1.1\n"), nil
		}
		if strings.Contains(joined, "add route 192.168.0.0/16") {
			return gbkEEXIST(t), errors.New("exit status 1")
		}
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	if err := p.ApplyPlan(lanExcludePlan("192.168.0.0/16")); err != nil {
		t.Fatalf("保守跳过不应让 ApplyPlan 失败: %v", err)
	}
	for _, c := range calls {
		if strings.Contains(c, "delete route") {
			t.Fatalf("不同网关的路由不得删除, calls=%v", calls)
		}
	}
}

// TestLANExcludeQueryUnavailableFallback 只读查询不可用（runner 返回错误）时降级为原幂等
// 语义：信任“对象已存在”、登记供清理、不告警、不删除——保证既有行为零回退。
func TestLANExcludeQueryUnavailableFallback(t *testing.T) {
	p := lanMaskPlatform()
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.Contains(joined, "show route") {
			return nil, errors.New("netsh unavailable")
		}
		if strings.Contains(joined, "add route 192.168.0.0/16") {
			return gbkEEXIST(t), errors.New("exit status 1")
		}
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	if err := p.ApplyPlan(lanExcludePlan("192.168.0.0/16")); err != nil {
		t.Fatalf("查询不可用时降级幂等应成功: %v", err)
	}
	for _, c := range calls {
		if strings.Contains(c, "delete route") {
			t.Fatalf("查询不可用时不得删除任何路由, calls=%v", calls)
		}
	}
	if got := p.ApplyWarnings(); len(got) != 0 {
		t.Fatalf("降级幂等不应产生警告, got=%v", got)
	}
	if len(p.planRoutes()) != 1 {
		t.Fatalf("应登记 1 条路由供清理, got=%v", p.planRoutes())
	}
}

// TestLANExcludeDeleteFailureConservative 删除残留失败时保守跳过：不强行 add、不阻断整体、
// 只告警，避免破坏用户网络。
func TestLANExcludeDeleteFailureConservative(t *testing.T) {
	p := lanMaskPlatform()
	var calls []string
	addAttempts := 0
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		switch {
		case strings.Contains(joined, "show route"):
			return []byte("Yes  Manual  192.168.0.0/8  256  10.88.36.1\n"), nil
		case strings.Contains(joined, "add route 192.168.0.0/16"):
			addAttempts++
			return gbkEEXIST(t), errors.New("exit status 1")
		case strings.Contains(joined, "delete route"):
			return []byte("The object could not be found."), errors.New("exit status 1")
		}
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	if err := p.ApplyPlan(lanExcludePlan("192.168.0.0/16")); err != nil {
		t.Fatalf("删除失败保守跳过不应让 ApplyPlan 失败: %v", err)
	}
	if addAttempts != 1 {
		t.Fatalf("删除失败后不得强行重试 add, attempts=%d", addAttempts)
	}
	if got := p.ApplyWarnings(); len(got) == 0 {
		t.Fatal("删除失败应产生告警")
	}
}

// TestParseNetshRouteEntries 纯解析：覆盖英文/中文 on-link、网关、CIDR 与非法行。
func TestParseNetshRouteEntries(t *testing.T) {
	output := "Publish  Type     Destination       Metric  NextHop\n" +
		"Yes      Manual   0.0.0.0/0          1       On-link\n" +
		"Yes      Manual   192.168.0.0/8      256     10.88.36.1\n" +
		"是        手动     10.0.0.0/8         256     在链路上\n" +
		"garbage line\n"
	entries := parseNetshRouteEntries(output)
	if len(entries) != 3 {
		t.Fatalf("应解析 3 条路由, got=%d: %+v", len(entries), entries)
	}
	if entries[0].CIDR != "0.0.0.0/0" || entries[0].NextHop != "on-link" {
		t.Errorf("默认路由解析错误: %+v", entries[0])
	}
	if entries[1].RawCIDR != "192.168.0.0/8" || entries[1].CIDR != "192.0.0.0/8" ||
		entries[1].NextHop != "10.88.36.1" {
		t.Errorf("/8 残留解析错误: %+v", entries[1])
	}
	if entries[2].NextHop != "on-link" {
		t.Errorf("中文在链路上解析错误: %+v", entries[2])
	}
}

// TestFindStaleWiderLANRoutes 判据单测：仅更宽、同网关、覆盖期望网段、非默认者入选；
// 相同 CIDR / 更窄 / 默认 / 不同网关 / 空网关一律不入选（绝不误删）。
func TestFindStaleWiderLANRoutes(t *testing.T) {
	want := net.IPNet{IP: net.ParseIP("192.168.0.0").To4(), Mask: net.CIDRMask(16, 32)}
	entries := []netshRouteEntry{
		{RawCIDR: "192.168.0.0/8", CIDR: "192.0.0.0/8", Net: cidrNet("192.168.0.0/8"), NextHop: "10.88.36.1"},      // 命中
		{RawCIDR: "192.168.1.0/24", CIDR: "192.168.1.0/24", Net: cidrNet("192.168.1.0/24"), NextHop: "10.88.36.1"}, // 更窄
		{RawCIDR: "192.168.0.0/16", CIDR: "192.168.0.0/16", Net: cidrNet("192.168.0.0/16"), NextHop: "10.88.36.1"}, // 相同
		{RawCIDR: "0.0.0.0/0", CIDR: "0.0.0.0/0", Net: cidrNet("0.0.0.0/0"), NextHop: "10.88.36.1"},                // 默认
		{RawCIDR: "192.168.0.0/8", CIDR: "192.0.0.0/8", Net: cidrNet("192.168.0.0/8"), NextHop: "192.168.1.1"},     // 不同网关
	}
	got := findStaleWiderLANRoutes(entries, want, "10.88.36.1")
	if len(got) != 1 || got[0].RawCIDR != "192.168.0.0/8" {
		t.Fatalf("应只筛出同网关更宽残留 /8, got=%+v", got)
	}
	if got := findStaleWiderLANRoutes(entries, want, ""); len(got) != 0 {
		t.Fatalf("空网关不得删任何路由, got=%+v", got)
	}
	if !hasExactRouteCIDR(entries, "192.168.0.0/16") {
		t.Fatal("精确 /16 应命中")
	}
	if hasExactRouteCIDR(entries, "192.168.0.0/8") {
		t.Fatal("规范化后 /8 不应被当成精确 /16")
	}
}

// TestParseNetshRouteEntriesLegacyColumns 兼容 route print 风格“网络地址 + 掩码”两列写法。
func TestParseNetshRouteEntriesLegacyColumns(t *testing.T) {
	output := "  网络地址      网络掩码        网关地址      跃点数\n" +
		"  192.168.0.0    255.0.0.0       10.88.36.1    1\n" +
		"  172.16.0.0     255.240.0.0     在链路上      1\n"
	entries := parseNetshRouteEntries(output)
	if len(entries) != 2 {
		t.Fatalf("应解析 2 条两列写法路由, got=%d: %+v", len(entries), entries)
	}
	if entries[0].CIDR != "192.0.0.0/8" || entries[0].NextHop != "10.88.36.1" {
		t.Errorf("两列 /8 解析错误: %+v", entries[0])
	}
	if entries[1].CIDR != "172.16.0.0/12" || entries[1].NextHop != "on-link" {
		t.Errorf("两列在链路上解析错误: %+v", entries[1])
	}
}

// cidrNet 返回规范化 net.IPNet。
func cidrNet(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic("bad cidr: " + s)
	}
	return n
}

// === 独立回归审查（QA）变异测试加固：下列用例分别锁死 findStaleWiderLANRoutes
// 的“更窄不删 / 必须覆盖 / RFC1918 私网”三道闸门，确保移除任一闸都会被测试抓到，
// 从而守住“绝不误删用户手工添加的合法路由”红线。 ===

// TestFindStaleWiderLANRoutesNeverDeletesNarrowerContainingWant 更窄子网即便是同网关、
// 且网络地址落在期望网段内（如用户手工加的 192.168.0.0/24），也绝不能被当作残留；
// 只有“掩码更宽”的路由才是清理对象。
func TestFindStaleWiderLANRoutesNeverDeletesNarrowerContainingWant(t *testing.T) {
	want := net.IPNet{IP: net.ParseIP("192.168.0.0").To4(), Mask: net.CIDRMask(16, 32)}
	entries := []netshRouteEntry{
		{RawCIDR: "192.168.0.0/24", CIDR: "192.168.0.0/24", Net: cidrNet("192.168.0.0/24"), NextHop: "10.88.36.1"}, // 更窄但覆盖 wantIP，同网关
		{RawCIDR: "192.168.0.0/8", CIDR: "192.0.0.0/8", Net: cidrNet("192.168.0.0/8"), NextHop: "10.88.36.1"},      // 真正的更宽残留（正对照）
	}
	got := findStaleWiderLANRoutes(entries, want, "10.88.36.1")
	if len(got) != 1 || got[0].RawCIDR != "192.168.0.0/8" {
		t.Fatalf("更窄的 /24 绝不能被识别为残留，只应筛出更宽的 /8, got=%+v", got)
	}
}

// TestFindStaleWiderLANRoutesMustCoverWant 掩码更宽、同网关但并不覆盖期望网段的路由
// （如用户手工加的 10.0.0.0/8）不得被当作残留删除——“覆盖期望网段”是防误删关键闸。
func TestFindStaleWiderLANRoutesMustCoverWant(t *testing.T) {
	want := net.IPNet{IP: net.ParseIP("192.168.0.0").To4(), Mask: net.CIDRMask(16, 32)}
	entries := []netshRouteEntry{
		{RawCIDR: "10.0.0.0/8", CIDR: "10.0.0.0/8", Net: cidrNet("10.0.0.0/8"), NextHop: "10.88.36.1"},       // 更宽同网关但不覆盖 want
		{RawCIDR: "192.168.0.0/8", CIDR: "192.0.0.0/8", Net: cidrNet("192.168.0.0/8"), NextHop: "10.88.36.1"}, // 正对照
	}
	got := findStaleWiderLANRoutes(entries, want, "10.88.36.1")
	if len(got) != 1 || got[0].RawCIDR != "192.168.0.0/8" {
		t.Fatalf("不覆盖期望网段的更宽路由绝不能被识别为残留, got=%+v", got)
	}
}

// TestFindStaleWiderLANRoutesRejectsPublicWant 期望网段非 RFC1918 私网时（如用户把公网
// 网段配成例外），不得进入残留清理逻辑，避免误删同网关的更宽公网路由。
func TestFindStaleWiderLANRoutesRejectsPublicWant(t *testing.T) {
	want := net.IPNet{IP: net.ParseIP("8.8.8.0").To4(), Mask: net.CIDRMask(24, 32)}
	entries := []netshRouteEntry{
		{RawCIDR: "8.0.0.0/8", CIDR: "8.0.0.0/8", Net: cidrNet("8.0.0.0/8"), NextHop: "10.88.36.1"}, // 更宽、覆盖、同网关，但 want 是公网
	}
	if got := findStaleWiderLANRoutes(entries, want, "10.88.36.1"); len(got) != 0 {
		t.Fatalf("公网期望网段不得触发残留清理, got=%+v", got)
	}
}

// TestIsIPv4PrivateNet 锁死 RFC1918 边界：三段私网为真；公网、默认路由、比私网块
// 更宽的段（含公网）均为假，避免把公网网段当 LAN 例外去做残留清理。
func TestIsIPv4PrivateNet(t *testing.T) {
	cases := []struct {
		cidr string
		want bool
	}{
		{"10.0.0.0/8", true},
		{"172.16.0.0/12", true},
		{"192.168.0.0/16", true},
		{"10.1.2.0/24", true},
		{"172.32.0.0/12", false}, // 超出 172.16/12
		{"8.8.8.0/24", false},    // 公网
		{"0.0.0.0/0", false},     // 默认路由
		{"192.0.0.0/8", false},   // 比 192.168/16 更宽，含公网
	}
	for _, tc := range cases {
		if got := isIPv4PrivateNet(cidrNet(tc.cidr)); got != tc.want {
			t.Errorf("isIPv4PrivateNet(%s)=%v, want %v", tc.cidr, got, tc.want)
		}
	}
}

// TestLANExcludeNarrowerUserRouteNeverDeleted 端到端防误删：系统同时有更宽残留 /8 与
// 用户手工加的更窄 /24（同网关）时，只允许删 /8，/24 必须原样保留，/16 精确落地。
func TestLANExcludeNarrowerUserRouteNeverDeleted(t *testing.T) {
	p := lanMaskPlatform()
	var calls []string
	addAttempts := 0
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		switch {
		case strings.Contains(joined, "show route"):
			return []byte("Publish  Type     Destination       Metric  NextHop\n" +
				"Yes      Manual   192.168.0.0/8     256     10.88.36.1\n" +
				"Yes      Manual   192.168.0.0/24    256     10.88.36.1\n"), nil
		case strings.Contains(joined, "add route 192.168.0.0/16"):
			addAttempts++
			if addAttempts == 1 {
				return gbkEEXIST(t), errors.New("exit status 1")
			}
			return nil, nil
		case strings.Contains(joined, "delete route"):
			return nil, nil
		}
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	if err := p.ApplyPlan(lanExcludePlan("192.168.0.0/16")); err != nil {
		t.Fatalf("ApplyPlan 失败: %v", err)
	}
	deletedNarrow := false
	deletedWide := false
	for _, c := range calls {
		if strings.Contains(c, "delete route 192.168.0.0/24") {
			deletedNarrow = true
		}
		if strings.Contains(c, "delete route 192.168.0.0/8") {
			deletedWide = true
		}
	}
	if deletedNarrow {
		t.Fatalf("用户手工添加的更窄 /24 绝不能被删除, calls=%v", calls)
	}
	if !deletedWide {
		t.Fatalf("应删除更宽的残留 /8, calls=%v", calls)
	}
}

// TestLANExcludeUnrelatedWiderRouteNeverDeleted 端到端防误删：系统有更宽残留 /8 与
// 同网关但“不覆盖期望网段”的 10.0.0.0/8 时，只允许删 /8，无关的 /8 必须保留。
func TestLANExcludeUnrelatedWiderRouteNeverDeleted(t *testing.T) {
	p := lanMaskPlatform()
	var calls []string
	addAttempts := 0
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		switch {
		case strings.Contains(joined, "show route"):
			return []byte("Publish  Type     Destination       Metric  NextHop\n" +
				"Yes      Manual   10.0.0.0/8        256     10.88.36.1\n" +
				"Yes      Manual   192.168.0.0/8     256     10.88.36.1\n"), nil
		case strings.Contains(joined, "add route 192.168.0.0/16"):
			addAttempts++
			if addAttempts == 1 {
				return gbkEEXIST(t), errors.New("exit status 1")
			}
			return nil, nil
		case strings.Contains(joined, "delete route"):
			return nil, nil
		}
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	if err := p.ApplyPlan(lanExcludePlan("192.168.0.0/16")); err != nil {
		t.Fatalf("ApplyPlan 失败: %v", err)
	}
	deletedUnrelated := false
	deletedWide := false
	for _, c := range calls {
		if strings.Contains(c, "delete route 10.0.0.0/8") {
			deletedUnrelated = true
		}
		if strings.Contains(c, "delete route 192.168.0.0/8") {
			deletedWide = true
		}
	}
	if deletedUnrelated {
		t.Fatalf("不覆盖期望网段的同网关 /8 绝不能被删除, calls=%v", calls)
	}
	if !deletedWide {
		t.Fatalf("应删除覆盖期望网段的残留 /8, calls=%v", calls)
	}
}
