//go:build darwin
// +build darwin

// Package platform —— darwin T02 路由层纯函数/命令序列单测。
//
// 本机（Linux）只能交叉编译（GOOS=darwin go test -c）；在 macOS runner 上
// 可直接 go test ./platform -run DarwinT02。所有测试使用 fake runner，
// 只断言命令字符串/参数顺序/解析结果，不读取也不修改真实系统路由表。
package platform

import (
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/model"
)

// ---- fake runner：记录调用，零系统副作用 ----

type darwinT02FakeRunner struct {
	calls [][]string                          // 每条 = append([]string{name}, args...)
	out   []byte                              // 默认返回
	err   error                               // 默认错误
	hook  func(call []string) ([]byte, error) // 可选：按调用定制返回
}

func (f *darwinT02FakeRunner) run(name string, args ...string) ([]byte, error) {
	call := append([]string{name}, args...)
	f.calls = append(f.calls, call)
	if f.hook != nil {
		return f.hook(call)
	}
	return f.out, f.err
}

// darwinT02FakeTUN 满足 TUNDevice；I/O 全在内存。
type darwinT02FakeTUN struct{ name string }

func (d *darwinT02FakeTUN) Read([]byte) (int, error)    { return 0, io.EOF }
func (d *darwinT02FakeTUN) Write(b []byte) (int, error) { return len(b), nil }
func (d *darwinT02FakeTUN) Close() error                { return nil }
func (d *darwinT02FakeTUN) Name() string                { return d.name }

func t02CIDR(ip string, ones int) net.IPNet {
	return net.IPNet{IP: net.ParseIP(ip).To4(), Mask: net.CIDRMask(ones, 32)}
}

// darwinT02GetOut 是 `route -n get default` 的典型输出（供 ApplyPlan 解析物理网关）。
const darwinT02GetOut = "   route to: default\n" +
	"destination: default\n" +
	"       mask: default\n" +
	"    gateway: 192.168.1.1\n" +
	"  interface: en0\n" +
	"      flags: <UP,GATEWAY,DONE,STATIC>\n"

// darwinT02PlanGetHook 让 fake runner 对 get default 返回网关文本，其余返回 out/err。
func darwinT02PlanGetHook(f *darwinT02FakeRunner) {
	f.hook = func(call []string) ([]byte, error) {
		if len(call) >= 4 && call[0] == "route" && call[1] == "-n" && call[2] == "get" && call[3] == "default" {
			return []byte(darwinT02GetOut), nil
		}
		return f.out, f.err
	}
}

// ---- 命令构造 ----

func TestDarwinT02BuildRouteAddCmdOnLink(t *testing.T) {
	r := darwinRoute{dest: t02CIDR("10.8.0.0", 24), iface: "utun3"}
	name, args := buildRouteAddCmd(r)
	if name != "route" {
		t.Fatalf("命令名 = %q，期望 route", name)
	}
	want := []string{"-n", "add", "10.8.0.0/24", "-interface", "utun3"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("args = %v，期望 %v", args, want)
	}
}

func TestDarwinT02BuildRouteAddCmdViaGatewayWithMetric(t *testing.T) {
	r := darwinRoute{dest: t02CIDR("192.168.0.0", 16), via: net.ParseIP("192.168.1.1"), metric: 5}
	_, args := buildRouteAddCmd(r)
	want := []string{"-n", "add", "192.168.0.0/16", "192.168.1.1", "metric", "5"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("args = %v，期望 %v（metric 在末尾）", args, want)
	}
}

func TestDarwinT02BuildRouteDeleteCmdSymmetric(t *testing.T) {
	cases := []struct {
		name string
		r    darwinRoute
		want []string
	}{
		{"on-link", darwinRoute{dest: t02CIDR("10.8.0.0", 24), iface: "utun0"},
			[]string{"-n", "delete", "10.8.0.0/24", "-interface", "utun0"}},
		{"via-gateway", darwinRoute{dest: t02CIDR("172.16.0.0", 12), via: net.ParseIP("192.168.1.1")},
			[]string{"-n", "delete", "172.16.0.0/12", "192.168.1.1"}},
		{"metric", darwinRoute{dest: t02CIDR("10.0.0.0", 8), iface: "en0", metric: 3},
			[]string{"-n", "delete", "10.0.0.0/8", "-interface", "en0", "metric", "3"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n, args := buildRouteDeleteCmd(tc.r)
			if n != "route" || !reflect.DeepEqual(args, tc.want) {
				t.Fatalf("delete = (%q, %v)，期望 (route, %v)", n, args, tc.want)
			}
			// 对称性：add 与 delete 除第二个词外尾段必须完全一致。
			_, addArgs := buildRouteAddCmd(tc.r)
			if addArgs[0] != "-n" || addArgs[2] != tc.want[2] || !reflect.DeepEqual(addArgs[3:], tc.want[3:]) {
				t.Fatalf("add 尾段 %v 与 delete 尾段 %v 不对称", addArgs[3:], tc.want[3:])
			}
		})
	}
}

func TestDarwinT02BuildRouteCIDRFormat(t *testing.T) {
	// dest.String() 必须是规范 CIDR（IPv4 点分 + 前缀长度）。
	r := darwinRoute{dest: t02CIDR("10.20.30.0", 24), iface: "utun1"}
	_, args := buildRouteAddCmd(r)
	if args[2] != "10.20.30.0/24" {
		t.Fatalf("CIDR = %q，期望 10.20.30.0/24", args[2])
	}
}

// ---- 输出解析 ----

func TestDarwinT02ParseRouteGetDefaultNormal(t *testing.T) {
	gw, iface, err := parseRouteGetDefault([]byte(darwinT02GetOut))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if gw == nil || gw.String() != "192.168.1.1" {
		t.Fatalf("gw = %v，期望 192.168.1.1", gw)
	}
	if iface != "en0" {
		t.Fatalf("iface = %q，期望 en0", iface)
	}
}

func TestDarwinT02ParseRouteGetDefaultCRLFAndSpaces(t *testing.T) {
	out := "\r\n   route to: default   \r\n" +
		"    gateway:   10.0.0.1   \r\n" +
		"\tinterface:  en5  \r\n"
	gw, iface, err := parseRouteGetDefault([]byte(out))
	if err != nil {
		t.Fatalf("CRLF/前导空格解析失败: %v", err)
	}
	if gw.String() != "10.0.0.1" || iface != "en5" {
		t.Fatalf("got (%v, %q)，期望 (10.0.0.1, en5)", gw, iface)
	}
}

func TestDarwinT02ParseRouteGetDefaultErrors(t *testing.T) {
	cases := []struct {
		name, out string
	}{
		{"缺 gateway", "   interface: en0\n"},
		{"缺 interface", "   gateway: 192.168.1.1\n"},
		{"非法 gateway", "   gateway: not-an-ip\n   interface: en0\n"},
		{"空 interface", "   gateway: 192.168.1.1\n   interface:   \n"},
		{"空输出", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := parseRouteGetDefault([]byte(tc.out)); err == nil {
				t.Fatalf("%s 应返回 error", tc.name)
			}
		})
	}
}

// ---- 差集 ----

func TestDarwinT02DiffRoutesIdentity(t *testing.T) {
	base := t02CIDR("10.8.0.0", 24)
	old := []darwinRoute{
		{dest: base, iface: "utun0"}, // nil via
		{dest: t02CIDR("192.168.0.0", 16), iface: "en0", via: net.ParseIP("192.168.1.1")},
		{dest: t02CIDR("172.16.0.0", 12), iface: "utun0"}, // 仅 old 有 → 应删
	}
	// added：同一批身份但 via 用 16 字节表示（To4 归一化后应视为相同），顺序调换。
	added := []darwinRoute{
		{dest: t02CIDR("192.168.0.0", 16), iface: "en0", via: net.IPv4(192, 168, 1, 1)},
		{dest: base, iface: "utun0"},
	}
	got := diffRoutes(old, added)
	if len(got) != 1 || got[0].dest.String() != "172.16.0.0/12" {
		t.Fatalf("差集 = %v，期望仅 172.16.0.0/12", got)
	}
}

func TestDarwinT02DiffRoutesIfaceAndViaMatter(t *testing.T) {
	cidr := t02CIDR("10.8.0.0", 24)
	old := []darwinRoute{
		{dest: cidr, iface: "utun0"},                             // nil via
		{dest: cidr, iface: "utun1"},                             // 不同 iface
		{dest: cidr, iface: "en0", via: net.ParseIP("10.0.0.1")}, // 不同 via
	}
	added := []darwinRoute{{dest: cidr, iface: "utun0"}}
	got := diffRoutes(old, added)
	if len(got) != 2 {
		t.Fatalf("差集长度 = %d，期望 2（iface/via 差异不可合并），got=%v", len(got), got)
	}
}

// ---- realAddRoutes ----

func TestDarwinT02RealAddRoutesRejectsDefault(t *testing.T) {
	fake := &darwinT02FakeRunner{}
	p := &darwinPlatform{runner: fake.run, devName: "utun2"}
	routes := []model.Route{
		{Dest: t02CIDR("0.0.0.0", 0)},   // H1：必须被拒
		{Dest: t02CIDR("10.8.0.0", 24)}, // 合法
		{Dest: net.IPNet{IP: net.ParseIP("2001:db8::1"), Mask: net.CIDRMask(64, 128)}}, // IPv6 默认非 /0 v4，合法下发
	}
	if err := p.realAddRoutes(&darwinT02FakeTUN{name: "utun2"}, routes); err != nil {
		t.Fatalf("realAddRoutes 失败: %v", err)
	}
	// 0.0.0.0/0 从不下发。
	for _, call := range fake.calls {
		for _, a := range call {
			if a == "0.0.0.0/0" {
				t.Fatalf("默认路由被下发: %v", call)
			}
		}
	}
	if len(p.addedRoutes) != 2 {
		t.Fatalf("addedRoutes = %d，期望 2（默认路由不记账）", len(p.addedRoutes))
	}
}

func TestDarwinT02RealAddRoutesEEXISTSkippedNotRecorded(t *testing.T) {
	fake := &darwinT02FakeRunner{err: errors.New("route: writing to routing socket: File exists")}
	p := &darwinPlatform{runner: fake.run, devName: "utun0"}
	routes := []model.Route{{Dest: t02CIDR("10.8.0.0", 24)}}
	if err := p.realAddRoutes(&darwinT02FakeTUN{name: "utun0"}, routes); err != nil {
		t.Fatalf("EEXIST 应视为幂等成功，实际: %v", err)
	}
	if len(fake.calls) != 1 {
		t.Fatalf("执行器调用 = %d，期望 1", len(fake.calls))
	}
	if len(p.addedRoutes) != 0 {
		t.Fatalf("EEXIST 不应记账，addedRoutes = %v", p.addedRoutes)
	}
}

func TestDarwinT02RealAddRoutesFailureReturnsErrTunnelSetup(t *testing.T) {
	fake := &darwinT02FakeRunner{err: errors.New("network is unreachable")}
	p := &darwinPlatform{runner: fake.run, devName: "utun0"}
	err := p.realAddRoutes(&darwinT02FakeTUN{name: "utun0"}, []model.Route{{Dest: t02CIDR("10.8.0.0", 24)}})
	if !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("真失败应返回 ErrTunnelSetup，实际 %v", err)
	}
}

// ---- realApplyPlan ----

func TestDarwinT02RealApplyPlanOrder(t *testing.T) {
	fake := &darwinT02FakeRunner{}
	darwinT02PlanGetHook(fake)
	p := &darwinPlatform{runner: fake.run, devName: "utun3"}
	plan := &RoutePlan{
		RequestedMode: ModeGlobal,
		ExcludeRoutes: []model.Route{
			{Dest: t02CIDR("203.0.113.5", 32)}, // 服务端 /32（切片首项）
			{Dest: t02CIDR("192.168.0.0", 16)}, // LAN 例外
		},
		TunnelRoutes: []model.Route{
			{Dest: t02CIDR("10.8.0.0", 24)},
		},
		DefaultRoute: &model.Route{Dest: t02CIDR("0.0.0.0", 0)},
	}
	if err := p.realApplyPlan(plan); err != nil {
		t.Fatalf("realApplyPlan 失败: %v", err)
	}

	// 取所有 add 调用的 CIDR 序列：例外 → 隧道 → 默认路由最后。
	var addCIDRs []string
	for _, c := range fake.calls {
		if len(c) >= 3 && c[0] == "route" && c[1] == "-n" && c[2] == "add" {
			addCIDRs = append(addCIDRs, c[3])
		}
	}
	// macOS 执行层把 /0 拆成两条 /1：例外 → 隧道 → 默认路由(split /1)最后。
	want := []string{"203.0.113.5/32", "192.168.0.0/16", "10.8.0.0/24", "0.0.0.0/1", "128.0.0.0/1"}
	if !reflect.DeepEqual(addCIDRs, want) {
		t.Fatalf("add 顺序 = %v，期望 %v", addCIDRs, want)
	}
	// (a) 物理网关解析结果已缓存；(e) planRoutes = added。
	if p.excludedGW == nil || p.excludedGW.String() != "192.168.1.1" || p.excludedIface != "en0" {
		t.Fatalf("物理网关缓存 = (%v, %q)，期望 (192.168.1.1, en0)", p.excludedGW, p.excludedIface)
	}
	if len(p.planRoutes) != 5 {
		t.Fatalf("planRoutes = %d，期望 5（含两条 split /1）", len(p.planRoutes))
	}
}

// TestDarwinSplitDefaultRoutes 锁定 split-default 纯函数契约：
// 0.0.0.0/0 必须拆成 0.0.0.0/1 + 128.0.0.0/1 两条 on-link 路由，
// 覆盖整个 IPv4 且前缀更长——这是绕开 macOS configd 拒绝 /0 添加的根因护栏。
func TestDarwinSplitDefaultRoutes(t *testing.T) {
	got := darwinSplitDefaultRoutes("utun4")
	if len(got) != 2 {
		t.Fatalf("split 路由数 = %d，期望 2", len(got))
	}
	want := []string{"0.0.0.0/1", "128.0.0.0/1"}
	for i, r := range got {
		if r.dest.String() != want[i] {
			t.Errorf("第 %d 条 dest = %s，期望 %s", i, r.dest.String(), want[i])
		}
		if r.iface != "utun4" {
			t.Errorf("第 %d 条 iface = %q，期望 utun4", i, r.iface)
		}
		if r.via != nil {
			t.Errorf("第 %d 条 via = %v，期望 nil（on-link）", i, r.via)
		}
	}
	// 守护：绝不能退回单条 0.0.0.0/0（会被 configd 拒绝并被误判幂等）。
	for _, r := range got {
		if r.dest.String() == "0.0.0.0/0" {
			t.Fatal("split 结果含 0.0.0.0/0，macOS 将被 configd 拒绝")
		}
	}
}

// TestDarwinApplyPlanUsesSplitDefault 端到端锁定：ApplyPlan 下发默认路由时
// 走的必须是两条 /1，绝不出现 0.0.0.0/0（否则外网继续走物理网卡）。
func TestDarwinApplyPlanUsesSplitDefault(t *testing.T) {
	fake := &darwinT02FakeRunner{}
	darwinT02PlanGetHook(fake)
	p := &darwinPlatform{runner: fake.run, devName: "utun3"}
	plan := &RoutePlan{
		RequestedMode: ModeGlobal,
		ExcludeRoutes: []model.Route{{Dest: t02CIDR("203.0.113.5", 32)}},
		DefaultRoute:  &model.Route{Dest: t02CIDR("0.0.0.0", 0)},
	}
	if err := p.realApplyPlan(plan); err != nil {
		t.Fatalf("realApplyPlan 失败: %v", err)
	}
	var addCIDRs []string
	for _, c := range fake.calls {
		if len(c) >= 4 && c[0] == "route" && c[1] == "-n" && c[2] == "add" {
			if c[3] == "0.0.0.0/0" {
				t.Fatal("下发了 0.0.0.0/0，macOS 会被 configd 拒绝（外网走物理根因）")
			}
			addCIDRs = append(addCIDRs, c[3])
		}
	}
	want := []string{"203.0.113.5/32", "0.0.0.0/1", "128.0.0.0/1"}
	if !reflect.DeepEqual(addCIDRs, want) {
		t.Fatalf("add CIDR = %v，期望 %v", addCIDRs, want)
	}
	if len(p.planRoutes) != 3 {
		t.Fatalf("planRoutes = %d，期望 3", len(p.planRoutes))
	}
}

func TestDarwinT02RealApplyPlanTunnelRejectsDefault(t *testing.T) {
	fake := &darwinT02FakeRunner{}
	darwinT02PlanGetHook(fake)
	p := &darwinPlatform{runner: fake.run, devName: "utun3"}
	plan := &RoutePlan{
		ExcludeRoutes: []model.Route{{Dest: t02CIDR("203.0.113.5", 32)}},
		TunnelRoutes: []model.Route{
			{Dest: t02CIDR("0.0.0.0", 0)}, // 二次 H1：必须被拒
			{Dest: t02CIDR("10.8.0.0", 24)},
		},
	}
	if err := p.realApplyPlan(plan); err != nil {
		t.Fatalf("realApplyPlan 失败: %v", err)
	}
	for _, c := range fake.calls {
		if len(c) >= 4 && c[2] == "add" && c[3] == "0.0.0.0/0" {
			t.Fatalf("TunnelRoutes 的默认路由被下发: %v", c)
		}
	}
	if len(p.planRoutes) != 2 {
		t.Fatalf("planRoutes = %d，期望 2（服务端 /32 + 隧道 /24）", len(p.planRoutes))
	}
}

func TestDarwinT02RealApplyPlanRollbackReverse(t *testing.T) {
	fake := &darwinT02FakeRunner{}
	darwinT02PlanGetHook(fake)
	// 让 "10.8.0.0/24" 的 add 失败 → 触发回滚。
	fake.hook = func(call []string) ([]byte, error) {
		if len(call) >= 4 && call[0] == "route" && call[1] == "-n" && call[2] == "get" && call[3] == "default" {
			return []byte(darwinT02GetOut), nil
		}
		if len(call) >= 5 && call[2] == "add" && call[3] == "10.8.0.0/24" {
			return []byte("network is unreachable"), errors.New("exit status 1")
		}
		return []byte{}, nil
	}
	p := &darwinPlatform{runner: fake.run, devName: "utun3"}
	oldPlan := []darwinRoute{{dest: t02CIDR("172.16.0.0", 12), iface: "utun3"}}
	p.planRoutes = append([]darwinRoute(nil), oldPlan...) // 失败不得修改
	plan := &RoutePlan{
		ExcludeRoutes: []model.Route{{Dest: t02CIDR("203.0.113.5", 32)}, {Dest: t02CIDR("192.168.0.0", 16)}},
		TunnelRoutes:  []model.Route{{Dest: t02CIDR("10.8.0.0", 24)}},
	}
	if err := p.realApplyPlan(plan); !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("add 失败应返回 ErrTunnelSetup，实际 %v", err)
	}

	// 回滚 delete 顺序应为成功项逆序：192.168.0.0/16 → 203.0.113.5/32。
	var delCIDRs []string
	for _, c := range fake.calls {
		if len(c) >= 4 && c[0] == "route" && c[1] == "-n" && c[2] == "delete" {
			delCIDRs = append(delCIDRs, c[3])
		}
	}
	want := []string{"192.168.0.0/16", "203.0.113.5/32"}
	if !reflect.DeepEqual(delCIDRs, want) {
		t.Fatalf("回滚 delete 顺序 = %v，期望 %v", delCIDRs, want)
	}
	// 失败回滚不修改 planRoutes。
	if !reflect.DeepEqual(p.planRoutes, oldPlan) {
		t.Fatalf("planRoutes 被改动 = %v，期望 %v", p.planRoutes, oldPlan)
	}
}

func TestDarwinT02RealApplyPlanDiffDeletesOnlyOld(t *testing.T) {
	fake := &darwinT02FakeRunner{}
	darwinT02PlanGetHook(fake)
	p := &darwinPlatform{runner: fake.run, devName: "utun3"}

	apply := func(excludes, tunnels []model.Route) {
		t.Helper()
		if err := p.realApplyPlan(&RoutePlan{ExcludeRoutes: excludes, TunnelRoutes: tunnels}); err != nil {
			t.Fatalf("realApplyPlan 失败: %v", err)
		}
	}
	// 计划 A：10.8.0.0/24 + 172.16.0.0/12
	apply(nil, []model.Route{{Dest: t02CIDR("10.8.0.0", 24)}, {Dest: t02CIDR("172.16.0.0", 12)}})
	// 计划 B：保留 172.16.0.0/12，新增 192.168.0.0/16（删差集 10.8.0.0/24）。
	apply(nil, []model.Route{{Dest: t02CIDR("172.16.0.0", 12)}, {Dest: t02CIDR("192.168.0.0", 16)}})

	// 第二轮 delete 只应命中 10.8.0.0/24；新计划在用路由绝不被删。
	var secondRoundDeletes []string
	seenAdds := 0
	for _, c := range fake.calls {
		if len(c) >= 4 && c[0] == "route" && c[2] == "add" {
			seenAdds++
			continue
		}
		if len(c) >= 4 && c[0] == "route" && c[2] == "delete" && seenAdds > 1 {
			secondRoundDeletes = append(secondRoundDeletes, c[3])
		}
	}
	if !reflect.DeepEqual(secondRoundDeletes, []string{"10.8.0.0/24"}) {
		t.Fatalf("第二轮删除 = %v，期望仅 10.8.0.0/24（不误删新计划）", secondRoundDeletes)
	}
	for _, rs := range p.planRoutes {
		if strings.HasPrefix(rs.dest.String(), "10.8.0.0") {
			t.Fatalf("已删差集仍在 planRoutes: %v", rs)
		}
	}
}

// ---- realClearPlan ----

func TestDarwinT02RealClearPlanReverseAndIdempotent(t *testing.T) {
	fake := &darwinT02FakeRunner{}
	p := &darwinPlatform{runner: fake.run, devName: "utun3"}
	p.planRoutes = []darwinRoute{
		{dest: t02CIDR("10.8.0.0", 24), iface: "utun3"},
		{dest: t02CIDR("172.16.0.0", 12), iface: "utun3"},
	}
	if err := p.realClearPlan(); err != nil {
		t.Fatalf("realClearPlan 失败: %v", err)
	}
	if len(fake.calls) != 2 || fake.calls[0][3] != "172.16.0.0/12" || fake.calls[1][3] != "10.8.0.0/24" {
		t.Fatalf("清理调用 = %v，期望逆序 172.16.0.0/12 → 10.8.0.0/24", fake.calls)
	}
	if len(p.planRoutes) != 0 {
		t.Fatalf("planRoutes 未清空: %v", p.planRoutes)
	}
	// 幂等：再清一次无新增调用。
	before := len(fake.calls)
	if err := p.realClearPlan(); err != nil {
		t.Fatalf("二次 realClearPlan 失败: %v", err)
	}
	if len(fake.calls) != before {
		t.Fatalf("二次清理产生了额外调用: %v", fake.calls)
	}
}
