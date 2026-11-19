// 主表默认路由方案的纯决策单测：无 build tag、无 root、无内核依赖，Windows/Linux 均可实跑。
// 重点守护本方案最容易出错且出错即断网的三件事：
//
//	① 下发顺序（例外 → 隧道网段 → 最后默认路由）；
//	② 默认路由必须显式带 tunIndex 与 metric=50（netlink 字段 Priority）；
//	③ 「用户物理默认路由绝不可误删」的判据不能被削弱（变异测试思维：改一项即应失败）。
package platform

import (
	"net"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/govpn/ocserv-go-client/model"
)

func mainTableTestPlan(serverIP net.IP) *RoutePlan {
	plan := BuildPlan(ModeGlobalExcludeLAN,
		[]model.Route{testRoute("10.10.5.0/24", nil)},
		nil,
		[]string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		net.ParseIP("172.25.0.6").To4(),
		net.ParseIP("192.168.146.30").To4(),
		net.ParseIP("192.168.146.2").To4(),
		serverIP,
		PlatformCapability{SourceBasedRouting: true, CanHotSwitchGlobal: true, PreferMainTableDefault: true})
	return &plan
}

// TestBuildMainTableOpsOrderAndAttributes 验证严格顺序与关键属性。
// 变异测试：把默认路由挪到例外之前、去掉 metric、把 LinkIndex 设 0，本测试均会失败。
func TestBuildMainTableOpsOrderAndAttributes(t *testing.T) {
	serverIP := net.ParseIP("203.0.113.9").To4()
	physGW := net.ParseIP("192.168.146.2").To4()
	plan := mainTableTestPlan(serverIP)

	const (
		physIndex = 7
		tunIndex  = 42
	)
	ops := buildMainTableOps(plan, physGW, physIndex, tunIndex)

	// 顺序：服务端/32 → 3 条 LAN 例外 → 1 条隧道网段 → 默认路由（必须最后）。
	wantKinds := []string{"exclude", "exclude", "exclude", "exclude", "tunnel", "default"}
	if len(ops) != len(wantKinds) {
		t.Fatalf("操作数量 = %d, 期望 %d: %+v", len(ops), len(wantKinds), ops)
	}
	for i, want := range wantKinds {
		if ops[i].Kind != want {
			t.Fatalf("ops[%d].Kind = %q, 期望 %q（下发顺序错误会导致控制通道被劫持）", i, ops[i].Kind, want)
		}
	}

	// ① 服务端 /32 必须排第一，且钉物理网关 + 物理出接口。
	first := ops[0].Route
	if first.Dst == nil || first.Dst.String() != "203.0.113.9/32" {
		t.Fatalf("服务端 /32 必须为首条例外, 实际 %v", first.Dst)
	}
	if first.Gw == nil || !first.Gw.Equal(physGW) {
		t.Fatalf("服务端 /32 必须走物理网关 %v, 实际 %v", physGW, first.Gw)
	}
	if first.LinkIndex != physIndex {
		t.Fatalf("服务端 /32 必须带物理出接口 index=%d, 实际 %d", physIndex, first.LinkIndex)
	}

	// ② LAN 例外同样钉物理网关 + 物理出接口。
	for i, op := range ops[1:4] {
		r := op.Route
		if r.Gw == nil || !r.Gw.Equal(physGW) {
			t.Errorf("LAN 例外 ops[%d] 未钉物理网关: %v", i+1, r.Gw)
		}
		if r.LinkIndex != physIndex {
			t.Errorf("LAN 例外 ops[%d] LinkIndex=%d, 期望 %d", i+1, r.LinkIndex, physIndex)
		}
	}

	// ③ 隧道具体网段走 TUN。
	tunnel := ops[4].Route
	if tunnel.LinkIndex != tunIndex || tunnel.Dst == nil || tunnel.Dst.String() != "10.10.5.0/24" {
		t.Fatalf("隧道路由应走 TUN index=%d, 实际 %+v", tunIndex, tunnel)
	}

	// ④ 默认路由必须在最后，且同时带 tunIndex 与 metric=50、无网关（on-link dev TUN）。
	def := ops[5].Route
	if def.Dst == nil || def.Dst.String() != "0.0.0.0/0" {
		t.Fatalf("最后一条必须是默认路由, 实际 %v", def.Dst)
	}
	if def.LinkIndex != tunIndex {
		t.Fatalf("默认路由必须显式带 tunIndex=%d（多网卡否则 no such device）, 实际 %d", tunIndex, def.LinkIndex)
	}
	if def.Priority != MainTableDefaultMetric {
		t.Fatalf("默认路由 metric(Priority)=%d, 期望 %d", def.Priority, MainTableDefaultMetric)
	}
	if def.Gw != nil {
		t.Fatalf("本项目默认路由是 on-link dev TUN, 不得带网关（否则会与用户物理默认路由混淆）: %v", def.Gw)
	}
}

// TestBuildMainTableOpsGuards 覆盖无默认路由计划、metric 兜底、TunnelRoutes 混入默认路由的过滤。
func TestBuildMainTableOpsGuards(t *testing.T) {
	noDefault := RoutePlan{RequestedMode: ModeTunnelOnly, TunnelRoutes: []model.Route{testRoute("10.0.0.0/8", nil)}}
	if got := buildMainTableOps(&noDefault, nil, 7, 42); got != nil {
		t.Fatalf("无 DefaultRoute 的计划不应产出主表操作: %+v", got)
	}
	if got := buildMainTableOps(nil, nil, 7, 42); got != nil {
		t.Fatalf("nil 计划不应产出主表操作: %+v", got)
	}

	// metric 缺省时必须兜底为 50，不能把优先级交给内核自动计算。
	plan := mainTableTestPlan(nil)
	plan.DefaultRouteMetric = 0
	plan.TunnelRoutes = append(plan.TunnelRoutes, testRoute("0.0.0.0/0", nil)) // 模拟服务端误下发默认路由
	ops := buildMainTableOps(plan, net.ParseIP("192.168.146.2").To4(), 7, 42)
	if len(ops) == 0 {
		t.Fatal("应产出操作")
	}
	last := ops[len(ops)-1]
	if last.Kind != "default" || last.Route.Priority != MainTableDefaultMetric {
		t.Fatalf("默认路由应为最后一条且 metric 兜底为 %d: %+v", MainTableDefaultMetric, last)
	}
	for i, op := range ops {
		if op.Kind != "default" && op.Route.Dst != nil && op.Route.Dst.String() == "0.0.0.0/0" {
			t.Fatalf("ops[%d] 非默认路由位置混入 0.0.0.0/0（H1 二次防线失效）", i)
		}
	}
}

// TestIsProjectTunnelDefaultStrict 是「绝不碰用户默认路由」判据的变异测试：
// 任一硬闸被削弱（网关、出接口、表号、目标）都必须返回 false。
func TestIsProjectTunnelDefaultStrict(t *testing.T) {
	const tunIndex = 42
	defDst := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	lanDst := net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)}

	cases := []struct {
		name  string
		route *netlink.Route
		want  bool
	}{
		{"本项目 TUN 默认路由", &netlink.Route{Dst: &defDst, LinkIndex: tunIndex, Priority: 50}, true},
		{"用户物理默认路由(带网关)", &netlink.Route{Dst: &defDst, LinkIndex: tunIndex, Gw: net.ParseIP("192.168.1.1")}, false},
		{"LinkIndex 为 0", &netlink.Route{Dst: &defDst, LinkIndex: 0}, false},
		{"LinkIndex 指向别的网卡", &netlink.Route{Dst: &defDst, LinkIndex: 9}, false},
		{"非 main 表", &netlink.Route{Dst: &defDst, LinkIndex: tunIndex, Table: 101}, false},
		{"非默认目标", &netlink.Route{Dst: &lanDst, LinkIndex: tunIndex}, false},
		{"无目标", &netlink.Route{LinkIndex: tunIndex}, false},
		{"nil 路由", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isProjectTunnelDefault(tc.route, tunIndex); got != tc.want {
				t.Fatalf("isProjectTunnelDefault = %t, 期望 %t: %+v", got, tc.want, tc.route)
			}
		})
	}
}

// TestPlanSnapshotMainTableDefaultCleanable 验证 Linux 主表方案的默认路由可被 rescue 精确清理，
// 同时服务端 /32 与 LAN 例外仍按 Origin 区分记录。
func TestPlanSnapshotMainTableDefaultCleanable(t *testing.T) {
	plan := mainTableTestPlan(net.ParseIP("203.0.113.9").To4())
	snap := PlanSnapshotFromPlan(plan,
		net.ParseIP("172.25.0.6").To4(), net.ParseIP("192.168.146.30").To4(),
		net.ParseIP("192.168.146.2").To4(), net.ParseIP("203.0.113.9").To4())
	if !snap.TunnelDefaultRoute {
		t.Fatal("Linux 主表方案应标记 TunnelDefaultRoute=true")
	}
	origins := map[string]int{}
	for _, r := range snap.MainRoutes {
		origins[r.Origin]++
		if strings.Contains(r.DestCIDR, "0.0.0.0/0") && r.Origin != "tunnel-default" {
			t.Errorf("默认路由只能以 tunnel-default 来源记录: %+v", r)
		}
	}
	if origins["tunnel-default"] != 1 || origins["server-pin"] != 1 || origins["lan-exclude"] != 3 {
		t.Fatalf("快照 Origin 统计异常: %+v (routes=%+v)", origins, snap.MainRoutes)
	}
	for _, other := range snap.OtherRoutes {
		if strings.Contains(other, "禁止清理") {
			t.Fatal("Linux 新建的 TUN 默认路由不应标为禁止清理")
		}
	}
}
