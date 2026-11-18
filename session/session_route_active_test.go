// 逐条路由「真实生效」标志的单测：
//   - Snapshot 注入 mock RouteInspector 后 Active 标志填充；
//   - Deleted 路由固定未生效，不被系统查询结果覆盖；
//   - 查询失败/能力缺失时乐观降级，避免整表误报；
//   - Snapshot() 只读缓存，不随每次 GET /api/status 重复查询。
package session

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/platform"
	"github.com/govpn/ocserv-go-client/policy"
)

// fakeRouteInspector 是可注入的只读路由反查 mock；cidrs=nil 表示查询失败。
type fakeRouteInspector struct {
	cidrs map[string]bool
	calls int
}

func (f *fakeRouteInspector) ActiveRouteCIDRs() map[string]bool {
	f.calls++
	return f.cidrs
}

// newActiveRouteSession 构造带 PolicyManager 的 Session。
// 默认规则含 0.0.0.0/0 与一条内网路由（只读快照场景）；
// 需触发策略变更校验的用例可显式传 routes，避开非 global 策略对默认路由的校验。
func newActiveRouteSession(t *testing.T, routes ...model.Route) *Session {
	t.Helper()
	if len(routes) == 0 {
		routes = []model.Route{
			{Dest: net.IPNet{IP: net.ParseIP("0.0.0.0").To4(), Mask: net.CIDRMask(0, 32)}},
			{Dest: net.IPNet{IP: net.ParseIP("10.10.5.0").To4(), Mask: net.CIDRMask(24, 32)}},
		}
	}
	cfg := config.Default()
	cfg.Server = "vpn.example.com"
	cfg.RouteMode = config.RouteModeTunnelOnly
	s := New(cfg)
	exec := &sessionFakeExecutor{caps: platform.PlatformCapability{
		SourceBasedRouting: true, CanHotSwitchGlobal: true,
	}}
	s.policyMgr = policy.NewManager(exec, policy.ConfigSnapshot{
		ServerRoutes: routes,
		RouteMode:    policy.ModeTunnelOnly,
	})
	s.connServer = "vpn.example.com:443"
	s.connStart = time.Now()
	return s
}

func findRoute(t *testing.T, routes []model.RouteView, cidr string) model.RouteView {
	t.Helper()
	for _, r := range routes {
		if r.CIDR == cidr {
			return r
		}
	}
	t.Fatalf("快照中找不到路由 %s: %v", cidr, routes)
	return model.RouteView{}
}

func TestSnapshotActiveFlagFromInspector(t *testing.T) {
	s := newActiveRouteSession(t)
	ins := &fakeRouteInspector{cidrs: map[string]bool{
		"0.0.0.0/0": true, // 默认路由已落地（用户现象）
	}}
	s.routeInspector = ins
	s.publishSnapshot(true)

	if ins.calls != 1 {
		t.Fatalf("策略变更后应反查一次, 实际 %d 次", ins.calls)
	}
	snap := s.Snapshot()
	if !findRoute(t, snap.Routes, "0.0.0.0/0").Active {
		t.Fatal("系统路由表中存在的默认路由应标 active=true（修复误报待应用）")
	}
	if findRoute(t, snap.Routes, "10.10.5.0/24").Active {
		t.Fatal("系统路由表中不存在的路由应标 active=false")
	}
	// Snapshot 只读缓存：多次 GET 不应再跑反查。
	for i := 0; i < 5; i++ {
		_ = s.Snapshot()
	}
	if ins.calls != 1 {
		t.Fatalf("Snapshot() 不应每次触发反查, 实际 %d 次", ins.calls)
	}
}

func TestAnnotateRouteActivityDeletedAndFallback(t *testing.T) {
	s := newActiveRouteSession(t)
	ins := &fakeRouteInspector{cidrs: map[string]bool{
		"0.0.0.0/0":     true,
		"10.10.5.0/24":  true,
		"172.16.0.0/12": true, // 即使系统里"残留"，Deleted 也必须覆盖为未生效
	}}
	s.routeInspector = ins
	s.refreshActiveCIDRs()

	rules := []model.RouteView{
		{CIDR: "0.0.0.0/0"},
		{CIDR: "10.10.5.0/24", Deleted: true},
		{CIDR: "172.16.0.0/12", Deleted: true},
		{CIDR: "192.168.99.0/24"},
	}
	got := s.annotateRouteActivity(rules)
	if len(got) != len(rules) {
		t.Fatalf("注解后条数不符: %d", len(got))
	}
	if !got[0].Active {
		t.Fatal("查询命中且未删除的路由应为 active=true")
	}
	if got[1].Active || got[2].Active {
		t.Fatal("Deleted 路由必须固定 active=false，不被系统查询覆盖")
	}
	if got[3].Active {
		t.Fatal("查询未命中的路由应为 active=false")
	}
	// 输入未被修改（不污染 PolicyManager 深拷贝视图）。
	if rules[1].Active || rules[3].Active {
		t.Fatal("annotateRouteActivity 不应修改输入切片")
	}
}

func TestActiveRouteFlagOptimisticDegradation(t *testing.T) {
	cases := []struct {
		name string
		ins  platform.RouteInspector
	}{
		{name: "查询失败返回 nil", ins: &fakeRouteInspector{cidrs: nil}},
		{name: "平台未实现能力", ins: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newActiveRouteSession(t)
			s.routeInspector = tc.ins
			s.publishSnapshot(true)
			for _, r := range s.Snapshot().Routes {
				if !r.Active {
					t.Errorf("无可用查询结果时非删除路由应乐观标 active=true, got %s", r.CIDR)
				}
			}
		})
	}
}

func TestDelRouteKeepsActiveFalseForDeletedRule(t *testing.T) {
	s := newActiveRouteSession(t, model.Route{
		Dest: net.IPNet{IP: net.ParseIP("10.10.5.0").To4(), Mask: net.CIDRMask(24, 32)},
	})
	ins := &fakeRouteInspector{cidrs: map[string]bool{"10.10.5.0/24": true}}
	s.routeInspector = ins

	res := s.DelRoute(context.Background(), "10.10.5.0/24")
	if res.Status != string(policy.StatusApplied) {
		t.Fatalf("DelRoute 失败: %+v", res)
	}
	deleted := findRoute(t, s.Snapshot().Routes, "10.10.5.0/24")
	if !deleted.Deleted {
		t.Fatal("服务端下发路由删除后应标 Deleted=true")
	}
	if deleted.Active {
		t.Fatal("标记下次连接删除的路由即使系统里仍能查到，也应显示未生效")
	}
}
