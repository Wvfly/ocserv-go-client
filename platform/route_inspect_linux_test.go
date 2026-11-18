//go:build linux
// +build linux

// Linux 只读路由反查单测：复用既有 fakeLinkOperator 注入 netlink dump 结果。
package platform

import (
	"errors"
	"net"
	"testing"

	"github.com/vishvananda/netlink"
)

func inspectMustCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatalf("解析测试 CIDR %q 失败: %v", s, err)
	}
	return n
}

func TestLinuxActiveRouteCIDRs(t *testing.T) {
	fake := &fakeLinkOperator{routes: []netlink.Route{
		{Dst: inspectMustCIDR(t, "0.0.0.0/0"), Table: 101},    // global 策略表
		{Dst: inspectMustCIDR(t, "10.10.5.0/24"), Table: 254}, // main 表
		{Dst: nil}, // 无目标网段的路由应跳过
	}}
	p := &linuxPlatform{ops: fake}
	got := p.ActiveRouteCIDRs()
	if !got["0.0.0.0/0"] {
		t.Fatalf("策略表 101 的默认路由也应被查到: %v", got)
	}
	if !got["10.10.5.0/24"] {
		t.Fatalf("main 表路由应被查到: %v", got)
	}
	if len(got) != 2 {
		t.Fatalf("只应包含两条有效 CIDR, got=%v", got)
	}
	if got["172.16.0.0/12"] {
		t.Fatalf("不存在的 CIDR 不应被标记为生效: %v", got)
	}
	// RouteList 是只读 dump：不得触发 RouteAdd/RouteDel。
	for _, c := range fake.calls {
		if c == "RouteAdd" || c == "RouteDel" {
			t.Fatalf("反查执行了写操作: %v", fake.calls)
		}
	}
}

func TestLinuxActiveRouteCIDRsFailure(t *testing.T) {
	p := &linuxPlatform{ops: &fakeLinkOperator{routeErr: errors.New("netlink dump 失败")}}
	if got := p.ActiveRouteCIDRs(); got != nil {
		t.Fatalf("查询失败应返回 nil 供上层降级, got=%v", got)
	}
}
