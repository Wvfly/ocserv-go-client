//go:build windows
// +build windows

// Package platform —— 默认路由 metric 回归测试（用户真机 route print 现象）。
//
// 现象：切到 global_exclude_lan 后 Windows 有两条等长 /0 默认路由——物理网卡
// metric=45、VPN TUN metric=257。Windows 等长前缀按 metric 小者优先，流量全走
// 物理网卡，VPN 不通。
//
// 根因：netsh add route 不带 metric 时系统按链路速度自动算出 257；ConfigureAddress
// 里的 set interface metric=1 是"接口 metric"，不会同步到"路由 metric"（两者是
// 不同概念），所以必须在 add route 命令上显式写 metric=1。
//
// 本文件守护两条加默认路由路径都显式携带 metric=1，且只有默认路由携带；
// delete 路径不带 metric（metric 不是路由身份的一部分）。
package platform

import (
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/govpn/ocserv-go-client/model"
)

func defaultDest() net.IPNet {
	return net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
}

// TestBuildRouteArgsWithMetric 构造器级：仅 add 附加 metric，位置在接口/nexthop 之后；
// delete 与非正 metric 一律不附加。
func TestBuildRouteArgsWithMetric(t *testing.T) {
	// on-link（无 nexthop）：metric 直接跟在接口名后。
	onLink := buildRouteArgsWithMetric("add", "0.0.0.0/0", "govpn0", "", defaultRouteMetric)
	wantOnLink := []string{"interface", "ipv4", "add", "route", "0.0.0.0/0", `"govpn0"`, "metric=1"}
	if !reflect.DeepEqual(onLink, wantOnLink) {
		t.Fatalf("on-link 默认路由带 metric 不符\n got=%v\nwant=%v", onLink, wantOnLink)
	}
	// 带 nexthop：metric 跟在 nexthop 之后。
	withVia := buildRouteArgsWithMetric("add", "0.0.0.0/0", "6", "192.168.1.1", defaultRouteMetric)
	wantVia := []string{"interface", "ipv4", "add", "route", "0.0.0.0/0", "6", "192.168.1.1", "metric=1"}
	if !reflect.DeepEqual(withVia, wantVia) {
		t.Fatalf("带 nexthop 默认路由带 metric 不符\n got=%v\nwant=%v", withVia, wantVia)
	}
	// delete 按 prefix+iface+nexthop 匹配，带 metric 反而删不掉，必须保持原样。
	del := buildRouteArgsWithMetric("delete", "0.0.0.0/0", "govpn0", "", defaultRouteMetric)
	wantDel := []string{"interface", "ipv4", "delete", "route", "0.0.0.0/0", `"govpn0"`}
	if !reflect.DeepEqual(del, wantDel) {
		t.Fatalf("delete 不得带 metric\n got=%v\nwant=%v", del, wantDel)
	}
	// metric<=0 退化为原行为；非法接口名仍被拒绝（注入防护不放松）。
	if got := buildRouteArgsWithMetric("add", "0.0.0.0/0", "govpn0", "", 0); len(got) != 6 {
		t.Fatalf("metric<=0 应不附加 metric: %v", got)
	}
	if got := buildRouteArgsWithMetric("add", "0.0.0.0/0", `bad"name`, "", defaultRouteMetric); got != nil {
		t.Fatalf("非法接口名应被拒绝: %v", got)
	}
}

// TestAddRoutesOnlyDefaultRouteHasMetric 路径二（建连期）：默认路由带 metric=1，
// 具体网段走 TUN 不带 metric；网关 /32 例外已彻底移除（SSH 红线不变）。
func TestAddRoutesOnlyDefaultRouteHasMetric(t *testing.T) {
	// 故意保留网关与原接口缓存：即使二者存在，AddRoutes 也不得生成 gw/32。
	p := &windowsPlatform{
		devName:       "govpn0",
		excludedGW:    net.ParseIP("10.88.36.1").To4(),
		excludedIface: "6",
	}
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return nil, nil
	}
	gwSpecific := model.Route{Dest: net.IPNet{IP: net.ParseIP("8.8.8.8").To4(), Mask: net.CIDRMask(32, 32)}}
	dev := &wintunTUN{name: "govpn0"}
	if err := p.AddRoutes(dev, []model.Route{{Dest: defaultDest()}, gwSpecific}); err != nil {
		t.Fatalf("AddRoutes 失败: %v", err)
	}
	want := []string{
		`interface ipv4 add route 0.0.0.0/0 "govpn0" metric=1`,
		`interface ipv4 add route 8.8.8.8/32 "govpn0"`,
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("AddRoutes 调用序列不符（只有默认路由应带 metric，且无网关 /32）\n got=%v\nwant=%v", calls, want)
	}
	for _, c := range calls {
		if strings.Contains(c, "10.88.36.1/32") {
			t.Fatalf("建连期不得添加网关 /32 例外: %s", c)
		}
	}
	// routeSpec 不含 metric：Restore 逆序删除仍按三元组，不得带 metric。
	calls = nil
	if err := p.Restore(); err != nil {
		t.Fatalf("Restore 失败: %v", err)
	}
	for _, c := range calls {
		if strings.Contains(c, "metric=") {
			t.Fatalf("delete 路由不得带 metric: %s", c)
		}
	}
}

// TestApplyPlanOnlyDefaultRouteHasMetric 路径一（策略应用）：默认路由带 metric=1，
// LAN 例外、隧道具体网段都不带；真机 BugFix 后不再添加网关/SSH 对端 /32 钉住；
// ClearPlan 的 delete 也不带，且仍能删除默认路由。
func TestApplyPlanOnlyDefaultRouteHasMetric(t *testing.T) {
	p := &windowsPlatform{
		devName:       "govpn0",
		excludedGW:    net.ParseIP("10.88.36.1").To4(),
		excludedIface: "6",
	}
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) {
		t.Error("ApplyPlan 不应再调用外部命令扫 SSH 对端（netstat）")
		return nil, nil
	}
	plan := &RoutePlan{
		RequestedMode: ModeGlobalExcludeLAN,
		DefaultRoute:  &model.Route{Dest: defaultDest()},
		ExcludeRoutes: []model.Route{
			{Dest: net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)}},
		},
		TunnelRoutes: []model.Route{
			{Dest: net.IPNet{IP: net.ParseIP("43.138.189.225").To4(), Mask: net.CIDRMask(32, 32)}},
		},
	}
	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("ApplyPlan 失败: %v", err)
	}

	defaultFound := false
	for _, c := range calls {
		if !strings.Contains(c, " add route ") {
			continue
		}
		// 真机 BugFix：不得再出现网关/SSH 对端 /32 钉住。
		if strings.Contains(c, "10.88.36.1/32") || strings.Contains(c, "10.0.1.115/32") {
			t.Fatalf("不应添加网关/SSH 对端 /32 钉住: %s", c)
		}
		if strings.Contains(c, "add route 0.0.0.0/0") {
			defaultFound = true
			if c != `interface ipv4 add route 0.0.0.0/0 "govpn0" metric=1` {
				t.Fatalf("默认路由必须显式带 metric=1: %s", c)
			}
		} else if strings.Contains(c, "metric=") {
			t.Fatalf("非默认路由不得带 metric（SSH 红线/例外路由优先级不可变）: %s", c)
		}
	}
	if !defaultFound {
		t.Fatalf("未找到默认路由 add 调用: %v", calls)
	}

	// 幂等识别不受影响：默认路由带 metric 的 add 命中“对象已存在”仍视为成功、不回滚。
	gbkErr, encErr := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("对象已存在。"))
	if encErr != nil {
		t.Fatalf("构造 GBK 错误输出失败: %v", encErr)
	}
	p2 := &windowsPlatform{devName: "govpn0", excludedGW: net.ParseIP("10.88.36.1").To4(), excludedIface: "6"}
	p2Calls := []string{}
	p2.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		p2Calls = append(p2Calls, joined)
		if strings.Contains(joined, "add route") {
			return gbkErr, errors.New("exit status 1")
		}
		return nil, nil
	}
	p2.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }
	if err := p2.ApplyPlan(plan); err != nil {
		t.Fatalf("带 metric 的默认路由“对象已存在”应幂等成功: %v", err)
	}
	for _, c := range p2Calls {
		if strings.Contains(c, "delete route") {
			t.Fatalf("幂等命中不得回滚: %v", p2Calls)
		}
	}

	// ClearPlan 删除路径不带 metric，且仍能按三元组删掉默认路由。
	calls = nil
	if err := p.ClearPlan(); err != nil {
		t.Fatalf("ClearPlan 失败: %v", err)
	}
	for _, c := range calls {
		if strings.Contains(c, "metric=") {
			t.Fatalf("delete 路由不得带 metric: %s", c)
		}
	}
	if !strings.Contains(strings.Join(calls, "\n"), `delete route 0.0.0.0/0 "govpn0"`) {
		t.Fatalf("ClearPlan 应能删除默认路由（三元组不含 metric）: %v", calls)
	}
}
