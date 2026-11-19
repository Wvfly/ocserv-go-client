//go:build windows
// +build windows

// Package platform —— 回归测试：d69b525 把 add 改为幂等后引入的 Bug。
//
// 用户真机现象：切到 global_exclude_lan 后 route print 看不到任何路由，
// 而页面（读内存 planRoutes）却显示默认路由一条、状态“部分待重连”。
// 根因：重复应用同一计划时 old 与 added 是同一批路由（幂等命中也会登记到
// added），ApplyPlan 第 4 步无差别删除 old，把新计划仍在用的路由全删了；
// 且 append(old, added...) 让同一条路由登记两份，removeRouteSpec 连带删除。
//
// 本文件守护：重复应用零删除 + planRoutes 去重；切换计划只删差集；
// 差集删除失败保留待下次清理；三元组判据（含 Via 的 4/16 字节表示）。
package platform

import (
	"errors"
	"net"
	"strings"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/govpn/ocserv-go-client/model"
)

// countDeleteCalls 统计 netsh 调用中 delete route 的次数。
func countDeleteCalls(calls []string) int {
	n := 0
	for _, c := range calls {
		if strings.Contains(c, "delete route") {
			n++
		}
	}
	return n
}

// newRerunTestPlatform 构造注入 runner/cmdRunner 的平台桩，并清空 planRoutes
// 避免测试间状态串扰（sync.Map 的键是实例指针）。
func newRerunTestPlatform(runner netshRunner, cmdRunner commandRunner) *windowsPlatform {
	p := &windowsPlatform{
		devName:       "govpn0",
		excludedGW:    net.ParseIP("10.88.36.1").To4(),
		excludedIface: "6",
		runner:        runner,
		cmdRunner:     cmdRunner,
	}
	windowsPlanRoutes.Delete(p)
	return p
}

// mustCIDR 解析 CIDR，失败即终止测试；返回规范化 IPNet。
func mustCIDR(t *testing.T, s string) net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatalf("非法 CIDR %q: %v", s, err)
	}
	return *n
}

// noopCmdRunner 不产生任何 SSH 会话/发现输出，避免引入额外路由干扰断言。
func noopCmdRunner(name string, args ...string) ([]byte, error) { return nil, nil }

// TestApplyPlanTwiceSamePlanNoDelete 复现用户场景：对同一 RoutePlan 连续两次
// ApplyPlan，第二次所有 add 命中“对象已存在”幂等成功。修复前第二次会把
// 第一次登记、新计划仍在用的路由全部 delete（route print 变空）；
// 修复后差集为空，一条都不删，且 planRoutes 去重。真机 BugFix 后登记集
// 不再含网关/SSH 对端 /32 钉住。
func TestApplyPlanTwiceSamePlanNoDelete(t *testing.T) {
	gbkErr, encErr := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("对象已存在。"))
	if encErr != nil {
		t.Fatalf("构造 GBK 错误输出失败: %v", encErr)
	}

	var calls []string
	round := 0 // 0=首次(add 成功)；1=重复应用(add 全部“已存在”)
	runner := func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if round >= 1 && strings.Contains(joined, " add route ") {
			return gbkErr, errors.New("exit status 1")
		}
		return nil, nil
	}
	p := newRerunTestPlatform(runner, noopCmdRunner)

	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	plan := &RoutePlan{
		RequestedMode: ModeGlobalExcludeLAN,
		DefaultRoute:  &model.Route{Dest: def},
		ExcludeRoutes: []model.Route{
			{Dest: mustCIDR(t, "10.0.0.0/8")},
			{Dest: mustCIDR(t, "172.16.0.0/12")},
		},
		TunnelRoutes: []model.Route{
			{Dest: mustCIDR(t, "43.138.189.225/32")},
			{Dest: mustCIDR(t, "8.8.8.8/32")},
			{Dest: mustCIDR(t, "1.1.1.1/32")},
			{Dest: mustCIDR(t, "9.9.9.9/32")},
		},
	}
	// 7 条 = 默认路由 + 2 例外 + 4 隧道（网关 /32 已移除）。
	const wantRoutes = 7

	// ---- 第一次应用：无旧计划，不应删除 ----
	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("第一次 ApplyPlan 失败: %v", err)
	}
	if n := countDeleteCalls(calls); n != 0 {
		t.Fatalf("首次应用（old 为空）不应删除任何路由, delete=%d, calls=%v", n, calls)
	}
	if got := len(p.planRoutes()); got != wantRoutes {
		t.Fatalf("首次应用应登记 %d 条路由, 实际 %d: %v", wantRoutes, got, p.planRoutes())
	}

	// ---- 第二次应用同一计划（用户重复切换）----
	calls = nil
	round = 1
	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("第二次 ApplyPlan 应幂等成功: %v", err)
	}

	// 核心 1：差集为空，不得有任何 delete route 调用。
	if n := countDeleteCalls(calls); n != 0 {
		t.Fatalf("重复应用同一计划不得删除正在使用的路由, delete=%d, calls=%v", n, calls)
	}
	// 核心 2：planRoutes 去重，每条三元组只出现一次。
	routes := p.planRoutes()
	if got := len(routes); got != wantRoutes {
		t.Fatalf("去重后应登记 %d 条路由, 实际 %d: %v", wantRoutes, got, routes)
	}
	for i := 0; i < len(routes); i++ {
		for j := i + 1; j < len(routes); j++ {
			if sameRouteSpec(routes[i], routes[j]) {
				t.Fatalf("路由被重复登记: %v 与 %v", routes[i], routes[j])
			}
		}
	}
	// 核心 3：路由仍在——delete=0 已证明系统路由表未被删；再逐条确认在册。
	wantDests := map[string]bool{
		"0.0.0.0/0":         false,
		"10.0.0.0/8":        false,
		"172.16.0.0/12":     false,
		"43.138.189.225/32": false,
		"8.8.8.8/32":        false,
		"1.1.1.1/32":        false,
		"9.9.9.9/32":        false,
	}
	for _, rs := range routes {
		// 捕获力：网关 /32 钉住不得再被登记。
		if rs.Dest.String() == "10.88.36.1/32" {
			t.Errorf("不应再登记网关 /32 钉住, 实际 %v", routes)
		}
		if _, ok := wantDests[rs.Dest.String()]; ok {
			wantDests[rs.Dest.String()] = true
		}
	}
	for dest, ok := range wantDests {
		if !ok {
			t.Errorf("路由 %s 应仍在 planRoutes 中, 实际 %v", dest, routes)
		}
	}
	// 幂等命中是正常状态，不应产生 partial 降级警告。
	if got := p.ApplyWarnings(); len(got) != 0 {
		t.Fatalf("重复应用同一计划不应产生警告, 实际 %v", got)
	}
}

// TestApplyPlanSwitchDeletesOnlyDifference 切换计划（新计划比旧计划少一条
// 路由）时只删除差集路由，共用路由必须原样保留。修复前的无差别删除会把
// 共用路由也删掉，导致热切换后策略失效。
func TestApplyPlanSwitchDeletesOnlyDifference(t *testing.T) {
	var calls []string
	runner := func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return nil, nil
	}
	p := newRerunTestPlatform(runner, noopCmdRunner)

	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	lan := mustCIDR(t, "10.0.0.0/8")
	r1 := mustCIDR(t, "43.138.189.225/32")
	r2 := mustCIDR(t, "8.8.8.8/32")
	r3 := mustCIDR(t, "9.9.9.9/32") // 仅旧计划需要，切换后应被删

	base := RoutePlan{
		RequestedMode: ModeGlobalExcludeLAN,
		DefaultRoute:  &model.Route{Dest: def},
		ExcludeRoutes: []model.Route{{Dest: lan}},
	}
	planA := base
	planA.TunnelRoutes = []model.Route{{Dest: r1}, {Dest: r2}, {Dest: r3}}
	planB := base
	planB.TunnelRoutes = []model.Route{{Dest: r1}, {Dest: r2}} // 去掉 r3

	// 旧计划 5 条 = 默认路由 + LAN + r1 + r2 + r3（网关 /32 已移除）。
	if err := p.ApplyPlan(&planA); err != nil {
		t.Fatalf("应用旧计划失败: %v", err)
	}
	if got := len(p.planRoutes()); got != 5 {
		t.Fatalf("旧计划应登记 5 条, 实际 %d: %v", got, p.planRoutes())
	}

	// 切换到新计划。
	calls = nil
	if err := p.ApplyPlan(&planB); err != nil {
		t.Fatalf("应用新计划失败: %v", err)
	}

	deletes := make([]string, 0)
	for _, c := range calls {
		if strings.Contains(c, "delete route") {
			deletes = append(deletes, c)
		}
	}
	if len(deletes) != 1 {
		t.Fatalf("切换计划应只删 1 条差集路由, 实际 %d: %v", len(deletes), deletes)
	}
	if !strings.Contains(deletes[0], r3.String()) {
		t.Fatalf("应只删除不再需要的 %s, 实际删除: %s", r3.String(), deletes[0])
	}
	// 共用路由一条都不能被删。
	shared := []string{def.String(), lan.String(), r1.String(), r2.String()}
	for _, s := range shared {
		for _, d := range deletes {
			if strings.Contains(d, s) {
				t.Errorf("共用路由 %s 不得被删除: %s", s, d)
			}
		}
	}
	// planRoutes 应只剩新计划的 4 条，且不含差集路由。
	routes := p.planRoutes()
	if got := len(routes); got != 4 {
		t.Fatalf("新计划应登记 4 条, 实际 %d: %v", got, routes)
	}
	for _, rs := range routes {
		if rs.Dest.String() == r3.String() {
			t.Fatalf("差集路由 %s 应从 planRoutes 移除", r3.String())
		}
		if rs.Dest.String() == "10.88.36.1/32" {
			t.Fatalf("不应再登记网关 /32 钉住: %v", routes)
		}
	}
}

// TestApplyPlanDeleteFailureKeepsOldRoute 差集路由删除真失败（非幂等场景）时，
// 必须保留在 planRoutes 中供 ClearPlan 下次清理，不得丢弃登记；ApplyPlan
// 仅告警、不返回错误（保留 270-274 行原语义）。
func TestApplyPlanDeleteFailureKeepsOldRoute(t *testing.T) {
	runner := func(args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "delete route 9.9.9.9/32") {
			return []byte("Access is denied.\r\n"), errors.New("exit status 1")
		}
		return nil, nil
	}
	p := newRerunTestPlatform(runner, noopCmdRunner)

	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	lan := mustCIDR(t, "10.0.0.0/8")
	r1 := mustCIDR(t, "43.138.189.225/32")
	r2 := mustCIDR(t, "8.8.8.8/32")
	r3 := mustCIDR(t, "9.9.9.9/32")

	base := RoutePlan{
		RequestedMode: ModeGlobalExcludeLAN,
		DefaultRoute:  &model.Route{Dest: def},
		ExcludeRoutes: []model.Route{{Dest: lan}},
	}
	planA := base
	planA.TunnelRoutes = []model.Route{{Dest: r1}, {Dest: r2}, {Dest: r3}}
	planB := base
	planB.TunnelRoutes = []model.Route{{Dest: r1}, {Dest: r2}}

	if err := p.ApplyPlan(&planA); err != nil {
		t.Fatalf("应用旧计划失败: %v", err)
	}
	if err := p.ApplyPlan(&planB); err != nil {
		t.Fatalf("删除失败仅应告警，不应让 ApplyPlan 失败: %v", err)
	}
	// 删除失败的差集路由仍登记，待下次 ClearPlan 清理。
	found := false
	for _, rs := range p.planRoutes() {
		if rs.Dest.String() == r3.String() {
			found = true
		}
	}
	if !found {
		t.Fatalf("删除失败的差集路由 %s 应保留在 planRoutes 待下次清理, 实际 %v", r3.String(), p.planRoutes())
	}
}

// TestRouteSpecTripleDedup 验证三元组判据：Via 的 4/16 字节表示等价，
// 接口或目标不同则不判为同一条；dedupRouteSpecs 去重且保留首次顺序。
func TestRouteSpecTripleDedup(t *testing.T) {
	mk := func(cidr, iface, via string) routeSpec {
		return routeSpec{Dest: mustCIDR(t, cidr), OnInterface: iface, Via: net.ParseIP(via)}
	}
	r1 := mk("10.0.0.0/8", "6", "10.88.36.1")
	r1v4 := r1
	r1v4.Via = net.ParseIP("10.88.36.1").To4() // 4 字节表示，应与 r1 等价
	diffIface := mk("10.0.0.0/8", "7", "10.88.36.1")
	diffDest := mk("10.1.0.0/16", "6", "10.88.36.1")

	if !sameRouteSpec(r1, r1v4) {
		t.Error("Via 的 4/16 字节表示应判为同一条路由")
	}
	if containsRouteSpec([]routeSpec{r1}, diffIface) {
		t.Error("接口不同不应判为同一条路由")
	}
	if containsRouteSpec([]routeSpec{r1}, diffDest) {
		t.Error("目标不同不应判为同一条路由")
	}
	got := dedupRouteSpecs([]routeSpec{r1, r1v4, diffIface, diffDest, r1})
	if len(got) != 3 {
		t.Fatalf("去重后应为 3 条, 实际 %d: %v", len(got), got)
	}
	if !sameRouteSpec(got[0], r1) || !sameRouteSpec(got[1], diffIface) || !sameRouteSpec(got[2], diffDest) {
		t.Fatalf("去重应保留首次出现顺序: %v", got)
	}
}
