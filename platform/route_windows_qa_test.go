//go:build windows
// +build windows

// Package platform —— global 降级策略的执行回归测试。
// 真机 BugFix：ApplyPlan 不再添加网关 /32 与 SSH 对端 /32 钉住
// （这类更精确的 /32 会压过 LAN 例外 /16，导致内网主机不通）；
// 自动路由严格对齐用户手工方案：服务端/32 + LAN 例外 + 默认路由。
package platform

import (
	"errors"
	"net"
	"strings"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/govpn/ocserv-go-client/model"
)

// TestApplyPlanNeverPinsGatewayOrSSHPeers 真机 BugFix 回归：ApplyPlan 不得再
// 添加物理网关 /32 与 SSH 对端 /32 钉住——这类更精确的 /32 会压过 LAN 例外 /16
// （真机 192.168.146.129/32 压过 192.168.0.0/16），导致内网主机 ping 不通。
// 默认路由仍须落地，且不应产生降级警告或回滚。带捕获力：把两类 /32 钉住逻辑
// 任意一条加回，本用例立即失败。
func TestApplyPlanNeverPinsGatewayOrSSHPeers(t *testing.T) {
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
	// 注入一条已建立的 SSH 会话：若 netstat 扫对端钉住被误加回，会 add 10.0.1.115/32。
	cmdCalled := false
	p.cmdRunner = func(name string, args ...string) ([]byte, error) {
		cmdCalled = true
		return []byte("TCP 192.168.1.10:51234 10.0.1.115:22 ESTABLISHED 1234\n"), nil
	}

	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	plan := &RoutePlan{RequestedMode: ModeGlobalExcludeLAN, DefaultRoute: &model.Route{Dest: def}}
	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("ApplyPlan 不应失败: %v", err)
	}

	// 默认路由仍须落地（全局代理真正生效）。
	foundDefault := false
	for _, c := range calls {
		if strings.Contains(c, "add route 0.0.0.0/0") && strings.Contains(c, `"govpn0"`) {
			foundDefault = true
		}
		// 捕获力：任何物理网关 /32 或 SSH 对端 /32 的 add 都算回归。
		if strings.Contains(c, "10.88.36.1/32") || strings.Contains(c, "10.0.1.115/32") {
			t.Fatalf("不应再添加网关/SSH 对端 /32 钉住: %s", c)
		}
		if strings.Contains(c, "delete route") {
			t.Fatalf("无失败不应回滚, calls=%v", calls)
		}
	}
	if !foundDefault {
		t.Fatalf("默认路由应仍被添加, calls=%v", calls)
	}
	// netstat 扫 SSH 会话的入口也应整体移除。
	if cmdCalled {
		t.Fatal("ApplyPlan 不应再调用外部命令扫 SSH 会话（netstat）")
	}
	// 网关例外 best-effort 降级路径已随网关 /32 一起移除，不应再产生警告。
	if got := p.ApplyWarnings(); len(got) != 0 {
		t.Fatalf("不应产生网关/对端降级警告, 实际 %v", got)
	}

	p.clearWarnings()
	if len(p.ApplyWarnings()) != 0 {
		t.Fatal("clearWarnings 后应无残留警告")
	}
}

// TestApplyPlanRejectsDefaultInTunnelRoutes 守护 Windows 侧 H1 二次拦截：
// best-effort 降级只允许 DefaultRoute 承载 0.0.0.0/0；TunnelRoutes 中混入的
// 默认路由绝不能被加进主表走 TUN（会劫持 SSH 回包）。
func TestApplyPlanRejectsDefaultInTunnelRoutes(t *testing.T) {
	p := &windowsPlatform{
		devName:       "govpn0",
		excludedGW:    net.ParseIP("192.168.1.1").To4(),
		excludedIface: "12",
	}
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	lan := net.IPNet{IP: net.ParseIP("10.10.0.0").To4(), Mask: net.CIDRMask(16, 32)}
	plan := &RoutePlan{
		RequestedMode: ModeGlobal,
		DefaultRoute:  &model.Route{Dest: def},
		TunnelRoutes:  []model.Route{{Dest: def}, {Dest: lan}}, // 服务端误下发的裸默认路由
	}
	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("ApplyPlan 失败: %v", err)
	}

	defaultAdds, lanAdds := 0, 0
	for _, c := range calls {
		if !strings.Contains(c, "add route") {
			continue
		}
		if strings.Contains(c, "add route 0.0.0.0/0") {
			defaultAdds++
		}
		if strings.Contains(c, "add route 10.10.0.0/16") {
			lanAdds++
		}
	}
	if defaultAdds != 1 {
		t.Fatalf("默认路由只能由 DefaultRoute 添加 1 次, 实际 %d 次: %v", defaultAdds, calls)
	}
	for _, c := range calls {
		if strings.Contains(c, "add route 0.0.0.0/0") && !strings.Contains(c, `"govpn0"`) {
			t.Fatalf("0.0.0.0/0 只能走 TUN 的 DefaultRoute，不得来自 TunnelRoutes: %s", c)
		}
	}
	if lanAdds != 1 {
		t.Fatalf("TunnelRoutes 中的非默认网段仍应落地, 实际 %d 次: %v", lanAdds, calls)
	}
}

// TestApplyPlanDefaultRouteAlreadyExistsIdempotent 现场回归：中文 Windows 下
// netsh add route 0.0.0.0/0 报 GBK“对象已存在。”时，必须幂等成功——
// 不回滚、不置 failed，页面 apply_status 才不会是 failed 且规则表不为空。
func TestApplyPlanDefaultRouteAlreadyExistsIdempotent(t *testing.T) {
	p := &windowsPlatform{
		devName:       "govpn0",
		excludedGW:    net.ParseIP("10.88.36.1").To4(),
		excludedIface: "6",
	}
	gbkErr, encErr := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("对象已存在。"))
	if encErr != nil {
		t.Fatalf("构造 GBK 错误输出失败: %v", encErr)
	}
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.Contains(joined, "add route 0.0.0.0/0") {
			return gbkErr, errors.New("exit status 1")
		}
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	plan := &RoutePlan{RequestedMode: ModeGlobalExcludeLAN, DefaultRoute: &model.Route{Dest: def}}
	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("“对象已存在”应幂等成功，ApplyPlan 不应失败: %v", err)
	}
	// 幂等命中不得回滚：否则会把已存在的默认路由删掉，全局代理又失效。
	for _, c := range calls {
		if strings.Contains(c, "delete route") {
			t.Fatalf("幂等成功不得回滚, calls=%v", calls)
		}
	}
	// 登记到 planRoutes 供 ClearPlan 断开时统一清理。
	foundDefault := false
	for _, rs := range p.planRoutes() {
		if rs.Dest.String() == "0.0.0.0/0" && rs.OnInterface == "govpn0" {
			foundDefault = true
		}
	}
	if !foundDefault {
		t.Fatalf("已存在的默认路由应登记供清理, planRoutes=%v", p.planRoutes())
	}
	// 幂等命中是正常状态，不应产生 partial 降级警告。
	if got := p.ApplyWarnings(); len(got) != 0 {
		t.Fatalf("幂等成功不应产生降级警告, 实际 %v", got)
	}
}

// TestApplyPlanDefaultRouteAlreadyExistsEnglish 英文系统 “The object already exists.”
// 同样按幂等成功处理（跨区域版本兼容）。
func TestApplyPlanDefaultRouteAlreadyExistsEnglish(t *testing.T) {
	p := &windowsPlatform{devName: "govpn0"}
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.Contains(joined, "add route 0.0.0.0/0") {
			return []byte("The object already exists.\r\n"), errors.New("exit status 1")
		}
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	plan := &RoutePlan{RequestedMode: ModeGlobal, DefaultRoute: &model.Route{Dest: def}}
	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("英文“already exists”应幂等成功: %v", err)
	}
	for _, c := range calls {
		if strings.Contains(c, "delete route") {
			t.Fatalf("幂等成功不得回滚, calls=%v", calls)
		}
	}
}

// TestApplyPlanIdempotentKeepsSSHRedLine 幂等容错不得放松 H1：
// TunnelRoutes 中混入的默认路由即使 netsh 会报“已存在”，也不能进入主表。
func TestApplyPlanIdempotentKeepsSSHRedLine(t *testing.T) {
	p := &windowsPlatform{
		devName:       "govpn0",
		excludedGW:    net.ParseIP("10.88.36.1").To4(),
		excludedIface: "6",
	}
	gbkErr, _ := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("对象已存在。"))
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.Contains(joined, "add route 0.0.0.0/0") {
			return gbkErr, errors.New("exit status 1")
		}
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	lan := net.IPNet{IP: net.ParseIP("10.10.0.0").To4(), Mask: net.CIDRMask(16, 32)}
	plan := &RoutePlan{
		RequestedMode: ModeGlobalExcludeLAN,
		DefaultRoute:  &model.Route{Dest: def},
		TunnelRoutes:  []model.Route{{Dest: def}, {Dest: lan}}, // H1 必须拦截第一条默认路由
	}
	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("ApplyPlan 不应失败: %v", err)
	}
	defaultAdds := 0
	for _, c := range calls {
		if !strings.Contains(c, "add route 0.0.0.0/0") {
			continue
		}
		defaultAdds++
		if !strings.Contains(c, `"govpn0"`) {
			t.Fatalf("默认路由只能来自 DefaultRoute 走 TUN，不得来自 TunnelRoutes: %s", c)
		}
	}
	if defaultAdds != 1 {
		t.Fatalf("默认路由只能添加 1 次, 实际 %d: %v", defaultAdds, calls)
	}
}

// TestIsAlreadyExistsText 纯函数判定：中文/英文命中，其它 netsh 失败不得误判为幂等。
func TestIsAlreadyExistsText(t *testing.T) {
	yes := []string{
		"对象已存在。",
		"The object already exists.\r\n",
		"ROUTE ALREADY EXISTS",
	}
	no := []string{
		"",
		"找不到网络路径",
		"Access is denied.",
		"The parameter is incorrect.",
	}
	for _, s := range yes {
		if !isAlreadyExistsText(s) {
			t.Errorf("isAlreadyExistsText(%q) = false, 期望 true", s)
		}
	}
	for _, s := range no {
		if isAlreadyExistsText(s) {
			t.Errorf("isAlreadyExistsText(%q) = true, 期望 false（不得误判真失败）", s)
		}
	}
}

func TestApplyPlanNoWarningOnSuccess(t *testing.T) {
	p := &windowsPlatform{devName: "govpn0", excludedGW: net.ParseIP("10.88.36.1").To4(), excludedIface: "6"}
	p.runner = func(args ...string) ([]byte, error) { return nil, nil }
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	plan := &RoutePlan{RequestedMode: ModeGlobal, DefaultRoute: &model.Route{Dest: def}}
	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("ApplyPlan 失败: %v", err)
	}
	if got := p.ApplyWarnings(); len(got) != 0 {
		t.Fatalf("全部成功时不应有警告, 实际 %v", got)
	}
}

// TestApplyPlanRerunAlreadyExistsAllRoutesIdempotent 连续切换策略的现场回归：
// 默认路由、例外路由、隧道路由全部报“对象已存在”时（上一轮残留），ApplyPlan
// 必须幂等成功——不置 failed、不产生“添加失败”warning、不回滚，且全部登记进
// planRoutes 供 ClearPlan 断开时统一清理。真机 BugFix 后登记集严格为 3 条：
// 默认路由 + 例外路由 + 隧道路由，绝不含网关/SSH 对端 /32 钉住。
func TestApplyPlanRerunAlreadyExistsAllRoutesIdempotent(t *testing.T) {
	p := &windowsPlatform{
		devName:       "govpn0",
		excludedGW:    net.ParseIP("10.88.36.1").To4(),
		excludedIface: "6",
	}
	gbkErr, encErr := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("对象已存在。"))
	if encErr != nil {
		t.Fatalf("构造 GBK 错误输出失败: %v", encErr)
	}
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.Contains(joined, "add route") {
			return gbkErr, errors.New("exit status 1")
		}
		return nil, nil
	}
	// 即便注入一条已建立的 SSH 会话，也不应触发任何对端钉住。
	p.cmdRunner = func(name string, args ...string) ([]byte, error) {
		t.Error("ApplyPlan 不应再调用外部命令扫 SSH 会话（netstat）")
		return nil, nil
	}

	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	exclude := net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)}
	tunnel := net.IPNet{IP: net.ParseIP("43.138.189.225").To4(), Mask: net.CIDRMask(32, 32)}
	plan := &RoutePlan{
		RequestedMode: ModeGlobalExcludeLAN,
		DefaultRoute:  &model.Route{Dest: def},
		ExcludeRoutes: []model.Route{{Dest: exclude}},
		TunnelRoutes:  []model.Route{{Dest: tunnel}},
	}
	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("全部路由“对象已存在”应幂等成功，ApplyPlan 不应失败: %v", err)
	}
	// 幂等命中不得回滚：否则会把已存在的路由删掉，策略又失效。
	for _, c := range calls {
		if strings.Contains(c, "delete route") {
			t.Fatalf("幂等成功不得回滚, calls=%v", calls)
		}
		// 捕获力：任何钉住 /32 的 add 都算回归。
		if strings.Contains(c, "10.88.36.1/32") || strings.Contains(c, "10.0.1.115/32") {
			t.Fatalf("不应再添加网关/SSH 对端 /32 钉住: %s", c)
		}
	}
	if got := p.ApplyWarnings(); len(got) != 0 {
		t.Fatalf("幂等成功不应产生“添加失败”警告, 实际 %v", got)
	}
	// 三条路由都应登记供 ClearPlan 统一清理（含幂等命中的项）。
	want := map[string]bool{
		"0.0.0.0/0":         false,
		"10.0.0.0/8":        false,
		"43.138.189.225/32": false,
	}
	routes := p.planRoutes()
	for _, rs := range routes {
		if _, ok := want[rs.Dest.String()]; ok {
			want[rs.Dest.String()] = true
		}
	}
	for dest, ok := range want {
		if !ok {
			t.Errorf("路由 %s 应登记供清理, planRoutes=%v", dest, routes)
		}
	}
	if len(routes) != len(want) {
		t.Fatalf("应登记 %d 条路由, 实际 %d: %v", len(want), len(routes), routes)
	}
}

// TestApplyPlanExcludeRouteAlreadyExistsEnglish 英文系统“already exists”的例外路由
// 同样按幂等成功处理——覆盖多轮切换下例外路由残留、且跨区域版本兼容。
func TestApplyPlanExcludeRouteAlreadyExistsEnglish(t *testing.T) {
	p := &windowsPlatform{devName: "govpn0"}
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.Contains(joined, "add route 10.0.0.0/8") {
			return []byte("The object already exists.\r\n"), errors.New("exit status 1")
		}
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	exclude := net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)}
	plan := &RoutePlan{RequestedMode: ModeGlobalExcludeLAN, ExcludeRoutes: []model.Route{{Dest: exclude}}}
	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("例外路由 already exists 应幂等成功: %v", err)
	}
	for _, c := range calls {
		if strings.Contains(c, "delete route") {
			t.Fatalf("幂等成功不得回滚, calls=%v", calls)
		}
	}
	if got := p.ApplyWarnings(); len(got) != 0 {
		t.Fatalf("幂等成功不应产生警告, 实际 %v", got)
	}
}

// TestApplyPlanExcludeRouteRealFailureStillFails 例外路由真失败（非“对象已存在”）
// 必须保持原语义：ApplyPlan 返回错误并全量回滚，不得被幂等容错吞掉。
func TestApplyPlanExcludeRouteRealFailureStillFails(t *testing.T) {
	p := &windowsPlatform{
		devName:       "govpn0",
		excludedGW:    net.ParseIP("10.88.36.1").To4(),
		excludedIface: "6",
	}
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.Contains(joined, "add route 10.0.0.0/8") {
			return []byte("The parameter is incorrect.\r\n"), errors.New("exit status 1")
		}
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	exclude := net.IPNet{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)}
	plan := &RoutePlan{
		RequestedMode: ModeGlobalExcludeLAN,
		DefaultRoute:  &model.Route{Dest: def},
		ExcludeRoutes: []model.Route{{Dest: exclude}},
	}
	err := p.ApplyPlan(plan)
	if err == nil {
		t.Fatal("例外路由真失败应让 ApplyPlan 返回错误")
	}
	if !strings.Contains(err.Error(), "添加例外路由 10.0.0.0/8 失败") {
		t.Fatalf("错误信息应指明例外路由失败, 实际 %v", err)
	}
	rolledBack := false
	for _, c := range calls {
		if strings.Contains(c, "delete route 0.0.0.0/0") {
			rolledBack = true
		}
	}
	if !rolledBack {
		t.Fatalf("真失败仍应回滚已落地的默认路由, calls=%v", calls)
	}
}

// TestApplyPlanTunnelRouteRealFailureStillFails 隧道路由真失败同样保持 fail + 全量回滚。
func TestApplyPlanTunnelRouteRealFailureStillFails(t *testing.T) {
	p := &windowsPlatform{
		devName:       "govpn0",
		excludedGW:    net.ParseIP("10.88.36.1").To4(),
		excludedIface: "6",
	}
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.Contains(joined, "add route 43.138.189.225/32") {
			return []byte("The parameter is incorrect.\r\n"), errors.New("exit status 1")
		}
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	tunnel := net.IPNet{IP: net.ParseIP("43.138.189.225").To4(), Mask: net.CIDRMask(32, 32)}
	plan := &RoutePlan{
		RequestedMode: ModeGlobalExcludeLAN,
		DefaultRoute:  &model.Route{Dest: def},
		TunnelRoutes:  []model.Route{{Dest: tunnel}},
	}
	err := p.ApplyPlan(plan)
	if err == nil {
		t.Fatal("隧道路由真失败应让 ApplyPlan 返回错误")
	}
	if !strings.Contains(err.Error(), "添加隧道路由 43.138.189.225/32 失败") {
		t.Fatalf("错误信息应指明隧道路由失败, 实际 %v", err)
	}
	rolledBack := false
	for _, c := range calls {
		if strings.Contains(c, "delete route 0.0.0.0/0") {
			rolledBack = true
		}
	}
	if !rolledBack {
		t.Fatalf("真失败仍应回滚已落地的默认路由, calls=%v", calls)
	}
}

// TestApplyPlanIgnoresSSHSessions 真机 BugFix 回归：即便系统存在已建立的 SSH
// 会话，ApplyPlan 也不得为其添加任何对端 /32 钉住，也不得调用 netstat 扫描。
// 带捕获力：把 SSH 对端钉住逻辑加回，本用例立即失败。
func TestApplyPlanIgnoresSSHSessions(t *testing.T) {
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
	cmdCalled := false
	p.cmdRunner = func(name string, args ...string) ([]byte, error) {
		cmdCalled = true
		return []byte("TCP 192.168.1.10:51234 10.0.1.115:22 ESTABLISHED 1234\n"), nil
	}

	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	plan := &RoutePlan{RequestedMode: ModeGlobalExcludeLAN, DefaultRoute: &model.Route{Dest: def}}
	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("ApplyPlan 不应失败: %v", err)
	}
	if cmdCalled {
		t.Fatal("存在 SSH 会话也不得再触发 netstat 扫描对端钉住")
	}
	for _, c := range calls {
		if strings.Contains(c, "10.0.1.115/32") || strings.Contains(c, "10.88.36.1/32") {
			t.Fatalf("不应添加 SSH 对端/网关 /32 钉住: %s", c)
		}
		if strings.Contains(c, "delete route") {
			t.Fatalf("无失败不应回滚, calls=%v", calls)
		}
	}
	if got := p.ApplyWarnings(); len(got) != 0 {
		t.Fatalf("不应产生降级警告, 实际 %v", got)
	}
}
