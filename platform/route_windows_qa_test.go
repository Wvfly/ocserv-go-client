//go:build windows
// +build windows

// Package platform —— global 降级策略的“单点失败不拖垮整体”回归测试。
// 网关 /32 例外是额外保护：失败只能降级为 partial，不能回滚默认路由、
// 更不能把 ApplyPlan 置为 error 导致页面 apply_status=failed 且 routes 为空。
package platform

import (
	"errors"
	"net"
	"strings"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/govpn/ocserv-go-client/model"
)

func TestApplyPlanGatewayExceptionBestEffort(t *testing.T) {
	p := &windowsPlatform{
		devName:       "govpn0",
		excludedGW:    net.ParseIP("10.88.36.1").To4(),
		excludedIface: "6",
	}
	// 真实中文 netsh 的错误输出是 GBK 字节；用 UTF-8 字符串占位会在解码后被
	// 二次乱码，反而掩盖 runNetsh → ApplyPlan → warning 的解码链路。
	gbkErr, encErr := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("找不到网络路径"))
	if encErr != nil {
		t.Fatalf("构造 GBK 错误输出失败: %v", encErr)
	}
	var calls []string
	p.runner = func(args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.Contains(joined, "10.88.36.1/32") {
			return gbkErr, errors.New("exit status 1")
		}
		return nil, nil
	}
	p.cmdRunner = func(name string, args ...string) ([]byte, error) { return nil, nil }

	def := net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	plan := &RoutePlan{RequestedMode: ModeGlobalExcludeLAN, DefaultRoute: &model.Route{Dest: def}}
	if err := p.ApplyPlan(plan); err != nil {
		t.Fatalf("网关例外失败不应让 ApplyPlan 整体失败: %v", err)
	}

	// 核心：默认路由仍须落地（全局代理真正生效），不能随单点失败一起回滚。
	foundDefault := false
	for _, c := range calls {
		if strings.Contains(c, "add route 0.0.0.0/0") && strings.Contains(c, `"govpn0"`) {
			foundDefault = true
		}
	}
	if !foundDefault {
		t.Fatalf("默认路由应仍被添加, calls=%v", calls)
	}
	// 只断言“add 被调用”还不够：若随后全量回滚，默认路由会被 delete 撤掉，
	// 页面又会回到策略未生效——正是现场 bug 的表现。必须确认无回滚。
	for _, c := range calls {
		if strings.Contains(c, "delete route") {
			t.Fatalf("网关例外失败不得回滚已落地的默认路由, calls=%v", calls)
		}
	}

	warnings := p.ApplyWarnings()
	if len(warnings) != 1 || !strings.Contains(warnings[0], "网关例外路由") {
		t.Fatalf("应上报 1 条网关例外降级警告, 实际 %v", warnings)
	}
	if !strings.Contains(warnings[0], "SSH") {
		t.Fatalf("警告应明确提示 SSH/DTLS 风险, 实际 %q", warnings[0])
	}
	// 端到端验证 GBK 解码链路：原始错误文本必须可读地进入 warning。
	if !strings.Contains(warnings[0], "找不到网络路径") {
		t.Fatalf("警告应含可读的 GBK 解码结果, 实际 %q", warnings[0])
	}

	// 下一轮应用前必须清空，避免上一轮 partial 原因残留。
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
