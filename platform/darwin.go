//go:build darwin
// +build darwin

// Package platform —— macOS(darwin) 平台实现：资源总装与接口实装。
//
// 命令构造/执行细节分别位于：
//   - darwin_exec.go：可注入命令执行器；
//   - darwin_tun.go ：utun 创建、ifconfig 地址/MTU；
//   - darwin_route.go：AddRoutes / PlatformExecutor（T02）；
//   - darwin_dns.go ：SetDNS / DNSManager（T03）。
//
// 本文件一次性锁定：后续 T02/T03 只改各自的新文件，不再触碰 darwin.go。
package platform

import (
	"fmt"
	"net"
	"os"
	"sync"

	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/model"
)

// darwinPlatform 保存 macOS 连接期资源句柄、路由/DNS 记账状态与可注入执行器。
// 字段布局与架构设计 §3.1 严格一致。
type darwinPlatform struct {
	name string // 固定 "darwin"

	// ---- TUN / 地址 ----
	tun            TUNDevice
	devName        string // water 经 UTUN_OPT_IFNAME 取回的真实 utun 名
	addrConfigured bool
	mtuSet         bool

	// ---- 路由（AddRoutes 与 ApplyPlan 共用执行器与 undo 记账）----
	routeMu       sync.Mutex
	addedRoutes   []routeSpec // 建连期 AddRoutes 添加的路由（Restore 逆序删除）
	planRoutes    []routeSpec // 策略热切换添加的路由（ClearPlan 用）
	excludedGW    net.IP      // route -n get default 解析出的物理网关
	excludedIface string      // 物理接口名（en0/en1…）

	// ---- DNS（与其它平台 action 对齐）----
	dnsMu      sync.Mutex
	dnsApplied bool
	dnsService string // 当前被记账的 networksetup 网络服务名

	// ---- Restore 幂等 ----
	restored    bool
	restoreOnce sync.Once

	// ---- 命令执行器注入点（nil 时走 defaultDarwinCmdRunner）----
	runner   darwinCmdRunner
	warnings []string // ApplyWarnings 的最近一轮降级原因
}

// init 在 darwin 平台把 state 根目录指向 /var/run/govpn。
// macOS 没有 /run；state.Path()/diagnostics.DefaultPath()/dnsLedgerPath()
// 都优先读环境变量，因此一次设置同时修正 state.json、diagnostics.log、
// dns_ledger.json、rp_filter_ledger.json 的路径，无需改动任何无 tag 文件。
// 测试或用户可用 GOVPN_STATE_PATH 显式覆盖。
func init() {
	if os.Getenv("GOVPN_STATE_PATH") == "" {
		_ = os.Setenv("GOVPN_STATE_PATH", "/var/run/govpn/state.json")
	}
}

// newPlatform 由 platform.go 的 New() 经 build tag 调用。
func newPlatform() Platform {
	return &darwinPlatform{name: "darwin"}
}

// Name 返回平台名称。
func (p *darwinPlatform) Name() string { return "darwin" }

// CheckPrivilege 与 Linux 一致：要求 sudo / euid==0
// （utun、route、networksetup 均需 root）。
func (p *darwinPlatform) CheckPrivilege() error {
	if os.Geteuid() == 0 {
		return nil
	}
	return fmt.Errorf("%w: macOS 需要 sudo 运行（utun/route/networksetup 均需 root）", ErrNoPrivilege)
}

// CreateTUN 用 water 的 System 驱动创建 utun，真实设备名由库取回。
func (p *darwinPlatform) CreateTUN(name string, mtu int) (TUNDevice, error) {
	return p.realCreateTUN(name, mtu)
}

// ConfigureAddress 按决策 §4.1 使用 local=remote=Address 配置点对点 utun。
func (p *darwinPlatform) ConfigureAddress(dev TUNDevice, ip net.IP, mask net.IPMask) error {
	if err := p.realConfigureAddress(dev, ip, mask); err != nil {
		return err
	}
	p.addrConfigured = true
	return nil
}

// SetMTU 为 utun 设置 MTU。
func (p *darwinPlatform) SetMTU(dev TUNDevice, mtu int) error {
	if err := p.realSetMTU(dev, mtu); err != nil {
		return err
	}
	p.mtuSet = true
	return nil
}

// AddRoutes 逐条下发非默认路由并登记 undo 栈（实现见 darwin_route.go，T02）。
func (p *darwinPlatform) AddRoutes(dev TUNDevice, routes []model.Route) error {
	return p.realAddRoutes(dev, routes)
}

// SetDNS 先记账后经 networksetup 设置；失败由 session.connectDNS 止血降级为 Warn。
func (p *darwinPlatform) SetDNS(cfg model.DNSConfig) error {
	if err := p.realSetDNS(cfg); err != nil {
		return err
	}
	p.dnsApplied = true
	return nil
}

// Restore 逆序清理：DNS → 策略路由(ClearPlan) → AddRoutes 逆序删 → 关闭 TUN。
//
// 由 restoreOnce 保证幂等；每一步 best-effort，只返回第一个错误，
// 后续步骤即使前一步失败也继续执行（避免 TUN/DNS 残留）。
// 各段的锁由被委托方法自己持有；此处只在操作 addedRoutes 时短暂持 routeMu，
// 避免与 realClearPlan / realRestoreDNS 的锁嵌套。
func (p *darwinPlatform) Restore() error {
	var firstErr error
	p.restoreOnce.Do(func() {
		keep := func(err error) {
			if err != nil && firstErr == nil {
				firstErr = err
			}
		}

		// 1) DNS：RestoreDNS 内部严格校验 ledger.Kind，未记账时不写不删。
		if p.dnsApplied {
			keep(p.realRestoreDNS())
			p.dnsApplied = false
		}

		// 2) 策略路由热切换产生的路由（T02 的 ClearPlan 自持 routeMu）。
		keep(p.realClearPlan())

		// 3) 建连期 AddRoutes 产生的路由：逆序删除。
		p.routeMu.Lock()
		for i := len(p.addedRoutes) - 1; i >= 0; i-- {
			name, args := buildRouteDeleteCmd(p.addedRoutes[i])
			_, err := p.runnerOrDefault()(name, args...)
			keep(err)
		}
		p.addedRoutes = nil
		p.excludedGW = nil
		p.excludedIface = ""
		p.routeMu.Unlock()

		// 4) 关闭 TUN：utun 随 fd 关闭由内核销毁，无需额外 ifconfig destroy。
		if p.tun != nil {
			keep(p.tun.Close())
			p.tun = nil
		}

		p.devName = ""
		p.addrConfigured = false
		p.mtuSet = false
		p.dnsService = ""
		p.restored = true
		logger.WithStage(logger.StageTUN).Info("macOS 平台资源已恢复")
	})
	return firstErr
}

// ---- PlatformExecutor（可选接口）----

// Capability 返回零值：无源选路、不可热切换 global，
// 直接命中 route_plan.go BuildPlan 的 :215-234 降级分支（与 Windows 同构）。
func (p *darwinPlatform) Capability() PlatformCapability { return PlatformCapability{} }

// ApplyPlan 用 /sbin/route 落地降级计划（实现见 darwin_route.go，T02）。
func (p *darwinPlatform) ApplyPlan(plan *RoutePlan) error { return p.realApplyPlan(plan) }

// ClearPlan 逆序删除策略路由，幂等（实现见 darwin_route.go，T02）。
func (p *darwinPlatform) ClearPlan() error { return p.realClearPlan() }

// ApplyWarnings 返回最近一次 ApplyPlan 的降级原因（返回副本避免外部改写内部状态）。
func (p *darwinPlatform) ApplyWarnings() []string {
	if len(p.warnings) == 0 {
		return nil
	}
	return append([]string(nil), p.warnings...)
}

// ---- DNSManager（可选接口）----

// ApplyDNS 即时修改生效 DNS（实现见 darwin_dns.go，T03）。
func (p *darwinPlatform) ApplyDNS(cfg model.DNSConfig) error { return p.realApplyDNS(cfg) }

// RestoreDNS 从 ledger 恢复系统原始 DNS（实现见 darwin_dns.go，T03）。
func (p *darwinPlatform) RestoreDNS() error { return p.realRestoreDNS() }

// DNSState 只读返回当前 DNS 快照（实现见 darwin_dns.go，T03）。
func (p *darwinPlatform) DNSState() (model.DNSState, error) { return p.realDNSState() }

// 编译期能力断言：明确声明本期实现的可选接口。
var (
	_ Platform         = (*darwinPlatform)(nil)
	_ PlatformExecutor = (*darwinPlatform)(nil)
	_ DNSManager       = (*darwinPlatform)(nil)
	_ ApplyWarner      = (*darwinPlatform)(nil)
)
