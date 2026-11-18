//go:build windows
// +build windows

// Package platform —— Windows Platform 实现主体：建 TUN、地址/路由/DNS 配置与逆序恢复。
// 上层（session/cmd/tunnel/cstp/auth/state）与 platform 接口均零改动，
// 所有 Windows 复杂性收敛在 platform/*_windows.go。
package platform

import (
	"fmt"
	"net"
	"sync"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"

	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/model"
)

// wintunRingCapacity 收发环容量 8 MiB（wintun 允许 128KiB~64MiB）。
const wintunRingCapacity = 0x800000

// routeSpec 记录本轮添加的路由，供 Restore 逆序删除。
type routeSpec struct {
	Dest        net.IPNet
	Via         net.IP
	OnInterface string
}

// windowsPlatform 保存本次连接的资源句柄与清理所需状态。
type windowsPlatform struct {
	name          string
	adapter       *wintun.Adapter
	tun           *wintunTUN
	adapterGUID   windows.GUID
	devName       string
	addedAddr     bool
	addedRoutes   []routeSpec
	dnsApplied    bool
	excludedGW    net.IP // full tunnel 网关例外地址
	excludedIface string // 网关例外路由要走的原物理接口索引
	restored      bool
	restoreOnce   sync.Once

	// 注入点：单测替换 runner/cmdRunner 即可离线覆盖全部 netsh/ipconfig 行为。
	runner    netshRunner
	cmdRunner commandRunner

	// applyWarnings 记录最近一次 ApplyPlan 的降级原因（如网关例外路由加不上）。
	// 由 policy 层经可选 ApplyWarner 接口读取，用于把状态标为 partial 而非谎报成功。
	warnMu        sync.Mutex
	applyWarnings []string
}

// newPlatform 由 platform.go 的 New() 经 build tag 调用。
func newPlatform() Platform { return &windowsPlatform{} }

// Name 返回平台名称。
func (p *windowsPlatform) Name() string { return "windows" }

// CreateTUN 预检 DLL → 复用或创建适配器 → 启动 session → 返回 wintunTUN。
// defer recover 兜底第三方 lazy DLL 的 panic（错误统一走 ErrTunnelSetup，退出码 6）。
func (p *windowsPlatform) CreateTUN(name string, mtu int) (dev TUNDevice, err error) {
	defer recoverWintunPanic(&err)
	if e := validateInterfaceName(name); e != nil {
		return nil, e
	}
	if len(name) > wintun.AdapterNameMax {
		return nil, fmt.Errorf("%w: 适配器名 %q 超过 %d 字符", ErrTunnelSetup, name, wintun.AdapterNameMax)
	}
	exeDir, e := preflightWintunDLL()
	if e != nil {
		return nil, e
	}

	// 坑1规避：库无 DeleteAdapter 导出（Uninstall 会删驱动，绝不能每次调用）。
	// 优先 OpenAdapter 复用同名适配器；不存在才 CreateAdapter，避免适配器残留堆积。
	adapter, e := wintun.OpenAdapter(name)
	if e != nil {
		guid, genErr := windows.GenerateGUID()
		if genErr != nil {
			return nil, fmt.Errorf("%w: 生成适配器 GUID 失败: %v", ErrTunnelSetup, genErr)
		}
		p.adapterGUID = guid // 进程内固定，保证 NLA 稳定
		adapter, e = wintun.CreateAdapter(name, "Wintun", &p.adapterGUID)
		if e != nil {
			return nil, fmt.Errorf("%w: 创建 wintun 适配器 %q 失败（请确认以管理员身份运行）: %v", ErrTunnelSetup, name, e)
		}
	}
	session, e := adapter.StartSession(wintunRingCapacity)
	if e != nil {
		_ = wintunAdapterClose(adapter)
		return nil, fmt.Errorf("%w: 启动 wintun session 失败: %v", ErrTunnelSetup, e)
	}

	tun, e := newWintunTUN(name, adapter, session, mtu)
	if e != nil {
		wintunSessionEnd(session)
		_ = wintunAdapterClose(adapter)
		return nil, e
	}
	p.name = name
	p.devName = name
	p.adapter = adapter
	p.tun = tun
	logger.WithStage(logger.StageTUN).Infof("wintun 适配器 %s 就绪（DLL 目录 %s，MTU %d）", name, exeDir, mtu)
	return tun, nil
}

// ConfigureAddress 先缓存物理默认网关（full tunnel 例外用），再设静态地址与 metric=1。
// 此时尚未给 TUN 配地址，物理默认路由仍在，可正确解析网关。
func (p *windowsPlatform) ConfigureAddress(dev TUNDevice, ip net.IP, mask net.IPMask) error {
	name := dev.Name()
	if e := validateInterfaceName(name); e != nil {
		return e
	}
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("%w: 非法 IPv4 地址 %v", ErrTunnelSetup, ip)
	}
	if p.excludedGW == nil {
		gw, iface, e := findPhysicalGateway(p.netshRunnerOrDefault())
		if e != nil {
			logger.WithStage(logger.StageTUN).Warnf("未找到默认网关，full tunnel 可能导致 DTLS 失联: %v", e)
		} else {
			p.excludedGW = gw
			p.excludedIface = iface
			if iface == "" {
				logger.WithStage(logger.StageTUN).Warnf("已找到默认网关 %s，但未定位原接口索引，跳过网关例外路由", gw)
			}
		}
	}
	args := buildSetAddressArgs(name, ip, mask)
	if args == nil {
		return fmt.Errorf("%w: 构造设地址命令失败", ErrTunnelSetup)
	}
	if e := p.runNetsh(p.netshRunnerOrDefault(), args...); e != nil {
		return e
	}
	p.addedAddr = true
	if e := p.runNetsh(p.netshRunnerOrDefault(), buildSetMetricArgs(name)...); e != nil {
		return e
	}
	assigned := net.IPNet{IP: ip.To4(), Mask: mask}
	logger.WithStage(logger.StageTUN).Infof("TUN %s 已配置地址 %s（metric=1）", name, assigned.String())
	return nil
}

// SetMTU 设置 TUN 接口 MTU。
func (p *windowsPlatform) SetMTU(dev TUNDevice, mtu int) error {
	args := buildSetMTUArgs(dev.Name(), mtu)
	if args == nil {
		return fmt.Errorf("%w: 构造 MTU 命令失败（name=%q, mtu=%d）", ErrTunnelSetup, dev.Name(), mtu)
	}
	if e := p.runNetsh(p.netshRunnerOrDefault(), args...); e != nil {
		return e
	}
	logger.WithStage(logger.StageTUN).Debugf("TUN %s MTU 设为 %d", dev.Name(), mtu)
	return nil
}

// AddRoutes 添加下发路由；遇 0.0.0.0/0 时先加 gw/32 走原接口的例外路由，
// 防止 full tunnel 下新建 UDP socket 的 DTLS 通道“建连即断网”。
func (p *windowsPlatform) AddRoutes(dev TUNDevice, routes []model.Route) error {
	name := dev.Name()
	if e := validateInterfaceName(name); e != nil {
		return e
	}
	for _, r := range routes {
		if r.Dest.IP == nil {
			continue
		}
		cidr := r.Dest.String()
		if isDefaultIPv4Route(r.Dest) && p.excludedGW != nil && p.excludedIface != "" {
			spec := net.IPNet{IP: p.excludedGW.To4(), Mask: net.CIDRMask(32, 32)}
			args := buildRouteArgs("add", spec.String(), p.excludedIface, "")
			if args == nil {
				return fmt.Errorf("%w: 构造网关例外路由失败", ErrTunnelSetup)
			}
			if e := p.runNetsh(p.netshRunnerOrDefault(), args...); e != nil {
				return e
			}
			p.addedRoutes = append(p.addedRoutes, routeSpec{Dest: spec, OnInterface: p.excludedIface})
			logger.WithStage(logger.StageTUN).Infof("已添加网关例外路由 %s -> 原接口 %s", spec.String(), p.excludedIface)
		}
		via := ""
		if r.Via != nil && r.Via.To4() != nil {
			via = r.Via.To4().String()
		}
		var args []string
		if isDefaultIPv4Route(r.Dest) {
			// 默认路由指向 TUN 必须显式低 metric，否则系统自动算出 257，
			// 被物理网卡默认路由（本现场 metric=45）压过，VPN 无法上网。
			// SSH 红线不变：0.0.0.0/0 仍只指向 TUN；上方网关例外 /32 走原物理接口，
			// 保持不带 metric，保护 DTLS/SSH 回包。
			args = buildRouteArgsWithMetric("add", cidr, name, via, defaultRouteMetric)
		} else {
			args = buildRouteArgs("add", cidr, name, via)
		}
		if args == nil {
			return fmt.Errorf("%w: 构造路由命令失败（%s）", ErrTunnelSetup, cidr)
		}
		if e := p.runNetsh(p.netshRunnerOrDefault(), args...); e != nil {
			return e
		}
		p.addedRoutes = append(p.addedRoutes, routeSpec{Dest: r.Dest, Via: r.Via, OnInterface: name})
	}
	logger.WithStage(logger.StageTUN).Infof("已添加 %d 条路由（含网关例外）", len(p.addedRoutes))
	return nil
}

// isDefaultIPv4Route 判定 0.0.0.0/0。
func isDefaultIPv4Route(n net.IPNet) bool {
	ones, bits := n.Mask.Size()
	return bits == 32 && ones == 0 && n.IP.To4() != nil && n.IP.To4().Equal(net.IPv4zero)
}

// SetDNS 主 DNS 用 set ... static primary，其余用 add ... index=N，最后 flushdns。
// 作用在 TUN 适配器上（per-interface），不改注册表；搜索域无法用 netsh 设置，Warn 忽略。
func (p *windowsPlatform) SetDNS(cfg model.DNSConfig) error {
	if len(cfg.Servers) == 0 {
		return nil
	}
	if len(cfg.Search) > 0 {
		logger.WithStage(logger.StageTUN).Warnf("Windows netsh 不支持 DNS 搜索域，已忽略 %d 项", len(cfg.Search))
	}
	name := p.devName
	if e := validateInterfaceName(name); e != nil {
		return e
	}
	groups := buildDNSArgs(name, cfg.Servers)
	if groups == nil {
		return fmt.Errorf("%w: 非法 DNS 地址（仅支持 IPv4）", ErrTunnelSetup)
	}
	for _, args := range groups {
		if e := p.runNetsh(p.netshRunnerOrDefault(), args...); e != nil {
			return e
		}
	}
	p.dnsApplied = true
	if e := p.flushDNS(); e != nil {
		// DNS 已设置成功，flushdns 失败仅 Warn，不阻断连接。
		logger.WithStage(logger.StageTUN).Warnf("刷新 DNS 缓存失败: %v", e)
	}
	logger.WithStage(logger.StageTUN).Infof("已为 TUN %s 设置 %d 个 DNS", name, len(cfg.Servers))
	return nil
}

// Restore 严格逆序恢复：DNS→flushdns→路由逆序（含网关例外）→地址→关闭 TUN。
// 收集所有错误但继续清理，最终返回第一个错误；sync.Once 保证幂等
// （Forwarder.Run 与 Session.Close 都会触发清理）。
// 关键：只关闭适配器句柄，绝不调用 Uninstall()——适配器保留供下次复用。
func (p *windowsPlatform) Restore() error {
	var firstErr error
	p.restoreOnce.Do(func() {
		p.restored = true
		keep := func(err error) {
			if err != nil && firstErr == nil {
				firstErr = err
			}
		}
		name := p.devName
		if p.dnsApplied && validIfaceName.MatchString(name) {
			keep(p.runNetsh(p.netshRunnerOrDefault(), buildRestoreDNSArgs(name)...))
			keep(p.flushDNS())
		}
		for i := len(p.addedRoutes) - 1; i >= 0; i-- {
			rs := p.addedRoutes[i]
			via := ""
			if rs.Via != nil && rs.Via.To4() != nil {
				via = rs.Via.To4().String()
			}
			args := buildRouteArgs("delete", rs.Dest.String(), rs.OnInterface, via)
			if args == nil {
				continue
			}
			keep(p.runNetsh(p.netshRunnerOrDefault(), args...))
		}
		if p.addedAddr && validIfaceName.MatchString(name) {
			keep(p.runNetsh(p.netshRunnerOrDefault(), buildRestoreAddressArgs(name)...))
		}
		if p.tun != nil {
			keep(p.tun.Close()) // session.End() + adapter.Close()，sync.Once 幂等
		} else if p.adapter != nil {
			keep(wintunAdapterClose(p.adapter))
		}
		logger.WithStage(logger.StageTUN).Infof("Windows 平台配置已恢复（适配器保留供下次复用，未卸载驱动）")
	})
	return firstErr
}

// recordWarning 追加一条策略降级警告；仅在 ApplyPlan 内调用，由 warnMu 保护。
func (p *windowsPlatform) recordWarning(format string, args ...any) {
	p.warnMu.Lock()
	defer p.warnMu.Unlock()
	p.applyWarnings = append(p.applyWarnings, fmt.Sprintf(format, args...))
}

// clearWarnings 在每次 ApplyPlan 开始时清空上一轮警告，防止 partial 原因跨轮残留。
func (p *windowsPlatform) clearWarnings() {
	p.warnMu.Lock()
	defer p.warnMu.Unlock()
	p.applyWarnings = nil
}

// ApplyWarnings 实现可选 platform.ApplyWarner 接口：返回最近一次应用的降级原因副本。
// 返回副本而非内部切片，避免 policy 层读取后被并发写入污染。
func (p *windowsPlatform) ApplyWarnings() []string {
	p.warnMu.Lock()
	defer p.warnMu.Unlock()
	return append([]string(nil), p.applyWarnings...)
}

// 编译期断言：保留原桩的断言，接口漂移由编译器发现。
var (
	_ Platform    = (*windowsPlatform)(nil)
	_ ApplyWarner = (*windowsPlatform)(nil)
)
