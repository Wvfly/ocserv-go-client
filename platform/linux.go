//go:build linux
// +build linux

// Package platform —— Linux 平台实现：water 建 TUN + netlink 配地址/路由/MTU + DNS 备份改写。
package platform

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/songgao/water"
	"github.com/vishvananda/netlink"

	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/logger"
	"github.com/govpn/ocserv-go-client/model"
)

const (
	capNetAdmin = 12 // CAP_NET_ADMIN 位序号
)

// resolvConfPath 是 Linux 系统 DNS 配置文件路径。
// 做成包级 var 仅为离线单测注入临时路径（避免测试改动真实 /etc/resolv.conf）；
// 生产路径恒为 /etc/resolv.conf，运行时从不改写该变量，行为与原先 const 完全一致。
var resolvConfPath = "/etc/resolv.conf"

// linuxPlatform 保存本次连接的资源句柄，供 Restore 逆序恢复。
type linuxPlatform struct {
	tun        *water.Interface
	devName    string
	linkIndex  int
	addedAddr  *netlink.Addr
	addedRoute []*netlink.Route

	// ops 是可注入的 netlink 操作集合，默认 netlinkOps{}；单测注入 fakeLinkOperator。
	ops linkOperator
	// broughtUp 记录本次连接是否由本客户端将 TUN 置为 UP（诊断字段；接口随 tun.Close 销毁）。
	broughtUp bool

	// dnsApplied 仅用于兼容旧 Restore 路径的“是否需要恢复 DNS”判定；
	// 原始 DNS 的唯一数据源是持久化 ledger，不再保留内存备份（避免 two sources of truth）。
	dnsApplied bool
	// dnsMu 串行化 ApplyDNS / RestoreDNS / DNSState，避免 Web 即时改与重连/断开并发竞态（R7）。
	dnsMu sync.Mutex

	// ---- T02 策略路由执行状态（由 route_linux.go 的方法使用）----
	// routeMu 串行 ApplyPlan / ClearPlan，避免 Web 与断开流程竞态。
	routeMu sync.Mutex
	// routeCtx 是上层注入的连接上下文；零值字段在 ApplyPlan 时 best-effort 自动发现。
	routeCtx RouteContext
	// policyOps 是 rule 操作与上下文发现的注入点，默认 netlinkPolicyOps{}。
	policyOps policyOps
	// diagRunner 是诊断只读命令（ip rule show 等）的执行器注入点，nil 时用 diagnostics.DefaultRunner。
	diagRunner diagnostics.Runner
	// routeState 是当前已落地的策略路由资源，orphaned 是清理失败保留的旧资源。
	routeState *routeExecutionState
	orphaned   []*routeExecutionState

	// ---- rp_filter（PBR 非对称流）可注入点 ----
	// rpFilterMgr 为 nil 时走 noop（单测直接构造 &linuxPlatform{} 绝不触碰测试机 sysctl）；
	// 生产由 newPlatform 注入真实 procfs 实现。
	rpFilterMgr RpFilterManager
	// linkByIndex 由 index 解析网卡名（只读）；nil 时回退 netlink.LinkByIndex。
	linkByIndex func(int) (netlink.Link, error)
}

// newPlatform 由 platform.go 的 New() 经 build tag 调用。
func newPlatform() Platform {
	return &linuxPlatform{
		ops:         netlinkOps{},
		rpFilterMgr: newSysctlRpFilterManager(defaultSysctlReader, defaultSysctlWriter),
	}
}

// linkOps 返回可用的 netlink 操作实现：已注入则用注入值，否则回退到真实 netlinkOps。
// 保证即使直接构造 &linuxPlatform{}（如测试）也不会因 ops 为 nil 而 panic。
func (p *linuxPlatform) linkOps() linkOperator {
	if p.ops != nil {
		return p.ops
	}
	return netlinkOps{}
}

// Name 返回平台名称。
func (p *linuxPlatform) Name() string { return "linux" }

// CheckPrivilege 检查 euid==0 或具备 CAP_NET_ADMIN。
func (p *linuxPlatform) CheckPrivilege() error {
	if os.Geteuid() == 0 {
		return nil
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return fmt.Errorf("%w: 无法读取 /proc/self/status: %v", ErrNoPrivilege, err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			break
		}
		capVal, err := strconv.ParseUint(fields[1], 16, 64)
		if err != nil {
			break
		}
		if capVal&(1<<uint(capNetAdmin)) != 0 {
			return nil
		}
		break
	}
	return fmt.Errorf("%w: 请使用 sudo 运行，或为二进制授予 CAP_NET_ADMIN", ErrNoPrivilege)
}

// CreateTUN 用 water 创建 IFF_TUN|IFF_NO_PI 模式的 TUN 设备（water 对 TUN 默认不开 PI）。
func (p *linuxPlatform) CreateTUN(name string, mtu int) (TUNDevice, error) {
	cfg := water.Config{
		DeviceType: water.TUN,
		PlatformSpecificParams: water.PlatformSpecificParams{
			Name: name,
		},
	}
	ifce, err := water.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: 创建 TUN %q 失败（检查 /dev/net/tun 与权限）: %v", ErrTunnelSetup, name, err)
	}
	p.tun = ifce
	p.devName = ifce.Name()
	logger.WithStage(logger.StageTUN).Infof("TUN 设备 %s 已创建（请求 MTU=%d）", p.devName, mtu)

	link, err := p.linkOps().LinkByName(p.devName)
	if err == nil {
		p.linkIndex = link.Attrs().Index
	}
	return ifce, nil
}

// bringUp 幂等地将 TUN link 置为 UP。
//
// 接口 UP 后，内核基于已配置的 IP/Mask 自动生成 on-link 直连路由
// （如 172.25.0.0/16 dev govpn0 proto kernel scope link src 172.25.4.15），
// 这是 ping 通隧道地址 172.25.0.1 的关键。已 UP 时跳过 netlink 往返，
// 并用 p.broughtUp 记录是否由本连接置 UP（供诊断与未来 Restore 使用）。
func (p *linuxPlatform) bringUp(link netlink.Link) error {
	attrs := link.Attrs()
	if attrs.Flags&net.FlagUp != 0 {
		logger.WithStage(logger.StageTUN).Debugf("TUN %s 已处于 UP 状态，跳过置位", attrs.Name)
		return nil
	}
	if err := p.linkOps().LinkSetUp(link); err != nil {
		return fmt.Errorf("%w: 启用 TUN %s 失败: %v", ErrTunnelSetup, attrs.Name, err)
	}
	p.broughtUp = true
	logger.WithStage(logger.StageTUN).Infof("TUN %s 已置为 UP", attrs.Name)
	return nil
}

// ConfigureAddress 为 TUN 设备配置网关下发的 IP/掩码，随后幂等置 UP。
func (p *linuxPlatform) ConfigureAddress(dev TUNDevice, ip net.IP, mask net.IPMask) error {
	ops := p.linkOps()
	link, err := ops.LinkByName(dev.Name())
	if err != nil {
		return fmt.Errorf("%w: 查找 TUN %q 失败: %v", ErrTunnelSetup, dev.Name(), err)
	}
	p.linkIndex = link.Attrs().Index
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: mask}}
	if err := ops.AddrAdd(link, addr); err != nil {
		return fmt.Errorf("%w: 配置地址 %s 失败: %v", ErrTunnelSetup, ip.String(), err)
	}
	p.addedAddr = addr

	// 地址就绪后立即置 UP：内核据此生成 on-link 直连路由。
	// 本期不添加任何 0.0.0.0/0 默认路由，系统默认路由全程不被读取或修改。
	if err := p.bringUp(link); err != nil {
		return err
	}

	assigned := net.IPNet{IP: ip, Mask: mask}
	logger.WithStage(logger.StageTUN).Infof("TUN %s 已配置地址 %s", dev.Name(), assigned.String())
	return nil
}

// SetMTU 设置 TUN 设备 MTU。
func (p *linuxPlatform) SetMTU(dev TUNDevice, mtu int) error {
	link, err := p.linkOps().LinkByName(dev.Name())
	if err != nil {
		return fmt.Errorf("%w: 查找 TUN %q 失败: %v", ErrTunnelSetup, dev.Name(), err)
	}
	if err := netlink.LinkSetMTU(link, mtu); err != nil {
		return fmt.Errorf("%w: 设置 MTU=%d 失败: %v", ErrTunnelSetup, mtu, err)
	}
	logger.WithStage(logger.StageTUN).Debugf("TUN %s MTU 设为 %d", dev.Name(), mtu)
	return nil
}

// AddRoutes 把下发路由写入系统路由表，走 TUN 设备；末尾打印生效网络状态诊断。
//
// F2 修复：仅 RouteAdd 真正成功（err == nil）才把路由记入 p.addedRoute；
// EEXIST（内核或其它连接已加）跳过且不记录，避免 Restore 误删他人/内核路由。
func (p *linuxPlatform) AddRoutes(dev TUNDevice, routes []model.Route) error {
	ops := p.linkOps()
	link, err := ops.LinkByName(dev.Name())
	if err != nil {
		return fmt.Errorf("%w: 查找 TUN %q 失败: %v", ErrTunnelSetup, dev.Name(), err)
	}
	added := 0
	for _, r := range routes {
		// 拷贝 Dest 到局部变量：go1.21 的 range 变量复用，直接 &r.Dest 会让所有
		// 路由共用同一地址并指向最后一次迭代值。
		dst := r.Dest

		// H1 前置防护（最高优先级 P0）：服务端误下发的裸 0.0.0.0/0 绝不进主表。
		// 主表默认路由一旦指向隧道会劫持 SSH 回包（v1.6 红线）；global 类的默认
		// 路由只能由策略路由路径放进独立 table 101（见 route_linux.go ApplyPlan）。
		// 这里统一 Warn + 跳过，不调用 RouteAdd、不记入 addedRoute、不返回错误，
		// 保证旧调用方（session 的 v1.7 AddRoutes 路径）行为不中断。
		if IsDefaultRouteV4(&model.Route{Dest: dst}) {
			logger.WithStage(logger.StageTUN).Warnf(
				"拒绝将默认路由 %s 加入主表（保护 SSH）；如全局代理请用 --route-mode global 策略路由", dst.String())
			continue
		}

		route := &netlink.Route{LinkIndex: link.Attrs().Index, Dst: &dst}
		if r.Via != nil && r.Via.To4() != nil {
			route.Gw = r.Via
		}
		if err := ops.RouteAdd(route); err != nil {
			if errors.Is(err, syscall.EEXIST) {
				logger.WithStage(logger.StageTUN).Debugf("路由 %s 已存在，跳过记录（Restore 不会删除）", dst.String())
				continue
			}
			return fmt.Errorf("%w: 添加路由 %s 失败: %v", ErrTunnelSetup, dst.String(), err)
		}
		p.addedRoute = append(p.addedRoute, route)
		added++
	}
	logger.WithStage(logger.StageTUN).Infof("已添加 %d 条路由", added)

	// TUN 网络配置收口点：打印实际生效状态。AddRoutes 必然被调用，故上层 session.go 零改动。
	p.logNetworkState(dev)
	return nil
}

// logNetworkState 打印 TUN 实际 UP 状态与生效路由明细，便于一眼定位“接口 DOWN”类问题。
// 全部 netlink 读取均做容错：失败只 Warn，不影响连接主流程，也绝不 panic。
func (p *linuxPlatform) logNetworkState(dev TUNDevice) {
	ops := p.linkOps()
	link, err := ops.LinkByName(dev.Name())
	if err != nil {
		logger.WithStage(logger.StageTUN).Warnf("诊断: 查找 TUN %s 失败: %v", dev.Name(), err)
		return
	}
	flags := link.Attrs().Flags
	logger.WithStage(logger.StageTUN).Infof("诊断: TUN %s Flags=%v UP=%t", dev.Name(), flags, flags&net.FlagUp != 0)

	routes, err := ops.RouteList(link, netlink.FAMILY_V4)
	if err != nil {
		logger.WithStage(logger.StageTUN).Warnf("诊断: 读取路由表失败: %v", err)
		return
	}
	for _, r := range routes {
		logger.WithStage(logger.StageTUN).Debugf("诊断路由: dst=%v gw=%v src=%v scope=%v table=%d",
			r.Dst, r.Gw, r.Src, r.Scope, r.Table)
	}
}

// SetDNS 保留在 Platform 接口中（签名不变）；内部统一委托 ApplyDNS。
func (p *linuxPlatform) SetDNS(cfg model.DNSConfig) error {
	return p.ApplyDNS(cfg)
}

// ApplyDNS 先持久化系统原始 DNS，再原子替换 /etc/resolv.conf 为下发的 DNS。
//
// R1 修复：先 Lstat 识别符号链接，写入走同目录 tmp + rename 替换“链接本身”，
// 不再跟随写穿到 target —— 外部守护进程重写 target 不会再覆盖 VPN DNS。
// R2 修复：记账走 SaveIfAbsent 首写胜出，多轮重连不覆盖原始值。
// R0 护栏：首读失败（非 NotExist）或记账失败时直接返回，绝不写生效 DNS。
func (p *linuxPlatform) ApplyDNS(cfg model.DNSConfig) error {
	if len(cfg.Servers) == 0 {
		return nil
	}
	p.dnsMu.Lock()
	defer p.dnsMu.Unlock()

	state, err := readLinuxDNSState(resolvConfPath)
	if err != nil {
		return fmt.Errorf("%w: 读取原始 DNS %s 失败（拒绝改写）: %v", ErrTunnelSetup, resolvConfPath, err)
	}
	if err := saveLinuxDNSLedger(state); err != nil {
		return err
	}

	var sb strings.Builder
	for _, s := range cfg.Search {
		sb.WriteString("search ")
		sb.WriteString(s)
		sb.WriteString("\n")
	}
	for _, ip := range cfg.Servers {
		sb.WriteString("nameserver ")
		sb.WriteString(ip.String())
		sb.WriteString("\n")
	}
	if err := atomicWriteLinuxDNS(resolvConfPath, []byte(sb.String())); err != nil {
		return err
	}
	p.dnsApplied = true
	logger.WithStage(logger.StageTUN).Warnf("已改写 %s，断开时从记账恢复（符号链接已替换为普通文件，不再受外部守护进程影响）", resolvConfPath)
	return nil
}

// readLinuxDNSState 只读 Lstat + ReadFile 返回当前 DNS 快照（DNSState 只读诊断也复用）。
// 符号链接的 target 内容仅作诊断：读失败（如断链）只 Warn，不阻断连接、也不猜测内容。
func readLinuxDNSState(path string) (model.DNSState, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return model.DNSState{Existed: false}, nil
		}
		return model.DNSState{}, fmt.Errorf("Lstat 失败: %w", err)
	}
	state := model.DNSState{Existed: true}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			return model.DNSState{}, fmt.Errorf("Readlink 失败: %w", err)
		}
		state.IsLink = true
		state.LinkTo = target
		if content, err := os.ReadFile(path); err == nil {
			state.Content = content
		} else {
			logger.WithStage(logger.StageTUN).Warnf("读取符号链接 %s 的 target 内容失败（仅影响诊断）: %v", path, err)
		}
		return state, nil
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return model.DNSState{}, fmt.Errorf("ReadFile 失败: %w", err)
	}
	state.Content = content
	return state, nil
}

// saveLinuxDNSLedger 先记账后改；已记账（ErrDNSLedgerExists）视为成功并跳过备份。
// OriginalContent 用标准库 base64 直接编码（diagnostics 内编解码函数为包私有）。
func saveLinuxDNSLedger(state model.DNSState) error {
	ledger := &diagnostics.DNSLedger{
		PID:             os.Getpid(),
		Kind:            "linux_resolvconf",
		Path:            resolvConfPath,
		Existed:         state.Existed,
		IsSymlink:       state.IsLink,
		LinkTarget:      state.LinkTo,
		OriginalContent: base64.StdEncoding.EncodeToString(state.Content),
	}
	err := diagnostics.SaveDNSLedgerIfAbsent(ledger)
	if err == nil || errors.Is(err, diagnostics.ErrDNSLedgerExists) {
		return nil
	}
	return fmt.Errorf("%w: 写入原始 DNS 记账失败，拒绝改写 DNS: %v", ErrTunnelSetup, err)
}

// atomicWriteLinuxDNS 通过同目录临时文件 + rename 原子替换目标：
// 读者只会看到完整旧文件或完整新文件；rename 覆盖符号链接时替换链接本身。
func atomicWriteLinuxDNS(path string, data []byte) error {
	tmp := filepath.Join(filepath.Dir(path), ".resolv.conf.govpn.tmp")
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: 写临时 DNS 文件 %s 失败: %v", ErrTunnelSetup, tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: 原子替换 %s 失败: %v", ErrTunnelSetup, path, err)
	}
	return nil
}

// RestoreDNS 按持久化记账恢复系统原始 DNS（连接保持，主动回退与断开共用）。
// 无记账返回 ErrDNSNoBackup 且不写不删任何文件；仅恢复动作全部成功才清 ledger。
func (p *linuxPlatform) RestoreDNS() error {
	p.dnsMu.Lock()
	defer p.dnsMu.Unlock()

	ledger, err := diagnostics.LoadDNSLedger()
	if err != nil {
		if errors.Is(err, diagnostics.ErrDNSLedgerNotFound) {
			return diagnostics.ErrDNSNoBackup
		}
		return err
	}
	if ledger.Kind != "linux_resolvconf" {
		return fmt.Errorf("%w: DNS 记账类型 %q 不是 linux_resolvconf", diagnostics.ErrDNSNoBackup, ledger.Kind)
	}
	path := ledger.Path
	if path == "" {
		path = resolvConfPath
	}

	var restoreErr error
	switch {
	case !ledger.Existed:
		// 原文件不存在：删掉我们自己创建的普通文件。
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			restoreErr = err
		}
	case ledger.IsSymlink:
		// 重建符号链接，把控制权交还外部守护进程；绝不把 OriginalContent 写回 target
		// （target 可能已被守护进程合法更新，写回是 R1 的错误做法）。R9：失败保留 ledger。
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			restoreErr = err
		} else if err := os.Symlink(ledger.LinkTarget, path); err != nil {
			restoreErr = fmt.Errorf("重建符号链接 %s -> %s 失败: %w", path, ledger.LinkTarget, err)
		}
	default:
		raw, err := base64.StdEncoding.DecodeString(ledger.OriginalContent)
		if err != nil {
			restoreErr = fmt.Errorf("记账中的原始 DNS 内容非法 base64: %w", err)
		} else {
			restoreErr = atomicWriteLinuxDNS(path, raw)
		}
	}
	if restoreErr != nil {
		logger.WithStage(logger.StageTUN).Warnf("恢复 %s 失败，保留原始 DNS 记账供自愈: %v", path, restoreErr)
		return restoreErr
	}
	if err := diagnostics.ClearDNSLedger(); err != nil {
		logger.WithStage(logger.StageTUN).Warnf("恢复成功但清除 DNS 记账失败: %v", err)
		return err
	}
	p.dnsApplied = false
	logger.WithStage(logger.StageTUN).Infof("%s 已从记账恢复", path)
	return nil
}

// DNSState 只读返回当前 DNS 快照，用于只读诊断；不写任何配置、不触碰记账。
func (p *linuxPlatform) DNSState() (model.DNSState, error) {
	p.dnsMu.Lock()
	defer p.dnsMu.Unlock()
	return readLinuxDNSState(resolvConfPath)
}

// Restore 逆序恢复：DNS → 路由 → 地址 → 关闭 TUN。
//
// 本期只删除 p.addedRoute 中“本连接真正新增”的路由（F2 修复后不含 EEXIST 条目），
// 逆序 RouteDel；不读取/修改系统默认路由，不引入 LinkSetDown（接口随 tun.Close 销毁）。
func (p *linuxPlatform) Restore() error {
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	ops := p.linkOps()

	// DNS 段改走持久化记账的 RestoreDNS（R1/R5）；路由/地址/TUN/rp_filter 顺序保持原样。
	if p.dnsApplied {
		if err := p.RestoreDNS(); err != nil {
			keep(err)
		} else {
			logger.WithStage(logger.StageTUN).Infof("%s 已恢复", resolvConfPath)
		}
	}

	link, linkErr := ops.LinkByName(p.devName)
	for i := len(p.addedRoute) - 1; i >= 0; i-- {
		if linkErr == nil {
			p.addedRoute[i].LinkIndex = link.Attrs().Index
		}
		keep(ops.RouteDel(p.addedRoute[i]))
	}
	if p.addedAddr != nil && linkErr == nil {
		keep(ops.AddrDel(link, p.addedAddr))
	}
	if p.tun != nil {
		keep(p.tun.Close())
		logger.WithStage(logger.StageTUN).Infof("TUN %s 已关闭并清理", p.devName)
	}
	// 断开恢复链：把按源选路期间调整的 rp_filter 恢复原值（best-effort、幂等；
	// ClearPlan 还会再调一次，nothing-to-do 时不会重复写）。
	p.restoreRpFilter()
	return firstErr
}

// ResolvedContext 实现可选 platform.PhysicalContextProvider：
// 返回 ApplyPlan 解析出的真实连接上下文，供诊断快照记录完整 rule 源 IP。
func (p *linuxPlatform) ResolvedContext() (PhysicalContext, bool) {
	p.routeMu.Lock()
	defer p.routeMu.Unlock()
	if p.routeState == nil {
		return PhysicalContext{}, false
	}
	ctx := p.routeState.ctx
	if ctx.PhysIP == nil && ctx.TunIP == nil && ctx.PhysGW == nil {
		return PhysicalContext{}, false
	}
	return PhysicalContext{TunIP: cloneIP(ctx.TunIP), PhysIP: cloneIP(ctx.PhysIP), PhysGW: cloneIP(ctx.PhysGW)}, true
}

// 编译期断言：linuxPlatform 满足 Platform 与可选 DNSManager 接口。
var (
	_ Platform   = (*linuxPlatform)(nil)
	_ DNSManager = (*linuxPlatform)(nil)
	_ io.Reader  = (*water.Interface)(nil)
)
