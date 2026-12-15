//go:build darwin
// +build darwin

// Package platform —— macOS(darwin) TUN 创建与 ifconfig 地址/MTU 配置。
//
// water 的 System 驱动通过 UTUN_OPT_IFNAME 返回真实接口名；4 字节地址族头
// 由 water 库透明处理，本文件不做任何剥离。
package platform

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/govpn/ocserv-go-client/logger"
	"github.com/songgao/water"
)

// dottedIPv4Mask 把 net.IPMask 稳定转换为 IPv4 点分十进制掩码。
// 仅取前 4 字节：macOS ifconfig 只接受 IPv4 掩码，避免 16 字节掩码被
// net.IP.String() 渲染成 IPv6 形式导致命令构造不确定。
func dottedIPv4Mask(mask net.IPMask) string {
	if len(mask) == 0 {
		return ""
	}
	if len(mask) < net.IPv4len {
		return net.IP(mask).String()
	}
	return net.IPv4(mask[0], mask[1], mask[2], mask[3]).String()
}

// buildIfconfigAddrCmd 构造：
//
//	ifconfig <dev> inet <local> <remote> netmask <dotted-mask> up
//
// 纯函数，不访问系统；掩码输出恒为 IPv4 点分十进制，便于离线单测。
func buildIfconfigAddrCmd(dev string, local, remote net.IP, mask net.IPMask) (string, []string) {
	return "ifconfig", []string{
		dev, "inet", local.String(), remote.String(), "netmask", dottedIPv4Mask(mask), "up",
	}
}

// buildIfconfigMTUCmd 构造：ifconfig <dev> mtu <mtu>。
func buildIfconfigMTUCmd(dev string, mtu int) (string, []string) {
	return "ifconfig", []string{dev, "mtu", strconv.Itoa(mtu)}
}

// parseUTUNNameFromWater 校验 water 返回的接口名严格匹配 utun[0-9]+。
// 合法时原样返回；否则返回包裹 ErrTunnelSetup 的错误，供上层映射退出码 6。
func parseUTUNNameFromWater(devName string) (string, error) {
	const prefix = "utun"
	if !strings.HasPrefix(devName, prefix) {
		return "", fmt.Errorf("%w: water 返回的接口名 %q 不是 utun[0-9]+", ErrTunnelSetup, devName)
	}
	digits := devName[len(prefix):]
	if digits == "" {
		return "", fmt.Errorf("%w: water 返回的接口名 %q 缺少 utun 编号", ErrTunnelSetup, devName)
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return "", fmt.Errorf("%w: water 返回的接口名 %q 不是 utun[0-9]+", ErrTunnelSetup, devName)
		}
	}
	return devName, nil
}

// normalizeDarwinTUNName 把跨平台传入的 TUN 名转成可传给 water System 驱动的名字。
// water 的 System 驱动只接受空串（内核自动分配 utunX）或严格 utun[0-9]+。
// 上层 session.Connect 跨平台固定传 config.DefaultTUNName="govpn0"，这里识别为
// 非 utun 名后返回空串交给内核自动分配，避免硬编码 utun0 与其它进程占用冲突。
// 创建后真实名由 water 经 UTUN_OPT_IFNAME 回传，再由 parseUTUNNameFromWater 校验。
func normalizeDarwinTUNName(name string) string {
	if _, err := parseUTUNNameFromWater(name); err == nil {
		return name
	}
	return ""
}

// darwinWaterNew 是 water.New 的可替换工厂，便于单测注入 fake 校验传入的
// PlatformSpecificParams.Name（尤其是 "govpn0" 必须被归一为空串）。
var darwinWaterNew = func(cfg water.Config) (TUNDevice, error) {
	return water.New(cfg)
}

// ifaceNameForDev 解析本连接的 utun 名：优先用 water 取回的真实名，
// 未建立连接时回退到设备自身 Name()。
func (p *darwinPlatform) ifaceNameForDev(dev TUNDevice) (string, error) {
	if dev == nil {
		return "", fmt.Errorf("%w: TUN 设备为空", ErrTunnelSetup)
	}
	name := ""
	if p != nil {
		name = p.devName
	}
	if name == "" {
		name = dev.Name()
	}
	return parseUTUNNameFromWater(name)
}

// realCreateTUN 用 water.System 驱动创建 utun。
//
// 请求名 name 可以是跨平台固定名（如 "govpn0"）：先经 normalizeDarwinTUNName
// 归一——合法 utun[0-9]+ 原样使用，其余（含 "govpn0"）转为空串交给 macOS 内核
// 自动分配可用 utun 号。创建后真实名由 water 经 UTUN_OPT_IFNAME 回传，仍须严格
// 匹配 utun[0-9]+ 才能作为本连接的 devName。绝不把跨平台名硬编码成 utun0。
// 4 字节地址族头由 water 库处理，这里不解析任何报文。
func (p *darwinPlatform) realCreateTUN(name string, mtu int) (TUNDevice, error) {
	waterName := normalizeDarwinTUNName(name)
	cfg := water.Config{
		DeviceType: water.TUN,
		PlatformSpecificParams: water.PlatformSpecificParams{
			Name:   waterName,
			Driver: water.MacOSDriverSystem,
		},
	}
	ifce, err := darwinWaterNew(cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: 创建 utun 失败（请求名 %q）: %v（检查 sudo 与 /dev/utun 权限）", ErrTunnelSetup, name, err)
	}
	realName, err := parseUTUNNameFromWater(ifce.Name())
	if err != nil {
		_ = ifce.Close()
		return nil, fmt.Errorf("%w: water 返回的接口名非法: %v", ErrTunnelSetup, err)
	}
	p.tun = ifce
	p.devName = realName
	p.addrConfigured = false
	p.mtuSet = false
	return ifce, nil
}

// realConfigureAddress 按设计决策 §4.1 使用 local=remote=Address：
// ocserv 不下发隧道对端地址，-interface on-link 路由也不依赖 peer IP，
// 因此不猜测 Address+1，避免与服务端地址池或 LAN 主机冲突。
func (p *darwinPlatform) realConfigureAddress(dev TUNDevice, ip net.IP, mask net.IPMask) error {
	ifaceName, err := p.ifaceNameForDev(dev)
	if err != nil {
		return err
	}
	v4 := ip.To4()
	if v4 == nil {
		return fmt.Errorf("%w: 隧道地址 %q 不是合法 IPv4", ErrTunnelSetup, ip.String())
	}
	ones, bits := mask.Size()
	if bits != net.IPv4len*8 || ones < 0 {
		return fmt.Errorf("%w: 隧道掩码 %q 不是合法 IPv4 netmask", ErrTunnelSetup, dottedIPv4Mask(mask))
	}

	name, args := buildIfconfigAddrCmd(ifaceName, v4, v4, mask)
	out, err := p.runnerOrDefault()(name, args...)
	if err != nil {
		return fmt.Errorf("%w: 配置 %s 地址失败: %v（%s）", ErrTunnelSetup, ifaceName, err, strings.TrimSpace(string(out)))
	}

	// macOS ifconfig utun inet local remote netmask <mask> 只生成 local 的 /32 UH
	// 主机路由，不会自动生成隧道网段的 on-link 路由；服务端隧道网关（如 172.25.0.1）
	// 因而不可达。显式补一条 <网段>/<ones> -interface <utun> 的 on-link 路由。
	// 网段由 v4.Mask(mask) 规范化得到；mask 统一为 4 字节 CIDR 掩码，避免 16 字节
	// IPMask 令 dest.String() 渲染异常。这条是具体网段（非 /0），不触发 H1。
	mask4 := net.CIDRMask(ones, net.IPv4len*8)
	tunnelNet := net.IPNet{IP: v4.Mask(mask4), Mask: mask4}
	dr := darwinRoute{dest: tunnelNet, iface: ifaceName} // via=nil → on-link
	addName, addArgs := buildRouteAddCmd(dr)
	addOut, addErr := p.runnerOrDefault()(addName, addArgs...)
	if addErr != nil && !darwinRouteExists(addOut, addErr) {
		return fmt.Errorf("%w: 配置 %s 隧道网段路由 %s 失败: %v（%s）",
			ErrTunnelSetup, ifaceName, tunnelNet.String(), addErr, strings.TrimSpace(string(addOut)))
	}
	// 成功或 EEXIST 幂等命中都记账：这条网段路由由本次 ifconfig 触发产生，
	// Restore 逆序删 addedRoutes 时应清理它，避免断开后残留指向已销毁 utun 的路由。
	p.routeMu.Lock()
	p.addedRoutes = append(p.addedRoutes, dr)
	p.routeMu.Unlock()
	logger.WithStage(logger.StageTUN).Infof("已添加隧道网段 on-link 路由 %s -interface %s", tunnelNet.String(), ifaceName)
	return nil
}

// realSetMTU 经 ifconfig 设置 utun MTU。
func (p *darwinPlatform) realSetMTU(dev TUNDevice, mtu int) error {
	ifaceName, err := p.ifaceNameForDev(dev)
	if err != nil {
		return err
	}
	if mtu <= 0 || mtu > 65535 {
		return fmt.Errorf("%w: MTU %d 超出合法范围 1-65535", ErrTunnelSetup, mtu)
	}
	name, args := buildIfconfigMTUCmd(ifaceName, mtu)
	out, err := p.runnerOrDefault()(name, args...)
	if err != nil {
		return fmt.Errorf("%w: 设置 %s MTU=%d 失败: %v（%s）", ErrTunnelSetup, ifaceName, mtu, err, strings.TrimSpace(string(out)))
	}
	return nil
}
