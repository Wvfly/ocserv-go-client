//go:build linux
// +build linux

// Package platform —— Linux rp_filter 真实 sysctl 读写与平台接线。
// 决策核心在 rp_filter_core.go（无 build tag），本文件只提供 /proc/sys IO 与接口发现。
package platform

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"

	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/logger"
)

// procPath 把 sysctl 名转成 /proc/sys 路径（点号换斜杠）。
func procPath(key string) string {
	return "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
}

// defaultSysctlReader 只读读取 /proc/sys/net/ipv4/conf/<iface>/rp_filter。
func defaultSysctlReader(key string) (int, error) {
	data, err := os.ReadFile(procPath(key))
	if err != nil {
		return 0, fmt.Errorf("读取 %s 失败: %w", key, err)
	}
	value, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, fmt.Errorf("解析 %s 失败: %w", key, err)
	}
	return value, nil
}

// defaultSysctlWriter 只写指定 sysctl 项；procfs 文件用 O_WRONLY 打开即可，
// 不加 O_TRUNC/O_CREATE，避免某些内核拒绝带这些标志的写。
func defaultSysctlWriter(key string, value int) error {
	f, err := os.OpenFile(procPath(key), os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("打开 %s 写入失败: %w", key, err)
	}
	_, writeErr := f.WriteString(strconv.Itoa(value) + "\n")
	closeErr := f.Close()
	if writeErr != nil {
		return fmt.Errorf("写入 %s=%d 失败: %w", key, value, writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("关闭 %s 失败: %w", key, closeErr)
	}
	return nil
}

func (p *linuxPlatform) rpFilterManagerOrDefault() RpFilterManager {
	if p.rpFilterMgr != nil {
		return p.rpFilterMgr
	}
	return noopRpFilterManager{}
}

// ensureRpFilterLoose 在按源选路启用时调用：发现相关接口并交给管理器调整。
func (p *linuxPlatform) ensureRpFilterLoose(ctx RouteContext, mode string) {
	mgr := p.rpFilterManagerOrDefault()
	if _, isNoop := mgr.(noopRpFilterManager); isNoop {
		return // 未注入真实实现（含单测）：不发现接口、不读写 sysctl
	}
	ifaces := p.discoverRpFilterInterfaces(ctx)
	adj := mgr.EnsureLoose(ifaces, mode)
	if adj == nil {
		return
	}
	if adj.Warning != "" {
		logger.WithStage(logger.StagePlatform).Warnf("rp_filter 调整告警（best-effort，不阻断连接）: %s", adj.Warning)
	}
	if len(adj.Changed) > 0 {
		logger.WithStage(logger.StagePlatform).Warnf(
			"按源选路已启用：将 %v 从 strict(1) 调为 loose(2)，断开时恢复原值", adj.Changed)
	}
}

// restoreRpFilter 在断开/ClearPlan/rescue 清理策略路由后恢复原值（best-effort）。
func (p *linuxPlatform) restoreRpFilter() *diagnostics.RpFilterSnapshot {
	adj := p.rpFilterManagerOrDefault().RestoreOriginals()
	if adj != nil && adj.Warning != "" {
		logger.WithStage(logger.StagePlatform).Warnf("rp_filter 恢复告警: %s", adj.Warning)
	}
	if adj != nil && len(adj.Changed) > 0 {
		logger.WithStage(logger.StagePlatform).Infof("rp_filter 已恢复原值: %v", adj.Changed)
	}
	return adj
}

// discoverRpFilterInterfaces 收集 all + TUN + 物理出接口的接口名（去重）。
// 物理出接口从主表默认路由的 LinkIndex 解析（只读），解析失败只告警并跳过该项；
// all 与 TUN 仍会被处理，符合内核 max(all, iface) 生效语义。
func (p *linuxPlatform) discoverRpFilterInterfaces(ctx RouteContext) []string {
	names := []string{}
	if p.devName != "" {
		names = append(names, p.devName)
	}
	physIdx := p.discoverPhysicalLinkIndex(p.linkOps(), ctx.PhysGW)
	if physIdx > 0 {
		if name := p.linkNameByIndex(physIdx); name != "" && name != p.devName {
			names = append(names, name)
		}
	}
	return names
}

// linkByIndexFn 可注入的接口名解析函数；默认走 netlink.LinkByIndex（只读）。
func (p *linuxPlatform) linkNameByIndex(index int) string {
	if index <= 0 {
		return ""
	}
	fn := p.linkByIndex
	if fn == nil {
		fn = netlink.LinkByIndex
	}
	link, err := fn(index)
	if err != nil {
		logger.WithStage(logger.StagePlatform).Warnf("解析物理出接口 index=%d 名称失败（该项 rp_filter 跳过）: %v", index, err)
		return ""
	}
	return link.Attrs().Name
}

// linuxPlatform 直接实现可选 RpFilterManager（委托给内部管理器）。
// 注意：方法名必须是 RestoreOriginals 而非 Restore——后者已被 Platform 接口占用
// （func (p *linuxPlatform) Restore() error），同名不同签名在 Go 中无法共存。
func (p *linuxPlatform) EnsureLoose(ifaces []string, mode string) *diagnostics.RpFilterSnapshot {
	return p.rpFilterManagerOrDefault().EnsureLoose(ifaces, mode)
}

func (p *linuxPlatform) RestoreOriginals() *diagnostics.RpFilterSnapshot {
	return p.restoreRpFilter()
}

func (p *linuxPlatform) Adjustment() *diagnostics.RpFilterSnapshot {
	return p.rpFilterManagerOrDefault().Adjustment()
}

var _ RpFilterManager = (*linuxPlatform)(nil)
