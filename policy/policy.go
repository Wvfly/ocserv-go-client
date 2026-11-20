// Package policy 定义路由策略的纯数据模型与校验逻辑（无 build tag）。
//
// 依赖方向严格单向：policy → platform → model；不 import web / session / cmd。
// 策略编排（PolicyManager 状态机、mutex 串行、undo 回滚）由 T02 的 manager.go 实现，
// 本文件只提供底座模型与纯函数，便于跨平台上层单测。
package policy

import (
	"fmt"
	"net"
	"strings"

	"github.com/govpn/ocserv-go-client/model"
	"github.com/govpn/ocserv-go-client/platform"
)

// RouteMode 是四种路由策略的枚举，底层 string 与 JSON/CLI 取值一一对应。
type RouteMode string

const (
	ModeGlobal              RouteMode = "global"
	ModeGlobalExcludeLAN    RouteMode = "global_exclude_lan"
	ModeGlobalExcludeCustom RouteMode = "global_exclude_custom"
	ModeTunnelOnly          RouteMode = "tunnel_only"
	ModeCustom              RouteMode = "custom"
)

// RouteRule.Via 的合法取值。
const (
	ViaTunnel   = "tun"      // 走 TUN 设备
	ViaPhysical = "physical" // 钉住原物理网卡（LAN 例外 / SSH 来源）
)

// RouteRule.Origin 的合法取值。
const (
	OriginServer     = "server"      // 服务端下发
	OriginUser       = "user"        // 用户增删（优先级高于服务端）
	OriginLANExclude = "lan-exclude" // LAN 例外
	OriginSSHPin     = "ssh-pin"     // SSH 对端钉住
)

// ApplyStatus 是策略应用状态机的取值，写入 WebStatus/ConnState 供页面展示。
type ApplyStatus string

const (
	StatusApplied ApplyStatus = "applied"           // 已应用
	StatusDirty   ApplyStatus = "dirty"             // 草稿未应用
	StatusPartial ApplyStatus = "partial_reconnect" // 部分规则待重连（降级态）
	StatusFailed  ApplyStatus = "failed"            // 应用失败（含回滚）
)

// RouteRule 是一条页面可编辑的路由规则。
type RouteRule struct {
	CIDR    string `json:"cidr"`              // 规范化后的 CIDR
	Via     string `json:"via"`               // "tun" | "physical"
	Origin  string `json:"origin"`            // "server" | "user" | "lan-exclude" | "ssh-pin"
	Deleted bool   `json:"deleted,omitempty"` // 服务端路由标记删除：下次连接生效
}

// Policy 是用户对当前连接的路由策略期望值。
// SSHConfirmed 是 global 类高危策略的二次确认令牌：未确认时 ValidatePolicy 拒绝。
type Policy struct {
	Mode         RouteMode   `json:"mode"`
	Rules        []RouteRule `json:"rules"`
	LANExcludes  []string    `json:"lan_excludes,omitempty"`
	SSHConfirmed bool        `json:"ssh_confirmed"`
}

// ApplyResult 是策略变更的执行结果，web 层转换为 model.ApplyResultDTO。
type ApplyResult struct {
	Status        ApplyStatus `json:"status"`
	Message       string      `json:"message"`
	NeedReconnect bool        `json:"need_reconnect"`
}

// ParseMode 解析并规范化策略字符串；空串回退 tunnel_only（与 v1.7 行为一致）。
// 非法值返回错误，同时返回安全的 tunnel_only 值供调用方在忽略错误时也不产生默认路由。
func ParseMode(s string) (RouteMode, error) {
	mode := RouteMode(strings.ToLower(strings.TrimSpace(s)))
	if mode == "" {
		return ModeTunnelOnly, nil
	}
	switch mode {
	case ModeGlobal, ModeGlobalExcludeLAN, ModeGlobalExcludeCustom, ModeTunnelOnly, ModeCustom:
		return mode, nil
	default:
		return ModeTunnelOnly, fmt.Errorf("策略解析: 不支持的路由策略 %q（仅支持 global/global_exclude_lan/global_exclude_custom/tunnel_only/custom）", s)
	}
}

// IsGlobalMode 判断是否为 global 类高危策略（需要 SSH 二次确认、可下发默认路由）。
// 固定版 global_exclude_lan 与自定义版 global_exclude_custom 都是 global 类，
// 差异仅在 LAN 例外是否可编辑（见 IsLANEditableMode）。
func IsGlobalMode(mode RouteMode) bool {
	return mode == ModeGlobal || mode == ModeGlobalExcludeLAN || mode == ModeGlobalExcludeCustom
}

// IsLANEditableMode 判断是否允许增删 LAN 例外网段。
// 固定版 global_exclude_lan 的 RFC1918 三段由系统固定、不可编辑；
// 只有自定义版 global_exclude_custom 允许用户在页面上增删例外。
func IsLANEditableMode(mode RouteMode) bool {
	return mode == ModeGlobalExcludeCustom
}

// DefaultLANExcludes 返回 RFC1918 三段默认 LAN 例外清单。
// 每次调用返回新切片，避免调用方修改污染后续调用；IPv6 ULA fc00::/7 结构预留、
// 本期不启用（架构 §4.3 / PRD R4）。
func DefaultLANExcludes() []string {
	return []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
}

// IsDefaultV4 判断 CIDR 字符串是否为 IPv4 默认路由 0.0.0.0/0。
// 复用 platform.IsDefaultRouteV4 作为唯一判据，保证 policy 校验与 platform 决策一致；
// 非法 CIDR 返回 false（由 ValidatePolicy 负责报非法错误）。
func IsDefaultV4(cidr string) bool {
	_, network, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil || network == nil {
		return false
	}
	return platform.IsDefaultRouteV4(&model.Route{Dest: *network})
}

// ValidatePolicy 校验策略合法性，并原地规范化 Mode/Rules[].CIDR/LANExcludes。
// 校验项（架构 §12.1）：
//   - 策略模式合法；global 类必须 SSHConfirmed=true（高危二次确认）；
//   - 每条规则 CIDR 合法且规范化；非 global 策略禁止 0.0.0.0/0；
//   - via / origin 取值合法；未删除的规则不得重复 CIDR；
//   - LAN 例外 CIDR 合法、规范化、不得为任意地址族的默认路由。
func ValidatePolicy(p *Policy) error {
	if p == nil {
		return fmt.Errorf("策略校验: 策略为空")
	}
	mode, err := ParseMode(string(p.Mode))
	if err != nil {
		return err
	}
	p.Mode = mode
	globalish := IsGlobalMode(mode)
	if globalish && !p.SSHConfirmed {
		return fmt.Errorf("策略校验: %s 属高危策略，必须确认 SSH 回包保护（ssh_confirmed=true）", mode)
	}

	seen := make(map[string]bool, len(p.Rules))
	for i := range p.Rules {
		rule := &p.Rules[i]
		_, network, err := net.ParseCIDR(strings.TrimSpace(rule.CIDR))
		if err != nil || network == nil {
			return fmt.Errorf("策略校验: 规则 #%d CIDR %q 非法: %w", i, rule.CIDR, err)
		}
		canonical := network.String()
		if IsDefaultV4(canonical) && !globalish {
			return fmt.Errorf("策略校验: 非 global 策略禁止默认路由 0.0.0.0/0（规则 #%d）", i)
		}
		if rule.Via != "" && rule.Via != ViaTunnel && rule.Via != ViaPhysical && net.ParseIP(rule.Via) == nil {
			return fmt.Errorf("策略校验: 规则 #%d via %q 非法（应为 tun/physical/IP）", i, rule.Via)
		}
		switch rule.Origin {
		case "", OriginServer, OriginUser, OriginLANExclude, OriginSSHPin:
		default:
			return fmt.Errorf("策略校验: 规则 #%d origin %q 非法", i, rule.Origin)
		}
		if !rule.Deleted {
			if seen[canonical] {
				return fmt.Errorf("策略校验: 重复规则 CIDR %s", canonical)
			}
			seen[canonical] = true
		}
		rule.CIDR = canonical
	}

	seenLAN := make(map[string]bool, len(p.LANExcludes))
	for i, cidr := range p.LANExcludes {
		_, network, err := net.ParseCIDR(strings.TrimSpace(cidr))
		if err != nil || network == nil {
			return fmt.Errorf("策略校验: LAN 例外 #%d CIDR %q 非法: %w", i, cidr, err)
		}
		canonical := network.String()
		if isDefaultAny(canonical) {
			return fmt.Errorf("策略校验: LAN 例外不得为默认路由 %q", cidr)
		}
		if !isIPv4NonDefault(canonical) {
			return fmt.Errorf("策略校验: LAN 例外 #%d 仅支持 IPv4 网段 %q", i, cidr)
		}
		if seenLAN[canonical] {
			continue
		}
		seenLAN[canonical] = true
		p.LANExcludes[i] = canonical
	}
	return nil
}

// isIPv4NonDefault 判断 CIDR 是否为 IPv4 非默认网段。
// 本期 LAN 例外一律 IPv4-only：IPv6 例外会生成 Via=IPv4 物理网关的路由，
// Linux netlink / Windows netsh 均会拒绝，必须在校验层提前拦下。
func isIPv4NonDefault(cidr string) bool {
	_, network, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil || network == nil {
		return false
	}
	ones, bits := network.Mask.Size()
	return bits == 32 && ones > 0
}

// isDefaultAny 判断任意地址族的默认路由（IPv4 0.0.0.0/0 或 IPv6 ::/0）。
func isDefaultAny(cidr string) bool {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil || network == nil {
		return false
	}
	ones, bits := network.Mask.Size()
	return ones == 0 && (bits == 32 || bits == 128)
}
