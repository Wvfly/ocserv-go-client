// Package platform 定义 TUN/路由/DNS 操作的平台抽象层。
// 平台相关实现严格隔离在 *_goos.go 文件，其它包不得感知具体 OS。
package platform

import (
	"errors"
	"io"
	"net"

	"github.com/govpn/ocserv-go-client/model"
)

var (
	// ErrUnsupportedPlatform 表示当前平台尚未实现（macOS/Windows 桩）。
	ErrUnsupportedPlatform = errors.New("platform not supported")
	// ErrNoPrivilege 表示缺少 root/CAP_NET_ADMIN 权限。
	ErrNoPrivilege = errors.New("insufficient privilege (need root/CAP_NET_ADMIN)")
	// ErrTunnelSetup 表示 TUN/地址/路由/DNS 配置失败，供 cmd 映射为退出码 6。
	ErrTunnelSetup = errors.New("tunnel/tun setup error")
)

// TUNDevice 是平台无关的虚拟网卡句柄。
type TUNDevice interface {
	io.ReadWriteCloser
	Name() string
}

// Platform 是 TUN/路由/DNS 能力的平台抽象，由各 OS 实现。
type Platform interface {
	Name() string
	CheckPrivilege() error
	CreateTUN(name string, mtu int) (TUNDevice, error)
	ConfigureAddress(dev TUNDevice, ip net.IP, mask net.IPMask) error
	SetMTU(dev TUNDevice, mtu int) error
	AddRoutes(dev TUNDevice, routes []model.Route) error
	SetDNS(cfg model.DNSConfig) error
	Restore() error // 断开时逆序恢复 DNS/路由/地址
}

// New 返回当前平台的 Platform 实现。
// 具体分派由 newPlatform() 经 build tag 在各 *_goos.go 提供，本文件不含 runtime.GOOS 分支。
func New() Platform { return newPlatform() }
