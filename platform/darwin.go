//go:build darwin
// +build darwin

// Package platform —— macOS 扩展点桩实现。
// 本期不支持 macOS，所有能力返回 ErrUnsupportedPlatform（编译期按 build tag 选择）。
package platform

import (
	"fmt"
	"net"

	"github.com/govpn/ocserv-go-client/model"
)

// darwinPlatform 是 macOS 的桩实现。
type darwinPlatform struct{}

// newPlatform 由 platform.go 的 New() 经 build tag 调用。
func newPlatform() Platform { return &darwinPlatform{} }

// Name 返回平台名称。
func (p *darwinPlatform) Name() string { return "darwin" }

// CheckPrivilege 在 macOS 上返回不支持。
func (p *darwinPlatform) CheckPrivilege() error {
	return fmt.Errorf("%w: macOS 平台本期未实现", ErrUnsupportedPlatform)
}

// CreateTUN 在 macOS 上返回不支持。
func (p *darwinPlatform) CreateTUN(name string, mtu int) (TUNDevice, error) {
	return nil, fmt.Errorf("%w: macOS 平台本期未实现", ErrUnsupportedPlatform)
}

// ConfigureAddress 在 macOS 上返回不支持。
func (p *darwinPlatform) ConfigureAddress(dev TUNDevice, ip net.IP, mask net.IPMask) error {
	return fmt.Errorf("%w: macOS 平台本期未实现", ErrUnsupportedPlatform)
}

// SetMTU 在 macOS 上返回不支持。
func (p *darwinPlatform) SetMTU(dev TUNDevice, mtu int) error {
	return fmt.Errorf("%w: macOS 平台本期未实现", ErrUnsupportedPlatform)
}

// AddRoutes 在 macOS 上返回不支持。
func (p *darwinPlatform) AddRoutes(dev TUNDevice, routes []model.Route) error {
	return fmt.Errorf("%w: macOS 平台本期未实现", ErrUnsupportedPlatform)
}

// SetDNS 在 macOS 上返回不支持。
func (p *darwinPlatform) SetDNS(cfg model.DNSConfig) error {
	return fmt.Errorf("%w: macOS 平台本期未实现", ErrUnsupportedPlatform)
}

// Restore 在 macOS 上返回不支持。
func (p *darwinPlatform) Restore() error {
	return fmt.Errorf("%w: macOS 平台本期未实现", ErrUnsupportedPlatform)
}

// 编译期断言。
var _ Platform = (*darwinPlatform)(nil)
