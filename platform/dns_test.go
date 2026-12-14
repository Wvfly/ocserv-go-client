package platform

import (
	"net"
	"testing"

	"github.com/govpn/ocserv-go-client/model"
)

// dnsManagerStubPlatform 只实现主 Platform 接口，不实现 DNSManager。
type dnsManagerStubPlatform struct{}

func (dnsManagerStubPlatform) Name() string                                         { return "stub" }
func (dnsManagerStubPlatform) CheckPrivilege() error                                { return nil }
func (dnsManagerStubPlatform) CreateTUN(string, int) (TUNDevice, error)             { return nil, nil }
func (dnsManagerStubPlatform) ConfigureAddress(TUNDevice, net.IP, net.IPMask) error { return nil }
func (dnsManagerStubPlatform) SetMTU(TUNDevice, int) error                          { return nil }
func (dnsManagerStubPlatform) AddRoutes(TUNDevice, []model.Route) error             { return nil }
func (dnsManagerStubPlatform) SetDNS(model.DNSConfig) error                         { return nil }
func (dnsManagerStubPlatform) Restore() error                                       { return nil }

// dnsManagerCapablePlatform 在主 Platform 之上实现 DNSManager 三方法。
type dnsManagerCapablePlatform struct{ dnsManagerStubPlatform }

func (*dnsManagerCapablePlatform) ApplyDNS(model.DNSConfig) error    { return nil }
func (*dnsManagerCapablePlatform) RestoreDNS() error                 { return nil }
func (*dnsManagerCapablePlatform) DNSState() (model.DNSState, error) { return model.DNSState{}, nil }

// TestAsDNSManagerTypeAssertion 验证可选接口断言的三种情形：nil / 未实现 / 已实现。
// darwin 桩与旧 mock 天然命中“未实现”分支，无需改动其源码。
func TestAsDNSManagerTypeAssertion(t *testing.T) {
	if got, ok := AsDNSManager(nil); ok || got != nil {
		t.Fatalf("nil Platform 应返回 (nil,false)，实际 got=%v ok=%t", got, ok)
	}

	plain := dnsManagerStubPlatform{}
	if got, ok := AsDNSManager(plain); ok || got != nil {
		t.Fatalf("未实现 DNSManager 的 Platform 应返回 (nil,false)，实际 got=%v ok=%t", got, ok)
	}

	capable := &dnsManagerCapablePlatform{}
	got, ok := AsDNSManager(capable)
	if !ok || got == nil {
		t.Fatalf("实现 DNSManager 的 Platform 应返回 (non-nil,true)，实际 got=%v ok=%t", got, ok)
	}
	// 断言返回的是同一个对象，后续调用可直接穿透到平台实现。
	if err := got.RestoreDNS(); err != nil {
		t.Fatalf("DNSManager.RestoreDNS 调用失败: %v", err)
	}
	if _, err := got.DNSState(); err != nil {
		t.Fatalf("DNSManager.DNSState 调用失败: %v", err)
	}
}
