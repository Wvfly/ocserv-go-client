//go:build darwin
// +build darwin

// Package platform —— darwin T01 纯函数单测。
//
// 本机（Linux）只能交叉编译（GOOS=darwin go test -c）；在 macOS runner 上
// 可直接 go test ./platform -run DarwinT01。所有测试使用 fake runner，
// 不读取也不修改真实系统配置。
package platform

import (
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/songgao/water"
)

// darwinT01FakeRunner 记录命令调用，零系统副作用。
type darwinT01FakeRunner struct {
	calls [][]string
	out   []byte
	err   error
	hook  func(call []string) ([]byte, error) // 可选：按调用定制返回（如 ifconfig 成功、route 失败）
}

func (f *darwinT01FakeRunner) run(name string, args ...string) ([]byte, error) {
	call := append([]string{name}, args...)
	f.calls = append(f.calls, call)
	if f.hook != nil {
		return f.hook(call)
	}
	return f.out, f.err
}

// darwinT01FakeTUN 满足 TUNDevice；所有 I/O 均在本地内存完成。
type darwinT01FakeTUN struct {
	name string
}

func (d *darwinT01FakeTUN) Read([]byte) (int, error)    { return 0, io.EOF }
func (d *darwinT01FakeTUN) Write(b []byte) (int, error) { return len(b), nil }
func (d *darwinT01FakeTUN) Close() error                { return nil }
func (d *darwinT01FakeTUN) Name() string                { return d.name }

func TestDarwinT01BuildIfconfigAddrCmd(t *testing.T) {
	name, args := buildIfconfigAddrCmd(
		"utun3", net.ParseIP("10.8.0.2"), net.ParseIP("10.8.0.2"), net.CIDRMask(24, 32),
	)
	if name != "ifconfig" {
		t.Fatalf("命令名 = %q，期望 ifconfig", name)
	}
	want := []string{"utun3", "inet", "10.8.0.2", "10.8.0.2", "netmask", "255.255.255.0", "up"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("参数 = %v，期望 %v", args, want)
	}
}

func TestDarwinT01BuildIfconfigAddrCmdMasks(t *testing.T) {
	cases := []struct {
		ones int
		want string
	}{
		{8, "255.0.0.0"},
		{16, "255.255.0.0"},
		{24, "255.255.255.0"},
		{30, "255.255.255.252"},
		{32, "255.255.255.255"},
	}
	for _, tc := range cases {
		_, args := buildIfconfigAddrCmd(
			"utun0", net.ParseIP("172.25.4.15"), net.ParseIP("172.25.4.15"), net.CIDRMask(tc.ones, 32),
		)
		if len(args) != 7 {
			t.Fatalf("/%d 参数长度 = %d，期望 7: %v", tc.ones, len(args), args)
		}
		if args[5] != tc.want {
			t.Errorf("/%d 掩码 = %q，期望 %q", tc.ones, args[5], tc.want)
		}
	}
}

func TestDarwinT01BuildIfconfigMTUCmd(t *testing.T) {
	name, args := buildIfconfigMTUCmd("utun7", 1400)
	if name != "ifconfig" {
		t.Fatalf("命令名 = %q，期望 ifconfig", name)
	}
	want := []string{"utun7", "mtu", "1400"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("参数 = %v，期望 %v", args, want)
	}
}

func TestDarwinT01ParseUTUNNameFromWater(t *testing.T) {
	valid := []string{"utun0", "utun3", "utun123"}
	for _, in := range valid {
		got, err := parseUTUNNameFromWater(in)
		if err != nil || got != in {
			t.Errorf("parseUTUNNameFromWater(%q) = (%q, %v)，期望 (%q, nil)", in, got, err, in)
		}
	}

	invalid := []string{"", "utun", "tun0", "utun-1", "utun3x", "utun 3", "utun3\n", "UTUN3"}
	for _, in := range invalid {
		got, err := parseUTUNNameFromWater(in)
		if err == nil {
			t.Errorf("parseUTUNNameFromWater(%q) 应报错，实际返回 %q", in, got)
			continue
		}
		if !errors.Is(err, ErrTunnelSetup) {
			t.Errorf("parseUTUNNameFromWater(%q) 错误 = %v，期望包裹 ErrTunnelSetup", in, err)
		}
	}
}

func TestDarwinT01RealConfigureAddressUsesRunner(t *testing.T) {
	fake := &darwinT01FakeRunner{out: []byte("ok")}
	p := &darwinPlatform{runner: fake.run, devName: "utun2"}
	dev := &darwinT01FakeTUN{name: "utun2"}
	ip := net.ParseIP("10.9.0.7")
	mask := net.CIDRMask(24, 32)

	if err := p.realConfigureAddress(dev, ip, mask); err != nil {
		t.Fatalf("realConfigureAddress 失败: %v", err)
	}
	// 两条命令：ifconfig 配地址 + route add 隧道网段 on-link 路由。
	if len(fake.calls) != 2 {
		t.Fatalf("执行器调用次数 = %d，期望 2", len(fake.calls))
	}
	wantIfconfig := []string{"ifconfig", "utun2", "inet", "10.9.0.7", "10.9.0.7", "netmask", "255.255.255.0", "up"}
	if !reflect.DeepEqual(fake.calls[0], wantIfconfig) {
		t.Fatalf("ifconfig 调用 = %v，期望 %v", fake.calls[0], wantIfconfig)
	}
	wantRoute := []string{"route", "-n", "add", "10.9.0.0/24", "-interface", "utun2"}
	if !reflect.DeepEqual(fake.calls[1], wantRoute) {
		t.Fatalf("on-link 路由调用 = %v，期望 %v", fake.calls[1], wantRoute)
	}
	if len(p.addedRoutes) != 1 || p.addedRoutes[0].dest.String() != "10.9.0.0/24" || p.addedRoutes[0].via != nil {
		t.Fatalf("addedRoutes = %v，期望一条 10.9.0.0/24 on-link", p.addedRoutes)
	}
}

// TestDarwinRealConfigureAddressAddsOnLinkRoute 锁定网关可达性护栏：
// ifconfig 配 local=remote=/16 后必须补一条 172.25.0.0/16 -interface utun3，
// 否则服务端隧道网关 172.25.0.1 不可达（macOS 只生成 /32 UH 主机路由）。
func TestDarwinRealConfigureAddressAddsOnLinkRoute(t *testing.T) {
	fake := &darwinT01FakeRunner{out: []byte("ok")}
	p := &darwinPlatform{runner: fake.run, devName: "utun3"}
	dev := &darwinT01FakeTUN{name: "utun3"}
	if err := p.realConfigureAddress(dev, net.ParseIP("172.25.4.15"), net.CIDRMask(16, 32)); err != nil {
		t.Fatalf("realConfigureAddress 失败: %v", err)
	}
	if len(fake.calls) != 2 {
		t.Fatalf("调用次数 = %d，期望 2", len(fake.calls))
	}
	wantRoute := []string{"route", "-n", "add", "172.25.0.0/16", "-interface", "utun3"}
	if !reflect.DeepEqual(fake.calls[1], wantRoute) {
		t.Fatalf("on-link 路由 = %v，期望 %v", fake.calls[1], wantRoute)
	}
}

// TestDarwinRealConfigureAddressRouteFailure 锁定错误路径：
// on-link 路由添加真失败（非 EEXIST）必须返回 ErrTunnelSetup 且不记账。
func TestDarwinRealConfigureAddressRouteFailure(t *testing.T) {
	fake := &darwinT01FakeRunner{}
	// ifconfig 成功；只有 route add 真失败。
	fake.hook = func(call []string) ([]byte, error) {
		if len(call) > 0 && call[0] == "route" {
			return []byte("network is unreachable"), errors.New("exit status 1")
		}
		return []byte("ok"), nil
	}
	p := &darwinPlatform{runner: fake.run, devName: "utun3"}
	dev := &darwinT01FakeTUN{name: "utun3"}
	err := p.realConfigureAddress(dev, net.ParseIP("172.25.4.15"), net.CIDRMask(16, 32))
	if !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("错误 = %v，期望包裹 ErrTunnelSetup", err)
	}
	if len(p.addedRoutes) != 0 {
		t.Fatalf("失败不应记账, addedRoutes = %v", p.addedRoutes)
	}
}

// TestDarwinRealConfigureAddressRouteEEXIST 锁定幂等：route add 报 File exists
// 应视为成功且记账（本次 ifconfig 触发，Restore 需清理），不返回错误。
func TestDarwinRealConfigureAddressRouteEEXIST(t *testing.T) {
	fake := &darwinT01FakeRunner{}
	fake.hook = func(call []string) ([]byte, error) {
		if len(call) > 0 && call[0] == "route" {
			return []byte("route: writing to routing socket: File exists"), errors.New("exit status 1")
		}
		return []byte("ok"), nil
	}
	p := &darwinPlatform{runner: fake.run, devName: "utun3"}
	dev := &darwinT01FakeTUN{name: "utun3"}
	if err := p.realConfigureAddress(dev, net.ParseIP("172.25.4.15"), net.CIDRMask(16, 32)); err != nil {
		t.Fatalf("EEXIST 应视为幂等成功，实际: %v", err)
	}
	if len(p.addedRoutes) != 1 {
		t.Fatalf("EEXIST 仍应记账供 Restore 清理，addedRoutes = %v", p.addedRoutes)
	}
}

func TestDarwinT01RealSetMTUUsesRunner(t *testing.T) {
	fake := &darwinT01FakeRunner{}
	p := &darwinPlatform{runner: fake.run, devName: "utun1"}
	dev := &darwinT01FakeTUN{name: "utun1"}

	if err := p.realSetMTU(dev, 1420); err != nil {
		t.Fatalf("realSetMTU 失败: %v", err)
	}
	want := []string{"ifconfig", "utun1", "mtu", "1420"}
	if len(fake.calls) != 1 || !reflect.DeepEqual(fake.calls[0], want) {
		t.Fatalf("执行器调用 = %v，期望 [[%s]]", fake.calls, strings.Join(want, " "))
	}
}

func TestDarwinT01ConfigureAddressRejectsInvalidInput(t *testing.T) {
	fake := &darwinT01FakeRunner{}
	dev := &darwinT01FakeTUN{name: "utun0"}
	p := &darwinPlatform{runner: fake.run}

	if err := p.realConfigureAddress(dev, nil, net.CIDRMask(24, 32)); !errors.Is(err, ErrTunnelSetup) {
		t.Errorf("nil IP 应返回 ErrTunnelSetup，实际 %v", err)
	}
	if err := p.realConfigureAddress(dev, net.ParseIP("10.0.0.1"), nil); !errors.Is(err, ErrTunnelSetup) {
		t.Errorf("nil mask 应返回 ErrTunnelSetup，实际 %v", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("非法输入不应触发命令执行，实际调用 %v", fake.calls)
	}
}

// TestDarwinNormalizeTUNName 锁定跨平台名到 water 名的映射契约：
// 只有严格 utun[0-9]+ 原样下发，其余（尤其 "govpn0"）必须归一为空串
// 交给内核自动分配——这是 macOS 真机无限重连 bug 的根因护栏。
func TestDarwinNormalizeTUNName(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"utun0", "utun0"},
		{"utun3", "utun3"},
		{"utun123", "utun123"},
		{"govpn0", ""},
		{"tun0", ""},
		{"", ""},
		{"UTUN3", ""},
		{"utun", ""},
		{"utun3x", ""},
		{"utun-1", ""},
	}
	for _, tc := range cases {
		if got := normalizeDarwinTUNName(tc.in); got != tc.want {
			t.Errorf("normalizeDarwinTUNName(%q) = %q，期望 %q", tc.in, got, tc.want)
		}
	}
}

// TestDarwinRealCreateTUNNormalizesName 注入 fake water 工厂，验证 realCreateTUN
// 传给 water 的 Name 是归一化后的值，并用回传的真实名记账 p.devName。
func TestDarwinRealCreateTUNNormalizesName(t *testing.T) {
	orig := darwinWaterNew
	defer func() { darwinWaterNew = orig }()

	var captured []string
	darwinWaterNew = func(cfg water.Config) (TUNDevice, error) {
		captured = append(captured, cfg.PlatformSpecificParams.Name)
		return &darwinT01FakeTUN{name: "utun5"}, nil
	}

	p := &darwinPlatform{}
	dev, err := p.realCreateTUN("govpn0", 1400)
	if err != nil {
		t.Fatalf("realCreateTUN(\"govpn0\") 失败: %v", err)
	}
	if len(captured) != 1 || captured[0] != "" {
		t.Fatalf("传给 water 的 Name = %v，期望 [\"\"]（govpn0 归一为空串）", captured)
	}
	if dev.Name() != "utun5" || p.devName != "utun5" {
		t.Fatalf("设备名/记账名 = (%q, %q)，期望 (utun5, utun5)", dev.Name(), p.devName)
	}

	captured = nil
	if _, err := p.realCreateTUN("utun3", 1400); err != nil {
		t.Fatalf("realCreateTUN(\"utun3\") 失败: %v", err)
	}
	if len(captured) != 1 || captured[0] != "utun3" {
		t.Fatalf("传给 water 的 Name = %v，期望 [\"utun3\"]（合法名原样下发）", captured)
	}
}

// TestDarwinRealCreateTUNRejectsBadWaterName water 回传非法名时必须报错并关闭设备。
func TestDarwinRealCreateTUNRejectsBadWaterName(t *testing.T) {
	orig := darwinWaterNew
	defer func() { darwinWaterNew = orig }()

	darwinWaterNew = func(cfg water.Config) (TUNDevice, error) {
		return &darwinT01FakeTUN{name: "tun9"}, nil
	}
	p := &darwinPlatform{}
	dev, err := p.realCreateTUN("govpn0", 1400)
	if dev != nil {
		t.Fatalf("water 回传非法名时应返回 nil 设备，实际 %v", dev)
	}
	if !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("错误 = %v，期望包裹 ErrTunnelSetup", err)
	}
}
