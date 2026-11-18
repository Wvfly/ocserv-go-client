//go:build windows
// +build windows

// Package platform —— 本次 BugFix 的 netsh 回归测试：
// (1) 数字接口索引必须裸写（现场 `add route ... "6"` 失败的根因）；
// (2) 中文系统 netsh 的 GBK(CP936) 错误输出必须解码成可读 UTF-8。
package platform

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"
)

func TestBuildRouteArgsInterfaceIndexVsName(t *testing.T) {
	cases := []struct {
		name  string
		iface string
		want  string
	}{
		{"单位数索引裸写", "6", "6"},
		{"多位数索引裸写", "12", "12"},
		{"带空格接口名加引号", "Ethernet 2", `"Ethernet 2"`},
		{"TUN 名加引号", "govpn0", `"govpn0"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := buildRouteArgs("add", "10.88.36.1/32", tc.iface, "")
			want := []string{"interface", "ipv4", "add", "route", "10.88.36.1/32", tc.want}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("add route 参数不符\n got=%v\nwant=%v", got, want)
			}
			// delete 必须与 add 用同一接口写法，否则清理不掉刚加的路由。
			del := buildRouteArgs("delete", "10.88.36.1/32", tc.iface, "")
			if del[5] != tc.want {
				t.Fatalf("delete route 接口参数应一致: got=%q want=%q", del[5], tc.want)
			}
		})
	}
	if !isInterfaceIndex("6") || isInterfaceIndex("Ethernet") || isInterfaceIndex("") {
		t.Fatal("isInterfaceIndex 判定错误")
	}
}

func TestDecodeConsoleOutputGBK(t *testing.T) {
	gbk, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("路由对象已存在"))
	if err != nil {
		t.Fatalf("构造 GBK 测试数据失败: %v", err)
	}
	if got := decodeConsoleOutput(gbk); got != "路由对象已存在" {
		t.Fatalf("GBK 解码失败: got=%q", got)
	}
	// 纯 ASCII 直通（英文系统输出 / 纯错误码）。
	for _, s := range []string{"route already exists", "exit status 1", ""} {
		if got := decodeConsoleOutput([]byte(s)); got != s {
			t.Fatalf("ASCII 应原样返回: got=%q want=%q", got, s)
		}
	}
	// 0xC3 0xA9 既满足 UTF-8(é) 又是合法 GBK 双字节序列：
	// 必须按 GBK 解码，不能因 utf8.Valid 为 true 而跳过（旧实现的漏洞）。
	tricky := []byte{0xc3, 0xa9}
	wantGBK, err := simplifiedchinese.GBK.NewDecoder().Bytes(tricky)
	if err != nil {
		t.Fatalf("构造边界用例失败: %v", err)
	}
	if got := decodeConsoleOutput(tricky); got != string(wantGBK) {
		t.Fatalf("GBK/UTF-8 重叠字节序列应按 GBK 解码: got=%q want=%q", got, wantGBK)
	}
}

func TestRunNetshErrorTextIsReadable(t *testing.T) {
	gbk, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("找不到接口"))
	if err != nil {
		t.Fatalf("构造 GBK 测试数据失败: %v", err)
	}
	p := &windowsPlatform{}
	runner := func(args ...string) ([]byte, error) {
		return gbk, errors.New("exit status 1")
	}
	err = p.runNetsh(runner, "interface", "ipv4", "add", "route", "10.88.36.1/32", "6")
	if err == nil || !errors.Is(err, ErrTunnelSetup) {
		t.Fatalf("应保留 ErrTunnelSetup 错误链, 实际 %v", err)
	}
	if !strings.Contains(err.Error(), "找不到接口") {
		t.Fatalf("错误文本应含可读中文原因, 实际 %q", err.Error())
	}
	if !strings.Contains(err.Error(), "exit status 1") {
		t.Fatalf("错误文本应保留 exit code, 实际 %q", err.Error())
	}
}
