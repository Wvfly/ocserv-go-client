//go:build windows
// +build windows

// Windows 只读路由反查单测：用注入的 netshRunner 喂 show route 样例输出，
// 验证 CIDR 存在/不存在判定，并守护「只 show、不写」的只读红线。
package platform

import (
	"errors"
	"strings"
	"testing"
)

func TestWindowsActiveRouteCIDRs(t *testing.T) {
	p := &windowsPlatform{}
	var calls [][]string
	p.runner = func(args ...string) ([]byte, error) {
		calls = append(calls, append([]string(nil), args...))
		return []byte("Publish  Type      Destination      Metric  NextHop\n" +
			"Yes      Manual    0.0.0.0/0         1       On-link\n" +
			"Yes      Manual    10.10.5.0/24      256     On-link\n" +
			"Yes      Manual    192.168.1.1/32    256     192.168.1.1\n"), nil
	}

	got := p.ActiveRouteCIDRs()
	if len(calls) != 1 {
		t.Fatalf("每次反查应只执行一次 netsh 查询, 实际 %d 次: %v", len(calls), calls)
	}
	if joined := strings.Join(calls[0], " "); joined != "interface ipv4 show route" {
		t.Fatalf("应执行只读 show route, 实际: %s", joined)
	}
	// 只读红线：命令里绝不能出现 add/delete/set 等写操作。
	for _, c := range calls {
		for _, tok := range c {
			switch strings.ToLower(tok) {
			case "add", "delete", "set":
				t.Fatalf("反查执行了写命令: %v", c)
			}
		}
	}

	for _, cidr := range []string{"0.0.0.0/0", "10.10.5.0/24", "192.168.1.1/32"} {
		if !got[cidr] {
			t.Errorf("样例中存在的 CIDR %s 未被识别: %v", cidr, got)
		}
	}
	if got["172.16.0.0/12"] {
		t.Errorf("样例中不存在的 CIDR 不应被标记为生效: %v", got)
	}
}

func TestWindowsActiveRouteCIDRsFailure(t *testing.T) {
	p := &windowsPlatform{}
	p.runner = func(args ...string) ([]byte, error) {
		return nil, errors.New("netsh 执行失败")
	}
	if got := p.ActiveRouteCIDRs(); got != nil {
		t.Fatalf("查询失败应返回 nil 供上层降级, got=%v", got)
	}
}

func TestWindowsActiveRouteCIDRsGBKOutput(t *testing.T) {
	// 中文系统输出的表头经 decodeConsoleOutput 解码后不应干扰 CIDR 解析。
	p := &windowsPlatform{}
	p.runner = func(args ...string) ([]byte, error) {
		return []byte("发布  类型    目标网络      度量  下一跳\n" +
			"是    手动    0.0.0.0/0     1     On-link\n" +
			"是    手动    10.10.5.0/24  256   On-link\n"), nil
	}
	got := p.ActiveRouteCIDRs()
	if !got["0.0.0.0/0"] || !got["10.10.5.0/24"] {
		t.Fatalf("本地化表头不应影响 CIDR 解析: %v", got)
	}
}
