//go:build linux
// +build linux

package platform

import (
	"errors"
	"strings"
	"testing"
)

// TestCollectNetworkStateWithFakeRunner 验证 Linux 诊断采集覆盖 ip rule 与
// main/100/101 三张表，且命令输出完整写入快照（崩溃后可从磁盘还原现场）。
func TestCollectNetworkStateWithFakeRunner(t *testing.T) {
	p := &linuxPlatform{diagRunner: func(name string, args ...string) ([]byte, error) {
		if name != "ip" {
			t.Errorf("Linux 诊断应调用 ip, 实际 %q", name)
		}
		switch strings.Join(args, " ") {
		case "rule show":
			return []byte("0: from all lookup local\n100: from 192.168.146.30/32 lookup 100\n"), nil
		case "route show table main":
			return []byte("default via 192.168.146.2 dev ens33\n"), nil
		case "route show table 100":
			return []byte("default via 192.168.146.2 dev ens33\n"), nil
		case "route show table 101":
			return []byte("default dev govpn0\n"), nil
		default:
			return nil, errors.New("unexpected command")
		}
	}}
	out := p.CollectNetworkState()
	for _, key := range []string{"ip_rule_show", "ip_route_table_main", "ip_route_table_100", "ip_route_table_101"} {
		if out[key] == "" {
			t.Errorf("缺少诊断输出 %q: %+v", key, out)
		}
	}
	if !strings.Contains(out["ip_rule_show"], "lookup 100") {
		t.Error("ip rule 输出应原样保留")
	}
}

// TestCollectNetworkStateRunnerFailure 验证单条命令失败只记录错误文本，
// 不影响其它采集项，也绝不 panic（写盘失败同样降级为告警）。
func TestCollectNetworkStateRunnerFailure(t *testing.T) {
	p := &linuxPlatform{diagRunner: func(name string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "rule show" {
			return nil, errors.New("permission denied")
		}
		return []byte("ok"), nil
	}}
	out := p.CollectNetworkState()
	if !strings.Contains(out["ip_rule_show"], "执行失败") {
		t.Errorf("失败命令应记录错误文本: %q", out["ip_rule_show"])
	}
	if out["ip_route_table_101"] != "ok" {
		t.Errorf("其它命令不受影响: %+v", out)
	}
}
