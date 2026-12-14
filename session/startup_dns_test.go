// Package session_test —— DNS 启动自愈判据的独立守护测试。
//
// 启动自愈的执行点在 cmd（connect 启动阶段），判据抽成 cmd 的纯函数，
// 这里用外部测试包跨层守护"PID 明确 Gone 才恢复"的四态铁律，避免误恢复断网。
// 外部测试包可安全 import cmd（cmd 依赖 session，但测试包本身不参与该依赖环）。
package session_test

import (
	"errors"
	"testing"

	"github.com/govpn/ocserv-go-client/cmd"
	"github.com/govpn/ocserv-go-client/diagnostics"
	"github.com/govpn/ocserv-go-client/processalive"
)

func TestStartupDNSRestorePredicateFourStates(t *testing.T) {
	ledger := &diagnostics.DNSLedger{PID: 71926, Kind: "linux_resolvconf"}
	cases := []struct {
		name     string
		ledger   *diagnostics.DNSLedger
		alive    processalive.State
		checkErr error
		want     bool
	}{
		{"进程存活不恢复", ledger, processalive.Alive, nil, false},
		{"无权限查询按存活处理", ledger, processalive.NoAccess, nil, false},
		{"判定未知保守不恢复", ledger, processalive.Unknown, nil, false},
		{"判定出错不恢复", ledger, processalive.Gone, errors.New("内核查询失败"), false},
		{"明确 Gone 才恢复", ledger, processalive.Gone, nil, true},
		{"无记账不恢复", nil, processalive.Gone, nil, false},
		{"PID 非法不恢复", &diagnostics.DNSLedger{PID: 0}, processalive.Gone, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := cmd.ShouldRestoreDNSOnStartup(tc.ledger, tc.alive, tc.checkErr); got != tc.want {
				t.Fatalf("ShouldRestoreDNSOnStartup = %t, want %t", got, tc.want)
			}
		})
	}
}
