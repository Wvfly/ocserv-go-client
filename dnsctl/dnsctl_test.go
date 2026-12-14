package dnsctl

import (
	"bytes"
	"errors"
	"net"
	"reflect"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
)

// TestFrameRoundTrip 验证命令/应答 JSON 帧编解码可往返且不丢字段。
func TestFrameRoundTrip(t *testing.T) {
	cmd := Command{Op: OpSet, Servers: []string{"8.8.8.8", "1.1.1.1"}}
	var cmdBuf bytes.Buffer
	if err := encodeFrame(&cmdBuf, cmd); err != nil {
		t.Fatalf("encodeFrame(cmd) 失败: %v", err)
	}
	var gotCmd Command
	if err := decodeFrame(&cmdBuf, &gotCmd); err != nil {
		t.Fatalf("decodeFrame(cmd) 失败: %v", err)
	}
	if !reflect.DeepEqual(gotCmd, cmd) {
		t.Fatalf("命令往返不一致: got %+v, want %+v", gotCmd, cmd)
	}

	reply := Reply{Status: "fallback", Message: "自定义 DNS 全部非法"}
	var replyBuf bytes.Buffer
	if err := encodeFrame(&replyBuf, reply); err != nil {
		t.Fatalf("encodeFrame(reply) 失败: %v", err)
	}
	var gotReply Reply
	if err := decodeFrame(&replyBuf, &gotReply); err != nil {
		t.Fatalf("decodeFrame(reply) 失败: %v", err)
	}
	if gotReply != reply {
		t.Fatalf("应答往返不一致: got %+v, want %+v", gotReply, reply)
	}
}

// TestValidateCommand 覆盖已知/未知操作码、数量上限与载荷护栏。
func TestValidateCommand(t *testing.T) {
	valid := []Command{
		{Op: OpSet, Servers: []string{"8.8.8.8"}},
		{Op: OpSet}, // 空列表：back-end 回退服务端 DNS
		{Op: OpReset},
		{Op: OpShow},
	}
	for _, cmd := range valid {
		if err := validateCommand(cmd); err != nil {
			t.Errorf("合法命令 %+v 被拒绝: %v", cmd, err)
		}
	}

	tooMany := make([]string, config.MaxDNSServers+1)
	for i := range tooMany {
		tooMany[i] = "8.8.8.8"
	}
	invalid := []Command{
		{Op: "reboot"},
		{Op: OpSet, Servers: []string{""}},
		{Op: OpSet, Servers: []string{"8.8.8.8\x00"}},
		{Op: OpSet, Servers: tooMany},
	}
	for _, cmd := range invalid {
		if err := validateCommand(cmd); !errors.Is(err, ErrInvalidCommand) {
			t.Errorf("非法命令 %+v 未被 ErrInvalidCommand 拒绝: %v", cmd, err)
		}
	}
}

// TestSendUsesInjectedTransport 验证 Send 走可注入 transport，且拒绝非法命令。
func TestSendUsesInjectedTransport(t *testing.T) {
	old := sendImpl
	defer func() { sendImpl = old }()

	var gotPID int
	var gotCmd Command
	sendImpl = func(pid int, cmd Command) (Reply, error) {
		gotPID, gotCmd = pid, cmd
		return Reply{Status: "ok", Message: "done"}, nil
	}

	reply, err := Send(1234, Command{Op: OpReset})
	if err != nil {
		t.Fatalf("Send 失败: %v", err)
	}
	if gotPID != 1234 || gotCmd.Op != OpReset {
		t.Fatalf("transport 收到错误参数: pid=%d cmd=%+v", gotPID, gotCmd)
	}
	if reply.Status != "ok" || reply.Message != "done" {
		t.Fatalf("应答未透传: %+v", reply)
	}
	if _, err := Send(1234, Command{Op: "invalid"}); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("非法命令应被拒绝, 实际 %v", err)
	}
}

// TestHandleConnectionNetPipe 用内存管道做平台无关的一问一答往返，
// 同时验证非法命令会得到 failed 应答而不是静默断开。
func TestHandleConnectionNetPipe(t *testing.T) {
	cases := []struct {
		name     string
		cmd      Command
		callback func(Command) Reply
		want     Reply
	}{
		{
			name: "set",
			cmd:  Command{Op: OpSet, Servers: []string{"8.8.8.8"}},
			callback: func(cmd Command) Reply {
				if len(cmd.Servers) != 1 || cmd.Servers[0] != "8.8.8.8" {
					t.Errorf("回调收到错误命令: %+v", cmd)
				}
				return Reply{Status: "ok", Message: "已设置"}
			},
			want: Reply{Status: "ok", Message: "已设置"},
		},
		{
			name:     "bad-op",
			cmd:      Command{Op: "explode"},
			callback: func(Command) Reply { t.Error("非法命令不得触发回调"); return Reply{} },
			want: Reply{
				Status:  "failed",
				Message: validateCommand(Command{Op: "explode"}).Error(),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer client.Close()
			go handleConnection(server, tc.callback)

			if err := encodeFrame(client, tc.cmd); err != nil {
				t.Fatalf("写命令失败: %v", err)
			}
			var got Reply
			if err := decodeFrame(client, &got); err != nil {
				t.Fatalf("读应答失败: %v", err)
			}
			if got != tc.want {
				t.Fatalf("应答不一致: got %+v, want %+v", got, tc.want)
			}
		})
	}
}
