package credctl

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// TestOwnerUIDGIDFromEnv 覆盖提权链路注入的 uid/gid 解析；无变量时保持旧行为。
func TestOwnerUIDGIDFromEnv(t *testing.T) {
	tests := []struct {
		name    string
		uid     string
		gid     string
		wantOK  bool
		wantUID int
		wantGID int
	}{
		{name: "no env", uid: "", gid: ""},
		{name: "both set", uid: " 501 ", gid: "20", wantOK: true, wantUID: 501, wantGID: 20},
		{name: "uid only", uid: "501", gid: ""},
		{name: "gid only", uid: "", gid: "20"},
		{name: "invalid", uid: "abc", gid: "20"},
		{name: "negative", uid: "501", gid: "-1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GOVPN_UI_OWNER_UID", tt.uid)
			t.Setenv("GOVPN_UI_OWNER_GID", tt.gid)
			uid, gid, ok := ownerUIDGIDFromEnv()
			if ok != tt.wantOK || uid != tt.wantUID || gid != tt.wantGID {
				t.Fatalf("ownerUIDGIDFromEnv() = (%d, %d, %v)，期望 (%d, %d, %v)",
					uid, gid, ok, tt.wantUID, tt.wantGID, tt.wantOK)
			}
		})
	}
}

func TestPayloadNameIsStable(t *testing.T) {
	if got := PayloadName(); got != "GOVPN-CRED-v1\n" {
		t.Errorf("PayloadName = %q", got)
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	in := CredentialPayload{
		Password: `p@ss w0rd!"#$%&/()=?\中文`,
		Server:   "vpn.example.com:443",
		Username: "alice",
	}
	frame, err := Encode(in)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if !bytes.HasPrefix(frame, []byte(PayloadName())) {
		t.Fatalf("帧缺少版本命令头: %q", frame)
	}
	if !bytes.HasSuffix(frame, []byte("\n")) {
		t.Error("帧应以换行结束")
	}
	out, err := Decode(frame)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if out != in {
		t.Fatalf("往返结果 = %+v，期望 %+v", out, in)
	}
}

func TestEncodeRejectsEmptyPassword(t *testing.T) {
	for _, p := range []CredentialPayload{
		{},
		{Password: "   ", Server: "s"},
		{Password: "abc\x00def"},
		{Password: strings.Repeat("x", maxPasswordRunes+1)},
	} {
		if _, err := Encode(p); !errors.Is(err, ErrInvalidPayload) {
			t.Errorf("Encode(%+v) err = %v，期望 ErrInvalidPayload", p, err)
		}
	}
}

func TestDecodeRejectsMalformedFrames(t *testing.T) {
	valid, err := Encode(CredentialPayload{Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		frame []byte
	}{
		{name: "nil", frame: nil},
		{name: "wrong header", frame: []byte("GOVPN-CRED-v0\n{\"password\":\"pw\"}\n")},
		{name: "header only", frame: []byte(PayloadName())},
		{name: "empty body", frame: []byte(PayloadName() + "\n")},
		{name: "bad json", frame: []byte(PayloadName() + "{oops}\n")},
		{name: "empty password", frame: []byte(PayloadName() + `{"password":""}` + "\n")},
		{name: "extra tail", frame: append(append([]byte(nil), valid...), []byte("trailing")...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Decode(tt.frame); !errors.Is(err, ErrInvalidPayload) {
				t.Errorf("Decode err = %v，期望 ErrInvalidPayload", err)
			}
		})
	}
}

func TestReadFrameAndHandleConnection(t *testing.T) {
	frame, err := Encode(CredentialPayload{Password: "frame-secret", Username: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	_ = server.SetDeadline(time.Now().Add(time.Second))
	_ = client.SetDeadline(time.Now().Add(time.Second))

	got := make(chan CredentialPayload, 1)
	go handleConnection(server, func(p CredentialPayload) { got <- p })

	if _, err := client.Write(frame); err != nil {
		t.Fatalf("写帧失败: %v", err)
	}
	ack := make([]byte, len(AckOK)+8)
	n, err := client.Read(ack)
	if err != nil {
		t.Fatalf("读 ACK 失败: %v", err)
	}
	if !strings.HasPrefix(string(ack[:n]), strings.TrimSpace(AckOK)) {
		t.Errorf("ACK = %q", ack[:n])
	}
	select {
	case p := <-got:
		if p.Password != "frame-secret" || p.Username != "bob" {
			t.Errorf("回调载荷 = %+v", p)
		}
	case <-time.After(time.Second):
		t.Fatal("未收到凭据回调")
	}
}

func TestHandleConnectionDropsInvalidFrame(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	_ = server.SetDeadline(time.Now().Add(500 * time.Millisecond))
	called := make(chan struct{}, 1)
	go handleConnection(server, func(CredentialPayload) { called <- struct{}{} })

	if _, err := client.Write([]byte("GARBAGE\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-called:
		t.Error("非法帧不应触发回调")
	case <-time.After(200 * time.Millisecond):
	}
}
