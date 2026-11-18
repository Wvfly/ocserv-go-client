package cstp

import (
	"bufio"
	"bytes"
	"net"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/config"
)

// headerFromResponse 用真实的 HTTP 响应文本构造 Header，
// 保证头名称经标准库规范化（与 http.ReadResponse 行为一致）。
func headerFromResponse(t *testing.T, lines ...string) http.Header {
	t.Helper()
	raw := "HTTP/1.1 200 OK\r\n" + strings.Join(lines, "\r\n") + "\r\n\r\n"
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
	if err != nil {
		t.Fatalf("构造 HTTP 响应失败: %v, raw=%q", err, raw)
	}
	defer resp.Body.Close()
	return resp.Header
}

func ipStrings(ips []net.IP) []string {
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out
}

func TestParseConnectResponseFull(t *testing.T) {
	h := headerFromResponse(t,
		"X-CSTP-Address: 10.8.0.6",
		"X-CSTP-Netmask: 255.255.255.0",
		"X-CSTP-MTU: 1400",
		"X-CSTP-DPD: 20",
		"X-CSTP-Lease-Duration: 3600",
		"X-CSTP-Session-ID: 0011223344",
		"X-CSTP-DNS: 10.8.0.1, 8.8.8.8",
		"X-CSTP-DNS: 1.1.1.1",
		"X-CSTP-DNS-Suffix: corp.local, example.com",
		"X-CSTP-Route: 10.0.0.0/255.0.0.0",
		"X-CSTP-Route: 192.168.1.0/24/10.8.0.1",
		"X-CSTP-Split-Exclude: 192.168.5.0/24",
		"X-DTLS-Port: 4433",
		"X-DTLS-Session-ID: aa:bb cc",
		"X-DTLS-CipherSuite: AES256-GCM",
		"X-DTLS-MTU: 1350",
		"X-DTLS-DPD: 15",
	)

	tc, err := ParseConnectResponse(h)
	if err != nil {
		t.Fatalf("ParseConnectResponse() 非预期错误: %v", err)
	}

	if got, want := tc.Info.Address.String(), "10.8.0.6"; got != want {
		t.Errorf("Info.Address = %s, 期望 %s", got, want)
	}
	if !reflect.DeepEqual([]byte(tc.Info.Netmask), []byte(net.CIDRMask(24, 32))) {
		t.Errorf("Info.Netmask = %v, 期望 %v", tc.Info.Netmask, net.CIDRMask(24, 32))
	}
	if tc.Info.MTU != 1400 {
		t.Errorf("Info.MTU = %d, 期望 1400", tc.Info.MTU)
	}
	if !tc.Info.Full {
		t.Error("Info.Full = false, 期望 full tunnel=true")
	}
	if tc.DPDInterval != 20*time.Second {
		t.Errorf("DPDInterval = %v, 期望 20s", tc.DPDInterval)
	}
	if tc.Lease != 3600*time.Second {
		t.Errorf("Lease = %v, 期望 1h", tc.Lease)
	}
	if !bytes.Equal(tc.SessionID, []byte{0x00, 0x11, 0x22, 0x33, 0x44}) {
		t.Errorf("SessionID = % x, 期望 00 11 22 33 44", tc.SessionID)
	}

	if got, want := ipStrings(tc.DNS.Servers), []string{"10.8.0.1", "8.8.8.8", "1.1.1.1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("DNS.Servers = %v, 期望 %v", got, want)
	}
	if want := []string{"corp.local", "example.com"}; !reflect.DeepEqual(tc.DNS.Search, want) {
		t.Errorf("DNS.Search = %v, 期望 %v", tc.DNS.Search, want)
	}

	if len(tc.Routes) != 2 {
		t.Fatalf("Routes 数量 = %d, 期望 2", len(tc.Routes))
	}
	if got, want := tc.Routes[0].Dest.String(), "10.0.0.0/8"; got != want {
		t.Errorf("Routes[0].Dest = %s, 期望 %s", got, want)
	}
	if got, want := tc.Routes[1].Dest.String(), "192.168.1.0/24"; got != want {
		t.Errorf("Routes[1].Dest = %s, 期望 %s", got, want)
	}
	if got, want := tc.Routes[1].Via.String(), "10.8.0.1"; got != want {
		t.Errorf("Routes[1].Via = %s, 期望 %s", got, want)
	}
	if len(tc.Excluded) != 1 || tc.Excluded[0].Dest.String() != "192.168.5.0/24" {
		t.Errorf("Excluded = %v, 期望 [192.168.5.0/24]", tc.Excluded)
	}

	if tc.DTLS == nil {
		t.Fatal("DTLS = nil, 期望已解析")
	}
	if tc.DTLS.Port != 4433 {
		t.Errorf("DTLS.Port = %d, 期望 4433", tc.DTLS.Port)
	}
	if !bytes.Equal(tc.DTLS.SessionID, []byte{0xaa, 0xbb, 0xcc}) {
		t.Errorf("DTLS.SessionID = % x, 期望 aa bb cc", tc.DTLS.SessionID)
	}
	if tc.DTLS.Cipher != "AES256-GCM" {
		t.Errorf("DTLS.Cipher = %q, 期望 AES256-GCM", tc.DTLS.Cipher)
	}
	if tc.DTLS.DTLS12 {
		t.Error("DTLS.DTLS12 = true, 期望 false（使用 X-DTLS-CipherSuite）")
	}
	if tc.DTLS.MTU != 1350 {
		t.Errorf("DTLS.MTU = %d, 期望 1350", tc.DTLS.MTU)
	}
	if tc.DTLS.DPD != 15*time.Second {
		t.Errorf("DTLS.DPD = %v, 期望 15s", tc.DTLS.DPD)
	}
}

func TestParseConnectResponseMinimal(t *testing.T) {
	tc, err := ParseConnectResponse(headerFromResponse(t, "X-CSTP-Address: 10.0.0.7"))
	if err != nil {
		t.Fatalf("ParseConnectResponse() 非预期错误: %v", err)
	}
	if tc.Info.MTU != config.DefaultMTU {
		t.Errorf("缺省 MTU = %d, 期望 %d", tc.Info.MTU, config.DefaultMTU)
	}
	if tc.DPDInterval != config.DefaultDPD*time.Second {
		t.Errorf("缺省 DPD = %v, 期望 %ds", tc.DPDInterval, config.DefaultDPD)
	}
	if tc.Lease != 86400*time.Second {
		t.Errorf("缺省 Lease = %v, 期望 24h", tc.Lease)
	}
	if tc.DTLS != nil {
		t.Errorf("未提供 DTLS 头时 DTLS 应为 nil, 实际 %+v", tc.DTLS)
	}
	if len(tc.DNS.Servers) != 0 || len(tc.Routes) != 0 {
		t.Errorf("未提供 DNS/Route 时应为空, got DNS=%v Routes=%v", tc.DNS.Servers, tc.Routes)
	}
}

func TestParseConnectResponseMissingAddress(t *testing.T) {
	_, err := ParseConnectResponse(headerFromResponse(t, "X-CSTP-MTU: 1406"))
	if err == nil {
		t.Fatal("缺少 X-CSTP-Address 时应返回错误")
	}
	if !strings.Contains(err.Error(), "Address") {
		t.Errorf("错误信息应包含 Address, 实际: %v", err)
	}
}

func TestParseConnectResponseInvalidValuesFallback(t *testing.T) {
	h := headerFromResponse(t,
		"X-CSTP-Address: 10.0.0.1",
		"X-CSTP-MTU: 0",
		"X-CSTP-DPD: abc",
		"X-CSTP-Lease-Duration: -1",
		"X-CSTP-DNS: not-an-ip, 8.8.4.4",
		"X-CSTP-Route: invalid-route",
	)
	tc, err := ParseConnectResponse(h)
	if err != nil {
		t.Fatalf("ParseConnectResponse() 非预期错误: %v", err)
	}
	if tc.Info.MTU != config.DefaultMTU {
		t.Errorf("非法 MTU 应回退默认值 %d, 实际 %d", config.DefaultMTU, tc.Info.MTU)
	}
	if tc.DPDInterval != config.DefaultDPD*time.Second {
		t.Errorf("非法 DPD 应回退默认值, 实际 %v", tc.DPDInterval)
	}
	if tc.Lease != 86400*time.Second {
		t.Errorf("非法 Lease 应回退默认值, 实际 %v", tc.Lease)
	}
	if got := ipStrings(tc.DNS.Servers); !reflect.DeepEqual(got, []string{"8.8.4.4"}) {
		t.Errorf("非法 DNS 应被忽略, got %v", got)
	}
	if len(tc.Routes) != 0 {
		t.Errorf("非法 Route 应被忽略, got %v", tc.Routes)
	}
}

func TestParseConnectResponseDTLS12(t *testing.T) {
	h := headerFromResponse(t,
		"X-CSTP-Address: 10.0.0.1",
		"X-DTLS-Port: 4433",
		"X-DTLS12-CipherSuite: AES128-GCM",
	)
	tc, err := ParseConnectResponse(h)
	if err != nil {
		t.Fatalf("ParseConnectResponse() 非预期错误: %v", err)
	}
	if tc.DTLS == nil {
		t.Fatal("DTLS = nil, 期望已解析")
	}
	if tc.DTLS.Cipher != "AES128-GCM" || !tc.DTLS.DTLS12 {
		t.Errorf("DTLS12 解析错误: Cipher=%q DTLS12=%t", tc.DTLS.Cipher, tc.DTLS.DTLS12)
	}
	if tc.DTLS.MTU != config.DefaultMTU {
		t.Errorf("DTLS.MTU 应继承隧道 MTU %d, 实际 %d", config.DefaultMTU, tc.DTLS.MTU)
	}
}

func TestParseConnectResponseInvalidDTLSPort(t *testing.T) {
	tc, err := ParseConnectResponse(headerFromResponse(t,
		"X-CSTP-Address: 10.0.0.1",
		"X-DTLS-Port: not-a-port",
	))
	if err != nil {
		t.Fatalf("ParseConnectResponse() 非预期错误: %v", err)
	}
	if tc.DTLS != nil {
		t.Errorf("非法 X-DTLS-Port 时 DTLS 应为 nil, 实际 %+v", tc.DTLS)
	}
}

func TestBuildConnectRequest(t *testing.T) {
	cfg := config.Default()
	cfg.MTU = 1400
	cookies := map[string]string{"webvpn": "abc123", "token": "xyz"}

	req := BuildConnectRequest("https://vpn.example.com:4433/", cfg, cookies)
	if req == nil {
		t.Fatal("BuildConnectRequest 返回 nil")
	}
	if req.Method != http.MethodConnect {
		t.Errorf("Method = %s, 期望 CONNECT", req.Method)
	}
	if got, want := req.URL.String(), "https://vpn.example.com:4433"+ConnectPath; got != want {
		t.Errorf("URL = %s, 期望 %s", got, want)
	}
	if req.URL.Path != ConnectPath {
		t.Errorf("URL.Path = %s, 期望 %s", req.URL.Path, ConnectPath)
	}
	checks := map[string]string{
		"CSTP":                  "1.0",
		"X-CSTP-Version":        "1",
		"X-CSTP-Base-MTU":       "1500",
		"X-CSTP-MTU":            strconv.Itoa(cfg.MTU),
		"X-CSTP-Address-Type":   "IPv6,IPv4",
		"X-CSTP-Full-Tunnel":    "true",
		"X-CSTP-Lease-Duration": "86400",
		"X-AnyConnect-Platform": "linux",
		"User-Agent":            config.DefaultUserAgent,
	}
	for k, want := range checks {
		if got := req.Header.Get(k); got != want {
			t.Errorf("Header[%s] = %q, 期望 %q", k, got, want)
		}
	}
	if req.Header.Get("X-CSTP-Hostname") == "" {
		t.Error("Header[X-CSTP-Hostname] 不应为空（os.Hostname 通常可用）")
	}
	cookieHeader := req.Header.Get("Cookie")
	for _, part := range []string{"webvpn=abc123", "token=xyz"} {
		if !strings.Contains(cookieHeader, part) {
			t.Errorf("Cookie 头 %q 缺少 %q", cookieHeader, part)
		}
	}

	// 无 cookie 时不应产生 Cookie 头。
	req2 := BuildConnectRequest("https://vpn.example.com", cfg, nil)
	if req2.Header.Get("Cookie") != "" {
		t.Errorf("无 cookie 时不应有 Cookie 头, 实际 %q", req2.Header.Get("Cookie"))
	}
	if got, want := req2.URL.String(), "https://vpn.example.com"+ConnectPath; got != want {
		t.Errorf("URL = %s, 期望 %s", got, want)
	}
}

// TestBuildConnectRequestLine 验证真实请求行是 CONNECT /CSCOSSLC/tunnel HTTP/1.1。
func TestBuildConnectRequestLine(t *testing.T) {
	if ConnectPath != "/CSCOSSLC/tunnel" || FallbackConnectPath != "/" {
		t.Fatalf("路径常量不符: ConnectPath=%q FallbackConnectPath=%q", ConnectPath, FallbackConnectPath)
	}
	req := BuildConnectRequest("https://vpn.example.com:4433", config.Default(), nil)
	var buf bytes.Buffer
	if err := req.Write(&buf); err != nil {
		t.Fatalf("req.Write() 错误: %v", err)
	}
	firstLine := strings.SplitN(buf.String(), "\r\n", 2)[0]
	if want := "CONNECT /CSCOSSLC/tunnel HTTP/1.1"; firstLine != want {
		t.Errorf("请求行 = %q, 期望 %q", firstLine, want)
	}
}

// TestBuildConnectRequestWithCookieHeader 验证分块 webvpn 拼接后的 Cookie 头原样注入。
func TestBuildConnectRequestWithCookieHeader(t *testing.T) {
	const header = "other=ok; webvpn=PART1PART2"
	req := BuildConnectRequestWithCookieHeader("https://vpn.example.com", config.Default(), header)
	if got := req.Header.Get("Cookie"); got != header {
		t.Errorf("Cookie = %q, 期望 %q", got, header)
	}
	if got := req.Header.Get("X-CSTP-Address-Type"); got != "IPv6,IPv4" {
		t.Errorf("X-CSTP-Address-Type = %q, 期望 IPv6,IPv4", got)
	}
	if got := req.URL.Path; got != ConnectPath {
		t.Errorf("URL.Path = %q, 期望 %q", got, ConnectPath)
	}

	// 空 header 不应产生 Cookie 头。
	empty := BuildConnectRequestWithCookieHeader("https://vpn.example.com", config.Default(), "  ")
	if got := empty.Header.Get("Cookie"); got != "" {
		t.Errorf("空 Cookie 头时不应写入 Cookie, 实际 %q", got)
	}
}

func TestParseMask(t *testing.T) {
	tests := []struct {
		in   string
		want net.IPMask
	}{
		{"255.255.255.0", net.CIDRMask(24, 32)},
		{"24", net.CIDRMask(24, 32)},
		{"0.0.0.0", net.CIDRMask(0, 32)},
		{"garbage", nil},
		{"33", nil},
	}
	for _, tt := range tests {
		got := parseMask(tt.in)
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("parseMask(%q) = %v, 期望 %v", tt.in, got, tt.want)
		}
	}
}

func TestParseRoute(t *testing.T) {
	tests := []struct {
		in      string
		wantOk  bool
		wantIP  string
		wantVia string
	}{
		{"10.0.0.0/24", true, "10.0.0.0/24", ""},
		{"192.168.0.0/255.255.0.0/10.0.0.1", true, "192.168.0.0/16", "10.0.0.1"},
		{"10.0.0.1", false, "", ""},
		{"bad/24", false, "", ""},
		{"10.0.0.0/bad", false, "", ""},
	}
	for _, tt := range tests {
		got, ok := parseRoute(tt.in)
		if ok != tt.wantOk {
			t.Errorf("parseRoute(%q) ok = %t, 期望 %t", tt.in, ok, tt.wantOk)
			continue
		}
		if !ok {
			continue
		}
		if got.Dest.String() != tt.wantIP {
			t.Errorf("parseRoute(%q).Dest = %s, 期望 %s", tt.in, got.Dest.String(), tt.wantIP)
		}
		gotVia := ""
		if got.Via != nil {
			gotVia = got.Via.String()
		}
		if gotVia != tt.wantVia {
			t.Errorf("parseRoute(%q).Via = %s, 期望 %s", tt.in, gotVia, tt.wantVia)
		}
	}
}

func TestDecodeID(t *testing.T) {
	tests := []struct {
		in   string
		want []byte
	}{
		{"0011aabb", []byte{0x00, 0x11, 0xaa, 0xbb}},
		{"00:11:aa:bb", []byte{0x00, 0x11, 0xaa, 0xbb}},
		{" 00 11 aa bb ", []byte{0x00, 0x11, 0xaa, 0xbb}},
		{"", nil},
		{"zzzz", nil},
	}
	for _, tt := range tests {
		if got := decodeID(tt.in); !bytes.Equal(got, tt.want) {
			t.Errorf("decodeID(%q) = % x, 期望 % x", tt.in, got, tt.want)
		}
	}
}

// TestParseConnectResponseTunnelAll 验证协议核心语义：服务端没下发 split-include
// （即有效 split 网段为空）时必须标记 TunnelAll=true，交由上层自造默认路由。
// split-include/route 任一存在则为 split tunnel；split-exclude 单独存在仍是 tunnelall。
func TestParseConnectResponseTunnelAll(t *testing.T) {
	tests := []struct {
		name       string
		lines      []string
		wantAll    bool
		wantRoutes int
	}{
		{
			name:    "无任何路由头=tunnelall",
			lines:   []string{"X-CSTP-Address: 10.0.0.7"},
			wantAll: true,
		},
		{
			name: "仅Split-Exclude=tunnelall（全局路由的例外）",
			lines: []string{
				"X-CSTP-Address: 10.0.0.7",
				"X-CSTP-Split-Exclude: 192.168.5.0/24",
			},
			wantAll: true,
		},
		{
			name: "有Split-Include=split tunnel",
			lines: []string{
				"X-CSTP-Address: 10.0.0.7",
				"X-CSTP-Split-Include: 10.20.0.0/16",
			},
			wantRoutes: 1,
		},
		{
			name: "有X-CSTP-Route=split tunnel",
			lines: []string{
				"X-CSTP-Address: 10.0.0.7",
				"X-CSTP-Route: 10.30.0.0/16",
			},
			wantRoutes: 1,
		},
		{
			name: "Include与Exclude共存=split tunnel",
			lines: []string{
				"X-CSTP-Address: 10.0.0.7",
				"X-CSTP-Split-Include: 10.20.0.0/16",
				"X-CSTP-Split-Exclude: 192.168.5.0/24",
			},
			wantRoutes: 1,
		},
		{
			name: "路由头存在但全非法=tunnelall（宁可多走隧道）",
			lines: []string{
				"X-CSTP-Address: 10.0.0.7",
				"X-CSTP-Split-Include: not-a-route",
			},
			wantAll: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tc, err := ParseConnectResponse(headerFromResponse(t, tt.lines...))
			if err != nil {
				t.Fatalf("ParseConnectResponse() 错误: %v", err)
			}
			if tc.TunnelAll != tt.wantAll {
				t.Errorf("TunnelAll = %t, 期望 %t（Routes=%v Excluded=%v）",
					tc.TunnelAll, tt.wantAll, tc.Routes, tc.Excluded)
			}
			if len(tc.Routes) != tt.wantRoutes {
				t.Errorf("Routes 数量 = %d, 期望 %d, 实际 %v", len(tc.Routes), tt.wantRoutes, tc.Routes)
			}
		})
	}
}

func TestBuildConnectRequestUserAgentFallback(t *testing.T) {
	// 零值 Config（未走 Default()）仍应发出默认 UA。
	zero := BuildConnectRequest("https://vpn.example.com", &config.Config{}, nil)
	if got := zero.Header.Get("User-Agent"); got != config.DefaultUserAgent {
		t.Errorf("零值配置 User-Agent = %q, 期望 %q", got, config.DefaultUserAgent)
	}

	// 显式设置的 UA 应原样发出。
	custom := config.Default()
	custom.UserAgent = "CustomAgent/2.0"
	req := BuildConnectRequest("https://vpn.example.com", custom, nil)
	if got := req.Header.Get("User-Agent"); got != "CustomAgent/2.0" {
		t.Errorf("自定义 User-Agent = %q, 期望 CustomAgent/2.0", got)
	}
}
