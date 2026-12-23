// Package tlsutil_test 通过本地 TLS 服务验证 ALPN/ALPS 修复：
// 浏览器指纹 preset 的 ClientHello 必须只声明 http/1.1，避免服务端选中 h2
// 后 http.Transport（自定义 DialTLSContext 返回 *utls.UConn）报 malformed HTTP response。
package tlsutil_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/auth"
	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/tlsutil"
	utls "github.com/refraction-networking/utls"
)

const (
	tlsRecordHandshake      byte   = 0x16
	tlsHandshakeClientHello byte   = 0x01
	extALPN                 uint16 = 16
	extALPS                 uint16 = 17513 // application_settings (draft-vvv-tls-alps-01)
)

// clientHelloInfo 保存从原始 ClientHello 中解析出的 ALPN/ALPS 协议列表。
type clientHelloInfo struct {
	alpn []string
	alps []string
}

// recordingListener 记录每个连入的 ClientHello 扩展内容，同时不改动任何握手字节。
type recordingListener struct {
	net.Listener
	mu     sync.Mutex
	hellos []clientHelloInfo
}

func (l *recordingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &peekConn{Conn: conn, rec: l}, nil
}

func (l *recordingListener) record(info clientHelloInfo) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hellos = append(l.hellos, info)
}

func (l *recordingListener) snapshot() []clientHelloInfo {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]clientHelloInfo, len(l.hellos))
	copy(out, l.hellos)
	return out
}

// peekConn 在首次 Read 时截获并解析 TLS ClientHello，再将原始字节原样回放给服务端。
type peekConn struct {
	net.Conn
	prefix  []byte
	once    sync.Once
	peekErr error
	rec     *recordingListener
}

func (c *peekConn) Read(p []byte) (int, error) {
	c.once.Do(func() {
		c.prefix, c.peekErr = c.captureClientHello()
	})
	if c.peekErr != nil {
		return 0, c.peekErr
	}
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *peekConn) captureClientHello() ([]byte, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(c.Conn, header); err != nil {
		return nil, err
	}
	if header[0] != tlsRecordHandshake {
		return header, nil
	}
	recLen := int(binary.BigEndian.Uint16(header[3:5]))
	body := make([]byte, recLen)
	if _, err := io.ReadFull(c.Conn, body); err != nil {
		return nil, err
	}
	full := make([]byte, 0, len(header)+len(body))
	full = append(full, header...)
	full = append(full, body...)

	if len(body) >= 4 && body[0] == tlsHandshakeClientHello {
		hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
		if 4+hsLen <= len(body) {
			if info, err := parseClientHelloExtensions(body[4 : 4+hsLen]); err == nil {
				c.rec.record(info)
			}
		}
	}
	return full, nil
}

// parseClientHelloExtensions 按 TLS 1.2/1.3 ClientHello 结构定位扩展块，提取 ALPN 与 ALPS。
func parseClientHelloExtensions(hello []byte) (clientHelloInfo, error) {
	var info clientHelloInfo
	pos := 2 + 32 // client_version + random
	if len(hello) < pos+1 {
		return info, errors.New("clienthello too short for session_id")
	}
	pos += 1 + int(hello[pos]) // session_id
	if len(hello) < pos+2 {
		return info, errors.New("clienthello too short for cipher_suites")
	}
	pos += 2 + int(binary.BigEndian.Uint16(hello[pos:]))
	if len(hello) < pos+1 {
		return info, errors.New("clienthello too short for compression_methods")
	}
	pos += 1 + int(hello[pos])
	if len(hello) < pos+2 {
		return info, errors.New("clienthello too short for extensions")
	}
	extLen := int(binary.BigEndian.Uint16(hello[pos:]))
	pos += 2
	end := pos + extLen
	if end > len(hello) {
		return info, errors.New("truncated extensions")
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(hello[pos:])
		extBodyLen := int(binary.BigEndian.Uint16(hello[pos+2:]))
		pos += 4
		if pos+extBodyLen > end {
			return info, errors.New("truncated extension body")
		}
		data := hello[pos : pos+extBodyLen]
		pos += extBodyLen
		switch extType {
		case extALPN:
			list, err := parseProtocolNameList(data)
			if err != nil {
				return info, fmt.Errorf("ALPN: %w", err)
			}
			info.alpn = list
		case extALPS:
			list, err := parseProtocolNameList(data)
			if err != nil {
				return info, fmt.Errorf("ALPS: %w", err)
			}
			info.alps = list
		}
	}
	return info, nil
}

// parseProtocolNameList 解析 ALPN/ALPS 共用格式：uint16 列表长度 + 若干 (uint8 长度, 协议名)。
func parseProtocolNameList(data []byte) ([]string, error) {
	if len(data) < 2 {
		return nil, errors.New("short protocol name list")
	}
	listLen := int(binary.BigEndian.Uint16(data))
	if listLen+2 > len(data) {
		return nil, errors.New("truncated protocol name list")
	}
	list := data[2 : 2+listLen]
	var out []string
	for len(list) > 0 {
		n := int(list[0])
		if n == 0 || len(list) < 1+n {
			return nil, errors.New("invalid protocol name length")
		}
		out = append(out, string(list[1:1+n]))
		list = list[1+n:]
	}
	return out, nil
}

// selfSignedCert 生成仅用于本地测试的临时自签名证书。
func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成 ECDSA 密钥失败: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("创建自签名证书失败: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// newH2CapableServer 启动一个同时支持 h2 与 http/1.1 的本地 TLS 服务（模拟 Cloudflare 边缘）。
func newH2CapableServer(t *testing.T, handler http.Handler) (*httptest.Server, *recordingListener) {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{selfSignedCert(t)},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS12,
	}
	rec := &recordingListener{Listener: srv.Listener}
	srv.Listener = rec
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, rec
}

func testTLSConfig(t *testing.T, addr string) (*tls.Config, string) {
	t.Helper()
	cfg := &config.Config{Server: addr, Insecure: true}
	tlsCfg, err := tlsutil.BuildTLSConfig(cfg)
	if err != nil {
		t.Fatalf("BuildTLSConfig 失败: %v", err)
	}
	if !reflect.DeepEqual(tlsCfg.NextProtos, []string{"http/1.1"}) {
		t.Fatalf("BuildTLSConfig.NextProtos = %v, 期望 [http/1.1]", tlsCfg.NextProtos)
	}
	return tlsCfg, cfg.ServerName()
}

func TestDialALPNALPSOnlyHTTP11(t *testing.T) {
	profiles := []struct {
		name          string
		wantExactALPS bool
	}{
		{name: "chrome", wantExactALPS: true},   // HelloChrome_120 预设含 ALPS=["h2"]
		{name: "firefox", wantExactALPS: false}, // HelloFirefox_120 预设无 ALPS 扩展
		{name: "golang", wantExactALPS: false},  // HelloGolang 无 ALPN/ALPS 扩展，须安全跳过
	}
	for _, tt := range profiles {
		t.Run(tt.name, func(t *testing.T) {
			srv, rec := newH2CapableServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("ok"))
			}))
			profile, err := tlsutil.ResolveProfile(tt.name)
			if err != nil {
				t.Fatalf("ResolveProfile(%q) 失败: %v", tt.name, err)
			}
			tlsCfg, serverName := testTLSConfig(t, srv.Listener.Addr().String())

			conn, err := tlsutil.Dial(context.Background(), srv.Listener.Addr().String(), serverName, profile, tlsCfg)
			if err != nil {
				t.Fatalf("Dial(profile=%s) 失败: %v", tt.name, err)
			}
			defer func() { _ = conn.Close() }()

			if got := conn.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
				t.Errorf("NegotiatedProtocol = %q, 期望 http/1.1", got)
			}
			hellos := rec.snapshot()
			if len(hellos) != 1 {
				t.Fatalf("服务端收到 %d 个 ClientHello, 期望 1", len(hellos))
			}
			if !reflect.DeepEqual(hellos[0].alpn, []string{"http/1.1"}) {
				t.Errorf("ClientHello ALPN = %v, 期望 [http/1.1]", hellos[0].alpn)
			}
			if tt.wantExactALPS {
				if !reflect.DeepEqual(hellos[0].alps, []string{"http/1.1"}) {
					t.Errorf("ClientHello ALPS = %v, 期望 [http/1.1]", hellos[0].alps)
				}
			} else if len(hellos[0].alps) > 0 && !reflect.DeepEqual(hellos[0].alps, []string{"http/1.1"}) {
				t.Errorf("ClientHello ALPS = %v, 若存在则必须为 [http/1.1]", hellos[0].alps)
			}
		})
	}
}

func TestNewHTTPClientGETOverHTTP11(t *testing.T) {
	for _, name := range []string{"chrome", "firefox"} {
		t.Run(name, func(t *testing.T) {
			const wantBody = "alpn-http1-ok"
			var mu sync.Mutex
			var seenProto string
			var seenTLSProto string
			srv, rec := newH2CapableServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seenProto = fmt.Sprintf("%d.%d", r.ProtoMajor, r.ProtoMinor)
				if r.TLS != nil {
					seenTLSProto = r.TLS.NegotiatedProtocol
				}
				mu.Unlock()
				_, _ = w.Write([]byte(wantBody))
			}))
			tlsCfg, serverName := testTLSConfig(t, srv.Listener.Addr().String())
			profile, err := tlsutil.ResolveProfile(name)
			if err != nil {
				t.Fatalf("ResolveProfile(%q) 失败: %v", name, err)
			}
			client := auth.NewHTTPClient(profile, tlsCfg, serverName)
			defer client.CloseIdleConnections()

			resp, err := client.Get("https://" + srv.Listener.Addr().String() + "/auth")
			if err != nil {
				t.Fatalf("auth.NewHTTPClient GET 失败（可能发生了 h2 前言错配）: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("读取响应体失败: %v", err)
			}
			if resp.StatusCode != http.StatusOK || string(body) != wantBody {
				t.Errorf("响应 = %d %q, 期望 200 %q", resp.StatusCode, string(body), wantBody)
			}
			mu.Lock()
			gotProto, gotTLSProto := seenProto, seenTLSProto
			mu.Unlock()
			if gotProto != "1.1" || gotTLSProto != "http/1.1" {
				t.Errorf("服务端看到 HTTP=%q ALPN=%q, 期望 1.1/http/1.1", gotProto, gotTLSProto)
			}
			hellos := rec.snapshot()
			if len(hellos) != 1 {
				t.Fatalf("服务端收到 %d 个 ClientHello, 期望 1", len(hellos))
			}
			if !reflect.DeepEqual(hellos[0].alpn, []string{"http/1.1"}) {
				t.Errorf("ClientHello ALPN = %v, 期望 [http/1.1]", hellos[0].alpn)
			}
			if len(hellos[0].alps) > 0 && !reflect.DeepEqual(hellos[0].alps, []string{"http/1.1"}) {
				t.Errorf("ClientHello ALPS = %v, 若存在则必须为 [http/1.1]", hellos[0].alps)
			}
			if name == "chrome" && !reflect.DeepEqual(hellos[0].alps, []string{"http/1.1"}) {
				t.Errorf("chrome ClientHello ALPS = %v, 期望 [http/1.1]", hellos[0].alps)
			}
		})
	}
}

func TestDialHelloGolangDoesNotPanic(t *testing.T) {
	srv, rec := newH2CapableServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	profile := &tlsutil.FingerprintProfile{Name: "golang", ID: utls.HelloGolang}
	tlsCfg, serverName := testTLSConfig(t, srv.Listener.Addr().String())

	conn, err := tlsutil.Dial(context.Background(), srv.Listener.Addr().String(), serverName, profile, tlsCfg)
	if err != nil {
		t.Fatalf("HelloGolang Dial 失败: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if got := conn.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		t.Errorf("HelloGolang NegotiatedProtocol = %q, 期望 http/1.1", got)
	}
	hellos := rec.snapshot()
	if len(hellos) != 1 {
		t.Fatalf("服务端收到 %d 个 ClientHello, 期望 1", len(hellos))
	}
	if !reflect.DeepEqual(hellos[0].alpn, []string{"http/1.1"}) {
		t.Errorf("HelloGolang ALPN = %v, 期望 [http/1.1]", hellos[0].alpn)
	}
}
