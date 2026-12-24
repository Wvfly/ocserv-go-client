// Package tlsutil_test 通过本地 TLS 服务验证 ALPN/ALPS 两种模式：
//   - http1（显式配置）：ALPN/ALPS 统一收敛到 ["http/1.1"]，适配服务端套 CDN；
//   - browser（默认）：保留 uTLS 浏览器 preset 原版 ALPN/ALPS，恢复真实浏览器指纹（JA4 h2）。
package tlsutil_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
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
	extSNI                  uint16 = 0
	extALPN                 uint16 = 16
	extSupportedVersions    uint16 = 43
	extALPS                 uint16 = 17513 // application_settings (draft-vvv-tls-alps-01)
	// 实测 Chrome 120 原版指纹 JA4 为 t13d1516h2_8daaf6152771_199a283f251c。
	// 下表只钉住稳定且受 ALPN 收敛影响的部分（JA4_a 可读段与加密套件哈希 JA4_b）：
	// JA4_c 由各 JA4 工具对扩展/签名算法的具体哈希口径决定（uTLS preset 还含 0xfe0d），
	// 因此仅校验其为 12 位 hex 且在 browser/http1 两种模式下保持一致。
	wantChromeJA4APrefix = "t13d1516h2"
	wantChromeJA4Cipher  = "8daaf6152771"
)

// clientHelloInfo 保存从原始 ClientHello 中解析出的 ALPN/ALPS 协议列表与 JA4。
type clientHelloInfo struct {
	alpn []string
	alps []string
	ja4  string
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
			hello := body[4 : 4+hsLen]
			if info, err := parseClientHelloExtensions(hello); err == nil {
				if ja4, ja4Err := computeJA4(hello); ja4Err == nil {
					info.ja4 = ja4
				}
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

// isGREASE 判断 16 位值是否为 TLS GREASE 伪随机值（0x?a?a，两字节相同且低半字节为 a）。
// JA4 统计与哈希均需剔除 GREASE，避免每次握手的随机值干扰指纹。
func isGREASE(v uint16) bool {
	return byte(v>>8) == byte(v) && byte(v)&0x0f == 0x0a
}

// computeJA4 从原始 ClientHello 计算 JA4 指纹（JA4_a_JA4_b_JA4_c 原始算法）：
//   - JA4_a = 协议版本 + SNI(d/i) + 加密套件数 + 扩展数 + 首个 ALPN 值首末字符（均剔除 GREASE）；
//   - JA4_b = 排序后加密套件列表的 SHA256 前 12 位 hex；
//   - JA4_c = 排序后扩展号列表（排除 SNI 0x0000 与 ALPN 0x0010）的 SHA256 前 12 位 hex。
func computeJA4(hello []byte) (string, error) {
	if len(hello) < 2+32+1 {
		return "", errors.New("clienthello too short")
	}
	pos := 2 + 32              // client_version + random
	pos += 1 + int(hello[pos]) // session_id
	if len(hello) < pos+2 {
		return "", errors.New("clienthello too short for cipher_suites")
	}
	cipherLen := int(binary.BigEndian.Uint16(hello[pos:]))
	pos += 2
	if cipherLen%2 != 0 || pos+cipherLen > len(hello) {
		return "", errors.New("invalid cipher_suites length")
	}
	ciphers := make([]string, 0, cipherLen/2)
	for i := 0; i < cipherLen; i += 2 {
		v := binary.BigEndian.Uint16(hello[pos+i:])
		if isGREASE(v) {
			continue
		}
		ciphers = append(ciphers, fmt.Sprintf("%04x", v))
	}
	pos += cipherLen
	if len(hello) < pos+1 {
		return "", errors.New("clienthello too short for compression_methods")
	}
	pos += 1 + int(hello[pos])
	if len(hello) < pos+2 {
		return "", errors.New("clienthello too short for extensions")
	}
	extLen := int(binary.BigEndian.Uint16(hello[pos:]))
	pos += 2
	end := pos + extLen
	if end > len(hello) {
		return "", errors.New("truncated extensions")
	}
	maxVersion := binary.BigEndian.Uint16(hello[:2])
	exts := make([]uint16, 0)
	hasSNI := false
	var alpn []string
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(hello[pos:])
		extBodyLen := int(binary.BigEndian.Uint16(hello[pos+2:]))
		pos += 4
		if pos+extBodyLen > end {
			return "", errors.New("truncated extension body")
		}
		data := hello[pos : pos+extBodyLen]
		pos += extBodyLen
		if !isGREASE(extType) {
			exts = append(exts, extType)
		}
		switch extType {
		case extSNI:
			hasSNI = true
		case extALPN:
			alpn, _ = parseProtocolNameList(data)
		case extSupportedVersions:
			if len(data) > 1 && int(data[0]) == len(data)-1 {
				for i := 1; i+1 < len(data); i += 2 {
					v := binary.BigEndian.Uint16(data[i:])
					if !isGREASE(v) && v > maxVersion {
						maxVersion = v
					}
				}
			}
		}
	}
	proto := "t10"
	switch maxVersion {
	case tls.VersionTLS13:
		proto = "t13"
	case tls.VersionTLS12:
		proto = "t12"
	case tls.VersionTLS11:
		proto = "t11"
	case tls.VersionSSL30:
		proto = "s03"
	}
	sni := "i"
	if hasSNI {
		sni = "d"
	}
	alpnChars := "00"
	if len(alpn) > 0 && len(alpn[0]) >= 2 {
		first := alpn[0]
		alpnChars = string(first[0]) + string(first[len(first)-1])
	}
	sort.Strings(ciphers)
	cipherSum := sha256.Sum256([]byte(strings.Join(ciphers, ",")))
	extHex := make([]string, 0, len(exts))
	for _, ext := range exts {
		if ext == extSNI || ext == extALPN {
			continue
		}
		extHex = append(extHex, fmt.Sprintf("%04x", ext))
	}
	sort.Strings(extHex)
	extSum := sha256.Sum256([]byte(strings.Join(extHex, ",")))
	return fmt.Sprintf("%s%s%02d%02d%s_%s_%s",
		proto, sni, len(ciphers), len(exts), alpnChars,
		hex.EncodeToString(cipherSum[:])[:12], hex.EncodeToString(extSum[:])[:12]), nil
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

// testTLSConfig 构造显式 ALPNMode=http1 的 tls.Config（保留原有 http1 模式全部断言）。
func testTLSConfig(t *testing.T, addr string) (*tls.Config, string) {
	t.Helper()
	cfg := &config.Config{Server: addr, Insecure: true, ALPNMode: config.ALPNModeHTTP1}
	tlsCfg, err := tlsutil.BuildTLSConfig(cfg)
	if err != nil {
		t.Fatalf("BuildTLSConfig 失败: %v", err)
	}
	if !reflect.DeepEqual(tlsCfg.NextProtos, []string{"http/1.1"}) {
		t.Fatalf("BuildTLSConfig.NextProtos = %v, 期望 [http/1.1]", tlsCfg.NextProtos)
	}
	return tlsCfg, cfg.ServerName()
}

// browserTLSConfig 构造默认 browser 模式的 tls.Config，断言不设置 NextProtos。
func browserTLSConfig(t *testing.T, addr, mode string) (*tls.Config, string) {
	t.Helper()
	cfg := &config.Config{Server: addr, Insecure: true, ALPNMode: mode}
	tlsCfg, err := tlsutil.BuildTLSConfig(cfg)
	if err != nil {
		t.Fatalf("BuildTLSConfig 失败: %v", err)
	}
	if len(tlsCfg.NextProtos) != 0 {
		t.Fatalf("browser 模式不应设置 NextProtos，实际 %v", tlsCfg.NextProtos)
	}
	// 用域名 SNI 而非 127.0.0.1，确保 ClientHello 带 SNI 扩展（JA4 的 d 位）。
	return tlsCfg, "vpn.example.com"
}

// TestDialBrowserModePreservesPresetALPNALPS 验证 browser/"" 模式恢复 uTLS preset 原版指纹：
// Chrome 120 为 ALPN=["h2","http/1.1"] + ALPS=["h2"]，JA4 回到 t13d1516h2_*；
// Firefox 120 为 ALPN=["h2","http/1.1"] 且无 ALPS；HelloGolang 安全不 panic。
func TestDialBrowserModePreservesPresetALPNALPS(t *testing.T) {
	modes := []string{config.ALPNModeBrowser, ""}
	profiles := []struct {
		name     string
		wantALPN []string
		wantALPS []string
		wantJA4  bool
	}{
		{name: "chrome", wantALPN: []string{"h2", "http/1.1"}, wantALPS: []string{"h2"}, wantJA4: true},
		{name: "firefox", wantALPN: []string{"h2", "http/1.1"}, wantALPS: nil},
		{name: "golang", wantALPN: nil, wantALPS: nil},
	}
	for _, mode := range modes {
		for _, tt := range profiles {
			t.Run("mode="+mode+"_profile="+tt.name, func(t *testing.T) {
				srv, rec := newH2CapableServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = w.Write([]byte("ok"))
				}))
				profile, err := tlsutil.ResolveProfile(tt.name)
				if err != nil {
					t.Fatalf("ResolveProfile(%q) 失败: %v", tt.name, err)
				}
				tlsCfg, serverName := browserTLSConfig(t, srv.Listener.Addr().String(), mode)
				conn, err := tlsutil.Dial(context.Background(), srv.Listener.Addr().String(), serverName, profile, tlsCfg)
				if err != nil {
					t.Fatalf("Dial(profile=%s, mode=%q) 失败: %v", tt.name, mode, err)
				}
				defer func() { _ = conn.Close() }()

				hellos := rec.snapshot()
				if len(hellos) != 1 {
					t.Fatalf("服务端收到 %d 个 ClientHello, 期望 1", len(hellos))
				}
				got := hellos[0]
				if !reflect.DeepEqual(got.alpn, tt.wantALPN) {
					t.Errorf("ClientHello ALPN = %v, 期望 %v", got.alpn, tt.wantALPN)
				}
				if !reflect.DeepEqual(got.alps, tt.wantALPS) {
					t.Errorf("ClientHello ALPS = %v, 期望 %v", got.alps, tt.wantALPS)
				}
				if tt.wantJA4 {
					parts := strings.Split(got.ja4, "_")
					if len(parts) != 3 {
						t.Fatalf("ClientHello JA4 = %q, 期望三段格式", got.ja4)
					}
					if parts[0] != wantChromeJA4APrefix || parts[1] != wantChromeJA4Cipher {
						t.Errorf("ClientHello JA4 = %q, 期望前缀 %s_%s（h2 且 JA3 核心套件哈希不变）",
							got.ja4, wantChromeJA4APrefix, wantChromeJA4Cipher)
					}
					if len(parts[2]) != 12 {
						t.Errorf("ClientHello JA4_c = %q, 期望 12 位 hex", parts[2])
					}
				}
			})
		}
	}
}

// TestALPNModeSwitchOnlyChangesJA4ALPNChar 验证 browser → http1 只把 JA4 的 ALPN 字符从 h2 改为 h1，
// 扩展哈希与加密套件哈希保持不变（与实测 JA4 由 ...h2_8daaf6152771_199a283f251c
// 变为 ...h1_8daaf6152771_199a283f251c 的现象一致）。
func TestALPNModeSwitchOnlyChangesJA4ALPNChar(t *testing.T) {
	capture := func(mode string) clientHelloInfo {
		t.Helper()
		srv, rec := newH2CapableServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
		profile, err := tlsutil.ResolveProfile("chrome")
		if err != nil {
			t.Fatalf("ResolveProfile 失败: %v", err)
		}
		cfg := &config.Config{Server: srv.Listener.Addr().String(), Insecure: true, ALPNMode: mode}
		tlsCfg, err := tlsutil.BuildTLSConfig(cfg)
		if err != nil {
			t.Fatalf("BuildTLSConfig 失败: %v", err)
		}
		if mode == config.ALPNModeHTTP1 {
			if !reflect.DeepEqual(tlsCfg.NextProtos, []string{"http/1.1"}) {
				t.Fatalf("http1 模式 NextProtos = %v", tlsCfg.NextProtos)
			}
		} else if len(tlsCfg.NextProtos) != 0 {
			t.Fatalf("browser 模式不应设置 NextProtos: %v", tlsCfg.NextProtos)
		}
		// 统一使用域名 SNI，确保两种模式仅差 ALPN/ALPS 协议值。
		const serverName = "vpn.example.com"
		conn, err := tlsutil.Dial(context.Background(), srv.Listener.Addr().String(), serverName, profile, tlsCfg)
		if err != nil {
			t.Fatalf("Dial(mode=%q) 失败: %v", mode, err)
		}
		defer func() { _ = conn.Close() }()
		hellos := rec.snapshot()
		if len(hellos) != 1 {
			t.Fatalf("服务端收到 %d 个 ClientHello, 期望 1", len(hellos))
		}
		return hellos[0]
	}
	browserHello := capture(config.ALPNModeBrowser)
	http1Hello := capture(config.ALPNModeHTTP1)
	bParts, hParts := strings.Split(browserHello.ja4, "_"), strings.Split(http1Hello.ja4, "_")
	if len(bParts) != 3 || len(hParts) != 3 {
		t.Fatalf("JA4 格式异常: browser=%q http1=%q", browserHello.ja4, http1Hello.ja4)
	}
	if bParts[0] != wantChromeJA4APrefix || hParts[0] != "t13d1516h1" {
		t.Errorf("JA4_a 未正确反映 ALPN 切换: browser=%q http1=%q", bParts[0], hParts[0])
	}
	if bParts[1] != wantChromeJA4Cipher || hParts[1] != wantChromeJA4Cipher {
		t.Errorf("JA4_b 不应随 ALPN 模式变化: browser=%q http1=%q", bParts[1], hParts[1])
	}
	if bParts[2] != hParts[2] {
		t.Errorf("JA4_c 不应随 ALPN/ALPS 协议值变化: browser=%q http1=%q", bParts[2], hParts[2])
	}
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
