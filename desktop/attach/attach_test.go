package attach

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// writeMarkerFile 在临时目录写入标记文件并返回其路径。
func writeMarkerFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ui-daemon.json")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("写标记文件失败: %v", err)
	}
	return path
}

// portFromServer 从 httptest.Server 的 URL 中取出监听端口。
func portFromServer(t *testing.T, srv *httptest.Server) int {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("解析 httptest URL %q 失败: %v", srv.URL, err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("解析端口 %q 失败: %v", u.Port(), err)
	}
	return port
}

// freePort 先监听再关闭，得到一个当前无服务监听的端口。
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("申请临时端口失败: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatalf("关闭临时监听失败: %v", err)
	}
	return port
}

// statusServer 起一个对 /api/status 返回指定状态码的假后端。
func statusServer(t *testing.T, status int, seenPath *string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seenPath != nil {
			*seenPath = r.URL.Path
		}
		w.WriteHeader(status)
	}))
}

func TestReadMarkerValid(t *testing.T) {
	path := writeMarkerFile(t,
		`{"pid":1234,"listen":"127.0.0.1","port":8300,"started_at":"2026-11-17T15:28:53Z"}`)

	got, err := readMarkerFrom(path)
	if err != nil {
		t.Fatalf("readMarkerFrom 合法标记失败: %v", err)
	}
	if got.PID != 1234 {
		t.Errorf("PID=%d, want 1234", got.PID)
	}
	if got.Listen != "127.0.0.1" {
		t.Errorf("Listen=%q, want 127.0.0.1", got.Listen)
	}
	if got.Port != 8300 {
		t.Errorf("Port=%d, want 8300", got.Port)
	}
	if got.StartedAt != "2026-11-17T15:28:53Z" {
		t.Errorf("StartedAt=%q, want 2026-11-17T15:28:53Z", got.StartedAt)
	}
}

func TestReadMarkerRejectsInvalid(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"pid 为零", `{"pid":0,"port":8300}`},
		{"pid 为负", `{"pid":-1,"port":8300}`},
		{"port 为零", `{"pid":1,"port":0}`},
		{"port 为负", `{"pid":1,"port":-1}`},
		{"port 越界", `{"pid":1,"port":65536}`},
		{"坏 JSON", `{not json`},
		{"空对象", `{}`},
		{"JSON null", `null`},
		{"JSON 数组", `[]`},
		{"pid 非数字", `{"pid":"x","port":8300}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeMarkerFile(t, tc.body)
			if _, err := readMarkerFrom(path); err == nil {
				t.Fatalf("期望拒绝非法标记 %q，但 readMarkerFrom 返回 nil error", tc.body)
			}
		})
	}
}

func TestReadMarkerMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-exist.json")
	if _, err := readMarkerFrom(path); err == nil {
		t.Fatal("期望文件不存在时返回 error，实际返回 nil")
	}
}

func TestMarkerPathAndRemoveMarker(t *testing.T) {
	old := markerPathFn
	defer func() { markerPathFn = old }()

	dir := t.TempDir()
	wantPath := filepath.Join(dir, "govpn", "ui-daemon.json")
	markerPathFn = func() string { return wantPath }

	if got := MarkerPath(); got != wantPath {
		t.Fatalf("MarkerPath()=%q, want %q", got, wantPath)
	}

	// 文件不存在时 RemoveMarker 幂等成功。
	if err := RemoveMarker(); err != nil {
		t.Fatalf("RemoveMarker 对不存在文件应幂等成功，实际: %v", err)
	}

	if err := os.MkdirAll(filepath.Dir(wantPath), 0700); err != nil {
		t.Fatalf("创建目录失败: %v", err)
	}
	if err := os.WriteFile(wantPath, []byte(`{"pid":1,"port":8300}`), 0600); err != nil {
		t.Fatalf("写标记失败: %v", err)
	}
	if err := RemoveMarker(); err != nil {
		t.Fatalf("RemoveMarker 失败: %v", err)
	}
	if _, err := os.Stat(wantPath); !os.IsNotExist(err) {
		t.Fatalf("标记文件应已删除, stat err=%v", err)
	}
}

func TestReadMarkerViaMarkerPath(t *testing.T) {
	old := markerPathFn
	defer func() { markerPathFn = old }()

	dir := t.TempDir()
	path := filepath.Join(dir, "ui-daemon.json")
	markerPathFn = func() string { return path }
	if err := os.WriteFile(path,
		[]byte(`{"pid":42,"listen":"127.0.0.1","port":9001,"started_at":"t"}`), 0600); err != nil {
		t.Fatalf("写标记失败: %v", err)
	}

	info, err := ReadMarker()
	if err != nil {
		t.Fatalf("ReadMarker 失败: %v", err)
	}
	if info.PID != 42 || info.Port != 9001 {
		t.Fatalf("ReadMarker 结果异常: %+v", info)
	}
}

func TestAliveStatusCodesAndPath(t *testing.T) {
	var seenPath string
	srvOK := statusServer(t, http.StatusOK, &seenPath)
	defer srvOK.Close()
	portOK := portFromServer(t, srvOK)
	if !Alive(context.Background(), portOK) {
		t.Fatal("HTTP 200 应视为存活")
	}
	if seenPath != "/api/status" {
		t.Fatalf("请求路径=%q, want /api/status", seenPath)
	}

	srvErr := statusServer(t, http.StatusInternalServerError, nil)
	defer srvErr.Close()
	if Alive(context.Background(), portFromServer(t, srvErr)) {
		t.Fatal("HTTP 500 不应视为存活")
	}

	srvNoContent := statusServer(t, http.StatusNoContent, nil)
	defer srvNoContent.Close()
	if Alive(context.Background(), portFromServer(t, srvNoContent)) {
		t.Fatal("HTTP 204 不应视为存活")
	}
}

func TestAliveConnectionRefusedAndInvalidPort(t *testing.T) {
	if Alive(context.Background(), freePort(t)) {
		t.Fatal("连接拒绝应返回 false")
	}
	for _, port := range []int{0, -1, 65536} {
		if Alive(context.Background(), port) {
			t.Fatalf("非法端口 %d 应返回 false", port)
		}
	}
}

func TestWaitReadySuccess(t *testing.T) {
	srv := statusServer(t, http.StatusOK, nil)
	defer srv.Close()

	start := time.Now()
	err := WaitReady(context.Background(), 3*time.Second, portFromServer(t, srv))
	if err != nil {
		t.Fatalf("WaitReady 在后端已就绪时应成功: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("WaitReady 耗时异常: %v", elapsed)
	}
}

func TestWaitReadyTimeout(t *testing.T) {
	port := freePort(t)
	start := time.Now()
	err := WaitReady(context.Background(), 500*time.Millisecond, port)
	if err == nil {
		t.Fatal("后端不存在时 WaitReady 应返回超时 error")
	}
	elapsed := time.Since(start)
	if elapsed < 400*time.Millisecond {
		t.Fatalf("WaitReady 过早返回: %v", elapsed)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("WaitReady 过晚返回: %v", elapsed)
	}
}

func TestWaitReadyCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := WaitReady(ctx, time.Second, freePort(t)); err == nil {
		t.Fatal("ctx 已取消时 WaitReady 应返回 error")
	}
}
