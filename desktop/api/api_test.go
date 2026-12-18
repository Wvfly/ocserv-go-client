package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCallSuccessEnvelope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/connect" {
			t.Errorf("请求 = %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
			t.Errorf("Content-Type = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"data":{"status":"ok"},"message":"ok"}`))
	}))
	defer srv.Close()

	if err := Call(context.Background(), srv.URL, "/api/connect", struct {
		Server string `json:"server"`
	}{Server: "vpn.example.com"}); err != nil {
		t.Fatalf("Call: %v", err)
	}
}

func TestCallFailureEnvelope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":400,"data":null,"message":"参数错误"}`))
	}))
	defer srv.Close()

	err := Call(context.Background(), srv.URL, "/api/connect", nil)
	if err == nil {
		t.Fatal("Call 期望失败，实际成功")
	}
	if !strings.Contains(err.Error(), "参数错误") {
		t.Errorf("错误信息 = %q，期望包含 参数错误", err.Error())
	}
}

// TestCallResultParsesStatusAndMessage 守护 CallResult 成功时解析 data.status 与
// envelope.message：accepted 与同步失败状态都必须原样透传，供 postConnect 判定。
func TestCallResultParsesStatusAndMessage(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		status  string
		message string
	}{
		{"受理", `{"code":0,"data":{"status":"accepted","message":"连接请求已受理","pid":42},"message":"连接请求已受理"}`, "accepted", "连接请求已受理"},
		{"忙", `{"code":0,"data":{"status":"busy","message":"连接正在处理中"},"message":"连接正在处理中"}`, "busy", "连接正在处理中"},
		{"已连接", `{"code":0,"data":{"status":"already_connected","message":"连接已建立，请先断开"},"message":"连接已建立，请先断开"}`, "already_connected", "连接已建立，请先断开"},
		{"配置失败", `{"code":0,"data":{"status":"failed","message":"参数校验: 不支持的指纹 profile"},"message":"参数校验: 不支持的指纹 profile"}`, "failed", "参数校验: 不支持的指纹 profile"},
		{"空data", `{"code":0,"data":{},"message":"ok"}`, "", "ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/connect" {
					t.Errorf("请求 = %s %s", r.Method, r.URL.Path)
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			status, message, err := CallResult(context.Background(), srv.URL, "/api/connect", nil)
			if err != nil {
				t.Fatalf("CallResult: %v", err)
			}
			if status != tc.status || message != tc.message {
				t.Errorf("CallResult=(%q,%q)，期望 (%q,%q)", status, message, tc.status, tc.message)
			}
			// 同响应下 Call 必须仍返回 nil（HTTP200+code0），行为不被重构改变。
			if err := Call(context.Background(), srv.URL, "/api/connect", nil); err != nil {
				t.Errorf("Call 在 HTTP200+code0 应返回 nil，实际 %v", err)
			}
		})
	}
}

// TestCallResultHTTPErrorParity 守护 CallResult 在 HTTP 错误时与 Call 一致地返回 error。
func TestCallResultHTTPErrorParity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":400,"data":null,"message":"参数错误"}`))
	}))
	defer srv.Close()

	status, message, err := CallResult(context.Background(), srv.URL, "/api/connect", nil)
	if err == nil {
		t.Fatal("CallResult 期望失败，实际成功")
	}
	if status != "" || message != "" {
		t.Errorf("HTTP 错误时业务字段应为空，实际 (%q,%q)", status, message)
	}
	if !strings.Contains(err.Error(), "参数错误") {
		t.Errorf("错误信息 = %q，期望包含 参数错误", err.Error())
	}
}

func TestStatusConnected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/status" {
			t.Errorf("路径 = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"code":0,"data":{"connected":true},"message":"ok"}`))
	}))
	defer srv.Close()

	connected, online, err := Status(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !connected || !online {
		t.Errorf("Status = (%v,%v)，期望 (true,true)", connected, online)
	}
}

func TestStatusDetailParsesStatus(t *testing.T) {
	for _, tc := range []struct {
		name      string
		body      string
		connected bool
		status    string
	}{
		{"已连接", `{"code":0,"data":{"connected":true,"status":"connected"},"message":"ok"}`, true, "connected"},
		{"重连中", `{"code":0,"data":{"connected":false,"status":"reconnecting","reconnect_attempt":2},"message":"ok"}`, false, "reconnecting"},
		{"未连接", `{"code":0,"data":{"connected":false,"status":"idle"},"message":"ok"}`, false, "idle"},
		{"空data", `{"code":0,"data":{},"message":"ok"}`, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			connected, online, status, err := StatusDetail(context.Background(), srv.URL)
			if err != nil {
				t.Fatalf("StatusDetail: %v", err)
			}
			if !online {
				t.Error("online 期望 true")
			}
			if connected != tc.connected || status != tc.status {
				t.Errorf("StatusDetail=(%v,%q)，期望 (%v,%q)", connected, status, tc.connected, tc.status)
			}
			// 旧 Status 必须与新函数保持一致的 connected/online。
			c2, o2, err2 := Status(context.Background(), srv.URL)
			if err2 != nil || c2 != connected || o2 != online {
				t.Errorf("Status=(%v,%v,%v) 与 StatusDetail 不一致", c2, o2, err2)
			}
		})
	}
}

// TestStatusFullParsesLastError 守护 StatusFull 解析 DTO 的 snake_case 字段
// status / last_error，并确认 Status / StatusDetail 委托后行为完全不变。
func TestStatusFullParsesLastError(t *testing.T) {
	const certErr = "authentication failed: GET https://vpn.example.com/auth 请求失败: network error: TLS 握手失败: x509: certificate signed by unknown authority"
	for _, tc := range []struct {
		name      string
		body      string
		connected bool
		status    string
		lastError string
	}{
		{"连接成功", `{"code":0,"data":{"connected":true,"status":"connected"},"message":"ok"}`, true, "connected", ""},
		{"证书失败", `{"code":0,"data":{"connected":false,"status":"failed","last_error":"` + certErr + `"},"message":"ok"}`, false, "failed", certErr},
		{"重连中", `{"code":0,"data":{"connected":false,"status":"reconnecting","last_error":"链路抖动"},"message":"ok"}`, false, "reconnecting", "链路抖动"},
		{"空data", `{"code":0,"data":{},"message":"ok"}`, false, "", ""},
		{"null data", `{"code":0,"data":null,"message":"ok"}`, false, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/status" || r.Method != http.MethodGet {
					t.Errorf("请求 = %s %s", r.Method, r.URL.Path)
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			connected, online, status, lastError, err := StatusFull(context.Background(), srv.URL)
			if err != nil {
				t.Fatalf("StatusFull: %v", err)
			}
			if !online {
				t.Error("online 期望 true")
			}
			if connected != tc.connected || status != tc.status || lastError != tc.lastError {
				t.Errorf("StatusFull=(%v,%q,%q)，期望 (%v,%q,%q)",
					connected, status, lastError, tc.connected, tc.status, tc.lastError)
			}

			// 委托后 StatusDetail 行为不变：status 与 StatusFull 一致。
			c2, o2, s2, err2 := StatusDetail(context.Background(), srv.URL)
			if err2 != nil || c2 != connected || o2 != online || s2 != status {
				t.Errorf("StatusDetail=(%v,%v,%q,%v) 与 StatusFull 不一致", c2, o2, s2, err2)
			}
			// Status 行为不变：只透传 connected/online/error。
			c3, o3, err3 := Status(context.Background(), srv.URL)
			if err3 != nil || c3 != connected || o3 != online {
				t.Errorf("Status=(%v,%v,%v) 与 StatusFull 不一致", c3, o3, err3)
			}
		})
	}
}

// TestStatusFullHTTPError 守护非 200 / code!=0 时 StatusFull 仍按旧约定返回 error，
// 且 connected/online/status/lastError 全部为零值。
func TestStatusFullHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"code":502,"data":null,"message":"后端不可用"}`))
	}))
	defer srv.Close()

	connected, online, status, lastError, err := StatusFull(context.Background(), srv.URL)
	if err == nil {
		t.Fatal("StatusFull 期望失败，实际成功")
	}
	if connected || online || status != "" || lastError != "" {
		t.Errorf("HTTP 错误时应返回全零值，实际 (%v,%v,%q,%q)", connected, online, status, lastError)
	}
	if !strings.Contains(err.Error(), "后端不可用") {
		t.Errorf("错误信息 = %q，期望包含 后端不可用", err.Error())
	}
}

func TestBaseURL(t *testing.T) {
	if got := BaseURL(8300); got != "http://127.0.0.1:8300" {
		t.Errorf("BaseURL(8300) = %q", got)
	}
}
