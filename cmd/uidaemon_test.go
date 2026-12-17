package cmd

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/ui"
	"github.com/govpn/ocserv-go-client/web"
)

func TestBuildUIDaemonConfigLoopbackAndEmptyToken(t *testing.T) {
	prefs := ui.DefaultPrefs()
	prefs.Server = "vpn.example.com"
	prefs.Listen = "0.0.0.0" // 即便偏好写了非回环，后端仍固定回环
	prefs.Port = 18300

	base := buildUIDaemonConfig(prefs)
	if config.DefaultWebListen != "127.0.0.1" {
		t.Fatalf("config.DefaultWebListen = %q，期望 127.0.0.1", config.DefaultWebListen)
	}
	if base.Listen != config.DefaultWebListen {
		t.Errorf("Listen = %q，期望固定回环 127.0.0.1", base.Listen)
	}
	if base.Port != 18300 || !base.Web {
		t.Errorf("Port/Web = %d/%t，期望 18300/true", base.Port, base.Web)
	}
	if base.Token != "" {
		t.Errorf("默认 token 应为空，实际 %q", base.Token)
	}
	if base.Password != "" {
		t.Error("常驻后端配置不得持有密码")
	}
	if !base.Reconnect.Enabled || base.Reconnect.MaxAttempts != config.DefaultReconnectMaxAttempts {
		t.Errorf("重连默认值未注入: %+v", base.Reconnect)
	}
}

func TestBuildUIDaemonConfigHonorsExplicitPrefsToken(t *testing.T) {
	prefs := ui.DefaultPrefs()
	prefs.Token = "  explicit-token  "
	base := buildUIDaemonConfig(prefs)
	if base.Token != "explicit-token" {
		t.Errorf("显式 token = %q", base.Token)
	}
}

func TestUIDaemonStatusIsUnauthenticatedByDefault(t *testing.T) {
	base := buildUIDaemonConfig(ui.DefaultPrefs())
	m := ui.NewManager(*base, os.Getpid())
	srv, err := web.NewWithConnect(base.WebCfg(), m, m, m)
	if err != nil {
		t.Fatalf("NewWithConnect: %v", err)
	}

	// attach.Alive 的裸 GET 必须在默认配置下拿到 200。
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status = %d，期望 200；body=%s", rec.Code, rec.Body.String())
	}
}

func TestUIDaemonStatusRequiresTokenWhenConfigured(t *testing.T) {
	prefs := ui.DefaultPrefs()
	prefs.Token = "explicit-token"
	base := buildUIDaemonConfig(prefs)
	m := ui.NewManager(*base, os.Getpid())
	srv, err := web.NewWithConnect(base.WebCfg(), m, m, m)
	if err != nil {
		t.Fatalf("NewWithConnect: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("显式 token 模式下裸 GET = %d，期望 401", rec.Code)
	}
}
