package config

import (
	"strings"
	"testing"
)

// validConfig 返回一份能通过 Validate 的最小合法配置，避免测试依赖真实命令行。
func validConfig() *Config {
	c := Default()
	c.Server = "vpn.example.com"
	c.Auth = "userpass"
	c.Username = "tester"
	return c
}

func TestReconnectDefaults(t *testing.T) {
	if !DefaultReconnectEnabled {
		t.Fatal("DefaultReconnectEnabled 必须为 true（用户 Q1 裁决：默认开启）")
	}
	if DefaultReconnectInitialBackoff != 1 || DefaultReconnectMaxBackoff != 30 || DefaultReconnectMaxAttempts != 5 {
		t.Fatalf("重连默认值应为 1/30/5，实际 %d/%d/%d",
			DefaultReconnectInitialBackoff, DefaultReconnectMaxBackoff, DefaultReconnectMaxAttempts)
	}
	got := Default().ReconnectCfg()
	want := ReconnectConfig{Enabled: true, InitialBackoff: 1, MaxBackoff: 30, MaxAttempts: 5}
	if got != want {
		t.Fatalf("Default().ReconnectCfg() = %+v，期望 %+v", got, want)
	}
	if Default().Reconnect != want {
		t.Fatalf("Default().Reconnect = %+v，期望 %+v", Default().Reconnect, want)
	}
}

func TestReconnectCfgZeroValueFallsBack(t *testing.T) {
	c := validConfig()
	c.Reconnect = ReconnectConfig{}
	got := c.ReconnectCfg()
	if got.InitialBackoff != DefaultReconnectInitialBackoff ||
		got.MaxBackoff != DefaultReconnectMaxBackoff ||
		got.MaxAttempts != DefaultReconnectMaxAttempts {
		t.Fatalf("零值重连字段应回退默认值，实际 %+v", got)
	}
	if got.Enabled {
		t.Fatal("零值 Enabled 应保持 false（显式关闭路径语义）")
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("零值重连配置应通过 Validate: %v", err)
	}
}

func TestReconnectValidateBoundaries(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*ReconnectConfig)
		wantErr bool
	}{
		{name: "合法默认值", mutate: func(rc *ReconnectConfig) { *rc = Default().Reconnect }},
		{name: "单次退避为 1", mutate: func(rc *ReconnectConfig) { rc.InitialBackoff = 1 }},
		{name: "退避封顶 3600", mutate: func(rc *ReconnectConfig) { rc.MaxBackoff = 3600 }},
		{name: "最大次数 100", mutate: func(rc *ReconnectConfig) { rc.MaxAttempts = 100 }},
		{name: "退避初值负数", mutate: func(rc *ReconnectConfig) { rc.InitialBackoff = -1 }, wantErr: true},
		{name: "退避封顶超过上限", mutate: func(rc *ReconnectConfig) { rc.MaxBackoff = 3601 }, wantErr: true},
		{name: "封顶为 0 回退默认", mutate: func(rc *ReconnectConfig) { rc.MaxBackoff = 0 }},
		{name: "初值大于封顶", mutate: func(rc *ReconnectConfig) {
			rc.InitialBackoff = 40
			rc.MaxBackoff = 30
		}, wantErr: true},
		{name: "最大次数 0 回退默认", mutate: func(rc *ReconnectConfig) { rc.MaxAttempts = 0 }},
		{name: "最大次数超过 100", mutate: func(rc *ReconnectConfig) { rc.MaxAttempts = 101 }, wantErr: true},
		{name: "最大次数负数", mutate: func(rc *ReconnectConfig) { rc.MaxAttempts = -2 }, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			c.Reconnect = Default().Reconnect
			tc.mutate(&c.Reconnect)
			err := c.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() error = %v, wantErr = %t", err, tc.wantErr)
			}
		})
	}
}

func TestRedactedCloneCarriesReconnectConfig(t *testing.T) {
	c := validConfig()
	c.Password = "super-secret-password"
	c.Token = "super-secret-token"
	c.Reconnect = ReconnectConfig{Enabled: false, InitialBackoff: 2, MaxBackoff: 45, MaxAttempts: 7}
	clone := c.RedactedClone()
	if clone.Password != "" || clone.Token != "" {
		t.Fatal("RedactedClone 必须清空 Password/Token")
	}
	if clone.Reconnect != c.Reconnect {
		t.Fatalf("RedactedClone 应完整携带重连配置: got=%+v want=%+v", clone.Reconnect, c.Reconnect)
	}
}

func TestRedactedIncludesReconnectAndMasksSecrets(t *testing.T) {
	c := validConfig()
	c.Password = "super-secret-password"
	c.Token = "super-secret-token"
	c.Reconnect = ReconnectConfig{Enabled: false, InitialBackoff: 2, MaxBackoff: 45, MaxAttempts: 7}
	red := c.Redacted()
	for _, want := range []string{
		"reconnect_enabled=false",
		"reconnect_initial_backoff=2",
		"reconnect_max_backoff=45",
		"reconnect_max_attempts=7",
		"password=***",
		"token=***",
	} {
		if !strings.Contains(red, want) {
			t.Errorf("Redacted() = %q，应包含 %q", red, want)
		}
	}
	for _, leak := range []string{"super-secret-password", "super-secret-token"} {
		if strings.Contains(red, leak) {
			t.Errorf("Redacted() 泄露了敏感值 %q", leak)
		}
	}
}
