// daemon 平台无关单测：凭据脱敏、子进程 argv 清理、flag 判定、PID 文件、单实例锁。
// 不修改任何历史测试；不依赖真实 re-exec / root。
package daemon

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/govpn/ocserv-go-client/config"
)

// decodeForTest 解码 env 负载，独立复核编码格式（不使用生产解码函数）。
func decodeForTest(encoded string) (DaemonChildConfig, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return DaemonChildConfig{}, err
	}
	return DecodeChildConfig(data)
}

func daemonTestConfig() *config.Config {
	c := config.Default()
	c.Server = "vpn.example.com"
	c.Username = "alice"
	c.Password = "super-secret-password"
	c.Token = "super-secret-token"
	c.Daemon = true
	return c
}

// TestChildConfigRedactsCredentials 验证子进程配置副本中密码/token 已被清空，
// 真实凭据只通过独立字段走私有通道；日志摘要也不泄漏明文。
func TestChildConfigRedactsCredentials(t *testing.T) {
	cc := BuildChildConfig(daemonTestConfig(), Credentials{Password: "pwd", Token: "tok"})
	if cc.Cfg.Password != "" || cc.Cfg.Token != "" {
		t.Errorf("配置副本未脱敏: password=%q token=%q", cc.Cfg.Password, cc.Cfg.Token)
	}
	if cc.Cfg.Daemon {
		t.Error("子进程配置应关闭 Daemon，避免二次脱离")
	}
	if cc.Secret != "pwd" || cc.Token != "tok" {
		t.Errorf("凭据字段缺失: %+v", cc)
	}
	for _, secret := range []string{"super-secret-password", "super-secret-token"} {
		if strings.Contains(cc.Cfg.Redacted(), secret) {
			t.Errorf("Redacted() 泄漏明文 %q", secret)
		}
	}
}

// TestChildConfigPayloadRoundTrip 覆盖 JSON 与 env(base64) 两种序列化往返。
func TestChildConfigPayloadRoundTrip(t *testing.T) {
	cc := BuildChildConfig(daemonTestConfig(), Credentials{Password: "pwd", Token: "tok"})
	data, err := EncodeChildConfig(cc)
	if err != nil {
		t.Fatalf("EncodeChildConfig 失败: %v", err)
	}
	got, err := DecodeChildConfig(data)
	if err != nil {
		t.Fatalf("DecodeChildConfig 失败: %v", err)
	}
	if got.Secret != "pwd" || got.Token != "tok" || got.Cfg.Server != "vpn.example.com" {
		t.Errorf("JSON 往返丢失字段: %+v", got)
	}

	encoded, err := EncodeChildConfigForEnv(cc)
	if err != nil {
		t.Fatalf("EncodeChildConfigForEnv 失败: %v", err)
	}
	if strings.Contains(encoded, "pwd") {
		// base64 不应出现可直接识别的明文。
		t.Error("env 负载疑似未编码")
	}
	decoded, err := decodeForTest(encoded)
	if err != nil {
		t.Fatalf("env 负载解码失败: %v", err)
	}
	if decoded.Secret != "pwd" || decoded.Token != "tok" {
		t.Errorf("env 往返丢失凭据: %+v", decoded)
	}
}

// TestDecodeChildConfigRejectsBadInput 验证损坏/超大负载不 panic、有明确错误。
func TestDecodeChildConfigRejectsBadInput(t *testing.T) {
	for _, data := range [][]byte{nil, []byte("not-json"), []byte(`{}`), make([]byte, maxPayloadBytes+1)} {
		if _, err := DecodeChildConfig(data); err == nil {
			t.Errorf("DecodeChildConfig(%d bytes) 应返回错误", len(data))
		}
	}
}

// TestSanitizeChildArgsRemovesCredentials 是“凭据不进 argv”的核心单测。
func TestSanitizeChildArgsRemovesCredentials(t *testing.T) {
	args := []string{
		"connect", "-s", "vpn.example.com", "-u", "alice",
		"--password=inline-secret", "--token", "inline-token",
		"--token-file=/etc/govpn/token", "--password-stdin",
		"--__govpn-daemon-child=3",
		"-D", "-d", "--route-mode", "global",
	}
	clean := SanitizeChildArgs(args)
	joined := strings.Join(clean, " ")
	for _, secret := range []string{"inline-secret", "inline-token", "/etc/govpn/token", ChildFlagName} {
		if strings.Contains(joined, secret) {
			t.Errorf("子进程 argv 仍包含敏感内容 %q: %v", secret, clean)
		}
	}
	for _, mustKeep := range []string{"connect", "vpn.example.com", "alice", "-D", "-d", "global"} {
		if !strings.Contains(joined, mustKeep) {
			t.Errorf("子进程 argv 误删非敏感参数 %q: %v", mustKeep, clean)
		}
	}

	withChild := ChildArgs([]string{"connect", "--password", "plain"}, ChildFDFlagValue)
	if strings.Contains(strings.Join(withChild, " "), "plain") {
		t.Errorf("分离式取值未被清理: %v", withChild)
	}
	if withChild[len(withChild)-1] != "--"+ChildFlagName+"="+ChildFDFlagValue {
		t.Errorf("ChildArgs 未追加内部标记: %v", withChild)
	}
}

// TestChildFlagDetection 验证 IsChild / childFlagValue / ShouldDaemon 的组合逻辑。
func TestChildFlagDetection(t *testing.T) {
	if got, ok := childFlagValue([]string{"connect", "--" + ChildFlagName + "=3"}); !ok || got != "3" {
		t.Errorf("childFlagValue = %q,%t", got, ok)
	}
	if _, ok := childFlagValue([]string{"connect", "--daemon"}); ok {
		t.Error("普通参数不应被识别为子进程标记")
	}

	oldArgs := os.Args
	t.Cleanup(func() { os.Args = oldArgs })
	os.Args = []string{"govpn", "connect", "--" + ChildFlagName + "=3"}
	if !IsChild() {
		t.Error("带内部标记时应判定为子进程")
	}
	if ShouldDaemon(daemonTestConfig()) {
		t.Error("子进程不应再次 daemon 化")
	}
	os.Args = []string{"govpn", "connect", "-D"}
	if IsChild() {
		t.Error("普通启动不应判定为子进程")
	}
	t.Setenv("INVOCATION_ID", "systemd-unit-id")
	if !UnderSystemd() {
		t.Error("systemd 环境变量应被识别")
	}
	if ShouldDaemon(daemonTestConfig()) {
		t.Error("systemd 下不应重复 daemon 化")
	}
}

// TestPIDFileRoundTrip 验证 PID 文件写入/读取/幂等删除。
func TestPIDFileRoundTrip(t *testing.T) {
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(t.TempDir(), "nested", "state.json"))
	if err := WritePID(4242); err != nil {
		t.Fatalf("WritePID 失败: %v", err)
	}
	pid, err := ReadPID()
	if err != nil || pid != 4242 {
		t.Fatalf("ReadPID = %d,%v", pid, err)
	}
	if err := WritePID(-1); err == nil {
		t.Error("非法 PID 应被拒绝")
	}
	if err := RemovePID(); err != nil {
		t.Fatalf("RemovePID 失败: %v", err)
	}
	if err := RemovePID(); err != nil {
		t.Errorf("重复 RemovePID 应幂等成功: %v", err)
	}
	if _, err := ReadPID(); err == nil {
		t.Error("删除后 ReadPID 应报错")
	}
}

// TestPathHelpers 验证 PID/锁/日志路径均落在 state 目录，且 --log-file 可覆盖。
func TestPathHelpers(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(dir, "state.json"))
	if got := StateDir(); got != dir {
		t.Errorf("StateDir = %q, 期望 %q", got, dir)
	}
	if !strings.HasPrefix(PIDPath(), dir) || !strings.HasPrefix(DaemonLockPath(), dir) {
		t.Errorf("PID/锁路径应落在 state 目录: %q %q", PIDPath(), DaemonLockPath())
	}
	if got := LogPath(""); !strings.HasSuffix(got, "govpn.log") {
		t.Errorf("默认日志路径异常: %q", got)
	}
	if got := LogPath("/var/log/govpn-daemon.log"); got != "/var/log/govpn-daemon.log" {
		t.Errorf("--log-file 覆盖失败: %q", got)
	}
}

// TestAcquireInstanceLockSingleInstance 验证第二实例被明确拒绝，释放后可再次获取（双平台通用）。
func TestAcquireInstanceLockSingleInstance(t *testing.T) {
	t.Setenv("GOVPN_STATE_PATH", filepath.Join(t.TempDir(), "state.json"))
	unlock, err := AcquireInstanceLock()
	if err != nil {
		t.Fatalf("首次获取实例锁失败: %v", err)
	}
	_, err = AcquireInstanceLock()
	if !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("第二实例应返回 ErrAlreadyRunning, 实际 %v", err)
	}
	unlock()
	unlock2, err := AcquireInstanceLock()
	if err != nil {
		t.Fatalf("释放后应可再次获取锁: %v", err)
	}
	unlock2()
}

// TestReadChildConfigRejectsWrongEnv 验证 Windows 降级 env 通道缺负载时给出明确错误。
func TestReadChildConfigRejectsWrongEnv(t *testing.T) {
	t.Setenv(payloadEnvName, "")
	if _, err := ReadChildConfigFromEnv(); err == nil {
		t.Error("空 env 负载应报错")
	}
	t.Setenv(payloadEnvName, "not-base64!!")
	if _, err := ReadChildConfigFromEnv(); err == nil {
		t.Error("损坏的 base64 负载应报错")
	}
}
