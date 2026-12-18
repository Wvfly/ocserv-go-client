package credential

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// tempSecretDir 把 prefsPathFn 指向临时目录（prefs.json 的父目录即凭据文件目录），
// 并在测试结束时恢复，避免污染真实用户配置目录。测试不并行，防止钩子竞争。
func tempSecretDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	govpnDir := filepath.Join(dir, "govpn")
	if err := os.MkdirAll(govpnDir, 0o700); err != nil {
		t.Fatal(err)
	}
	prefs := filepath.Join(govpnDir, "prefs.json")
	original := prefsPathFn
	prefsPathFn = func() string { return prefs }
	t.Cleanup(func() { prefsPathFn = original })
	return govpnDir
}

func TestSecretRoundTrip(t *testing.T) {
	dir := tempSecretDir(t)
	const password = "S3cr3t-P@ss-中文-123"

	if err := SaveSecret(password); err != nil {
		t.Fatalf("SaveSecret: %v", err)
	}
	got, err := LoadSecret()
	if err != nil {
		t.Fatalf("LoadSecret: %v", err)
	}
	if got != password {
		t.Errorf("往返明文 = %q，期望 %q", got, password)
	}

	// 两个文件都必须存在。权限断言仅在类 Unix 上进行：Windows 的 NTFS
	// 不暴露 POSIX 权限位，Go 在 Windows 上对 Chmod(0600) 的 Stat 结果恒为 666。
	for _, name := range []string{secretKeyFileName, secretCipherFileName} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if runtime.GOOS != "windows" {
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Errorf("%s 权限 = %o，期望 600", name, perm)
			}
		}
	}

	// 密文文件不得出现明文密码（key 文件是随机字节的 base64，也不应出现）。
	for _, name := range []string{secretKeyFileName, secretCipherFileName} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(password)) {
			t.Errorf("%s 泄漏明文密码", name)
		}
		if bytes.Contains(data, []byte("中文")) {
			t.Errorf("%s 泄漏明文片段", name)
		}
	}
}

func TestSecretReusesKeyOnResave(t *testing.T) {
	dir := tempSecretDir(t)
	keyPath := filepath.Join(dir, secretKeyFileName)

	if err := SaveSecret("first-password"); err != nil {
		t.Fatal(err)
	}
	firstKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveSecret("second-password"); err != nil {
		t.Fatal(err)
	}
	secondKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstKey, secondKey) {
		t.Error("再次保存时密钥被更换，会导致旧密文失效")
	}
	got, err := LoadSecret()
	if err != nil {
		t.Fatal(err)
	}
	if got != "second-password" {
		t.Errorf("重存后明文 = %q，期望 second-password", got)
	}
}

func TestSecretNonceChanges(t *testing.T) {
	dir := tempSecretDir(t)
	cipherPath := filepath.Join(dir, secretCipherFileName)

	if err := SaveSecret("same-password"); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(cipherPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveSecret("same-password"); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(cipherPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, second) {
		t.Error("相同密码两次加密的密文相同，nonce 未随机化")
	}
}

func TestClearSecret(t *testing.T) {
	dir := tempSecretDir(t)
	if err := SaveSecret("password-to-clear"); err != nil {
		t.Fatal(err)
	}
	if err := ClearSecret(); err != nil {
		t.Fatalf("ClearSecret: %v", err)
	}
	for _, name := range []string{secretKeyFileName, secretCipherFileName} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s 未被删除（err=%v）", name, err)
		}
	}
	// 重复删除应幂等成功（忽略 os.IsNotExist）。
	if err := ClearSecret(); err != nil {
		t.Errorf("重复 ClearSecret 应成功，实际: %v", err)
	}
	if _, err := LoadSecret(); err == nil {
		t.Error("清除后 LoadSecret 应返回错误")
	}
}

func TestLoadSecretRejectsTamperedCipher(t *testing.T) {
	dir := tempSecretDir(t)
	if err := SaveSecret("integrity-checked"); err != nil {
		t.Fatal(err)
	}
	cipherPath := filepath.Join(dir, secretCipherFileName)
	data, err := os.ReadFile(cipherPath)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.StdEncoding.DecodeString(string(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) == 0 {
		t.Fatal("密文载荷为空")
	}
	// 翻转密文最后一个字节（GCM tag 末位），base64 仍合法，但认证必须失败。
	payload[len(payload)-1] ^= 0x01
	tampered := []byte(base64.StdEncoding.EncodeToString(payload))
	if err := os.WriteFile(cipherPath, tampered, secretFileMode); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSecret(); err == nil {
		t.Error("篡改密文后 LoadSecret 应返回 GCM 认证失败错误")
	}
}

func TestLoadSecretMissingFiles(t *testing.T) {
	tempSecretDir(t) // 空目录，无 key/enc 文件
	if _, err := LoadSecret(); err == nil {
		t.Error("凭据文件不存在时 LoadSecret 应返回明确错误")
	}
}
