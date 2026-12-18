// Package credential —— 本地加密凭据存储。
//
// 「记住凭据」勾选后，密码用本地生成的 AES-256-GCM 密钥加密后写入配置文件目录，
// 全程只用标准库，不引入新依赖。密钥同样落在该目录（0600），不存在则从随机源
// 生成一次并复用，避免更换密钥导致旧密文无法解密。
//
// 安全边界：该方案只能防止明文密码直接落在磁盘上，无法抵御「同机同用户」的
// 恶意程序（它能读到 key 文件从而解密）。这是本地加密方案的固有取舍。
package credential

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	// secretKeyFileName / secretCipherFileName 是加密凭据的两个落盘文件，
	// 与 prefs.json 位于同一目录。
	secretKeyFileName    = "cred.key"
	secretCipherFileName = "cred.enc"

	// secretKeySize 是 AES-256 密钥字节数；secretNonceSize 是 GCM 推荐 nonce 长度。
	secretKeySize   = 32
	secretNonceSize = 12

	// secretFileMode 是密钥/密文文件的权限：仅当前用户可读写。
	secretFileMode = 0o600
)

// secretPaths 返回密钥与密文文件路径。
// 目录取自 prefsPath()（即 prefs.json 所在目录），从而天然复用 defaultPrefsPath
// 的目录推导逻辑（含 GOVPN_UI_CONFIG_DIR 提权覆盖链路）以及单测的 prefsPathFn 钩子。
func secretPaths() (keyPath string, cipherPath string, err error) {
	prefs := prefsPath()
	if prefs == "" {
		return "", "", fmt.Errorf("无法解析凭据存储目录：偏好文件路径为空")
	}
	dir := filepath.Dir(prefs)
	return filepath.Join(dir, secretKeyFileName), filepath.Join(dir, secretCipherFileName), nil
}

// atomicWriteFile 以 mode 权限原子写入 path：先写同目录临时文件并 Chmod，
// 再 rename 覆盖目标；失败时清理临时文件，避免留下半截密文/密钥。
// 该函数包内共用（secret.go 与 dialog.go 的偏好写入均复用）。
func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("创建凭据目录失败: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".govpn-atomic-*.tmp")
	if err != nil {
		return fmt.Errorf("创建临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		_ = tmp.Close()
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		return fmt.Errorf("设置文件权限失败: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("写入文件失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭临时文件失败: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("提交文件失败: %w", err)
	}
	committed = true
	return nil
}

// loadOrCreateKey 读取已有密钥；文件不存在则生成 32 字节随机密钥并原子写入。
// 密钥以 base64 文本保存，便于人工核查不含明文密码；格式非法时返回明确错误。
func loadOrCreateKey(keyPath string) ([]byte, error) {
	data, err := os.ReadFile(keyPath)
	if err == nil {
		key, decErr := base64.StdEncoding.DecodeString(string(data))
		if decErr != nil || len(key) != secretKeySize {
			return nil, fmt.Errorf("凭据密钥文件格式非法: %v", decErr)
		}
		return key, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("读取凭据密钥失败: %w", err)
	}

	key := make([]byte, secretKeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("生成凭据密钥失败: %w", err)
	}
	encoded := []byte(base64.StdEncoding.EncodeToString(key))
	if err := atomicWriteFile(keyPath, encoded, secretFileMode); err != nil {
		return nil, err
	}
	return key, nil
}

// SaveSecret 用本地 AES-256-GCM 密钥加密保存密码。
// 每次生成新的 12 字节 nonce，密文格式为 base64(nonce || ciphertext+tag)。
// 密钥文件已存在则复用，避免更换密钥导致已保存密文失效。
func SaveSecret(password string) error {
	keyPath, cipherPath, err := secretPaths()
	if err != nil {
		return err
	}
	key, err := loadOrCreateKey(keyPath)
	if err != nil {
		return err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return err
	}
	nonce := make([]byte, secretNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("生成随机数失败: %w", err)
	}
	sealed := gcm.Seal(nil, nonce, []byte(password), nil)
	payload := make([]byte, 0, len(nonce)+len(sealed))
	payload = append(payload, nonce...)
	payload = append(payload, sealed...)
	return atomicWriteFile(cipherPath, []byte(base64.StdEncoding.EncodeToString(payload)), secretFileMode)
}

// LoadSecret 读取密钥与密文并解密返回明文密码。
// 任何文件缺失、格式非法或 GCM 认证失败都返回明确错误，不 panic；
// 调用方（渲染登录页）对错误静默处理，仅留空密码框。
func LoadSecret() (string, error) {
	keyPath, cipherPath, err := secretPaths()
	if err != nil {
		return "", err
	}
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("凭据密钥文件不存在")
		}
		return "", fmt.Errorf("读取凭据密钥失败: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(string(keyData))
	if err != nil || len(key) != secretKeySize {
		return "", fmt.Errorf("凭据密钥文件格式非法: %v", err)
	}
	cipherData, err := os.ReadFile(cipherPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("凭据密文文件不存在")
		}
		return "", fmt.Errorf("读取凭据密文失败: %w", err)
	}
	payload, err := base64.StdEncoding.DecodeString(string(cipherData))
	if err != nil {
		return "", fmt.Errorf("凭据密文格式非法: %w", err)
	}
	if len(payload) < secretNonceSize {
		return "", fmt.Errorf("凭据密文长度非法")
	}
	nonce, sealed := payload[:secretNonceSize], payload[secretNonceSize:]
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	plaintext, err := gcm.Open(nil, nonce, sealed, nil)
	if err != nil {
		return "", fmt.Errorf("凭据解密失败（密文被篡改或密钥不匹配）: %w", err)
	}
	return string(plaintext), nil
}

// ClearSecret 删除密钥与密文文件，忽略文件不存在的情形。
func ClearSecret() error {
	keyPath, cipherPath, err := secretPaths()
	if err != nil {
		return err
	}
	if err := removeIfExists(keyPath); err != nil {
		return err
	}
	if err := removeIfExists(cipherPath); err != nil {
		return err
	}
	return nil
}

// newGCM 由密钥构造 AES-GCM 认证加密器。
func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("初始化 AES 失败: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("初始化 GCM 失败: %w", err)
	}
	return gcm, nil
}

// removeIfExists 删除单个文件，文件不存在视为成功。
func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("删除凭据文件失败: %w", err)
	}
	return nil
}
