// Package tlsutil 提供 uTLS 连接工厂与 ClientHello 指纹 profile 解析。
// 本包是全局唯一的 TLS 连接入口，保证认证与 CSTP 的指纹一致。
package tlsutil

import (
	"fmt"
	"strings"

	utls "github.com/refraction-networking/utls"
)

// FingerprintProfile 描述一个 uTLS ClientHello 指纹 profile。
type FingerprintProfile struct {
	Name string             // "chrome" | "firefox" | "golang"（降级用）
	ID   utls.ClientHelloID // HelloChrome_Auto / HelloFirefox_Auto / HelloGolang
}

// 采用 uTLS 通用最新 profile（Auto），不绑定固定浏览器版本（符合主理人裁决 4）。
var profiles = []FingerprintProfile{
	{Name: "chrome", ID: utls.HelloChrome_Auto},
	{Name: "firefox", ID: utls.HelloFirefox_Auto},
}

// golangFallback 是指纹降级链末端的 Go 默认栈 profile。
var golangFallback = FingerprintProfile{Name: "golang", ID: utls.HelloGolang}

// ResolveProfile 按名称解析 profile，大小写不敏感。
func ResolveProfile(name string) (*FingerprintProfile, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	for i := range profiles {
		if profiles[i].Name == n {
			p := profiles[i]
			return &p, nil
		}
	}
	if n == "golang" {
		p := golangFallback
		return &p, nil
	}
	return nil, fmt.Errorf("指纹: 不支持的 profile %q（支持: %s）", name, strings.Join(SupportedProfiles(), ","))
}

// SupportedProfiles 返回用户可选的 profile 名称列表。
func SupportedProfiles() []string {
	out := make([]string, 0, len(profiles))
	for _, p := range profiles {
		out = append(out, p.Name)
	}
	return out
}

// FallbackChain 返回指纹降级链：首选 → 次选 → HelloGolang。
// 例如 chrome → [chrome, firefox, golang]，firefox → [firefox, chrome, golang]。
// 解析表供未来"自动降级"扩展使用；本期 Dial 只用链首，降级由调用方按 chain 显式重试。
func FallbackChain(name string) []FingerprintProfile {
	chain := make([]FingerprintProfile, 0, len(profiles)+1)
	first, err := ResolveProfile(name)
	if err == nil {
		chain = append(chain, *first)
	}
	for _, p := range profiles {
		if len(chain) > 0 && chain[0].Name == p.Name {
			continue
		}
		chain = append(chain, p)
	}
	chain = append(chain, golangFallback)
	return chain
}
