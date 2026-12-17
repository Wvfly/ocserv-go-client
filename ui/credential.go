// Package ui 实现桌面壳的提权常驻后端：内存凭据、连接生命周期管理、
// 用户态标记/偏好文件，以及 Web 状态与控制接口的稳定绑定。
//
// 本包最大的安全约束：密码只允许存在于本进程内存的 sessionCredentials 中。
// 绝不写入 argv、state、日志、REST body 或任何磁盘文件；凭据偏好文件只保存
// server/username/route_mode 等非敏感项。
package ui

import (
	"sync"
	"time"
)

// sessionCredentials 是只在内存中存活的连接凭据容器。
//
// 不定义任何 json tag / MarshalJSON / UnmarshalJSON，从类型层面杜绝被
// 意外序列化落盘或通过 REST 响应泄漏。零值可直接使用。
type sessionCredentials struct {
	mu       sync.RWMutex
	password string
	setAt    time.Time
}

// Set 写入一份新密码并刷新写入时刻。空串等价于清空。
func (c *sessionCredentials) Set(password string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.password = password
	c.setAt = time.Now()
	c.mu.Unlock()
}

// Snapshot 返回当前密码副本。ok=false 表示尚未设置或已清空。
// 返回副本而非内部引用，避免调用方持有可变别名。
func (c *sessionCredentials) Snapshot() (password string, ok bool) {
	if c == nil {
		return "", false
	}
	c.mu.RLock()
	password, ok = c.password, c.password != ""
	c.mu.RUnlock()
	return password, ok
}

// Clear 清空密码与写入时刻，幂等。
func (c *sessionCredentials) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.password = ""
	c.setAt = time.Time{}
	c.mu.Unlock()
}

// Present 报告当前是否持有可用密码。
func (c *sessionCredentials) Present() bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	present := c.password != ""
	c.mu.RUnlock()
	return present
}

// setTime 返回最近一次写入时刻；仅用于诊断/测试断言，不参与持久化。
func (c *sessionCredentials) setTime() time.Time {
	if c == nil {
		return time.Time{}
	}
	c.mu.RLock()
	at := c.setAt
	c.mu.RUnlock()
	return at
}
