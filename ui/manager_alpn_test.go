package ui

import (
	"context"
	"testing"
	"time"

	"github.com/govpn/ocserv-go-client/config"
	"github.com/govpn/ocserv-go-client/model"
)

// TestManagerALPNModeNonNilWriteback 验证 ALPNMode 非 nil 即写回（含显式空串）。
func TestManagerALPNModeNonNilWriteback(t *testing.T) {
	for _, mode := range []string{config.ALPNModeHTTP1, config.ALPNModeBrowser, ""} {
		t.Run("mode="+mode, func(t *testing.T) {
			cfg := connectALPNRequest(t, model.ConnectRequestDTO{ALPNMode: ptrOf(mode)})
			if cfg.ALPNMode != mode {
				t.Errorf("会话 cfg.ALPNMode = %q, 期望 %q", cfg.ALPNMode, mode)
			}
		})
	}
}

// connectALPNRequest 用阻塞 fake 会话完成一次连接，返回会话收到的配置快照。
func connectALPNRequest(t *testing.T, req model.ConnectRequestDTO) config.Config {
	t.Helper()
	m, f := newTestManager(t)
	block := make(chan struct{})
	f.block = block
	defer func() {
		select {
		case <-block:
		default:
			close(block)
		}
	}()
	got := m.Connect(context.Background(), req)
	if got.Status != "accepted" {
		t.Fatalf("Connect 结果 = %+v", got)
	}
	waitPhase(t, m, PhaseConnected, time.Second)
	return f.lastConfig()
}

// TestManagerALPNModeNilPreservesBase 验证 Web 直连不带 alpn_mode 时沿用 Manager 基础配置。
func TestManagerALPNModeNilPreservesBase(t *testing.T) {
	m, f := newTestManager(t)
	m.mu.Lock()
	m.cfg.ALPNMode = config.ALPNModeHTTP1
	m.mu.Unlock()
	block := make(chan struct{})
	f.block = block
	defer func() {
		select {
		case <-block:
		default:
			close(block)
		}
	}()
	got := m.Connect(context.Background(), model.ConnectRequestDTO{})
	if got.Status != "accepted" {
		t.Fatalf("Connect 结果 = %+v", got)
	}
	waitPhase(t, m, PhaseConnected, time.Second)
	if sessCfg := f.lastConfig(); sessCfg.ALPNMode != config.ALPNModeHTTP1 {
		t.Errorf("会话 ALPNMode = %q, 期望沿用基础配置 http1", sessCfg.ALPNMode)
	}
	if snap := snapshotManagerConfig(m); snap.ALPNMode != config.ALPNModeHTTP1 {
		t.Errorf("Manager ALPNMode = %q, 期望 http1", snap.ALPNMode)
	}
}

// TestManagerALPNModeSwitchNoSticky 验证 http1 → browser 与 http1 → 显式清空都不粘住。
func TestManagerALPNModeSwitchNoSticky(t *testing.T) {
	for _, second := range []string{config.ALPNModeBrowser, ""} {
		t.Run("second="+second, func(t *testing.T) {
			m, f := newTestManager(t)
			block := make(chan struct{})
			f.block = block
			defer func() {
				select {
				case <-block:
				default:
					close(block)
				}
			}()

			first := m.Connect(context.Background(), model.ConnectRequestDTO{ALPNMode: ptrOf(config.ALPNModeHTTP1)})
			if first.Status != "accepted" {
				t.Fatalf("首次连接 = %+v", first)
			}
			waitPhase(t, m, PhaseConnected, time.Second)
			if cfg := f.lastConfig(); cfg.ALPNMode != config.ALPNModeHTTP1 {
				t.Fatalf("首次应为 http1，实际 %q", cfg.ALPNMode)
			}
			if disconnected := m.Disconnect(context.Background()); disconnected.Status != "accepted" {
				t.Fatalf("断开 = %+v", disconnected)
			}
			waitPhase(t, m, PhaseIdle, time.Second)
			deadline := time.Now().Add(time.Second)
			for f.returnCount() < 1 && time.Now().Before(deadline) {
				time.Sleep(2 * time.Millisecond)
			}
			if f.returnCount() < 1 {
				t.Fatal("后台会话未在 1s 内退出")
			}
			// 上一轮后台会话的 finishIdle() 会异步清凭据；短时重试投递，
			// 避免与异步清理竞态（与 ui 包既有测试同范式）。
			var res2 model.ConnectResultDTO
			deadline = time.Now().Add(time.Second)
			for time.Now().Before(deadline) {
				m.SetCredential("pw-2")
				res2 = m.Connect(context.Background(), model.ConnectRequestDTO{ALPNMode: ptrOf(second)})
				if res2.Status == "accepted" {
					break
				}
				time.Sleep(2 * time.Millisecond)
			}
			if res2.Status != "accepted" {
				t.Fatalf("第二次连接 = %+v", res2)
			}
			waitPhase(t, m, PhaseConnected, time.Second)
			if cfg := f.lastConfig(); cfg.ALPNMode != second {
				t.Errorf("第二次会话 ALPNMode = %q, 期望 %q（不粘住 http1）", cfg.ALPNMode, second)
			}
			if snap := snapshotManagerConfig(m); snap.ALPNMode != second {
				t.Errorf("第二次 Manager ALPNMode = %q, 期望 %q", snap.ALPNMode, second)
			}
		})
	}
}

// TestManagerALPNModeInvalidRejected 验证非法 alpn_mode 被 Validate 拒绝且不创建会话。
func TestManagerALPNModeInvalidRejected(t *testing.T) {
	m, f := newTestManager(t)
	got := m.Connect(context.Background(), model.ConnectRequestDTO{ALPNMode: ptrOf("h2")})
	if got.Status != "failed" {
		t.Fatalf("非法 alpn_mode 应拒绝，实际 %+v", got)
	}
	if f.callCount() != 0 {
		t.Error("校验失败不应创建会话")
	}
}
