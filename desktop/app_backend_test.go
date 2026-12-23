package main

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/govpn/ocserv-go-client/desktop/attach"
)

// stubBackendDeps 临时替换退出清理的五个可注入依赖，返回的 restore 必须在测试结束前调用。
// 注意：这些依赖是包级变量，故使用它们的测试不可 t.Parallel()。
func stubBackendDeps(
	read func() (*attach.BackendInfo, error),
	disconnect func(context.Context, string) error,
	quit func(context.Context, string) error,
	kill func(int) error,
	remove func() error,
) func() {
	origRead, origDisc, origQuit, origKill, origRemove :=
		backendReadMarker, backendDisconnect, backendQuit, backendKill, backendRemoveMarker
	backendReadMarker, backendDisconnect, backendQuit, backendKill, backendRemoveMarker =
		read, disconnect, quit, kill, remove
	return func() {
		backendReadMarker, backendDisconnect, backendQuit, backendKill, backendRemoveMarker =
			origRead, origDisc, origQuit, origKill, origRemove
	}
}

// noopDeps 返回一组不会执行任何真实操作的默认桩。
func noopDeps() (
	func() (*attach.BackendInfo, error),
	func(context.Context, string) error,
	func(context.Context, string) error,
	func(int) error,
	func() error,
) {
	return func() (*attach.BackendInfo, error) { return nil, fmt.Errorf("no marker") },
		func(context.Context, string) error { return nil },
		func(context.Context, string) error { return nil },
		func(int) error { return nil },
		func() error { return nil }
}

// TestParseSizeMessage 守护 govpn:size:<w>:<h> 的解析与范围校验：
// 折叠 440x540 / 展开 440x640 必须被接受，越界或畸形尺寸必须被拒绝。
func TestParseSizeMessage(t *testing.T) {
	valid := []struct {
		message string
		width   int
		height  int
	}{
		{"govpn:size:440:540", 440, 540},
		{"govpn:size:440:640", 440, 640},
		{"govpn:size: 440 : 640 ", 440, 640},
		{"govpn:size:300:300", 300, 300},
		{"govpn:size:1280:1000", 1280, 1000},
	}
	for _, tc := range valid {
		width, height, ok := parseSizeMessage(tc.message)
		if !ok || width != tc.width || height != tc.height {
			t.Errorf("parseSizeMessage(%q) = (%d,%d,%v)，期望 (%d,%d,true)",
				tc.message, width, height, ok, tc.width, tc.height)
		}
	}

	invalid := []string{
		"", "govpn:size:", "govpn:size:440", "govpn:size:440:640:1",
		"govpn:size:abc:540", "govpn:size:440:xyz", "govpn:size:-1:540",
		"govpn:size:299:540", "govpn:size:1281:540",
		"govpn:size:440:299", "govpn:size:440:1001", "govpn:size:0:0",
		"govpn:theme:440:540", "govpn:cred:{}",
	}
	for _, message := range invalid {
		if width, height, ok := parseSizeMessage(message); ok {
			t.Errorf("parseSizeMessage(%q) 应被拒绝，实际 (%d,%d,true)", message, width, height)
		}
	}
}

// TestHandleRawMessageSizeDispatch 验证壳侧识别 govpn:size: 前缀并只把合法尺寸
// 交给窗口调整函数；非法尺寸与其它前缀消息不得触发窗口缩放。
func TestHandleRawMessageSizeDispatch(t *testing.T) {
	original := resizeMainWindowFn
	defer func() { resizeMainWindowFn = original }()

	type sizeCall struct{ width, height int }
	var calls []sizeCall
	resizeMainWindowFn = func(_ *application.WebviewWindow, width, height int) {
		calls = append(calls, sizeCall{width, height})
	}

	shell := &desktopShell{}
	shell.handleRawMessage(nil, "govpn:size:440:640", nil)
	shell.handleRawMessage(nil, "govpn:size:440:540", nil)
	// 非法尺寸、其它前缀都必须被忽略（nil window 下不会走真实 Wails 调用）。
	shell.handleRawMessage(nil, "govpn:size:440:1001", nil)
	shell.handleRawMessage(nil, "govpn:size:abc:540", nil)
	shell.handleRawMessage(nil, "govpn:cred:cancel", nil)
	shell.handleRawMessage(nil, "govpn:ui-connect", nil)

	want := []sizeCall{{440, 640}, {440, 540}}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("尺寸调整调用 = %v，期望 %v", calls, want)
	}
}

// TestWindowSizeContract 守护"登录小窗 → 状态大窗"的架构契约：
// 初始登录窗必须显著小于状态窗，展开高度不得超过校验上限。
func TestWindowSizeContract(t *testing.T) {
	if loginWindowWidth >= statusWindowWidth || loginWindowHeight >= statusWindowHeight {
		t.Fatalf("登录窗应显著小于状态窗，实际 %dx%d vs %dx%d",
			loginWindowWidth, loginWindowHeight, statusWindowWidth, statusWindowHeight)
	}
	if loginWindowMinWidth > loginWindowWidth || loginWindowMinHeight > loginWindowHeight {
		t.Fatal("登录窗最小尺寸不能大于初始尺寸")
	}
	// 精确守护常量本身（而不仅是校验范围）：防止把 loginExpandedHeight 改回 900 逃逸测试。
	if loginExpandedHeight != 640 {
		t.Fatalf("高级参数展开高度 loginExpandedHeight = %d，期望 640（与凭据弹窗一致）", loginExpandedHeight)
	}
	if _, _, ok := parseSizeMessage(fmt.Sprintf("govpn:size:%d:%d", loginWindowWidth, loginExpandedHeight)); !ok {
		t.Fatal("高级参数展开尺寸应通过校验")
	}
}

// TestStartStatusWatchIdempotent 验证连接提交后多次唤醒只启动一个 watcher。
func TestStartStatusWatchIdempotent(t *testing.T) {
	const wantBase = "http://127.0.0.1:8300"
	launched := make(chan string, 8)
	shell := &desktopShell{
		ctx:           context.Background(),
		watcherLaunch: func(base string) { launched <- base },
	}
	shell.mu.Lock()
	shell.baseURL = wantBase
	shell.mu.Unlock()

	// 模拟 onBackendReady 一次 + 连接提交多次触发。
	for i := 0; i < 5; i++ {
		shell.startStatusWatch()
	}

	// watcherLaunch 在 goroutine 中执行，等待唯一一次启动。
	select {
	case base := <-launched:
		if base != wantBase {
			t.Fatalf("watcherLaunch base = %q，期望 %q", base, wantBase)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watcherLaunch 未被调用")
	}
	// 幂等：不应出现第二次启动。
	select {
	case extra := <-launched:
		t.Fatalf("watcherLaunch 被重复调用，base=%q", extra)
	case <-time.After(50 * time.Millisecond):
	}

	shell.watchMu.Lock()
	starts := shell.watchStarts
	alive := shell.watcherAlive
	shell.watchMu.Unlock()

	if starts != 1 {
		t.Fatalf("startStatusWatch 启动 watcher %d 次，期望 1（幂等）", starts)
	}
	if !alive {
		t.Fatal("watcher 应处于活跃状态")
	}
}

// TestStartStatusWatchWaitsForBackend 验证后端基址未就绪时不启动 watcher。
func TestStartStatusWatchWaitsForBackend(t *testing.T) {
	launched := 0
	shell := &desktopShell{
		ctx:           context.Background(),
		watcherLaunch: func(string) { launched++ },
	}
	shell.startStatusWatch()

	shell.watchMu.Lock()
	starts := shell.watchStarts
	shell.watchMu.Unlock()
	if starts != 0 || launched != 0 {
		t.Fatalf("后端未就绪时不应启动 watcher，starts=%d launched=%d", starts, launched)
	}
}

// TestWatchStatusPageReleasesGuardOnExit 验证 watcher 退出后再次调用可重新唤醒。
// 这里用 ctx 取消模拟 watcher 结束，确认 watcherAlive 被清零，从而支持“连接提交
// 后再次触发”——这是切页双重保险能生效的关键前提。
func TestWatchStatusPageReleasesGuardOnExit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	shell := &desktopShell{ctx: ctx}

	shell.watchMu.Lock()
	shell.watcherAlive = true // 模拟上一个 watcher 正在运行
	shell.watchMu.Unlock()

	// ctx 已取消，watchStatusPage 在首轮轮询后立即退出；defer 应清零 watcherAlive。
	cancel()
	shell.watchStatusPage("http://127.0.0.1:8300")

	shell.watchMu.Lock()
	alive := shell.watcherAlive
	shell.watchMu.Unlock()
	if alive {
		t.Fatal("watcher 退出后 watcherAlive 应被清零，以便后续连接提交重新唤醒")
	}
}

// TestCleanupBackendOrder 验证退出清理的完整顺序与参数：
// read marker → disconnect(base) → quit(base) → remove marker；quit 成功时不 kill。
func TestCleanupBackendOrder(t *testing.T) {
	var calls []string
	restore := stubBackendDeps(
		func() (*attach.BackendInfo, error) {
			calls = append(calls, "read")
			return &attach.BackendInfo{PID: 4242, Port: 8300}, nil
		},
		func(_ context.Context, base string) error {
			calls = append(calls, "disconnect:"+base)
			return nil
		},
		func(_ context.Context, base string) error {
			calls = append(calls, "quit:"+base)
			return nil
		},
		func(pid int) error {
			calls = append(calls, fmt.Sprintf("kill:%d", pid))
			return nil
		},
		func() error {
			calls = append(calls, "remove")
			return nil
		},
	)
	defer restore()

	(&desktopShell{}).cleanupBackend()

	want := []string{"read", "disconnect:http://127.0.0.1:8300", "quit:http://127.0.0.1:8300", "remove"}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("清理调用序列 = %v，期望 %v", calls, want)
	}
}

// TestCleanupBackendKillFallback 验证 /api/quit 失败（旧版后端无此端点）时才 Kill 兜底。
func TestCleanupBackendKillFallback(t *testing.T) {
	var calls []string
	restore := stubBackendDeps(
		func() (*attach.BackendInfo, error) {
			return &attach.BackendInfo{PID: 4242, Port: 8300}, nil
		},
		func(context.Context, string) error { return nil },
		func(context.Context, string) error { return fmt.Errorf("404 无此端点") },
		func(pid int) error {
			calls = append(calls, fmt.Sprintf("kill:%d", pid))
			return nil
		},
		func() error { return nil },
	)
	defer restore()

	(&desktopShell{}).cleanupBackend()

	if !reflect.DeepEqual(calls, []string{"kill:4242"}) {
		t.Fatalf("quit 失败时应 Kill 兜底，调用 = %v", calls)
	}
}

// TestCleanupBackendSkipsKillForInvalidPID 验证 PID<=0 时跳过进程终止兜底，
// 但仍执行 disconnect、quit 与 marker 删除。
func TestCleanupBackendSkipsKillForInvalidPID(t *testing.T) {
	killCalled := false
	_, disc, _, _, remove := noopDeps()
	restore := stubBackendDeps(
		func() (*attach.BackendInfo, error) { return &attach.BackendInfo{PID: 0, Port: 8300}, nil },
		disc,
		func(context.Context, string) error { return nil }, // quit 成功
		func(int) error { killCalled = true; return nil },
		remove,
	)
	defer restore()

	(&desktopShell{}).cleanupBackend()
	if killCalled {
		t.Fatal("PID<=0 且 quit 成功时不应终止进程")
	}
}

// TestCleanupBackendNoMarker 验证无有效 marker 时安全跳过所有清理动作。
func TestCleanupBackendNoMarker(t *testing.T) {
	called := false
	restore := stubBackendDeps(
		func() (*attach.BackendInfo, error) { return nil, fmt.Errorf("无标记") },
		func(context.Context, string) error { called = true; return nil },
		func(context.Context, string) error { called = true; return nil },
		func(int) error { called = true; return nil },
		func() error { called = true; return nil },
	)
	defer restore()

	(&desktopShell{}).cleanupBackend()
	if called {
		t.Fatal("无 marker 时不应执行任何清理动作")
	}
}

// TestShutdownInvokesBackendCleanupOnce 验证 shutdown（托盘退出路径）触发后端清理，
// 且 stopOnce 保证重复调用只清理一次、cancel 一次。
func TestShutdownInvokesBackendCleanupOnce(t *testing.T) {
	cleanupCount := 0
	read, disc, quitFn, kill, remove := noopDeps()
	restore := stubBackendDeps(
		func() (*attach.BackendInfo, error) {
			cleanupCount++
			return read()
		},
		disc, quitFn, kill, remove,
	)
	defer restore()

	cancelCount := 0
	shell := &desktopShell{cancel: func() { cancelCount++ }}
	shell.shutdown()
	shell.shutdown()

	if cleanupCount != 1 {
		t.Fatalf("shutdown 触发后端清理 %d 次，期望 1（stopOnce 幂等）", cleanupCount)
	}
	if cancelCount != 1 {
		t.Fatalf("cancel 调用 %d 次，期望 1", cancelCount)
	}
}
