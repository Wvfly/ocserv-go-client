//go:build windows
// +build windows

// Package daemon —— Windows 原生服务（x/sys/windows/svc）骨架。
//
// P0 范围：提供可被 SCM 拉起的 svc.Run / Execute 骨架，保证 GOOS=windows 编译通过；
// P1 范围：install/start/stop 与凭据持久化、Session 0 命名管道断开的真机验证。
// 本文件严格限定在 *_windows.go，不含任何业务包依赖（run 回调由 cmd/T05 注入）。
package daemon

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/sys/windows/svc"

	"github.com/govpn/ocserv-go-client/logger"
)

const (
	serviceName        = "govpn"
	serviceStopTimeout = 10 * time.Second
)

// serviceHandler 把 SCM 控制请求映射到 ctx 取消，并在业务退出后回报状态。
type serviceHandler struct {
	run func(context.Context) error
}

// Execute 实现 svc.Handler：StartPending → Running → (Stop/Shutdown → StopPending) → Stopped。
func (h *serviceHandler) Execute(args []string, requests <-chan svc.ChangeRequest,
	status chan<- svc.Status) (svcSpecificEC bool, exitCode uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown

	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		if h.run == nil {
			done <- fmt.Errorf("Windows 服务未注入业务运行函数")
			return
		}
		done <- h.run(ctx)
	}()

	status <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case err := <-done:
			if err != nil {
				logger.Warnf("Windows 服务业务退出: %v", err)
				return true, 1
			}
			return false, 0
		case req := <-requests:
			switch req.Cmd {
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, Accepts: accepted, WaitHint: uint32(serviceStopTimeout / time.Millisecond)}
				cancel()
				select {
				case <-done:
					return false, 0
				case <-time.After(serviceStopTimeout):
					logger.Warnf("Windows 服务业务未在 %s 内退出，按超时返回", serviceStopTimeout)
					return true, 1
				}
			case svc.Interrogate:
				status <- req.CurrentStatus
			default:
				// 其它控制码忽略，保持 Running 状态。
			}
		}
	}
}

// RunService 在 Windows 服务进程内注册 govpn 服务；非服务环境返回明确错误。
// run 是业务入口（由调用方注入 Session.Connect 等），ctx 取消时须自行优雅清理。
func RunService(run func(context.Context) error) error {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("Windows 服务化: 检测运行环境失败: %w", err)
	}
	if !isService {
		return fmt.Errorf("Windows 服务化: 当前进程不是 SCM 拉起的服务，请使用 govpn service start")
	}
	if err := svc.Run(serviceName, &serviceHandler{run: run}); err != nil {
		return fmt.Errorf("Windows 服务化: svc.Run 失败: %w", err)
	}
	return nil
}
