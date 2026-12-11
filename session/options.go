package session

// Option 是 Session 的可选构造参数。
// 变参设计保证历史调用 session.New(cfg) 完全兼容；每个 Option 只负责设置自己的字段，
// 不触碰连接流程，非托管路径行为与 v1.0 逐字一致。
type Option func(*Session)

// Managed 返回一个把 Session 标记为"重连托管模式"的 Option。
//
// 托管模式下：
//   - Close 跳过 state.Clear() 与 daemon.RemovePID()，让 state/PID 在重连间隙持续可用；
//   - startDisconnectMonitor / watchSignals 降级为 no-op，避免与 Runner 进程级监听双重争抢；
//   - 不创建内置 Web 服务（由 Runner 跨轮常驻持有）；
//   - Forwarder.Run 正常返回（ctx 取消）时置位 UserInitiated()，作为用户主动断开判据。
//
// 非托管模式（未传本 Option）所有行为保持原样。
//
// 纪律说明：本文件不新增任何平台分支或信号监听；syscall.SIGTERM 的既有唯一监听点
// 仍在 session.go 的 watchSignals() 中，托管模式仅让其函数体降级为 no-op。
func Managed() Option {
	return func(s *Session) {
		if s != nil {
			s.managed = true
		}
	}
}
