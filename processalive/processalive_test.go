package processalive

import (
	"errors"
	"testing"
)

// TestCheckThreeStates 覆盖存活/已退出/EPERM 三态判定与错误透传。
func TestCheckThreeStates(t *testing.T) {
	cases := []struct {
		name    string
		checker Checker
		want    State
		wantErr bool
	}{
		{"存活", func(int) (State, error) { return Alive, nil }, Alive, false},
		{"已退出", func(int) (State, error) { return Gone, nil }, Gone, false},
		{"存在但无权限", func(int) (State, error) { return NoAccess, nil }, NoAccess, false},
		{"未知且带错误", func(int) (State, error) { return Unknown, errors.New("boom") }, Unknown, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			old := SetCheckerForTest(tc.checker)
			t.Cleanup(func() { SetCheckerForTest(old) })
			got, err := Check(4242)
			if got != tc.want {
				t.Fatalf("Check() state = %v, want %v", got, tc.want)
			}
			if (err != nil) != tc.wantErr {
				t.Fatalf("Check() err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

// TestIsAlive 确认 NoAccess 按存活处理（EPERM 证明进程存在，绝不误触发清理）。
func TestIsAlive(t *testing.T) {
	if !IsAlive(Alive) || !IsAlive(NoAccess) {
		t.Fatal("Alive 与 NoAccess 都应视为存活")
	}
	if IsAlive(Gone) || IsAlive(Unknown) {
		t.Fatal("Gone 与 Unknown 不应视为存活")
	}
}

// TestCheckInvalidPID 非法 PID 不调用平台检查器。
func TestCheckInvalidPID(t *testing.T) {
	old := SetCheckerForTest(func(int) (State, error) {
		t.Fatal("非法 PID 不应调用平台检查器")
		return Alive, nil
	})
	t.Cleanup(func() { SetCheckerForTest(old) })
	if state, err := Check(0); err == nil || state != Unknown {
		t.Fatalf("Check(0) = (%v, %v), want (Unknown, error)", state, err)
	}
}

// TestLooksLikeDeadProcess 确认只把"进程已退出"类错误识别为死进程，
// ErrNoListener 等其它错误不被误判（确保 disconnect 既有错误链零回退）。
func TestLooksLikeDeadProcess(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"process already finished", errors.New("disconnect: os: process already finished: stage=cmd"), true},
		{"no such process", errors.New("os: no such process"), true},
		{"ESRCH 文本", errors.New("signal: esrch"), true},
		{"包装错误", errors.New("disconnect: os: process already finished: stage=cmd"), true},
		{"其它错误", errors.New("permission denied"), false},
		{"管道未响应", errors.New("连接进程未响应断开请求: pipe not found"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := LooksLikeDeadProcess(tc.err); got != tc.want {
				t.Fatalf("LooksLikeDeadProcess(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
