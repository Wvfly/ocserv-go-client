// 固定版/自定义版 LAN 例外拆分回归（问题1 + 问题3）。
//
// 红线：固定版 global_exclude_lan 的三段 RFC1918 不可编辑，且从自定义版切回时
// 必须强制恢复默认三段；自定义版 global_exclude_custom 保留用户增删。
package policy

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

// TestFixedLANModeResetsDefaultsOnSwitch 还原用户问题3的操作序列：
// 自定义版删掉默认三段之一 → 切回固定版 → 被删的网段必须恢复。
func TestFixedLANModeResetsDefaultsOnSwitch(t *testing.T) {
	exec := &fakeExecutor{cap: linuxFakeCap()}
	mgr := NewManager(exec, managerSnapshot())

	custom := ApplyResult{}
	custom = mgr.Apply(context.Background(), Policy{
		Mode: ModeGlobalExcludeCustom, SSHConfirmed: true, LANExcludes: DefaultLANExcludes(),
	})
	if custom.Status != StatusApplied {
		t.Fatalf("切到自定义版失败: %+v", custom)
	}
	deleted := mgr.DelLANExclude(context.Background(), "10.0.0.0/8")
	if deleted.Status != StatusApplied {
		t.Fatalf("自定义版删除默认段失败: %+v", deleted)
	}
	view := mgr.Current()
	if len(view.LANExcludes) != 2 {
		t.Fatalf("自定义版应剩两段，实际 %+v", view.LANExcludes)
	}

	// 切回固定版：即使只删了一条（len!=0），也必须强制恢复三段。
	switched := mgr.Apply(context.Background(), Policy{
		Mode: ModeGlobalExcludeLAN, SSHConfirmed: true,
		LANExcludes: append([]string(nil), view.LANExcludes...),
	})
	if switched.Status != StatusApplied {
		t.Fatalf("切回固定版失败: %+v", switched)
	}
	got := mgr.Current().LANExcludes
	want := DefaultLANExcludes()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("切回固定版应恢复默认三段，got=%v want=%v", got, want)
	}

	// 固定版下编辑必须被明确拒绝，且不产生新的下发。
	plansBefore := len(exec.plans)
	add := mgr.AddLANExclude(context.Background(), "192.168.88.0/24")
	if add.Status != StatusFailed || !strings.Contains(add.Message, "仅「全局路由排除自定义」可编辑") {
		t.Fatalf("固定版 AddLANExclude 应被拒绝: %+v", add)
	}
	del := mgr.DelLANExclude(context.Background(), "10.0.0.0/8")
	if del.Status != StatusFailed || !strings.Contains(del.Message, "仅「全局路由排除自定义」可编辑") {
		t.Fatalf("固定版 DelLANExclude 应被拒绝: %+v", del)
	}
	if len(exec.plans) != plansBefore {
		t.Fatalf("固定版被拒绝的编辑不得下发, before=%d after=%d", plansBefore, len(exec.plans))
	}
}

// TestCustomLANModePreservesEdits 自定义版重应用不得把用户编辑覆盖成默认三段。
func TestCustomLANModePreservesEdits(t *testing.T) {
	mgr := NewManager(&fakeExecutor{cap: linuxFakeCap()}, managerSnapshot())
	if res := mgr.Apply(context.Background(), Policy{
		Mode: ModeGlobalExcludeCustom, SSHConfirmed: true, LANExcludes: DefaultLANExcludes(),
	}); res.Status != StatusApplied {
		t.Fatalf("切到自定义版失败: %+v", res)
	}
	if res := mgr.DelLANExclude(context.Background(), "192.168.0.0/16"); res.Status != StatusApplied {
		t.Fatalf("自定义版删除失败: %+v", res)
	}
	before := mgr.Current().LANExcludes
	if len(before) != 2 {
		t.Fatalf("删除后应剩两段: %v", before)
	}
	// 用删除后的列表重应用（Web 切换策略会带上当前 LANExcludes）。
	if res := mgr.Apply(context.Background(), Policy{
		Mode: ModeGlobalExcludeCustom, SSHConfirmed: true,
		LANExcludes: append([]string(nil), before...),
	}); res.Status != StatusApplied {
		t.Fatalf("重应用自定义版失败: %+v", res)
	}
	if got := mgr.Current().LANExcludes; !reflect.DeepEqual(got, before) {
		t.Fatalf("自定义版重应用必须保留用户编辑，got=%v want=%v", got, before)
	}
}

// TestModeSplitPureHelpers 纯函数层：新 mode 解析、globalish 归类与可编辑判定。
func TestModeSplitPureHelpers(t *testing.T) {
	got, err := ParseMode(" global_exclude_custom ")
	if err != nil || got != ModeGlobalExcludeCustom {
		t.Fatalf("ParseMode(global_exclude_custom) = %q, %v", got, err)
	}
	if !IsGlobalMode(ModeGlobalExcludeCustom) {
		t.Error("自定义版应属 global 类（需 SSH 确认、可下发默认路由）")
	}
	if !IsGlobalMode(ModeGlobalExcludeLAN) {
		t.Error("固定版应属 global 类")
	}
	if IsLANEditableMode(ModeGlobalExcludeLAN) || IsLANEditableMode(ModeGlobal) {
		t.Error("固定版与全全局版不得编辑 LAN 例外")
	}
	if !IsLANEditableMode(ModeGlobalExcludeCustom) {
		t.Error("自定义版应允许编辑 LAN 例外")
	}
}
