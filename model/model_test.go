package model

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestWebStatusNewFieldsSnakeCase 锁定 WebStatus 新增字段的 JSON 契约：
// 前端只读 snake_case，任何大小写改动都会让管理页拿不到重连元数据。
func TestWebStatusNewFieldsSnakeCase(t *testing.T) {
	st := WebStatus{
		Connected:            true,
		Status:               LinkStatusReconnecting,
		ReconnectAttempt:     2,
		ReconnectMaxAttempts: 5,
		NextRetryInSec:       3,
		LastError:            "连接被对端关闭",
	}
	data, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("json.Marshal(WebStatus) 失败: %v", err)
	}
	text := string(data)
	for _, key := range []string{
		`"status"`,
		`"reconnect_attempt"`,
		`"reconnect_max_attempts"`,
		`"next_retry_in_sec"`,
		`"last_error"`,
	} {
		if !strings.Contains(text, key+":") {
			t.Errorf("WebStatus JSON %s 缺少 snake_case 字段 %s", text, key)
		}
	}
	// 反向保护：不得出现驼峰字段名。
	for _, forbidden := range []string{`"reconnectAttempt"`, `"nextRetryInSec"`, `"lastError"`} {
		if strings.Contains(text, forbidden) {
			t.Errorf("WebStatus JSON 出现驼峰字段 %s：%s", forbidden, text)
		}
	}
	var round WebStatus
	if err := json.Unmarshal(data, &round); err != nil {
		t.Fatalf("json.Unmarshal(WebStatus) 失败: %v", err)
	}
	if round.Status != st.Status || round.ReconnectAttempt != st.ReconnectAttempt ||
		round.ReconnectMaxAttempts != st.ReconnectMaxAttempts ||
		round.NextRetryInSec != st.NextRetryInSec || round.LastError != st.LastError {
		t.Fatalf("round-trip 失败: got=%+v want=%+v", round, st)
	}
}

func TestLinkStatusConstants(t *testing.T) {
	if LinkStatusConnected != "connected" || LinkStatusReconnecting != "reconnecting" || LinkStatusFailed != "failed" {
		t.Fatalf("LinkStatus 常量取值错误: %q/%q/%q",
			LinkStatusConnected, LinkStatusReconnecting, LinkStatusFailed)
	}
}
