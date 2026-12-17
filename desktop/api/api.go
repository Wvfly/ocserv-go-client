// Package api 是与 ui-daemon 内置 Web 服务交互的轻量 REST 客户端。
//
// 托盘与凭据弹窗共用本包，保证连接/断开只有一组请求实现；包内不解析任何
// 敏感字段，请求体中永远不包含密码。
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	requestTimeout = 10 * time.Second
	maxBodyBytes   = 1 << 20
)

// envelope 与 web.writeEnvelope 的 {code,data,message} 契约一致。
type envelope struct {
	Code    int             `json:"code"`
	Data    json.RawMessage `json:"data"`
	Message string          `json:"message"`
}

// BaseURL 返回 ui-daemon 的本地 HTTP 基址。
func BaseURL(port int) string {
	return fmt.Sprintf("http://127.0.0.1:%d", port)
}

// doEnvelope 执行 POST JSON 请求并返回统一 envelope 与 HTTP 状态码。
// 它是 Call / CallResult 共用的请求底座，失败语义由调用方各自决定，
// 确保 Call 的既有行为（错误文案、判定条件）完全不变。
func doEnvelope(ctx context.Context, base string, path string, body any) (env envelope, httpStatus int, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		return env, 0, fmt.Errorf("管理后端地址为空")
	}

	var payload io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return env, 0, fmt.Errorf("序列化请求体失败: %w", err)
		}
		payload = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, payload)
	if err != nil {
		return env, 0, fmt.Errorf("构造请求失败: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := (&http.Client{Timeout: requestTimeout}).Do(req)
	if err != nil {
		return env, 0, fmt.Errorf("请求 %s 失败: %w", path, err)
	}
	defer resp.Body.Close()

	env, err = decodeEnvelope(resp)
	if err != nil {
		return env, resp.StatusCode, err
	}
	return env, resp.StatusCode, nil
}

// envelopeErrorMessage 复刻 Call 的错误文案：message 为空时回退到 HTTP 状态码。
func envelopeErrorMessage(path string, httpStatus int, message string) error {
	message = strings.TrimSpace(message)
	if message == "" {
		message = fmt.Sprintf("HTTP %d", httpStatus)
	}
	return fmt.Errorf("%s: %s", path, message)
}

// Call 向 base+path 发起 POST JSON 请求，解析统一 envelope；
// HTTP >= 400 或 envelope.code != 0 均视为失败。行为与重构前完全一致。
func Call(ctx context.Context, base string, path string, body any) error {
	env, httpStatus, err := doEnvelope(ctx, base, path, body)
	if err != nil {
		return err
	}
	if httpStatus >= http.StatusBadRequest || env.Code != 0 {
		return envelopeErrorMessage(path, httpStatus, env.Message)
	}
	return nil
}

// CallResult 与 Call 的失败语义完全一致，但在成功（HTTP 200 + code 0）时额外
// 返回 envelope 的 message 以及 data.status，供调用方识别“HTTP 成功但业务失败”。
// 例如 POST /api/connect 对 busy/already_connected/配置校验失败都以 200 返回，
// status 非 accepted 即为同步校验失败，调用方可据此给用户提示。
func CallResult(ctx context.Context, base string, path string, body any) (status string, message string, err error) {
	env, httpStatus, err := doEnvelope(ctx, base, path, body)
	if err != nil {
		return "", "", err
	}
	if httpStatus >= http.StatusBadRequest || env.Code != 0 {
		return "", "", envelopeErrorMessage(path, httpStatus, env.Message)
	}
	message = strings.TrimSpace(env.Message)
	if len(env.Data) == 0 {
		return "", message, nil
	}
	var data struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return "", message, fmt.Errorf("解析响应数据失败: %w", err)
	}
	return data.Status, message, nil
}

// StatusFull 读取 /api/status，返回连接态、后端在线标志、链路状态与最近一次错误原因。
// 本函数是 /api/status 解析逻辑的唯一实现：Status / StatusDetail 均委托它并丢弃
// 各自不需要的字段，从而让托盘等既有调用方的签名与行为保持完全不变。
//
// online=true 表示 HTTP 200 且 envelope 合法；connected 来自 DTO 的 connected 字段；
// status 取 connected/reconnecting/failed 等链路态；lastError 来自 DTO 的 snake_case
// 字段 last_error（后端 Snapshot 已用 SanitizeReason 脱敏，绝不含密码/token/cookie）。
func StatusFull(ctx context.Context, base string) (connected bool, online bool, status string, lastError string, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		return false, false, "", "", fmt.Errorf("管理后端地址为空")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/status", nil)
	if err != nil {
		return false, false, "", "", fmt.Errorf("构造状态请求失败: %w", err)
	}
	resp, err := (&http.Client{Timeout: requestTimeout}).Do(req)
	if err != nil {
		return false, false, "", "", fmt.Errorf("读取状态失败: %w", err)
	}
	defer resp.Body.Close()

	env, err := decodeEnvelope(resp)
	if err != nil {
		return false, false, "", "", err
	}
	if resp.StatusCode != http.StatusOK || env.Code != 0 {
		return false, false, "", "", fmt.Errorf("/api/status: %s", strings.TrimSpace(env.Message))
	}

	var data struct {
		Connected bool   `json:"connected"`
		Status    string `json:"status"`
		LastError string `json:"last_error"`
	}
	if len(env.Data) == 0 {
		return false, true, "", "", nil
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return false, false, "", "", fmt.Errorf("解析状态数据失败: %w", err)
	}
	return data.Connected, true, data.Status, data.LastError, nil
}

// Status 读取 /api/status，返回连接态与“后端在线”标志。
// online=true 表示 HTTP 200 且 envelope 合法；connected 来自 DTO 的 connected 字段。
// 保留原签名给既有调用方（桌面壳状态轮询）；需要链路细分状态的调用方用 StatusDetail
// 或 StatusFull。行为与重构前完全一致：只透传 connected/online/error。
func Status(ctx context.Context, base string) (connected bool, online bool, err error) {
	connected, online, _, _, err = StatusFull(ctx, base)
	return connected, online, err
}

// StatusDetail 在 Status 基础上额外返回 DTO 的 status 字段（connected/reconnecting/failed 等）。
// 供托盘按链路细分状态决定菜单项可用性：reconnecting/connecting 期间仍允许「断开」，
// 只灰掉「连接」——否则用户在自动重连时无法从托盘取消。
// 签名与行为保持不变：last_error 由委托的 StatusFull 解析后在此丢弃。
func StatusDetail(ctx context.Context, base string) (connected bool, online bool, status string, err error) {
	connected, online, status, _, err = StatusFull(ctx, base)
	return connected, online, status, err
}

// decodeEnvelope 从响应体读取并解析统一 envelope，限制读取长度避免异常响应。
func decodeEnvelope(resp *http.Response) (envelope, error) {
	var env envelope
	dec := json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes))
	if err := dec.Decode(&env); err != nil {
		return env, fmt.Errorf("解析响应 envelope 失败: %w", err)
	}
	return env, nil
}
