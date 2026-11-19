// Package diagnostics —— 诊断日志追加器：JSON Lines 落盘 + 大小封顶 + 崩溃后可读。
package diagnostics

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrDisabled 表示快照已被环境变量关闭，Append 为无操作。
var ErrDisabled = errors.New("diagnostics: 快照已关闭")

// Recorder 负责把 Record 追加到磁盘文件。
// 每次追加后立即校验大小，超限则丢弃最旧行，保证日志有界（默认 1 MiB）。
type Recorder struct {
	Path     string
	Enabled  bool
	MaxBytes int64
}

// NewRecorder 使用环境变量默认值构造追加器。
func NewRecorder() *Recorder {
	return &Recorder{Path: DefaultPath(), Enabled: Enabled(), MaxBytes: MaxBytesFromEnv()}
}

// Append 追加一条记录；写失败返回错误，由调用方降级为告警而不影响主流程。
// 关闭状态下返回 ErrDisabled（非致命，调用方可忽略）。
func (r *Recorder) Append(rec Record) error {
	if r == nil {
		return fmt.Errorf("diagnostics: Recorder 为空")
	}
	if !r.Enabled {
		return ErrDisabled
	}
	path := r.Path
	if path == "" {
		return fmt.Errorf("diagnostics: 未指定日志路径")
	}
	if r.MaxBytes <= 0 {
		r.MaxBytes = DefaultMaxBytes
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("diagnostics: 序列化记录失败: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("diagnostics: 创建日志目录失败: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("diagnostics: 打开日志文件失败: %w", err)
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		_ = f.Close()
		return fmt.Errorf("diagnostics: 写入日志失败: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("diagnostics: 关闭日志文件失败: %w", err)
	}
	return r.trim(path)
}

// trim 在日志超过 MaxBytes 时保留最近的若干完整行（不截断半行）。
func (r *Recorder) trim(path string) error {
	info, err := os.Stat(path)
	if err != nil || info.Size() <= r.MaxBytes {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("diagnostics: 读取日志以便裁剪失败: %w", err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	// 从最新行向回保留，直到再加一行会超过上限。
	kept := make([]string, 0, len(lines))
	used := int64(0)
	for i := len(lines) - 1; i >= 0; i-- {
		size := int64(len(lines[i]) + 1)
		if used+size > r.MaxBytes {
			break
		}
		kept = append(kept, lines[i])
		used += size
	}
	if len(kept) == 0 {
		kept = append(kept, lines[len(lines)-1])
	}
	for i, j := 0, len(kept)-1; i < j; i, j = i+1, j-1 {
		kept[i], kept[j] = kept[j], kept[i]
	}
	var buf bytes.Buffer
	w := bufio.NewWriter(&buf)
	for _, line := range kept {
		_, _ = w.WriteString(line)
		_ = w.WriteByte('\n')
	}
	_ = w.Flush()
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		return fmt.Errorf("diagnostics: 裁剪日志失败: %w", err)
	}
	return nil
}

// ReadLastRecord 从文件末尾向前查找最后一条可解析的记录。
// 崩溃可能留下半行（最后一次写入未完成），因此必须向后扫描而不是只取最后一行。
// 文件不存在/无有效记录时返回错误，调用方按"无快照"处理。
func ReadLastRecord(path string) (*Record, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("diagnostics: 读取日志失败: %w", err)
	}
	lines := strings.Split(string(data), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue // 半行或损坏行：跳过继续向前找
		}
		return &rec, nil
	}
	return nil, fmt.Errorf("diagnostics: 日志中无有效记录")
}
