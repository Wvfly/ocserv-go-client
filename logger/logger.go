// Package logger 提供全局 logrus logger 与按阶段打 tag 的便捷方法。
// 全局级别由 cmd/root.go 依据 --debug 初始化，业务代码不重复配置 logger。
package logger

import (
	"io"
	"os"

	"github.com/sirupsen/logrus"
)

// log 是全局 logger 实例。
var log = logrus.New()

// 阶段 tag 常量，覆盖认证/CSTP/DTLS/TUN/转发等关键路径。
const (
	StageAuth    = "auth"
	StageCSTP    = "cstp"
	StageDTLS    = "dtls"
	StageTUN     = "tun"
	StageFWD     = "fwd"
	StageSession = "session"
	StageState   = "state"
	StagePlatform = "platform"
	StageCmd     = "cmd"
)

func init() {
	log.SetOutput(os.Stderr)
	log.SetFormatter(&logrus.TextFormatter{
		FullTimestamp:   true,
		TimestampFormat: "2006-01-02 15:04:05",
		DisableColors:   false,
	})
	log.SetLevel(logrus.InfoLevel)
}

// SetDebug 依据 --debug 切换日志级别：true→DebugLevel，false→InfoLevel。
func SetDebug(debug bool) {
	if debug {
		log.SetLevel(logrus.DebugLevel)
	} else {
		log.SetLevel(logrus.InfoLevel)
	}
}

// L 返回底层 logger，供需要自定义输出的调用方使用。
func L() *logrus.Logger { return log }

// SetOutput 允许测试或 CLI 重定向日志输出。
func SetOutput(w io.Writer) { log.SetOutput(w) }

// WithStage 返回带阶段 tag 的 Entry，便于 fmt 风格分级输出。
func WithStage(stage string) *logrus.Entry { return log.WithField("stage", stage) }

// Debugf 输出全局 Debug 日志。
func Debugf(format string, args ...interface{}) { log.Debugf(format, args...) }

// Infof 输出全局 Info 日志。
func Infof(format string, args ...interface{}) { log.Infof(format, args...) }

// Warnf 输出全局 Warn 日志。
func Warnf(format string, args ...interface{}) { log.Warnf(format, args...) }

// Errorf 输出全局 Error 日志。
func Errorf(format string, args ...interface{}) { log.Errorf(format, args...) }

// Fatalf 输出致命日志并退出（仅用于不可恢复的初始化错误）。
func Fatalf(format string, args ...interface{}) { log.Fatalf(format, args...) }
