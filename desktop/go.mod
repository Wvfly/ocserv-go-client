module github.com/govpn/ocserv-go-client/desktop

go 1.26.0

require (
	github.com/govpn/ocserv-go-client v0.0.0
	github.com/wailsapp/wails/v3 v3.1.0
)

// desktop 是独立 module；主 module 的 config 包是 WS 默认值唯一来源，
// 用本地 replace 直接引用仓库内源码，不引入任何第三方依赖。
replace github.com/govpn/ocserv-go-client => ../

require (
	github.com/coder/websocket v1.8.14 // indirect
	github.com/ebitengine/purego v0.11.1 // indirect
	github.com/go-ole/go-ole v1.3.0 // indirect
	github.com/godbus/dbus/v5 v5.2.2 // indirect
	golang.org/x/sys v0.48.0 // indirect
	golang.org/x/term v0.46.0 // indirect
)
