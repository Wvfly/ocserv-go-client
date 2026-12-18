// 本目录仅存放构建期 patch 后完整副本，供 scripts/build-macos-legacy.sh
// 覆盖到临时 Wails / purego 源码副本中使用：
//   - request_tracker.go / assetserver.go：Wails v3.1.0 两处 Go 1.24 API 降级
//   - objc_block_darwin.go：purego v0.10.1 的 objc block copy helper 空指针修复
// 这些文件不是 desktop module 的 package：三个文件分属 webview / assetserver /
// objc 三个包，直接放在 desktop 下会让 `go test ./...` / `go list ./...` 报
// “found packages ... in patches”。这里用独立的空 module 把目录隔离出去，
// 使 desktop module 的包遍历不受影响；不要在此目录运行 go test。
module github.com/govpn/ocserv-go-client/desktop/patches

go 1.22.0
