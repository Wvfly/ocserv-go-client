// Package main 是 govpn 命令行客户端的程序入口。
// 所有业务逻辑位于 cmd 包，本文件仅负责调用 cmd.Execute()。
package main

import "github.com/govpn/ocserv-go-client/cmd"

func main() {
	cmd.Execute()
}
