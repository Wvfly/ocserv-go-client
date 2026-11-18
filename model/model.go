// Package model 定义跨层共享的公共数据结构，用于解耦 cstp 协议层与 platform 平台层。
// 本包只依赖标准库，处于依赖环的最底层。
package model

import "net"

// Route 表示一条需要写入系统路由表的路由。
type Route struct {
	Dest net.IPNet // 目的网段
	Via  net.IP    // 网关（通常为空，表示走 TUN 设备）
}

// DNSConfig 表示网关下发的 DNS 配置。
type DNSConfig struct {
	Servers []net.IP
	Search  []string
}

// TunnelInfo 表示网关为客户端分配的隧道参数。
type TunnelInfo struct {
	Address net.IP
	Netmask net.IPMask
	MTU     int
	Full    bool // full tunnel 标志；split tunnel 预留
}
