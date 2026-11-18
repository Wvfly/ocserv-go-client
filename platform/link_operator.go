//go:build linux
// +build linux

// Package platform —— Linux netlink 操作抽象。
//
// linkOperator 把本平台用到的全部 netlink 操作收敛为可注入接口，
// 使 linux.go 的 UP/路由/Restore 逻辑可在无 root 环境下用 fake 单测。
package platform

import "github.com/vishvananda/netlink"

// linkOperator 抽象 Linux 平台所需的 netlink 操作，方法签名与 netlink 包级函数一致。
type linkOperator interface {
	LinkByName(name string) (netlink.Link, error)
	LinkSetUp(link netlink.Link) error
	AddrAdd(link netlink.Link, addr *netlink.Addr) error
	AddrDel(link netlink.Link, addr *netlink.Addr) error
	RouteAdd(route *netlink.Route) error
	RouteDel(route *netlink.Route) error
	RouteList(link netlink.Link, family int) ([]netlink.Route, error)
}

// netlinkOps 是 linkOperator 的生产实现，直接转发到 netlink 包级函数。
type netlinkOps struct{}

func (netlinkOps) LinkByName(name string) (netlink.Link, error) {
	return netlink.LinkByName(name)
}

func (netlinkOps) LinkSetUp(link netlink.Link) error {
	return netlink.LinkSetUp(link)
}

func (netlinkOps) AddrAdd(link netlink.Link, addr *netlink.Addr) error {
	return netlink.AddrAdd(link, addr)
}

func (netlinkOps) AddrDel(link netlink.Link, addr *netlink.Addr) error {
	return netlink.AddrDel(link, addr)
}

func (netlinkOps) RouteAdd(route *netlink.Route) error {
	return netlink.RouteAdd(route)
}

func (netlinkOps) RouteDel(route *netlink.Route) error {
	return netlink.RouteDel(route)
}

func (netlinkOps) RouteList(link netlink.Link, family int) ([]netlink.Route, error) {
	return netlink.RouteList(link, family)
}

// 编译期断言：生产实现满足抽象接口。
var _ linkOperator = netlinkOps{}
