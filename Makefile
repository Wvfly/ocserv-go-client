# govpn - ocserv/AnyConnect SSL VPN 客户端（纯 Go + uTLS 指纹伪装）
# 快捷构建目标。CGO_ENABLED=0 保证单二进制静态交付。

BINARY   ?= govpn
BUILDDIR ?= build
LDFLAGS  ?= -s -w
GO       ?= go

.PHONY: all build build-windows cross-build package-windows package-macos package-linux test vet clean

all: build

## build: 构建当前平台的静态二进制
build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) .

## build-windows: 构建 Windows amd64 可执行文件（CGO_ENABLED=0）
##                同时产出 govpn-ui.exe（GUI 子系统，GUI 壳提权默认）与 govpn.exe（CUI，CLI/回退）
build-windows:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o govpn.exe .
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS) -H windowsgui" -o govpn-ui.exe .

## cross-build: 交叉编译 Linux / macOS(Intel+Apple Silicon) / Windows
cross-build:
	mkdir -p $(BUILDDIR)
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BUILDDIR)/$(BINARY)-linux-amd64 .
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BUILDDIR)/$(BINARY)-darwin-amd64 .
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BUILDDIR)/$(BINARY)-darwin-arm64 .
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BUILDDIR)/$(BINARY)-windows-amd64.exe .

## package-windows: 打包 exe + 官方签名 wintun.dll + 运行说明为 zip
##                    （需先执行 make build-windows，并把 wintun.dll 放到项目根目录）
package-windows:
	cmd /c scripts\package-windows.bat

## package-macos: 打包 macOS 双架构二进制 + 运行说明为 zip（需先执行 make cross-build）
##                产物：dist/govpn-macos-amd64.zip、dist/govpn-macos-arm64.zip
package-macos:
	bash scripts/package-macos.sh

## package-linux: 打包 Linux amd64 静态二进制 + 运行说明为 zip（需先执行 make cross-build）
##                产物：dist/govpn-linux-amd64.zip
package-linux:
	bash scripts/package-linux.sh

## test: 运行全部单元测试（含 race 检测）
test:
	$(GO) test -race ./...

## vet: 静态检查
vet:
	$(GO) vet ./...

## clean: 清理构建产物
clean:
	rm -rf $(BINARY) $(BINARY).exe $(BUILDDIR)
