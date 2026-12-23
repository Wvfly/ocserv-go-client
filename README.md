# govpn — ocserv / AnyConnect SSL VPN 客户端（Go + uTLS）

[![Go 1.21+](https://img.shields.io/badge/Go-1.21%2B-00ADD8?logo=go)](https://go.dev/)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)](https://github.com/)
[![Build](https://img.shields.io/badge/build-CGO--free-brightgreen)](./Makefile)
[![Protocol](https://img.shields.io/badge/protocol-ocserv%20%7C%20AnyConnect-blue)](https://www.infradead.org/ocserv/)
[![License](https://img.shields.io/badge/license-see%20repo-orange)](./OVERVIEW.md)

> 纯 Go 实现的 VPN 客户端，兼容 ocserv（Cisco AnyConnect SSL VPN 协议族），
> 在完整连接能力之上集成 [uTLS](https://github.com/refraction-networking/utls) 浏览器指纹伪装，
> 兼顾「连得上」与「藏得住」。附带内置 Web 管理页，可在线切换路由策略、增删局域网例外、即时改 DNS。
> 同时提供 **CLI**（Linux / Windows / macOS）与 **桌面 GUI 壳**（Windows / macOS，Wails v3 + 托盘），详见[桌面端封装](#-桌面端-guiwails-v3)。

---

## 📑 目录

- [⚡ 快速开始（TL;DR）](#-快速开始tldr)
- [🏗️ 架构一览](#-架构一览)
  - [模块架构图](#模块架构图)
  - [连接建立时序](#连接建立时序)
  - [项目目录结构](#项目目录结构)
- [✨ 核心特性](#-核心特性)
- [🔨 构建](#-构建)
  - [Windows 交付](#windows-交付)
  - [macOS 交付](#macos-交付)
  - [Linux 交付](#linux-交付)
- [🖥️ 桌面端 GUI（Wails v3）](#-桌面端-guiwails-v3)
- [🚀 用法与场景配方](#-用法与场景配方)
- [🎛️ 参数速查](#-参数速查)
- [🚦 退出码](#-退出码)
- [🌐 路由策略（--route-mode）](#-路由策略--route-mode)
  - [五种模式对比](#五种模式对比)
  - [策略选择决策树](#策略选择决策树)
  - [局域网例外（LAN Excludes）](#局域网例外lan-excludes)
  - [自定义 DNS 与回退（连接保持）](#自定义-dns-与回退连接保持)
  - [切换语义与保底路由保护](#切换语义与保底路由保护)
  - [不可逾越的红线](#不可逾越的红线)
- [🖥️ 内置 Web 管理页](#-内置-web-管理页)
  - [REST API 速查](#rest-api-速查)
  - [环境变量](#环境变量)
- [🆘 排障指南](#-排障指南)
  - [连接 503 排查](#连接-503-排查)
  - [Linux 断网急救](#linux-断网急救)
  - [FAQ](#faq)
- [⚙️ 后台守护与服务化](#-后台守护与服务化)
- [🔁 自动重连](#-自动重连)
- [🖥️ 平台支持](#-平台支持)
- [🚧 已知限制](#-已知限制)

---

## ⚡ 快速开始（TL;DR）

```bash
# 1. 构建（纯 Go，无需 gcc）
make build                       # 产出 ./govpn

# 2. 连接（密码从 stdin 读入，避免命令行明文）
echo -n 'your-password' | sudo ./govpn connect \
  -s vpn.example.com -u alice --password-stdin --fingerprint chrome

# 3. 守护后台 + 打开内置 Web 管理页（默认 http://127.0.0.1:8300/）
sudo ./govpn connect -s vpn.example.com -u alice --password-stdin -D

# 4. 查看状态 / 断开
./govpn status
sudo ./govpn disconnect
```

> [!TIP]
> 第一次真机接入建议先用默认 `tunnel_only`（低风险），确认内网/SSH 正常后再尝试全局类策略。
> 全局类策略会接管默认路由，页面有二次确认，**务必在物理控制台旁操作**。
> 不想用命令行：Windows/macOS 可直接跑[桌面 GUI 壳](#-桌面端-guiwails-v3)，图形化登录 + 托盘控制。

---

## 🏗️ 架构一览

### 模块架构图

```mermaid
flowchart TB
    U([用户 / Web 浏览器])
    subgraph CLI["命令行层 · cmd/"]
        A["connect / status<br/>disconnect / rescue / service"]
    end
    subgraph CORE["会话编排 · session/"]
        B["Session 生命周期<br/>connect → status → disconnect"]
    end
    subgraph PROTO["协议与指纹"]
        C["auth<br/>两阶段表单认证"]
        D["cstp<br/>STF 控制帧"]
        E["tlsutil<br/>uTLS 指纹伪装"]
        F["dtls<br/>数据通道(可选)"]
    end
    subgraph DATA["数据面"]
        G["tunnel<br/>L3 IP 转发 + DPD 测延迟"]
        H["platform<br/>TUN / 路由 / DNS"]
    end
    subgraph POL["策略 · policy/"]
        I["5 种 RouteMode<br/>LAN 例外管理"]
    end
    subgraph MGMT["管理面"]
        J["daemon<br/>后台守护"]
        K["web<br/>内嵌页 + REST"]
        L["diagnostics / state<br/>快照 · 残留自愈"]
    end

    U --> A
    U -.HTTP.-> K
    A --> B
    B --> C --> D --> E
    B --> F
    B --> G --> H
    B --> I --> H
    B --> J
    B --> K
    B --> L
```

### 连接建立时序

```mermaid
sequenceDiagram
    participant U as 用户
    participant C as govpn CLI
    participant G as ocserv 网关
    participant K as 内核 / TUN

    U->>C: connect --server --auth userpass
    C->>G: GET /  （取 webvpncontext SID）
    G-->>C: Set-Cookie: webvpncontext
    C->>G: POST /auth  （提交凭据）
    G-->>C: Set-Cookie: webvpn  （真正的 session cookie）
    C->>G: CONNECT /CSCOSSLC/tunnel  （CSTP over TLS + uTLS）
    G-->>C: 200 + X-CSTP-* 隧道配置（网段 / DNS / MTU）
    opt 启用 --dtls
        C->>G: DTLS 握手（5s 内失败自动回退 CSTP）
    end
    C->>K: 创建 TUN + 设地址 / MTU
    C->>K: 按 --route-mode 下发路由 + 改写 DNS
    C-->>U: 连接就绪（Ctrl-C 或 disconnect 优雅断开）
```

### 项目目录结构

```text
ocserv-go-client/
├── main.go                 # 程序入口
├── Makefile                # build / cross-build / test / vet / package-windows / package-macos / package-linux
├── auth/                   # ocserv 两阶段表单认证（含 MFA challenge 预留）
├── cstp/                   # CSTP 控制通道与 STF 帧封装
├── tlsutil/                # uTLS 指纹 profile（chrome / firefox）
├── dtls/                   # DTLS 数据通道（P1，失败回退 CSTP）
├── tunnel/                 # L3 IP 双向转发 + DPD 延迟测量
├── platform/               # 平台抽象：TUN / 路由 / DNS
│                           #   Linux = netlink 主表默认路由方案
│                           #   Windows = wintun.dll + netsh
│                           #   macOS = utun + /sbin/route + networksetup
├── policy/                 # 路由策略（5 种 mode）+ LAN 例外增删
├── session/                # 连接生命周期编排、Web Controller 实现
├── reconnect/              # 异常断线自动重连（指数退避 + 最大次数）
├── daemon/                 # 后台守护（Unix setsid / Windows DETACHED）
├── credctl/ dnsctl/        # 提权凭据 IPC / DNS 即时控制通道
├── ui/                     # 桌面壳后端托管：连接控制 / 主题 / 标记文件
├── web/                    # go:embed 内嵌单页 + REST API
├── state/                  # 连接状态持久化
├── diagnostics/            # JSONL 诊断快照（断网自愈依据）
├── processalive/           # 进程存活四态判定（EPERM 按存活处理）
├── disconnectsignal/       # 优雅断开信号通道
├── config/ model/ logger/  # 配置 / DTO / 分级日志
├── cmd/                    # cobra 子命令定义（含 ui-daemon）
├── desktop/                # 独立 module：Wails v3 桌面壳（托盘 + 登录 + 提权）
│                           #   go 1.26 + Wails v3.1.0；含老系统 legacy 构建脚本
├── scripts/  dist/         # 辅助脚本 / 发布包
└── README.md  README-Windows.txt  README-macOS.txt  README-Linux.txt  OVERVIEW.md
```

---

## ✨ 核心特性

| 特性 | 说明 |
| --- | --- |
| 🔐 **完整协议栈** | HTTPS 认证（GET / → POST /auth，取得 webvpn session cookie）→ CSTP 控制通道 → TUN/IP 转发 |
| 🎭 **TLS 指纹伪装** | `--fingerprint chrome\|firefox` 用 uTLS `HelloChrome_Auto` / `HelloFirefox_Auto`，认证与 CSTP 共用同一指纹，对抗 JA3/JA4 |
| ⚡ **可选 DTLS**（P1） | `--dtls` 尝试 UDP 高性能通道，5s 内协商失败自动回退 CSTP，连接不中断 |
| 🧭 **五种路由策略** | 仅隧道 / 自定义 / 全局 / 全局排除局域网（固定版）/ 全局排除自定义（可编辑版），在线热切换 |
| 🏠 **局域网例外** | Web 页增删 LAN 例外，自动走物理网关 GW，保护内网与 SSH；切换保底路由不误删 |
| 🌐 **自定义 DNS + 回退** | Web 页/CLI 即时改生效 DNS（连接不中断）；一键回退服务端 DNS 或系统原始 DNS；非法项过滤、原始值落盘记账，断点重连自动保持 |
| 🖥️ **内置 Web 管理页** | 单文件内嵌（go:embed），零外部资源；状态监控、流量/延迟曲线、策略切换、路由增删、DNS 即时配置 |
| 🔁 **自动重连** | 异常断线自动重连（完整重连 + 重新认证），指数退避 + 最大次数；用户主动断开不重连，默认开启可关 |
| 🛡️ **断网自愈** | 诊断快照 + 崩溃残留清理 + `rescue` 一键回滚，绝不误删用户默认路由 |
| 🪟 **桌面 GUI 壳** | Windows/macOS 桌面端（Wails v3 + 系统托盘），登录页收集凭据、提权后端常驻、连接成功才切状态页；托盘图标随连接状态变色 |
| 🔧 **平台抽象** | TUN/路由/DNS 全部经 platform 层；Linux（netlink 主表）、Windows（wintun）、macOS（utun）三端完整实现 |

---

## 🔨 构建

需要 **Go ≥ 1.21**；Linux 运行连接需要 **root** 权限（或 `CAP_NET_ADMIN`）。
全部依赖为纯 Go，`CGO_ENABLED=0` 可产出单文件静态二进制，不依赖系统 gcc（CentOS 7 的 gcc7 不是瓶颈）。

```bash
git clone <repo> && cd ocserv-go-client
go mod tidy

make build                 # 当前平台，产出 ./govpn
make cross-build           # 四目标交叉编译：linux/amd64 + darwin/amd64 + darwin/arm64 + windows/amd64，产出 build/
make test                  # go test ./...
make vet                   # go vet ./...
make clean                 # 清理产物
```

手动构建等价命令：

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o govpn .
```

### Windows 交付

Windows 平台已完整实现，交付形态为 **1 个 `govpn.exe` + 1 个官方签名 `wintun.dll`**（不再是单二进制）。

```powershell
make build-windows                       # 构建 exe（纯 Go，无需 gcc）
# 从 https://www.wintun.net/ 下载官方 0.14.1 签名 ZIP，
# 解压取 bin\amd64\wintun.dll 放到项目根目录后：
make package-windows                     # 产出 dist\govpn-windows-amd64.zip

# 运行：必须以管理员身份
.\govpn.exe connect --server vpn.example.com --auth userpass --username alice --password-stdin
```

> [!IMPORTANT]
> `wintun.dll` 必须与 `govpn.exe` 同目录；非管理员运行退出码 `3`、DLL 缺失/位数错误退出码 `6`。
> 随包分发的 `README-Windows.txt` 含 DLL 校验与适配器手工清理说明。

### macOS 交付

macOS 为**单二进制**（utun 由系统内核提供，无需驱动），分 Intel/Apple Silicon 两个架构：

```bash
make cross-build                         # 产出 build/govpn-darwin-amd64 与 build/govpn-darwin-arm64
make package-macos                       # 产出 dist/govpn-macos-amd64.zip 与 dist/govpn-macos-arm64.zip

# 运行：必须 sudo（utun/route/networksetup 均需 root）
sudo ./govpn connect -s vpn.example.com -u alice --password-stdin --fingerprint chrome
```

> [!IMPORTANT]
> 按芯片选包：`uname -m` 为 `x86_64` 用 amd64 版、`arm64` 用 Apple Silicon 版。
> 非 root 运行退出码 `3`。macOS 无 `/run`，运行时目录自动指向 `/var/run/govpn/`（可用 `GOVPN_STATE_PATH` 覆盖）。
> global 类策略与 Windows 同为降级模式（需重连完整生效）。随包 `README-macOS.txt` 含权限/路由/DNS/排障说明。
> 桌面壳另有兼容 macOS 10.13.6 的 legacy 构建（Go 1.22.5 + purego，见[桌面端封装](#-桌面端-guiwails-v3)）。

### Linux 交付

Linux 为 **CLI 静态单二进制**（`CGO_ENABLED=0`，无 GTK/WebKit 依赖），适合 CentOS 7 等老系统：

```bash
make cross-build                         # 产出 build/govpn-linux-amd64
make package-linux                       # 产出 dist/govpn-linux-amd64.zip（含 govpn + README-Linux.txt）

# 运行：需 root 或 CAP_NET_ADMIN
sudo ./govpn connect -s vpn.example.com -u alice --password-stdin --fingerprint chrome -D
```

> [!IMPORTANT]
> Linux 桌面壳能编译但运行依赖 `libwebkitgtk-6.0.so.4` + GTK，不作为通用包交付；Linux 统一用 CLI。
> 连接需 root；状态/日志在 `/run/govpn/`。随包 `README-Linux.txt` 含路由顺序、rp_filter、DNS 与 `rescue` 急救说明。

---

## 🖥️ 桌面端 GUI（Wails v3）

Windows / macOS 提供独立桌面壳（`desktop/` 独立 module，Go 1.26 + Wails v3.1.0），**本期未签名**。架构为「普通权限 GUI 壳 + 提权常驻后端」：

```text
用户 → govpn-desktop 壳（普通权限）
       ├─ 提权拉起 govpn ui-daemon（管理员/root，127.0.0.1:8300）
       ├─ HTTP REST 控制连接/断开/状态/DNS
       └─ 本地凭据 IPC 一次性传密码（不落地、不进 HTTP body）
```

- **体验**：打开先显示登录页（含 CLI 高级参数）；连接成功后才切到状态页；系统托盘支持连接/断开/管理页/退出，图标随状态变色（未连接红、已连接绿、重连闪烁绿）。四套主题（默认 `ink_blue`）。
- **Windows 免闪窗**：壳优先用 GUI 子系统的 `govpn-ui.exe` 作提权后端，UAC 后不再有终端窗口闪过；交付包含 `govpn.exe` + `govpn-ui.exe` + `govpn-desktop.exe` + 签名 `wintun.dll`。
- **macOS 老系统**：`desktop/scripts/build-macos-legacy.sh` 用 Go 1.22.5 + purego 产出兼容 10.13.6 的 legacy 包（`dist/govpn-desktop-legacy-macos-amd64.zip`，minos=10.13.0）；常规包面向新系统。
- **构建**：见 [`desktop/README.md`](./desktop/README.md)（前置 Wails v3 CLI、WebView2 Runtime 等）；后端 `govpn ui-daemon` 由主 module 提供。

> [!NOTE]
> 桌面壳不引入第二套连接逻辑，全部业务复用 `ui-daemon`（即主 module 的连接/Web/DNS/重连栈）。CLI 与 GUI 行为一致。

---

## 🚀 用法与场景配方

<details>
<summary><b>① 用户名密码 + Chrome 指纹（最常用）</b></summary>

```bash
echo -n 'your-password' | sudo ./govpn connect \
  --server vpn.example.com --auth userpass --username alice \
  --password-stdin --fingerprint chrome
```
</details>

<details>
<summary><b>② 证书认证 + Firefox 指纹 + DTLS + 调试日志</b></summary>

```bash
sudo ./govpn connect --server vpn.example.com:443 \
  --auth cert --cert client.crt --key client.key \
  --fingerprint firefox --dtls --debug
```
</details>

<details>
<summary><b>③ 自建 CA / 跳过校验（排障）</b></summary>

```bash
sudo ./govpn connect -s vpn.example.com -u alice --password-stdin \
  --ca-file /etc/ssl/certs/company-ca.pem
sudo ./govpn connect -s vpn.example.com -u alice --password-stdin --insecure
```
</details>

<details>
<summary><b>④ 后台常驻 + Web 管理（推荐生产用法）</b></summary>

```bash
# -D 默认开启内置 Web；父进程等待连接就绪（最长 30s）才返回，连不上则明确报错
GOVPN_WEB_TOKEN='s3cr3t' sudo ./govpn connect \
  -s vpn.example.com -u alice --password-stdin -D

# 自定义监听
sudo ./govpn connect -s ... -u alice --password-stdin -D \
  --listen 127.0.0.1 --port 9000
```
</details>

<details>
<summary><b>⑤ 全局排除局域网 + 自定义 LAN 例外</b></summary>

```bash
# 固定三段 RFC1918（不可编辑）
sudo ./govpn connect -s ... -u alice --password-stdin \
  --route-mode global_exclude_lan

# 可编辑版：连上后在 Web 页「局域网例外」增删网段（走物理网关）
sudo ./govpn connect -s ... -u alice --password-stdin \
  --route-mode global_exclude_custom -D
```
</details>

> [!NOTE]
> 断开既可在另一终端执行 `govpn disconnect`，也可在连接终端按 `Ctrl-C`（SIGINT）。
> 两者都走同一套清理链路：`cancel()` → `Session.Close()` → `platform.Restore()`，
> 逆序恢复 DNS/路由/地址并保留适配器对象，**绝不强杀进程**（强杀会残留适配器/路由/DNS）。
>
> - **Linux / macOS**：`disconnect` 向连接进程 PID 发 `SIGTERM`，触发其信号监听清理。
> - **Windows**：通过命名管道 `\\.\pipe\govpn_<PID>` 发带校验的断开命令并等待 ACK，
>   两端须同为管理员终端；旧版本会给出升级/Ctrl+C 提示，不退化为强杀。详见 `README-Windows.txt`。

---

## 🎛️ 参数速查

**connect 子命令：**

| 参数 | 必填 | 默认 | 说明 |
| --- | --- | --- | --- |
| `--server, -s` | 是 | - | 网关地址 `host[:port]`，默认端口 443 |
| `--auth` | 否 | userpass | 认证方式：`userpass` / `cert` |
| `--username, -u` | 条件必填 | - | 用户名（userpass 必填） |
| `--password` | 否 | - | 明文密码（不安全，会进进程列表/历史，建议用 stdin） |
| `--password-stdin` | 否 | 关闭 | 从 stdin 读密码；无管道时交互式不回显输入 |
| `--cert` | 条件必填 | - | 客户端证书 PEM（cert 必填） |
| `--key` | 条件必填 | - | 客户端私钥 PEM（cert 必填） |
| `--fingerprint, -f` | 否 | chrome | TLS 指纹 profile：`chrome` / `firefox` |
| `--alpn` | 否 | browser | TLS ALPN/ALPS 模式：`browser`（保留浏览器原版指纹，默认）/ `http1`（强制 `http/1.1`，适配服务端套 CDN） |
| `--dtls` | 否 | 关闭 | 启用 DTLS 数据通道（失败自动回退 CSTP） |
| `--ca-file` | 否 | 系统 CA | 自定义服务端 CA（PEM 优先） |
| `--insecure` | 否 | 关闭 | 跳过服务端证书校验（不推荐） |
| `--mtu` | 否 | 1406 | 隧道 MTU |
| `--dns` | 否 | - | 自定义 IPv4 DNS，可重复；覆盖服务端下发值；非法项过滤并告警，全部非法回退服务端 DNS（最多 16 项） |
| `--useragent` | 否 | Cisco AnyConnect VPN Agent | HTTP User-Agent（伪装 AnyConnect） |
| `--route-mode` | 否 | tunnel_only | 路由策略，见[下表](#五种模式对比) |
| `--no-auto-reconnect` | 否 | 关闭 | **关闭**自动重连（默认开启）；给出后完全回退为单次连接、断线即退出 |
| `--reconnect-initial-backoff` | 否 | 1 | 自动重连退避初值（秒） |
| `--reconnect-max-backoff` | 否 | 30 | 自动重连退避封顶（秒） |
| `--reconnect-max-attempts` | 否 | 5 | 最大重连次数（1..100），5 次 = 首轮之外最多 5 次重连 |
| `--daemon, -D` | 否 | 关闭 | 后台守护，父进程等待子进程连接就绪（最长 30s）才返回；连不上/超时则强杀并明确报错 |
| `--web` | 否 | 随 -D | 启用内置 Web 管理页（-D 时默认开，`--web=false` 关闭） |
| `--listen` | 否 | 127.0.0.1 | Web 监听地址 |
| `--port` | 否 | 8300 | Web 监听端口 |
| `--token` | 否 | - | Web Bearer token（明文不安全，仅排障用） |
| `--token-file` | 否 | - | 从 0600 权限文件读取 Web token（推荐） |
| `--log-file` | 否 | `<state目录>/govpn.log` | daemon 日志路径 |

**通用参数（所有子命令）：**

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--debug, -d` | 关闭 | Debug 级日志（覆盖认证/CSTP/DTLS/转发各阶段） |
| `--config` | - | 配置文件路径（P2 预留，当前忽略） |

**子命令：** `status`（状态）、`disconnect`（断开）、`rescue --force`（断网急救）、`dns show|set|reset`（DNS 查看/即时设置/回退）、`service install/start/stop/run`（P1 骨架）。

---

## 🚦 退出码

| 码 | 含义 |
| --- | --- |
| 0 | 成功 |
| 1 | 通用 / 未知错误 |
| 2 | 参数校验失败 |
| 3 | 权限不足（需 root / CAP_NET_ADMIN / Windows 管理员） |
| 4 | 认证失败（含 MFA/challenge 不支持） |
| 5 | 网络 / 连接错误（含自动重连次数耗尽：5 次重连全部失败后放弃退出） |
| 6 | 隧道 / TUN 建立失败（含 wintun.dll 缺失/位数错误） |
| 7 | 平台不支持 |

---

## 🌐 路由策略（--route-mode）

### 五种模式对比

| 模式 | 行为 | SSH 风险 |
| --- | --- | --- |
| `tunnel_only`（默认，等价 v1.7） | 只把服务端下发网段写入隧道；也是**保底路由**来源 | 低 |
| `custom` | 以 tunnel_only 为起点，页面可增删具体隧道网段 | 低 |
| `global` | 全流量走隧道；Linux 主表默认路由 `dev govpn0 metric 50` + 服务端/32 例外 | 高危：页面二次确认 |
| `global_exclude_lan`（**固定版**） | global + 三段 RFC1918 钉物理网卡；**三段固定、每次应用强制重置、不可编辑** | 中高危：SSH 来源需在例外列表内 |
| `global_exclude_custom`（**可编辑版**） | 同上，但 LAN 例外可在 Web 页增删，切回固定版自动恢复默认三段 | 中高危：SSH 来源需在例外列表内 |

> [!WARNING]
> **红线**：非 global 类策略永不产生 `0.0.0.0/0` 默认路由；`AddRoutes` 会拦截服务端误下发的裸默认路由。
>
> **Linux 主表方案**（已弃用早前的 PBR/ip rule 方案）：服务端 /32 与 LAN 例外先钉物理网关，
> 最后添加 `default dev govpn0 metric 50`；删除逆序，并只在 `rp_filter=1` 时临时改 `2`、断开恢复原值。
> 用户物理默认路由（带网关）永不认领、永不删除。
>
> **Windows** 无按源选路能力，global 类降级为主表默认路由 + 服务端/32 + LAN 例外，
> 页面标注无法完全保护 SSH 回包，请仅在物理控制台旁操作。

### 策略选择决策树

```mermaid
flowchart TD
    S["选择 --route-mode"] --> Q1{"需要全部流量走隧道?"}
    Q1 -- 否 --> T["tunnel_only / custom<br/>仅服务端下发网段走隧道"]
    Q1 -- 是 --> Q2{"内网 / SSH 需保留物理网卡?"}
    Q2 -- 否 --> GG["global<br/>全流量走隧道"]
    Q2 -- 是 --> Q3{"需要自定义 LAN 例外?"}
    Q3 -- 否 --> GL["global_exclude_lan<br/>固定三段 RFC1918"]
    Q3 -- 是 --> GC["global_exclude_custom<br/>Web 页增删 LAN 例外"]
    T --> LOW["✅ 低风险 · SSH 不受影响"]
    GL --> MID["⚠️ 中高危 · SSH 来源需在例外内"]
    GC --> MID
    GG --> HIGH["🔴 高危 · 需二次确认"]
```

### 局域网例外（LAN Excludes）

`global_exclude_lan` 与 `global_exclude_custom` 共用默认三段 RFC1918（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`），但行为不同：

- **固定版**：三段由后端强制重置，Web 页增删按钮禁用；切回该策略时**自动恢复**被删的默认段。
- **可编辑版**：在 Web 页「局域网例外」表格增删网段，新增的例外**走物理网关 GW**（不会走隧道），增删后即时热应用。
  仅支持 IPv4、拒绝默认路由 `0.0.0.0/0`；删除最后一条会弹确认并自动回填默认三段（保护内网与 SSH）。

**Web 页 LAN 例外接口：**

| 操作 | 端点 | 说明 |
| --- | --- | --- |
| 列出 | `GET /api/status` | 从 `policyView.lan_excludes` 读取 |
| 新增 | `POST /api/lan-excludes` | body `{"cidr":"192.168.88.0/24"}` |
| 删除 | `DELETE /api/lan-excludes/{cidr}` | CIDR 需 URL 转义 |

### 自定义 DNS 与回退（连接保持）

连接建立后可在 Web 页「DNS 配置」卡即时改生效 DNS，**不需要重连**：
输入多个 IPv4（逗号/空格分隔，最多 16 项）后点「应用 DNS」；输入框留空提交表示**回退服务端下发 DNS**；
点「恢复系统 DNS」则按落盘记账还原连接前的原始 DNS。页面同时展示当前生效值、来源与备份是否存在。

- 非法项（非 IPv4 / IPv6）自动过滤并在返回消息中告警；全部非法时回退服务端 DNS 并标记 `fallback`。
- 原始 DNS 采用"先记账、后改写、成功恢复才清账"，进程异常残留时启动自愈会按 ledger 还原；自动重连每轮沿用启动配置中的自定义 DNS。
- CLI 等价命令：`govpn dns show`（离线可读 ledger）、`govpn dns set 8.8.8.8 1.1.1.1`、`govpn dns reset`（后两条需连接进程在，走 `dnsctl` IPC）。
- 启动时也可直接指定：`govpn connect -s ... -u alice --password-stdin --dns 8.8.8.8 --dns 1.1.1.1`。

**Web 页 DNS 接口**（均走既有 Bearer/Cookie 鉴权，统一 `{code,data,message}` 信封）：

| 操作 | 端点 | 说明 |
| --- | --- | --- |
| 查看 | `GET /api/dns` | `servers` / `source` / `custom` / `server` / `backup_exists` / `backup_saved_at` |
| 即时设置 | `POST /api/dns` | body `{"servers":["8.8.8.8","1.1.1.1"]}`；`[]` = 回退服务端 DNS |
| 回退系统 DNS | `POST /api/dns/reset` | 连接保持；下一轮重连按 `--dns` 配置重新应用 |

### 切换语义与保底路由保护

从任一策略切换到另一策略时，系统采用「**先加新策略路由 → 再删旧策略差集**」的语义：

```mermaid
flowchart LR
    A["旧策略路由集"] --> C["先加新策略路由"]
    B["新策略路由集"] --> C
    C --> D["计算差集<br/>old − new"]
    D --> E{"命中保底路由判据?"}
    E -- 是 --> F["保留 · 不删"]
    E -- 否 --> G["精确删除"]
    F --> H["最终只剩当前策略路由<br/>+ 保底路由"]
    G --> H
```

- 先加后删（而非先清后加）：净效果相同，但**添加失败时不会留下断网窗口**，对 VPN 更安全。
- **保底路由**：建连期由 `AddRoutes` 加入的服务端下发网段（隧道连通所需），跨任意策略切换**永不删除**；
  它由独立生命周期（`Restore`，断开时清理）管理，不入策略差集。
- **严格身份判据**：`isProtectedBaseline` 用 CIDR + 网关 + 出接口 + Table 四元组精确匹配；
  同 CIDR 不同出口/网关、或用户已主动删除的网段，**一律不豁免**（用户要删的必须能删）。
- Windows 侧曾存在「幂等添加把保底网段登记进策略 state 导致切换误删」的缺口，已用上述判据堵住。

### 不可逾越的红线

| 红线 | 守护机制 |
| --- | --- |
| 用户物理默认路由绝不误删 | `isProjectTunnelDefault` 四重硬闸（main 表 + `/0` + 无网关 + TUN index），带网关的默认路由永不认领 |
| 重复应用不误删未变路由 | EEXIST「与上一份本项目 state 三元组完全一致才认领」+ 只删差集 |
| rp_filter 不覆盖用户配置 | 只在值 `1`（strict）时改 `2`，原值落盘 ledger，断开/自愈恢复；无记账只告警 |
| 非 global 无默认路由 | `BuildPlan` 的 globalish 判定 + manager 红线断言，五种 mode 全链路一致 |
| 保底隧道网段不误删 | 独立生命周期 + 四元组保护判据（见上） |

---

## 🖥️ 内置 Web 管理页

默认 <http://127.0.0.1:8300/>，页面与连接同进程、单二进制内联（go:embed），无外部资源。
可查看连接状态 / 流量与延迟曲线、切换五种路由策略、增删路由与局域网例外、即时配置与回退 DNS、即时看到应用状态。

**token 注入优先级**：`GOVPN_WEB_TOKEN`（推荐）> `GVPN_TOKEN`（兼容别名）> `--token-file`（0600 文件）> `--token`（明文，进进程列表，仅排障）。

> [!CAUTION]
> - 未配置 token 时接口免鉴权（任何人可访问，请仅在可信网络暴露）；配置后启用 Bearer / Cookie 鉴权。
> - 监听任意地址（含 `0.0.0.0`）不再强制 token，是否鉴权由使用者自担风险。
> - 管理接口有令牌桶限流（默认 60 req/min/IP）；**不提供 HTTPS**，远程访问请前置反代或 SSH 隧道。

### REST API 速查

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | `/api/status` | 连接状态、策略视图、LAN 例外、流量/延迟 |
| GET | `/api/auth` | 查询是否启用鉴权 |
| POST | `/api/login` / `/api/logout` | 登录 / 登出 |
| POST | `/api/policy` | 应用策略（`{"mode":"...","ssh_confirmed":true}`） |
| POST | `/api/apply` | 应用待生效变更 |
| GET / POST | `/api/routes` | 列出 / 新增隧道路由 |
| DELETE | `/api/routes/{cidr}` | 删除隧道路由 |
| GET / POST | `/api/lan-excludes` | 列出 / 新增局域网例外（走 GW） |
| DELETE | `/api/lan-excludes/{cidr}` | 删除局域网例外 |

接口统一 `code / data / message` 信封；登录后用 Bearer Header（主）或 httpOnly Cookie。

### 环境变量

| 变量 | 用途 |
| --- | --- |
| `GOVPN_WEB_TOKEN` | Web 鉴权 token（推荐） |
| `GVPN_TOKEN` | Web token 兼容别名 |
| `GOVPN_STATE_PATH` | 状态文件路径（默认 `/run/govpn/state.json`，便于测试） |
| `GOVPN_DIAGNOSTICS` | 设为 `0` 关闭诊断 JSONL 记录 |
| `GOVPN_DIAGNOSTICS_PATH` / `GOVPN_DIAGNOSTICS_MAX_BYTES` | 诊断日志路径 / 大小上限（默认 1MiB） |
| `GOVPN_RPFILTER_LEDGER_PATH` | rp_filter 原值账本路径 |

---

## 🆘 排障指南

### 连接 503 排查

若日志出现 `CSTP CONNECT 失败: ... HTTP 503`，看紧随其后的 `CONNECT 失败诊断` 警告行：

- `body="..."` 是服务端真实拒绝原因；若服务端日志是 `no cookie found`，说明 CONNECT 没带上有效 `webvpn` cookie；
- `headers={...}` 是完整响应头（Cookie 值显示为 `<elided>`，只看头名与状态）；
- **认证阶段最关键**：`--debug` 下看 `stage=auth` 的 `认证步骤` 行，正常两步：
  - `method=GET ... cookies=[webvpncontext] hasWebvpn=false`（取认证 SID）
  - `method=POST url=.../auth ... cookies=[webvpn] hasWebvpn=true`（提交表单后取真正 session cookie）
  - 若只有 GET、没有 POST，或始终 `hasWebvpn=false`，说明两阶段认证没走通。

> [!NOTE]
> 日志只显示 cookie **名字**、不显示值（`hasWebvpn` 判断是否存在非空 `webvpn`），这是脱敏设计，不是 cookie 丢失。
> CONNECT 默认走 `/CSCOSSLC/tunnel`，若服务端只认根路径会自动回退（日志可见 `路径回退`）。

### Linux 断网急救

策略切换后若 SSH 连不上，优先在**本机控制台**执行：

```bash
govpn rescue                 # 进程已退出：按诊断快照精确清理残留
govpn rescue --force         # 进程活着但已断网：强制清理（会断开连接，风险自负）
```

`rescue` 只删本项目专用资源（历史 table 100/101 残留、快照记下的 /32 源 rule），主表默认路由永不删除；
默认拒绝在进程存活时执行以保护活跃连接，`--force` 需显式确认。

**不依赖新二进制的手工恢复**（断网机器立即可用，物理控制台执行；按现场 `ip rule show` 实际 IP 替换）：

```bash
ip rule del from 192.168.146.129/32 table 100 priority 100
ip rule del from 172.25.7.186/32 table 101 priority 101
ip route flush table 100
ip route flush table 101
```

执行后用 `ip rule show`、`ip route get 8.8.8.8 from 192.168.146.129` 复核，
后者应仍返回 `dev ens33 via <物理网关>`（SSH 回包出口未被隧道劫持）。

### FAQ

<details>
<summary><b>Q：为什么我删掉一段 LAN 例外，切回「固定版」又回来了？</b></summary>

固定版的设计就是三段 RFC1918 强制锁定，每次应用都会重置，切回时自动恢复被删的默认段（保护内网与 SSH）。
要保留自定义增删，请用「全局路由排除自定义」策略。
</details>

<details>
<summary><b>Q：两张「全局路由排除」卡片有什么区别？</b></summary>

「全局路由排除局域网」= 固定版，三段不可编辑；「全局路由排除自定义」= 可编辑版，可在 Web 页增删 LAN 例外。
两者提交不同的后端 mode。CLI 也支持 `--route-mode global_exclude_lan` / `global_exclude_custom`。
</details>

<details>
<summary><b>Q：为什么连接后内网 ping 不通？</b></summary>

检查是否误把内网网段加成了走隧道的路由，或 LAN 例外网关不对。
全局类策略下，内网网段应作为 **LAN 例外走物理网关**（不是走 TUN）。Web 页「网关/出口」列应显示物理网卡 (GW)。
</details>

<details>
<summary><b>Q：`-d` 和 `-D` 有什么区别？</b></summary>

`-d`（debug）输出调试日志；`-D`（daemon）后台守护，父进程等待子进程连接就绪（最长 30s）后才返回、默认开启 Web，连不上会明确报错而非"假成功"。两者大小写敏感，可同时用。
</details>

<details>
<summary><b>Q：为什么监控页流量曲线之前卡在 8Mbps？</b></summary>

旧版在采样时就把速率削顶到图表上限。现已改为真实速率采样 + Y 轴量程自适应（峰值超限自动翻倍），曲线不再失真。
</details>

---

## ⚙️ 后台守护与服务化

```bash
# Linux：子进程脱离终端常驻，-D 默认开 Web
govpn connect -s vpn.example.com -u alice --password-stdin -D

# 前台也开 Web；-d（debug）与 -D（daemon）可同时用
govpn connect -s ... -u alice --password-stdin --web -d

# 关闭 Web / 自定义监听
govpn connect -s ... -u alice --password-stdin -D --web=false
govpn connect -s ... -u alice --password-stdin -D --listen 127.0.0.1 --port 9000
```

Linux 推荐直接用 systemd（`govpn.service`，`Type=simple` 跑前台，journald 收日志）；检测到 `INVOCATION_ID` 时 `-D` 自动忽略，避免双重脱离。
Unix 守护只设 `setsid`（与 `setpgid` 同设会触发 EPERM）；self re-exec 用绝对路径规避 Go 的 ErrDot。

> **连接就绪确认（避免"假成功"）**：`-D` 不再在 fork 成功时就报告"已在后台启动"。子进程连接成功后经私有通道（Unix fd4 管道 / Windows 命名管道）回写 ready，父进程等待该信号（上限 30s）才报"已连接"；若子进程回报失败或超时，父进程强杀子进程、清理 PID/state 并以非零退出码明确报错。因此 `-D` 会从"立即返回"变为"阻塞至连上或失败（最长约 30s）"——这是刻意设计，避免后台进程实际没连上却提示成功。
Windows 的 `-D` 是降级实现（DETACHED 自重启），生产服务化能力列入 P1。

`govpn service install/start/stop/run` 已注册但为 P1 骨架：非 Windows 返回平台不支持，Windows 返回未启用。

---

## 🔁 自动重连

连接建立后若发生**异常断线**（服务端踢线、链路读写失败等），客户端**默认自动重连**；
**用户主动断开**（`Ctrl+C`、`govpn disconnect`、`rescue --force` 中断）则不会触发重连，直接退出。

- **默认开启**：绝大多数场景无需额外配置即可享受自动重连。需要旧版「单次连接、断线即退出」行为时，加 `--no-auto-reconnect` 完全回退。
- **指数退避**：重连间隔按 `1 / 2 / 4 / 8 / 16` 秒递增（初值 `--reconnect-initial-backoff`，封顶 `--reconnect-max-backoff`，无随机抖动），计时从断线清理完成后开始。
- **次数上限**：`--reconnect-max-attempts` 默认 `5`，表示**首轮之外最多 5 次重连**（连同首轮共 6 次连接尝试）；5 次退避累计约 31 秒仍失败即**放弃**，进程以[退出码 `5`](#-退出码)结束。
- **每轮重建**：每轮新建会话、重新认证并重建 CSTP/TUN/路由全链路，不复用会话 cookie；失败原因经脱敏后写入状态文件与日志，绝不含密码 / token / cookie。认证失败等确定性错误不进入重连循环，避免触发账号锁定。
- **重连期命令可用**：退避间隙状态文件持续存在且 PID 指向活进程，`govpn status` 显示「重连中(第 N/5 次)」及下次重试剩余秒数 / 上次原因；`govpn disconnect` 会终止整轮重连；`Ctrl+C`/`SIGTERM` 在轮内和间隙均随时可中止。
- **Web 重连态**：内置管理页徽标在重连中显示琥珀色「重连中(第 N/M 次)」并附倒计时与上次原因，失败时显示「重连失败（已放弃）」；页面链路态（`status`）与策略态（`apply_status`）正交展示，互不覆盖。
- **DNS 跨轮保持**：`--dns` 自定义 DNS 与原始 DNS 记账跨重连保持（首写胜出，避免多轮备份污染）；重连间隙 Web 只读 ledger 展示备份状态，DNS 即时改/回退在间隙明确拒绝，避免与下一轮建链竞态。

```bash
# 调整退避初值/封顶与最大次数
govpn connect -s vpn.example.com -u alice --password-stdin \
  --reconnect-initial-backoff 2 --reconnect-max-backoff 20 --reconnect-max-attempts 8

# 关闭自动重连（回退为单次连接，断线即退出）
govpn connect -s vpn.example.com -u alice --password-stdin --no-auto-reconnect
```

---

## 🖥️ 平台支持

| 平台 | 状态 | 路由实现 |
| --- | --- | --- |
| Linux | ✅ 完整实现与验收目标（CLI） | TUN + netlink **主表默认路由方案**（服务端/32 + LAN 例外走物理网关，最后 `default dev govpn0 metric 50`） |
| Windows | ✅ 完整实现（CLI + 桌面 GUI，管理员权限 + 官方签名 wintun.dll） | wintun TUN + netsh，global 类降级为主表默认路由 + 例外 |
| macOS | ✅ 完整实现（CLI + 桌面 GUI，sudo 权限） | water utun + `/sbin/route` + `networksetup`；global 类降级为主表默认路由 + 例外（与 Windows 同语义），Intel/Apple Silicon 双架构；桌面壳另有 10.13.6 legacy 构建 |

桌面端能力见[桌面端封装](#-桌面端-guiwails-v3)；各平台 CLI 运行须知见对应 `README-*.txt`。

---

## 🚧 已知限制

<details>
<summary>展开全部限制</summary>

- **证书校验默认开启**；`--insecure` 仅用于排障，生产请用 `--ca-file`。
- **DTLS 为 P1**：cipher/session-id 与不同 ocserv 版本兼容性需真实网关实测（pion/dtls）；协商失败会 Warn 并回退 CSTP。
- **MFA/challenge 本期不支持**：认证层预留 `ChallengeResponder`，默认返回明确错误（退出码 4）。
- **split tunnel 仅预留数据结构**（`Excluded`/`Route`）；IPv6、代理、kill-switch、配置文件仍为 P2 扩展位。自动重连已落地，详见[自动重连](#-自动重连)（默认开启，`--no-auto-reconnect` 可关闭）。
- **DNS 改写**：Linux 以备份/恢复 `/etc/resolv.conf` 为主，`systemd-resolved` 环境可能被外部覆盖。
- **状态文件路径**：Linux 默认 `/run/govpn/state.json`，macOS 自动指向 `/var/run/govpn/state.json`（macOS 无 `/run`）；均可用 `GOVPN_STATE_PATH` 覆盖。
- **Windows 非单二进制**：依赖官方签名 `wintun.dll`（与 exe 同目录），0.14.1 amd64 从 <https://www.wintun.net/> 获取；
  DLL 可能被杀软误报，请用官网 SHA256 核对并加白名单。
- **Windows 适配器残留**：断开只关句柄、不卸载驱动，重复连接复用同名适配器；强杀可能遗留，按 `README-Windows.txt` 手工清理。
- **Windows DNS 搜索域**：服务端下发的 search domain 无法通过 netsh 设置，已忽略（Debug 日志提示）；仅 IPv4 full tunnel。
- **CLI `global` 卡展示**：第一张卡改为「全局路由排除自定义」后，页面不渲染纯「全局路由」卡；CLI 显式选 `global` 时无对应高亮卡片（说明沿用旧文案）。
- **无执行器降级**：自定义 LAN 例外仅当前进程内有效，重连回默认三段（config/state 无该字段，持久化需另立）。
- **Linux 执行层测试**：本机 Windows + WSL 受限，`*_linux_test.go` 只能交叉编译不能实跑；核心判据已抽到无 build tag 文件本机实跑通过。

</details>

---

**相关文档**：[Windows 运行须知](./README-Windows.txt) · [macOS 运行须知](./README-macOS.txt) · [Linux 运行须知](./README-Linux.txt) · [桌面端封装](./desktop/README.md) · [项目概览](./OVERVIEW.md) · [构建脚本](./Makefile)
