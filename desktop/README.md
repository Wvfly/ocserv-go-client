# govpn 桌面端（Wails v3 壳）

`desktop/` 是独立于主 module 的 Go module（`go 1.26.0`），只负责 GUI 装配：一个**普通权限**的 Wails v3 桌面壳，加一个**提权常驻**的 `govpn ui-daemon` 后端。所有连接业务都由后端完成，壳内没有第二套连接逻辑。本期构建**未签名**。

## 架构

```mermaid
flowchart LR
    U[用户] -->|点击连接/断开| G[govpn-desktop 壳<br/>普通权限]
    G -->|ShellExecuteW runas / osascript 提权拉起| D[govpn ui-daemon<br/>管理员/root 常驻]
    G -->|HTTP 127.0.0.1:8300<br/>控制面 REST| D
    G -->|本地凭据 IPC<br/>一次性密码帧| D
    D -->|ocserv 隧道| S[(ocserv 服务端)]
    G -->|主窗口 Web 管理页 + 托盘| U
```

- **GUI 壳**（`main.go` / `app.go` / `tray/`）：创建 Wails 应用、主窗口与系统托盘；主窗口**先显示登录页**，后台附着或提权拉起后端。后端就绪后每秒轮询 `GET /api/status`，**只有 `connected=true` 才把主窗口切到** `http://127.0.0.1:<port>/` 状态页；断开后不自动切回，避免打断状态页操作。关闭主窗口只隐藏，退出请用托盘菜单。
- **提权后端**（主 module `cmd/uidaemon.go`）：`govpn ui-daemon`，负责连接、断开、状态、DNS、重连等全部业务，固定监听回环 `127.0.0.1:8300`。默认 token 为空，即鉴权关闭；仅回环可达，不对局域网暴露。
- **Windows 免窗后端**（`govpn-ui.exe`）：与主 module 的 `govpn.exe` 完全同源，仅用 `-H windowsgui` 编译为 GUI 子系统。提权拉起它时 Windows 不分配控制台，UAC 确认后**不再有终端窗口一闪而过**；壳优先使用同目录的 `govpn-ui.exe`，缺失时回退 `govpn.exe`（CLI 调试用，会闪控制台）。
- **HTTP 控制面**：`http://127.0.0.1:8300/api/...`，壳与托盘只通过 REST envelope 调用；`POST /api/connect` 的请求体**不含密码**。
- **凭据 IPC**：独立于 HTTP 的本地通道，只在用户点“连接”后传一帧密码到提权进程内存，随后清除。

### 源码目录速览

- `main.go` / `app.go`：创建 Wails 应用、主窗口与托盘；初始 HTML 由 `credential.RenderLoginHTML()` 生成登录页，后台附着或提权拉起 `ui-daemon`，连接成功后才 `SetURL` 到 `http://127.0.0.1:<port>/`。`handleRawMessage` 同时路由 `govpn:ui-connect`（弹凭据窗）、`govpn:theme:<name>`（持久化主题并通知状态页）与 `govpn:cred:*`（凭据 IPC）。
- `tray/`：系统托盘（连接 / 断开 / 打开管理页 / 退出 + 状态项），只调用 ui-daemon 的统一 REST API。
- `credential/`：内联 HTML 凭据弹窗 + 标准库本地 IPC；密码经 Windows 命名管道或 Unix socket 一次性写入 ui-daemon 内存，`POST /api/connect` 请求体不含密码。
- `api/`：REST envelope 客户端；`assets/`：内存生成的暖白描边盾牌 PNG（常规深墨蓝、深色菜单栏暖白、macOS 纯黑模板）；`frontend/`：内嵌启动兜底页（登录页实际由 `credential.RenderLoginHTML()` 生成）。

### 已定契约（与代码一致）

| 项目 | 契约 |
| --- | --- |
| 提权后端命令 | `govpn ui-daemon` |
| HTTP 端点 | 固定回环 `127.0.0.1:8300`；token 默认空（鉴权关闭） |
| 标记文件 | `<UserConfigDir>/govpn/ui-daemon.json`，字段 `pid` / `listen` / `port` / `started_at` |
| 偏好文件 | `<UserConfigDir>/govpn/prefs.json`，0600，**无密码字段** |
| 凭据 IPC（Windows） | 命名管道 `\\.\pipe\govpn-cred_<pid>`，SDDL 授权当前用户 / SYSTEM / BA |
| 凭据 IPC（Unix/macOS） | `<StateDir>/govpn-cred.sock`，0600 |
| 后端可执行文件 | Windows 优先取与壳同目录的 `govpn-ui.exe`（GUI 子系统免窗），缺失则回退 `govpn.exe`；macOS 取 `govpn`。`GOVPN_DAEMON_EXE` 仍为最高优先级 |

壳启动时先读标记文件并用 `GET /api/status` 判活；已有活后端则直接附着，否则提权拉起新后端并轮询标记文件直到就绪（超时 15 秒）。

### 四套主题色

登录页与状态页均可切换主题：`ink_blue`（深墨蓝，默认）、`terracotta`（陶土棕）、`sage`（鼠尾草绿）、`charcoal`（炭黑）。

页面色点调用 `window._wails.invoke("govpn:theme:<name>")`；壳侧白名单校验后写 `<UserConfigDir>/govpn/prefs.json` 的 `theme` 字段，若状态页已加载则通过 Wails 事件 `govpn:theme-changed` 通知其即时刷新。非法主题名忽略并记日志。

## 前置条件

- **Go 1.26.0+**（Wails v3.1.0 要求）。
- **Wails v3 CLI**：`go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0`。
- **Windows**：WebView2 Runtime（运行期依赖）；托盘与提权使用原生 `shell32.dll` / `kernel32.dll`。安装包会同时带上 `wintun.dll`。
- **macOS**：Xcode Command Line Tools（clang / Cocoa）；或使用 `purego` 标签避开 cgo。`ApplicationShouldTerminateAfterLastWindowClosed=false`，关闭窗口只隐藏，退出请用托盘菜单。应用不设 `LSUIElement`，保留 Dock 图标。

## 构建

以下命令请在**具备对应工具链的机器**上执行；本仓库内的二进制由发布流程在 GUI 完成后统一重编。

Windows（在 `desktop/` 下）：

```bat
cd desktop
go mod tidy
go build -ldflags "-H windowsgui" -o govpn-desktop.exe .
# 提权后端同样要 GUI 子系统，避免 UAC 后终端一闪而过（主 module 根目录执行）：
cd ..
go build -trimpath -ldflags "-H windowsgui" -o govpn-ui.exe .
```

`-H windowsgui` 把 PE 子系统设为 2（GUI），**双击壳不会再弹出 cmd 黑窗口**；后端 `govpn-ui.exe` 用同样的链接参数，确保 `ShellExecuteW runas` 提权时 Windows 不分配 conhost 窗口，消除“UAC 后终端一闪而过”。**交付包必须把 `govpn-ui.exe` 与 `govpn-desktop.exe` 放在同一目录**，否则壳会回退到 CUI 的 `govpn.exe` 并复现闪烁。

也可直接用脚本一次构建壳与无控制台后端（默认输出到 `desktop/bin/`，可用 `OUT` / `DAEMON_OUT` 覆盖）：

```bash
bash desktop/scripts/build-windows.sh
# 本机无 gcc 时仅做纯 Go 编译校验：
TAGS=server bash desktop/scripts/build-windows.sh
```

`wails.yaml` 的 `targets.windows/*` 也已按架构声明同样的 `ldflags`，Wails CLI 构建会自动应用（仅对壳生效，提权后端仍需按上式产出 `govpn-ui.exe`）。

macOS（在 `desktop/` 下）：

```bash
cd desktop
go mod tidy
go build -o govpn-desktop .
```

需要生成 `.app` / `.dmg` 时，用 `scripts/build-macos.sh`（幂等，不签名）：

```bash
bash desktop/scripts/build-macos.sh
```

本机没有 gcc 时，仍可用纯 Go 标签做**编译校验**（不是发布构建）：

```bash
go build -tags server ./...                                             # Windows：无 cgo 可编译校验
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -tags purego ./...       # macOS：交叉编译校验
```

## 运行

1. 把 `govpn-desktop.exe`（Windows）或 `govpn-desktop`（macOS）与提权后端放在**同一目录**：Windows 优先 `govpn-ui.exe`（无控制台，免闪烁），可同时保留 `govpn.exe` 作为 CLI/回退；macOS 用 `govpn`。Windows 同目录还需 `wintun.dll`。
2. 双击/启动壳（壳与 Windows 提权后端都是 GUI 子系统，不会出现 cmd 黑窗口，UAC 后也不会有终端一闪而过）。若当前没有存活的 `ui-daemon`，会弹出系统提权对话框：Windows 是 UAC（`ShellExecuteW` 的 `runas` 动词），macOS 是 `osascript ... with administrator privileges` 的系统账号密码框。这是**预期行为**，取消则后端无法启动。
3. 主窗口**先显示登录页**（从偏好文件读入地址/用户名并注入当前主题）；点「连接」弹出凭据窗，输入密码后经本地 IPC 送入提权后端。
4. 后端轮询到 `connected=true` 时，主窗口才自动切到 Web 状态页；此后断开不会自动踢回登录页。托盘提供连接 / 断开 / 打开管理页 / 退出。
5. 登录页与状态页右上角的四个色点可切换主题，立刻生效并持久化。

用环境变量覆盖提权目标（例如后端放在别的目录）：

```bash
GOVPN_DAEMON_EXE=/path/to/govpn ./govpn-desktop
```

```bat
set GOVPN_DAEMON_EXE=C:\path\to\govpn.exe
govpn-desktop.exe
```

CLI 调试可以显式指向 CUI 的 `govpn.exe`（例如 `govpn.exe ui-daemon` 直接跑），但提权拉起时会闪一下控制台——这是 `FreeConsole` 作为事后兜底无法消除的，正常交付请使用默认的 `govpn-ui.exe`。

## 未签名构建的首次运行

本期不做代码签名与公证，首次运行需要用户手动放行：

- **Windows SmartScreen**：出现“Windows 已保护你的电脑”时，点 **更多信息 → 仍要运行**。
- **macOS Gatekeeper**：若提示“无法打开，因为来自身份不明的开发者”，可执行
  `xattr -d com.apple.quarantine <app>` 后重新打开，或在访达中**右键 → 打开**并确认。

## macOS 10.13 老系统兼容版

**适用范围：Intel 芯片（amd64）、macOS 10.13.x 的 Mac。Apple Silicon（M1/M2/M3）无法运行 10.13，不支持本兼容版。**

常规 macOS 构建用的是 Go 1.26 + Wails v3.1.0，在 10.13 上会直接报两类错误：

1. `built for Mac OS X 12.0` —— Go 1.25+ 链接器把 Mach-O 的 `LC_BUILD_VERSION.minos` 硬编码为 12.0；
2. `dyld: Symbol not found: _SecTrustCopyCertificateChain` —— Go 1.25+ 标准库 `crypto/x509` 引用了 10.15 才有的符号。

因此单独提供一条构建路线：**Go 1.22.5（minos=10.13.0，且不含该符号）+ purego 无 cgo 交叉编译 Wails v3 桌面壳**。在 Windows（Git Bash）上即可完成，无需 macOS 主机。它只影响老系统兼容产物，**不改变** Windows 桌面壳、CLI 以及桌面模块默认的 `go.mod` 依赖版本，也不改动任何 `.go` 业务源码。

构建步骤：

```bash
# 默认使用 D:/Program Files/Go/bin/go.exe（Go 1.22.5）；
# 其他机器可用 GO_LEGACY=/path/to/go1.22.5/bin/go 指定。
bash desktop/scripts/build-macos-legacy.sh
```

脚本会：复制桌面源码和 Wails v3.1.0 到临时目录 → 应用 `desktop/patches/` 下两处补丁（`rand.Text()` / `slog.DiscardHandler` 这两个 Go 1.24+ API 降级到 Go 1.22 可用）→ 降级临时 `go.mod`（**仅 patch 两个 `.go` 文件不够**：Wails v3.1.0 的 `go.mod` 声明 `go 1.26.0` + `toolchain go1.26.10`，且 purego / x/sys / x/term / x/tools / x/mod / x/net / x/text 都要求 go≥1.25，必须一并降到 1.22 兼容版本，否则 Go 1.22.5 报 `module ... requires go >= 1.26.0`）→ 交叉编译 → Python 解析 Mach-O 自检 `minos=10.13.0` 且无 `SecTrustCopyCertificateChain` 符号 → 用 `desktop/Info-legacy.plist`（`LSMinimumSystemVersion=10.13`）组装 `desktop/dist/govpn-desktop-legacy.app`（内含 `Contents/MacOS/govpn-desktop` 与提权后端 `Contents/MacOS/govpn`）→ 生成 `desktop/dist/govpn-desktop-legacy-macos-amd64.zip` 一份（同时在仓库根 `dist/` 留一份发布副本）。脚本幂等，重复执行会先清理旧产物；排查构建失败时可用 `CLEAN_WORKDIR=0` 保留临时源码副本。

提权后端来源按优先级：`DAEMON_BIN` 指定路径 → `build/govpn-darwin-amd64` → 从 `dist/govpn-macos-amd64.zip` 解出 `govpn`；三者都没有时脚本会明确提示，产出不含后端的 `.app`（可运行时用 `GOVPN_DAEMON_EXE` 指定）。

首次运行同样未签名，需去隔离：

```bash
xattr -d com.apple.quarantine /path/to/govpn-desktop-legacy.app
```

或在访达中**右键 → 打开**并确认。连接时系统会弹管理员账号密码框（`osascript ... with administrator privileges`），属预期行为。

限制：**仅 amd64 单架构，Apple Silicon 不支持 10.13**；`Info-legacy.plist` 只把最低系统版本标成 10.13，不再往回支持 10.12 及以下。zip 内附 `README-legacy.txt` 说明提权、隔离属性与架构限制。

## 安全说明与凭据纪律

- **两个独立凭据，不要混淆**（提权密码用于启动 daemon，VPN 连接密码用于每次连接，二者完全独立）：
  - *提权凭据*（启动 daemon 用）：Windows 的 UAC 管理员确认/密码，或 macOS 的系统账号密码。只出现在操作系统提权对话框中，壳与后端都不保存。
  - *VPN 连接凭据*（每次连接用）：点“连接”时由内联弹窗输入的账号密码。每次连接都要重新输入，不记住、不复用。
- VPN 密码的流转路径只有：内联弹窗 → `window._wails.invoke` → Go `RawMessageHandler` → 本地 IPC → `ui-daemon` 内存；随后在会话周期终点清除。
- 密码**不进入** argv、环境变量、state、日志、`POST /api/connect` 请求体或任何磁盘文件；偏好文件 `prefs.json` 只保存 server / username / route_mode 等非敏感项。
- 凭据 IPC 投递失败时弹窗返回失败且不发 `/api/connect`，托盘/页面只显示错误，不做静默重试。
