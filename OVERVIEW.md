# 交付概览 · Go 版 ocserv VPN 客户端（govpn）

## TL;DR
用 Go 重写了一个兼容 ocserv / Cisco AnyConnect 的 CLI VPN 客户端，集成 uTLS 浏览器 TLS 指纹伪装（Chrome/Firefox，对抗 JA3/JA4）与 AnyConnect User-Agent 伪装。**已支持 Windows 与 Linux 双平台**，代码全部落盘、双平台编译通过、测试全绿。

## 交付概览（v1.7 · 含 Windows + UA + 认证 + CSTP 帧 + TUN UP + 优雅断开）
| 项目 | 状态 |
| --- | --- |
| 交付状态 | ✅ 完成（离线单测层通过，可进入真机集成验收 V1-V9） |
| Windows 编译 | `go build ./...` ✅ / `go vet ./...` ✅ → `govpn.exe` 16.3 MB |
| Linux 编译 | `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...` ✅ → `govpn-linux-amd64` 16.1 MB |
| 测试 | `go test -count=1 ./...` 全绿（当前约 209 顶层测试，含 build-tag 分流；历史用例零回退） |
| QA 判定 | NoOne（Windows 优雅断开 Round 1 即收敛，含自动守卫测试锁 GOOS 分流纪律） |
| 已知限制 | 真机场景 V1-V9 未覆盖（需管理员/wintun.dll/真实网关/真实 Linux root），见下 |
| Windows 交付形态 | 1 exe + 1 签名 wintun.dll 0.14.1 amd64（不再是纯静态单二进制） |

## Windows 优雅断开修复（v1.7 · disconnect 无法停止）
Windows 上 `govpn.exe disconnect` 报 `not supported by windows`（Windows 无 SIGTERM，且连接侧 signal.Notify(SIGTERM) 也收不到）。
- **方案**：Windows 命名管道 + Unix 保持 SIGTERM。连接进程监听 `\\.\pipe\govpn_<PID>`，disconnect 连上写 `GOVPN-SHUTDOWN-v1\n`，校验后调 `s.cancel()` 走原有 `Session.Close()`→`Restore()` 优雅清理，回 ACK `OK\n`。**绝不 taskkill /F 强杀**。
- **安全**：管道名绑 PID 防串扰 + SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)` 仅 SYSTEM/管理员可连 + 命令严格匹配；四层幂等（context cancel + closeOnce + restoreOnce + Serve.stop）。
- **Linux 零回退**：Unix 分支逐字保留；GOOS 分流全封装在 `disconnectsignal/*_goos.go` build tag 文件，cmd/session 内无 `runtime.GOOS`；state 不改。
- **依赖**：`github.com/Microsoft/go-winio v0.6.2`（架构原写 v0.6.4 要求 Go 1.26 会破坏 Go≥1.21 基线，主理人核实后裁决降级；API 一致）。
- 设计文档：`ARCHITECTURE_DISCONNECT_WIN.md`；QA 本机实跑管道握手 E2E + 自动守卫测试，最终 NoOne。需真机验证全链路（本机无真实 ocserv）。

## TUN 未 UP / 路由缺失修复（v1.6 · ping 不通隧道地址）
v1.5 隧道稳定连通（持续下行数据），但 ping 不通隧道地址、看不到 TUN 网卡/路由。根因：`platform/linux.go` 全程无 `netlink.LinkSetUp()`，TUN 保持 DOWN → 内核 on-link 路由 172.25.0.0/16 带 linkdown 不可查找 → ping 走 ens33。
- **修复**：`ConfigureAddress()` 内 AddrAdd 成功后幂等调用 `bringUp()`（判 Flags&net.FlagUp，已 UP 跳过）；内核自动生成直连路由即可 ping 通 172.25.0.0/16。
- **安全红线**：本期**明确不碰 0.0.0.0/0 默认路由**——用户 SSH 远程连入，加默认路由会掐断 SSH（`/32 server 例外` 救不了 SSH 回包，架构师纠正）。默认路由全程不读不改。
- **附带修复 F2**：`AddRoutes` 在 EEXIST 时不再误记录路由（避免 Restore 误删内核/他人路由）。
- **诊断**：新增 `logNetworkState` 打印 TUP UP 状态与生效路由。
- 设计文档：`ARCHITECTURE_TUN_ROUTE.md`；QA 192 组输入矩阵验证不产生默认路由，最终 NoOne。
- **观察项（非缺陷）**：路由决策纯函数 `PlanFullTunnel` 本期未接入生产调用链（安全靠"服务端未下发 0.0.0.0/0"数据前提）；未来做全局代理时需在 AddRoutes 增加默认路由拒绝/告警 + 策略路由（ip rule）保护远程 SSH。

## CSTP 帧格式修复（v1.5 · 解决"连上即断"）
v1.4 认证/隧道/TUN 全部成功（拿到 IP），但连上 1 秒即断：`读 cstp 数据帧失败: 非法帧类型 0x53`。查证 openconnect cstp.c：0x53 是真实 CSTP 帧 magic `STF\x1` 首字节——架构初期用了自创简化帧格式 `1B type+2B len`，与协议完全不符。
- **真实 CSTP 帧**：`magic[4]=53 54 46 01` + 长度 2B 大端 + 类型 1B + 保留 1B(0) + payload；类型 DATA=0/DPD_OUT=3/DPD_RESP=4/DISCONN=5/KEEPALIVE=7/COMPRESSED=8/TERM_SERVER=9。
- **修复**：重写 cstp/frame.go 为真实 8B 头格式；DPD/DPD_RESP/KEEPALIVE 改为空 payload 8B 头帧（原发文本是错误臆造）；DTLS 帧独立化（1B type+payload，不复用 CSTP 编解码）；转发层按 frame.Type 分发（仅 DATA 写 TUN，控制帧分类处理，COMPRESSED/断开明确 fatal）；修复 session.Close 的 `file already closed` 双关。
- 设计文档：`ARCHITECTURE_CSTP_FRAME.md`；QA 2 轮回归强断言逐字节线格式、读端宽进写端严出、分发矩阵、DTLS 双向隔离、双关消除，最终 NoOne。

## 两阶段认证修复（v1.4 · ocserv 1.3.0 真正根因）
v1.3 修了 CONNECT 层，但用户实测仍 503 + 服务端 `no cookie found`，日志显示认证只拿到 `webvpncontext`（空值中间态）。查证 ocserv 官方源码 worker-auth.c 确认真正根因：
- ocserv 密码认证是**两阶段表单流程**：`GET /` 返回登录表单 + `webvpncontext`（认证 SID，中间态）；须 `POST /auth` 携带 webvpncontext 提交用户名密码；成功才下发真正的 `webvpn` session cookie；CONNECT 只认 `webvpn`，否则 `cookie_authenticate_or_exit()` 回 503。
- **旧代码把"HTTP 200 + 任意 cookie"误判为成功**，从没走 `/auth` POST → 永远拿不到 webvpn。
- **修复**：认证成功判据改为"必须有 webvpn"；实现 GET / → POST /auth（携带 webvpncontext + 用户名密码）→ 拿 webvpn 的两阶段流程；兼容 Basic Auth 直接下发 webvpn 的服务端；多步最多 3 次防循环；cert 认证同样处理。
- QA 2 轮回归：强断言 POST 携带 webvpncontext、成功判据、防循环、cookie 值不泄漏、v1.2/v1.3 不回退；最终 NoOne。

## CSTP CONNECT 503 修复（v1.3 · ocserv 1.3.0 实测反馈）
用户在 ocserv 1.3.0 上认证成功但 CONNECT 返回 503。联网核实 openconnect 官方 cstp.c 后修复 4 处：
- **CONNECT 路径**：`CONNECT /` → `CONNECT /CSCOSSLC/tunnel HTTP/1.1`（协议要求）；遇 404/405 回退 `/` 一次，503 不回退
- **cookie 分块保留**：`webvpn` 同名 cookie 按原始字节顺序拼接（不再后者覆盖前者）；支持打包行 `webvpn=P1; webvpn=P2; Path=/` + 独立行混合，引号内分号感知
- **CSTP 头补齐**：`X-CSTP-Address-Type: IPv6,IPv4`（原 IPv4）、`X-CSTP-Base-MTU:1500`、`X-CSTP-Hostname`
- **诊断增强**：非 200 时把 statusText + 全部响应头 + body 前 512 字节写进 WARN 日志和 error（默认日志可见，无需 --debug）；cookie 值脱敏为 `<elided>`
- QA 2 轮回归：Round 1 发现混合分块顺序 bug（P1P3P2），工程师修复后 Round 2 全绿（94 测试，含 5 组顺序边界加固）

## User-Agent 伪装（v1.2 增量）
- **值**：`User-Agent: Cisco AnyConnect VPN Agent`，与 uTLS 指纹伪装配套（此前 HTTP 头层是 Go 默认的 `Go-http-client/1.1`，会与 AnyConnect ClientHello 指纹矛盾而露馅）
- **覆盖 4 处 HTTP 请求**：认证 Basic GET、表单 POST、证书认证 GET、CSTP CONNECT
- **可配置**：`--useragent` 可覆盖；`EffectiveUserAgent()` 对 nil/空/纯空白配置自动回退默认值，零值 Config 也发得出正确 UA
- **验证**：`auth/useragent_test.go` 用 httptest 起本地服务器捕获真实请求头，逐个断言 4 类请求的 UA

## Windows 平台实现（本轮增量）
- **TUN**：`golang.zx2c4.com/wintun` WireGuard 官方纯 Go 绑定（MIT，CGO_ENABLED=0 可编译），L3 包模式适配 io.ReadWriteCloser，转发层零改动
- **两个库坑规避**：① 无 DeleteAdapter → OpenAdapter 复用 + 断开只 Close；② lazy DLL panic → 预检（LoadLibraryEx + 11 符号校验）+ recover 兜底，DLL 缺失不 panic
- **权限**：IsElevated() 检测 UAC 提权，非管理员退出码 3；DLL 缺失/位数错 → 退出码 6，错误含 wintun.net 下载地址
- **网络**：netsh 配地址/路由/DNS，默认路由显式 metric=1；网关/SSH 对端 /32 钉住已彻底移除（会压过 LAN 例外导致内网 ping 不通），LAN 例外经物理网关转发；Restore 逆序幂等，注入防护（接口名白名单 + IP 规范化）
- **上层零改动**：session/cmd/tunnel/cstp/auth/state 及 platform.go/linux.go/darwin.go 未改；另修复了一处**原有** Linux 编译错误（linux.go:110 指针方法调用）使 Linux 可编译
- **交付**：Makefile 加 build-windows/package-windows，scripts/package-windows.bat 打 exe+dll zip（含 SHA256）

## 需求落地情况
- ✅ 完整可用客户端：认证握手、CSTP 控制通道、DTLS 数据通道（含失败回退）、TUN 与 IP 转发
- ✅ 兼容 ocserv（AnyConnect SSL VPN 协议族：HTTPS 认证 + CSTP over TLS + DTLS）
- ✅ TLS 指纹伪装：`--fingerprint chrome|firefox`，基于 uTLS `HelloChrome_Auto`/`HelloFirefox_Auto`
- ✅ HTTP 头伪装：`User-Agent: Cisco AnyConnect VPN Agent`（`--useragent` 可覆盖），覆盖认证与 CSTP 全部 4 处请求
- ✅ CLI 单二进制：connect / disconnect / status 子命令

## 核心架构
- **平台抽象**：Linux 优先实现（water 建 TUN + netlink 配地址/路由/MTU/DNS），darwin/windows 预留桩扩展点
- **唯一 TLS 入口**：`tlsutil.Dial()`，uTLS 指纹贯穿认证与 CSTP 全部 TLS 连接
- **统一数据面**：`Tunnel` 接口抹平 CSTP/DTLS，DTLS 5s 握手超时自动回退 CSTP
- **连接生命周期**：Session 为唯一资源 owner，Close 幂等 + defer 清理 TUN/路由/DNS
- **依赖**：cobra / utls / water / netlink / pion-dtls-v2 / logrus（Go ≥ 1.21）

## 文件清单
**源码（ocserv-go-client/）**
- 根目录：`go.mod` `go.sum` `main.go` `Makefile` `README.md`
- `cmd/`：`root.go` `connect.go` `disconnect.go` `status.go`
- `config/config.go`、`model/model.go`、`logger/logger.go`
- `tlsutil/`：`fingerprint.go` `tlsconn.go`
- `auth/`：`authenticator.go` `userpass.go` `cert.go` `cookie.go`
- `cstp/`：`frame.go` `headers.go` `tunnel.go`
- `tunnel/`：`tunnel.go` `forwarder.go`
- `dtls/`：`dtls.go` `fallback.go`
- `platform/`：`platform.go` `linux.go` `darwin.go` `windows.go` `windows_dll.go` `windows_tun.go` `windows_privilege.go` `windows_netsh.go`
- `state/state.go`、`session/session.go`
- `scripts/package-windows.bat`、`README-Windows.txt`
- 测试：`cstp/frame_test.go` `cstp/headers_test.go` `config/config_test.go` `tlsutil/fingerprint_test.go` `state/state_test.go` `cmd/root_test.go` `platform/windows_test.go`（工程师14项）`platform/windows_extra_test.go`（QA补强10项）

**二进制产物**
- `govpn.exe`（Windows amd64，16.1 MB）/ `govpn-linux-amd64`（Linux amd64，15.9 MB）
- Windows 运行需随附 `wintun.dll` 0.14.1 amd64（用 `scripts/package-windows.bat` 打包为 dist zip）

**文档（deliverables/software-company/ocserv-go-client/）**
- `PRD.md`（产品经理 许清楚）
- `ARCHITECTURE.md`（架构师 高见远）
- `ARCHITECTURE_WINDOWS.md`（架构师 高见远，Windows 增量设计）
- `QA_REPORT.md`（QA 工程师 严过关，v1.1 含 Windows 验证章节）

## 修复记录（实测抓出并修复的 5 个真实缺陷）
1. `go.mod`：water 版本号末位错误（`09b8`→`09d8`），阻塞全部依赖拉取
2. `tlsutil/tlsconn.go`：`tls.Certificate` 与 `utls.Certificate` 类型不匹配
3. `dtls/dtls.go`：pion/dtls v2.2.7 无 CHACHA20 cipher 常量
4. `state/state.go`：`Save()` 建目录晚于获取锁，导致全新环境首次连接失败
5. `platform/linux.go:110`：原有 `net.IPNet{}.String()` 指针方法调用语法错误，致 Linux 无法编译（Windows 增量时发现并修复）

## 用户下一步建议
1. **Windows 运行**：以管理员身份运行 `govpn.exe`，并把签名版 `wintun.dll` 放同一目录；或用 `scripts/package-windows.bat` 打 zip
2. **连接示例**：`govpn.exe connect -s vpn.me.com -u user1 --fingerprint chrome`（密码用 `--password-stdin` 避免明文）
3. **真机验收 V1-V9**：重点验 V2（DLL 缺失退出码6不 panic）、V4（真实 TUN+路由+DNS）、V6（DTLS 不被默认路由切断）、V8/V9（强杀后适配器复用不堆积）
4. **现场联调**：用真实 ocserv 网关验证认证→CSTP→数据转发→disconnect 全链路
5. **有 gcc 环境**跑 `go test -race ./...` 做数据竞争检测；JA3/JA4 用对端抓包核对指纹

## 已知限制（未覆盖项）
真机场景 V1-V9（需管理员/wintun.dll/真实网关，离线单测已覆盖关键逻辑但真机未验）、`go test -race`（本机无 gcc）、uTLS JA3/JA4 抓包实测；Windows 仅 IPv4 full tunnel、DNS 搜索域 netsh 不支持、wintun 常被杀软误报（打包脚本打印 SHA256 供白名单）；本期不做配置文件/IPv6/代理/kill-switch/自动重连/split tunnel/MFA（PRD P2/扩展位）。
