# govpn — ocserv/AnyConnect SSL VPN 客户端（Go + uTLS）

纯 Go 实现的命令行 VPN 客户端，兼容 ocserv（Cisco AnyConnect SSL VPN 协议族），
在完整连接能力之上集成 [uTLS](https://github.com/refraction-networking/utls) 浏览器指纹伪装，
兼顾“连得上”与“藏得住”。

## 特性

- **完整协议栈**：HTTPS 认证（ocserv 两阶段表单流程：GET / → POST /auth，取得 webvpn session cookie）→ CSTP 控制通道 → TUN/IP 转发。
- **TLS 指纹伪装**：`--fingerprint chrome|firefox` 使用 uTLS 的 `HelloChrome_Auto` / `HelloFirefox_Auto`
  最新通用 profile，认证与 CSTP 所有 TLS 连接共用同一指纹，对抗 JA3/JA4 识别。
- **可选 DTLS 数据通道**（P1）：`--dtls` 尝试 UDP DTLS 高性能通道，5s 内协商失败自动回退 CSTP，连接不中断。
- **平台抽象**：TUN/路由/DNS 全部经 platform 层，Linux 完整实现，macOS/Windows 预留桩扩展点。
- **状态管理**：`connect/status/disconnect` 生命周期管理，断开逆序恢复 DNS/路由/地址，无残留。
- **可观测**：`--debug` 覆盖 auth/cstp/dtls/tun/fwd 各阶段分级日志。

## 构建

需要 **Go ≥ 1.21**；Linux 运行连接需要 **root** 权限（或 `CAP_NET_ADMIN`）。
全部依赖为纯 Go，`CGO_ENABLED=0` 可产出单文件静态二进制，不依赖系统 gcc（CentOS 7 的 gcc7 不是瓶颈）。

```bash
git clone <repo> && cd ocserv-go-client
go mod tidy

# 当前平台
make build                 # 产出 ./govpn

# 三平台交叉编译（产出 build/ 下）
make cross-build

# Windows 专用构建与打包（详见下方“Windows”小节）
make build-windows
make package-windows

# 测试与静态检查
make test
make vet
```

手动构建等价命令：

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o govpn .
```

### Windows

Windows 平台已完整实现，交付形态为 **1 个 `govpn.exe` + 1 个官方签名 `wintun.dll`**（不再是单二进制）。

```powershell
# 构建 exe（CGO_ENABLED=0，纯 Go，无需 gcc）
make build-windows

# 从 https://www.wintun.net/ 下载官方 0.14.1 签名 ZIP，
# 解压取 bin\amd64\wintun.dll 放到项目根目录后打包：
make package-windows          # 产出 dist\govpn-windows-amd64.zip

# 运行：必须以管理员身份（右键“以管理员身份运行”，或管理员终端）
.\govpn.exe connect --server vpn.example.com --auth userpass --username alice --password-stdin
```

运行时 `wintun.dll` 必须与 `govpn.exe` 同目录；非管理员运行退出码 3、DLL 缺失/位数错误退出码 6。
随包分发的 `README-Windows.txt` 含 DLL 校验与适配器手工清理说明。

## 用法

```bash
# 用户名密码认证 + Chrome 指纹（密码从 stdin 读入）
echo -n 'your-password' | sudo ./govpn connect \
  --server vpn.example.com \
  --auth userpass \
  --username alice \
  --password-stdin \
  --fingerprint chrome

# 证书认证 + Firefox 指纹 + 启用 DTLS + 调试日志
sudo ./govpn connect --server vpn.example.com:443 \
  --auth cert --cert client.crt --key client.key \
  --fingerprint firefox --dtls --debug

# 自建 CA / 跳过校验
sudo ./govpn connect -s vpn.example.com -u alice --password-stdin \
  --ca-file /etc/ssl/certs/company-ca.pem
sudo ./govpn connect -s vpn.example.com -u alice --password-stdin --insecure

# 查看状态 / 断开（Windows 下 disconnect 需以管理员身份运行）
./govpn status
./govpn disconnect
```

> 断开既可在另一终端执行 `govpn disconnect`，也可在连接终端按 `Ctrl-C`（SIGINT）。
> 两者都走同一套清理链路：`cancel()` → `Session.Close()` → `platform.Restore()`，
> 逆序恢复 DNS/路由/地址并保留适配器对象，**绝不强杀进程**（强杀会残留适配器/路由/DNS）。
>
> - **Linux / macOS**：`disconnect` 向连接进程 PID 发 `SIGTERM`，由其既有信号监听触发清理。
> - **Windows**：`disconnect` 通过本地命名管道 `\\.\pipe\govpn_<PID>` 发送带校验的断开命令并等待 ACK；
>   管道仅允许 SYSTEM/管理员连接，两端须同为管理员终端。旧版本连接进程（无管道监听）会给出明确
>   升级/Ctrl+C 提示，不会退化为强杀。详见 `README-Windows.txt`。

## 参数

| 参数 | 子命令 | 必填 | 默认 | 说明 |
| --- | --- | --- | --- | --- |
| `--server, -s` | connect | 是 | - | 网关地址 `host[:port]`，默认端口 443 |
| `--auth` | connect | 否 | userpass | 认证方式：`userpass` / `cert` |
| `--username, -u` | connect | 条件必填 | - | 用户名（userpass 必填） |
| `--password-stdin` | connect | 否 | 关闭 | 从标准输入读密码，避免命令行明文 |
| `--cert` | connect | 条件必填 | - | 客户端证书 PEM（cert 必填） |
| `--key` | connect | 条件必填 | - | 客户端私钥 PEM（cert 必填） |
| `--fingerprint, -f` | connect | 否 | chrome | 指纹 profile：`chrome` / `firefox` |
| `--dtls` | connect | 否 | 关闭 | 启用 DTLS 数据通道（失败回退 CSTP） |
| `--ca-file` | connect | 否 | 系统 CA | 自定义服务端 CA（PEM 优先） |
| `--insecure` | connect | 否 | 关闭 | 跳过服务端证书校验（不推荐） |
| `--mtu` | connect | 否 | 1406 | 隧道 MTU |
| `--debug, -d` | 通用 | 否 | 关闭 | Debug 级日志 |
| `--config` | 通用 | 否 | - | 配置文件路径（P2 预留，当前忽略） |

## 退出码

| 码 | 含义 |
| --- | --- |
| 0 | 成功 |
| 1 | 通用/未知错误 |
| 2 | 参数校验失败 |
| 3 | 权限不足（需 root/CAP_NET_ADMIN） |
| 4 | 认证失败（含 MFA/challenge 不支持） |
| 5 | 网络/连接错误 |
| 6 | 隧道/TUN 建立失败 |
| 7 | 平台不支持 |

## 平台支持

| 平台 | 状态 |
| --- | --- |
| Linux | 完整实现与验收目标（water TUN + netlink + resolv.conf） |
| macOS | 扩展点桩，返回“平台不支持” |
| Windows | 完整实现（需管理员权限 + 随附官方签名 wintun.dll；1 exe + 1 DLL 交付） |

## 连接 503 排查（ocserv 认证成功但隧道建不起来）

若日志出现 `CSTP CONNECT 失败: ... HTTP 503`，请看紧随其后的 `CONNECT 失败诊断` 警告行：

- `body="..."` 是服务端给出的真实拒绝原因；若服务端日志是 `no cookie found`，说明 CONNECT 没带上有效的 `webvpn` cookie；
- `headers={...}` 是服务端完整响应头（Cookie 值显示为 `<elided>`，只看头名与状态）；
- **认证阶段最关键**：`--debug` 下看 `stage=auth` 的 `认证步骤` 行，正常应看到两步：
  - `method=GET ... cookies=[webvpncontext] hasWebvpn=false`（取得认证 SID）
  - `method=POST url=.../auth ... cookies=[webvpn] hasWebvpn=true`（提交表单后取得真正的 session cookie）
  - 若只有 GET、没有 POST，或始终 `hasWebvpn=false`，说明两阶段认证没走通（旧版 bug 会把仅 webvpncontext 误判成功）。

> 注意：日志只显示 cookie **名字**、不显示值（`hasWebvpn` 判断的是否存在非空 `webvpn`），这是脱敏设计，不是 cookie 丢失。

CONNECT 默认走 `/CSCOSSLC/tunnel`，若服务端只认根路径会自动回退（日志可见 `路径回退`）。

## 已知限制

- **证书校验默认开启**；`--insecure` 仅用于排障。生产环境请用 `--ca-file`。
- **DTLS 为 P1**：cipher/session-id 与不同 ocserv 版本的兼容性需在真实网关实测（pion/dtls）；
  任何协商失败会 Warn 并回退 CSTP，不影响主连接。
- **MFA/challenge 本期不支持**：认证层预留 `ChallengeResponder`，默认返回明确错误（退出码 4）。
- **full tunnel only**：split tunnel 仅预留数据结构（`Excluded`/`Route`），本期不生效；
  IPv6、代理、kill-switch、自动重连、配置文件均为 P2 扩展位。
- **DNS 改写**：Linux 以备份/恢复 `/etc/resolv.conf` 为主，`systemd-resolved` 环境可能被外部覆盖。
- **状态文件路径**：默认 `/run/govpn/state.json`，可用环境变量 `GOVPN_STATE_PATH` 覆盖（便于测试）。
- **Windows 非单二进制**：依赖官方签名 `wintun.dll`（需与 exe 同目录），0.14.1 amd64 版从 https://www.wintun.net/ 获取；
  DLL 可能被部分杀软误报，请用官网 SHA256 核对并加白名单。
- **Windows 适配器残留**：断开只关句柄、不卸载驱动，正常重复连接会复用同名适配器；
  任务管理器强杀等异常终止可能遗留适配器对象，可按 `README-Windows.txt` 用 `devmgmt.msc` / `pnputil` 手工清理。
- **Windows DNS 搜索域**：服务端下发的 search domain 无法通过 netsh 设置，已忽略（Debug 日志提示）；仅 IPv4 full tunnel。


## v1.8 后台守护与内置 Web 管理页

### 后台运行（Linux / Windows）

```bash
# Linux：父进程启动后立即返回，子进程脱离终端常驻；-D 默认开启内置 Web
govpn connect -s vpn.example.com -u alice --password-stdin -D

# 前台也开 Web；-d（debug）与 -D（daemon）大小写区分、可同时用
govpn connect -s vpn.example.com -u alice --password-stdin --web -d

# 关闭 Web / 自定义监听
govpn connect -s ... -u alice --password-stdin -D --web=false
govpn connect -s ... -u alice --password-stdin -D --listen 127.0.0.1 --port 9000
```

Linux 也推荐直接用 systemd（govpn.service，Type=simple 跑前台，journald 收日志）；
检测到 INVOCATION_ID 时 -D 会被自动忽略，避免双重脱离。Windows 的 -D 是降级实现
（DETACHED 自重启），生产服务化能力列入 P1。

### Web 管理页

默认 http://127.0.0.1:8300/ ，页面与连接同进程，单二进制内联（go:embed），无外部资源。
页面可查看连接状态/流量曲线、切换四种路由策略、增删路由并即时看到应用状态。

token 注入优先级：GOVPN_WEB_TOKEN（推荐） > GVPN_TOKEN（兼容别名） >
--token-file（0600 文件） > --token（明文，会出现在进程列表，仅用于排障）。

```bash
GOVPN_WEB_TOKEN=s3cr3t govpn connect -s ... -u alice --password-stdin -D
govpn connect -s ... -u alice --password-stdin -D --token-file /etc/govpn/token
```

- 未配置 token 时接口免鉴权（任何人可访问，请仅在可信网络暴露）；配置 token 后启用 Bearer/Cookie 鉴权。监听任意地址（含 0.0.0.0）都不再强制要求 token，是否鉴权由使用者自行选择、风险自担。
- 登录后使用 Bearer Header（主）或 httpOnly Cookie；接口统一 code/data/message 信封。
- 管理接口有令牌桶限流（默认 60 req/min/IP）；不提供 HTTPS，远程访问请前置反代或 SSH 隧道。

### 路由策略（--route-mode）

| 模式 | 行为 | SSH 风险 |
| --- | --- | --- |
| tunnel_only（默认，等价 v1.7） | 只把服务端下发网段写入隧道 | 低 |
| custom | 以上者为起点，页面可增删具体网段 | 低 |
| global | Linux 用 ip rule + 独立 table 按源选路，主表默认路由不动 | 高危：页面二次确认；服务端 /32 只保护控制通道，不保护 SSH 回包 |
| global_exclude_lan | 在 global 基础上把 RFC1918 三段钉住物理网卡 | 中高危：SSH 来源需在例外列表内 |

红线：非 global 策略永不产生 0.0.0.0/0；AddRoutes 会拦截服务端误下发的裸默认路由。
Windows 无按源选路能力，global 类降级为主表默认路由 + 网关/LAN/SSH 对端例外，
页面标注无法完全保护 SSH 回包，请仅在物理控制台旁操作。

### Linux 断网急救（含进程存活但断网）

策略切换后若 SSH 连不上，优先在**本机控制台**执行：

```bash
govpn rescue                 # 进程已退出时：按诊断快照精确清理残留 rule/table/路由
govpn rescue --force         # 进程还活着但网络已断：强制清理（会断开当前连接，风险自负）
```

`rescue` 只删本项目专用资源（table 100/101、快照记下的 /32 源 rule），
主表默认路由永不删除；默认拒绝在进程存活时执行以保护活跃连接，`--force` 需用户显式确认。

**不依赖新二进制的手工恢复**（当前这台断网机器立即可用；在物理控制台执行）：

```bash
# 按现场 ip rule show 中的实际 IP 替换；下面示例对应 192.168.146.129（物理 IP）/ 172.25.7.186（TUN IP）
ip rule del from 192.168.146.129/32 table 100 priority 100
ip rule del from 172.25.7.186/32 table 101 priority 101
ip route flush table 100
ip route flush table 101
```

以上命令只删除本项目专用的 rule 与独立路由表，不触碰 main 表默认路由和他人规则，安全幂等。
执行后用 `ip rule show`、`ip route get 8.8.8.8 from 192.168.146.129` 复核：
后者应仍返回 `dev ens33 via <物理网关>`（即 SSH 回包出口未被隧道劫持）。

### 服务化骨架

govpn service install/start/stop/run 已注册但为 P1 骨架：非 Windows 返回平台不支持提示，
Windows 返回未启用提示（svc.Run/Execute 骨架已编译通过）。Linux 请用 -D 或 systemd。
