govpn — macOS 运行说明
============================================================

本包包含两个独立架构的二进制（按芯片选择其一）：
  - govpn-macos-amd64.zip  → Intel Mac（x86_64）
  - govpn-macos-arm64.zip  → Apple Silicon（M1/M2/M3...）
每个 zip 内含：govpn（单二进制）+ 本说明。macOS 使用系统内核自带的
utun 虚拟网卡，无需任何第三方驱动或内核扩展。

------------------------------------------------------------
1. 权限要求（必须以 root 运行）
------------------------------------------------------------
创建 utun、修改路由、设置 DNS 都需要 root。请用 sudo：

  sudo ./govpn connect -s vpn.example.com -u alice --password-stdin
  # 或指定 TLS 指纹伪装 profile
  sudo ./govpn connect -s vpn.example.com -u alice --password-stdin --fingerprint chrome

非 root 运行会以退出码 3 提示“macOS 需要 sudo 运行”。

------------------------------------------------------------
2. 架构选择
------------------------------------------------------------
  uname -m
  # x86_64 → 用 amd64 版；arm64 → 用 arm64 版
也可直接“通用”验证：file govpn 应显示对应架构。
两个二进制均为静态链接（CGO_ENABLED=0），无外部 .dylib 依赖。

------------------------------------------------------------
3. 路由策略（四套均支持）
------------------------------------------------------------
  --route-mode tunnel_only          仅服务端下发网段走隧道
  --route-mode global               全局（默认路由走隧道）
  --route-mode global_exclude_lan   全局 + 固定三段 RFC1918 局域网例外
  --route-mode global_exclude_custom 全局 + 可编辑局域网例外

macOS 的 global 类与 Windows 同属“降级模式”：无按源选路能力，
采用“主表默认路由 + 服务端/32 + LAN 例外钉物理网关”，策略切换需要
重连才能完整生效（页面/CLI 会如实提示 NeedReconnect）。
安全护栏：服务端 /32 与 LAN 例外先于默认路由下发，隧道路由二次拒绝
0.0.0.0/0，避免默认路由抢占导致 SSH/控制通道掉线。建议保持一个物理
控制台会话，以便路由异常时本地恢复。

------------------------------------------------------------
4. DNS（networksetup，回退与自定义）
------------------------------------------------------------
DNS 通过 macOS 原生 networksetup 设置到“物理默认路由接口对应的网络
服务”（如 Wi-Fi/Ethernet），不改写 /etc/resolv.conf（该系统文件由
scutil 动态管理，手写无效）。
  - 连接前自动备份该服务的原始 DNS/搜索域到 ledger（首写胜出）。
  - 断开或 dns reset 时按 ledger 恢复；恢复成功才清账，失败保留待自愈。
  - 自定义 DNS：connect --dns 8.8.8.8 --dns 1.1.1.1，或运行时
    sudo ./govpn dns set 8.8.8.8 / sudo ./govpn dns reset。
  - 内置 Web 页也提供「DNS 配置」卡，可即时查看/修改/回退。
若找不到物理网关或服务映射失败，会降级为第一个启用的网络服务并在日志
Warn；多网络服务场景本期只覆盖主服务。

------------------------------------------------------------
5. 状态与日志路径
------------------------------------------------------------
macOS 无 /run 目录，程序启动时会自动把运行时目录指向 /var/run/govpn/
（等价 /private/var/run/govpn/），包括：
  state.json / diagnostics.log / dns_ledger.json / rp_filter_ledger.json
如需自定义，用环境变量覆盖（须在任何命令前设置）：
  export GOVPN_STATE_PATH=/var/run/govpn/state.json

------------------------------------------------------------
6. 后台守护 / 自动重连 / Web 管理
------------------------------------------------------------
  - -D 后台模式：Unix 分支（Setsid），与 Linux 一致。父进程等待子进程连接就绪
    （fd4 管道回写 ready，最长 30s）才报"已连接"；连不上/超时则强杀子进程、清理 PID/state
    并明确报错，命令会阻塞至连上或失败（最长约 30s），不会"假成功"。
  - 自动重连：默认开启，仅异常断线重连；--no-auto-reconnect 关闭。
    重连间隙 govpn status / govpn disconnect 仍可用。
  - Web 管理：connect --web 启动内嵌管理页（含路由策略、DNS 配置卡）。
  - dnsctl IPC 走 Unix domain socket；进程判活用 SIGTERM/KILL(pid,0)。

------------------------------------------------------------
7. 已知限制与排障
------------------------------------------------------------
  - 本期未在 macOS 真机做端到端验证（构建环境为 Windows/Linux），
    仅通过双架构交叉编译 + 纯函数单测 + 代码审查验证。首次真机使用
    请按上面步骤逐步确认。
  - 全局类策略的默认路由不写 0.0.0.0/0（macOS configd 会拒绝与物理默认
    路由冲突的 /0 添加），而是拆成两条更精确的 on-link 路由：
      sudo route -n add 0.0.0.0/1 -interface utunX
      sudo route -n add 128.0.0.0/1 -interface utunX
    二者并集覆盖整个 IPv4，自动优先于物理默认路由，且不删除物理默认路由。
    验证外网是否走隧道：route -n get www.baidu.com 的 interface 应为 utunX。
  - 配置地址后会显式补一条隧道网段 on-link 路由，使服务端隧道网关可达：
      sudo route -n add <隧道网段>/<掩码位> -interface utunX
    （如 172.25.0.0/16 -interface utun1；否则 ping 172.25.0.1 不通）
  - 崩溃残留路由需手工清理（先 sudo route -n get default 确认物理网关）：
      sudo route -n delete 0.0.0.0/1 -interface utunX
      sudo route -n delete 128.0.0.0/1 -interface utunX
      sudo route -n delete <隧道网段>/<掩码位> -interface utunX
      sudo route -n delete <其它误留网段>    # 具体网段
    切勿删除物理默认路由（interface 为 en0/en1 的 default）。
  - utun 为点对点接口，配置地址时 local/remote 均用服务端下发地址；
    转发靠 -interface 的 on-link 路由，不依赖对端网关 IP。
  - 二进制未签名/公证：从民间渠道下载时 Gatekeeper 可能拦截，可在
    “系统设置 → 隐私与安全性”里选择“仍要打开”，或自行签名公证。

------------------------------------------------------------
8. 退出码
------------------------------------------------------------
  3 = 权限不足（请 sudo）      4 = 认证/MFA 失败
  6 = 隧道/路由/DNS 配置失败   其它见日志（GOVPN_LOG_FILE 或 --log-file）
