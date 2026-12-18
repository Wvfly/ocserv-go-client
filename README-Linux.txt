govpn — Linux 运行说明
============================================================

本包内含：govpn（单一静态二进制，amd64/x86_64）+ 本说明。
纯 Go 编写，CGO_ENABLED=0 静态链接，无外部 .so 依赖，CentOS 7 及以上
（glibc 2.17+）可直接运行，无需安装 gcc 或任何第三方驱动。

本包对应源码分支：feat/desktop-gui（含 GUI 桌面壳，但本 Linux 包只交付 CLI）。

------------------------------------------------------------
1. 权限要求（连接需要 root / CAP_NET_ADMIN）
------------------------------------------------------------
创建 TUN、改路由、改 DNS 需要 root。请用 sudo 或赋予 CAP_NET_ADMIN：

  sudo ./govpn connect -s vpn.example.com -u alice --password-stdin
  # 指定 TLS 指纹伪装 profile（对抗 JA3/JA4）
  sudo ./govpn connect -s vpn.example.com -u alice --password-stdin --fingerprint chrome

非 root 运行会以退出码提示权限不足。仅查看状态/断开等操作无需 root。

------------------------------------------------------------
2. 架构与二进制
------------------------------------------------------------
  uname -m
  # x86_64 → 本包 amd64 版适用
  file govpn   # 应显示 ELF 64-bit, x86-64, statically linked

------------------------------------------------------------
3. 路由策略（四套均支持，Linux 主表方案）
------------------------------------------------------------
  --route-mode tunnel_only            仅服务端下发网段走隧道
  --route-mode global                 全局（默认路由走隧道）
  --route-mode global_exclude_lan     全局 + 固定三段 RFC1918 局域网例外（默认）
  --route-mode global_exclude_custom  全局 + 可编辑局域网例外

Linux 采用 netlink 主表默认路由方案（已弃用早前的 PBR/ip rule 方案）：
服务端 /32 与 LAN 例外先钉物理网关，最后下发 `default dev govpn0 metric 50`。
下发顺序严格：先 rp_filter=loose，再服务端/32 + LAN 例外，最后默认路由；
断开按逆序恢复。安全护栏：隧道默认路由仅限主表 + /0 + 无网关 + 指向 TUN，
四重硬闸保证绝不误删用户物理默认路由。

------------------------------------------------------------
4. rp_filter 严格模式自愈
------------------------------------------------------------
strict rp_filter（=1）会丢弃非对称流导致断网。连接时仅把值为 1 的项
（all + 物理口 + TUN）改为 loose（=2），原值落盘
/run/govpn/rp_filter_ledger.json；断开/清理时按账本幂等恢复。
无账本时只告警、不覆盖用户配置。启动自愈仅在 PID 明确已退出时恢复 sysctl。

------------------------------------------------------------
5. DNS（备份/恢复 /etc/resolv.conf，支持自定义 + 回退）
------------------------------------------------------------
  - 连接前备份 DNS 到 ledger（首写胜出），断开或 dns reset 时按账本恢复；
    恢复成功才清账，失败保留待自愈。
  - 自定义 DNS：connect --dns 8.8.8.8 --dns 1.1.1.1，或运行时
    sudo ./govpn dns set 8.8.8.8 / sudo ./govpn dns reset。
  - 内置 Web 页也提供「DNS 配置」卡，可即时查看/修改/回退。
注意：systemd-resolved 环境可能外部覆盖 /etc/resolv.conf，属已知限制。

------------------------------------------------------------
6. 后台守护 / 自动重连 / Web 管理
------------------------------------------------------------
  - -D 后台模式：子进程 setsid 脱离终端常驻；父进程等待子进程连接就绪
    （fd4 管道回写 ready，最长 30s）才报"已连接"；连不上/超时则强杀子进程、
    清理 PID/state 并明确报错，不会"假成功"。
  - 自动重连：默认开启，仅异常断线重连（用户主动断开不重连）；
    --no-auto-reconnect 关闭；指数退避 1s→2s→4s…封顶，最大 5 次后放弃。
    重连间隙 govpn status / govpn disconnect 仍可用。
  - Web 管理：connect --web 启动内嵌管理页（路由策略、DNS 配置卡、实时流量）。
    默认 127.0.0.1:8300，--listen / --port 可改。
  - 推荐 systemd 服务化：govpn.service 用 Type=simple 跑前台，
    journald 收日志；检测到 INVOCATION_ID 时 -D 自动忽略，避免双重脱离。

------------------------------------------------------------
7. 状态与日志路径
------------------------------------------------------------
默认运行时目录 /run/govpn/（常在 tmpfs 上，重启即清空）：
  state.json / govpn.log / diagnostics.log / dns_ledger.json / rp_filter_ledger.json
如需持久化日志，用 --log-file 指定路径，或设置：
  export GOVPN_STATE_PATH=/var/lib/govpn/state.json

------------------------------------------------------------
8. 断网急救（策略切换后 SSH 连不上）
------------------------------------------------------------
优先在本机物理控制台执行：

  sudo ./govpn rescue                 # 进程已退出：按诊断快照精确清理残留
  sudo ./govpn rescue --force         # 进程活着但已断网：强制清理（会断开连接）

rescue 只删本项目专用资源，主表默认路由永不删除；默认拒绝在进程存活时执行
以保护活跃连接，--force 需显式确认。

不依赖新二进制的手工恢复（按现场 ip rule show 实际 IP 替换）：

  sudo ip rule del from <物理IP>/32 table 100 priority 100
  sudo ip rule del from <隧道IP>/32 table 101 priority 101
  sudo ip route flush table 100
  sudo ip route flush table 101

复核：ip rule show；ip route get 8.8.8.8 from <物理IP> 应仍返回物理网卡出口。

------------------------------------------------------------
9. 已知限制
------------------------------------------------------------
  - 证书校验默认开启；--insecure 仅排障，生产请用 --ca-file。
  - MFA/challenge 暂不支持；DTLS 协商失败会 Warn 并回退 CSTP。
  - IPv6、代理、kill-switch 暂未实现。
  - 本机（Windows 交叉编译环境）无法实跑 *_linux_test.go；
    核心判据已抽到无 build tag 文件在本机实跑验证通过。
