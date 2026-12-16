govpn for Windows —— 运行须知
================================

1) 必须以管理员身份运行
   govpn 需要创建 TUN 适配器、修改系统路由与 DNS，这些操作要求已提升的
   管理员令牌（UAC）。请右键 govpn.exe -> “以管理员身份运行”，
   或在“以管理员身份运行”的终端中执行。
   未提权时会提示“请以管理员身份运行”，并以退出码 3 退出。

2) wintun.dll 必须与 govpn.exe 放在同一目录
   本版本在 Windows 上使用 WireGuard 官方签名的 wintun.dll 作为三层（L3）TUN 驱动，
   交付形态为 “1 个 exe + 1 个 DLL”，不再是单二进制。
   - 只从官方 https://www.wintun.net/ 下载签名 ZIP（当前 0.14.1），
     取其中 bin\amd64\wintun.dll；请勿自行编译未签名 DLL（会被驱动加载拒绝）。
   - 将 wintun.dll 与 govpn.exe 放在同一目录。程序也会在 PATH 中兜底查找，
     但不建议依赖 PATH，以免加载到错误版本。
   - 必须是 amd64 版。程序会校验 PE Machine 位（0x8664）与关键导出符号；
     位数不符或 DLL 缺失会给出明确提示并以退出码 6 退出，不会崩溃。
   - 可用 certutil -hashfile wintun.dll SHA256 核对哈希，以官网公布值为准。

3) 适配器复用与残留清理
   断开连接时程序只关闭适配器句柄、恢复地址/路由/DNS，不会卸载 wintun 驱动，
   下次连接会复用同名适配器（govpn0），避免反复新建导致适配器堆积。
   若曾通过任务管理器强制结束进程，可能遗留一个无配置的“govpn0”适配器对象：
   - 设备管理器（devmgmt.msc）-> 网络适配器，找到后右键卸载；或
   - 管理员终端执行：pnputil /enum-devices /class Net 查看后按需清理。
   注意：不要卸载 Wintun 驱动本身（那会导致下次连接无法创建 TUN）。

4) 杀毒软件误报
   wintun 驱动与 VPN 类工具可能被部分杀毒软件误报为风险工具。
   若被拦截，请将 govpn.exe 与 wintun.dll 加入白名单，
   并用官方 SHA256 核对文件完整性后再放行。

5) 已知限制
   - 仅支持 IPv4 full tunnel；split tunnel 与 IPv6 本期不支持。
   - 服务端下发的 DNS 搜索域（search domain）在 Windows 下无法通过 netsh 设置，
     已忽略并在调试日志中提示。
   - 全局类策略（--route-mode global*）会把服务端 /32 与局域网例外钉在物理网关，
     再由 govpn0 承接主表默认路由；两者断开时随其他路由一并删除。
     不会额外添加网关 /32 或 SSH 对端 /32 钉住路由（那类路由会压过局域网 /16 例外导致内网不通）。
   - 若系统未找到默认网关（如纯静态地址环境），full tunnel 可能跳过默认路由，
     此时只有服务端下发的业务网段路由生效。

6) 优雅断开（推荐做法）
   在另一个「以管理员身份运行」的终端执行：
      govpn.exe disconnect
   程序会通过本机命名管道 \\.\pipe\govpn_<连接进程PID> 向连接进程发送带校验的
   断开命令，连接进程收到后走与 Ctrl+C 完全相同的清理流程：关闭数据通道、
   恢复地址/路由/DNS、清除状态文件，但保留 govpn0 适配器对象供下次复用。

   - disconnect 必须与 connect 同为管理员权限（管道仅允许 SYSTEM 与管理员连接）；
     非提权执行会被拒绝并给出明确提示。
   - 不要在任务管理器里“结束任务”强杀连接进程：那会跳过清理，遗留路由/DNS 与
     适配器对象（见第 3 节手工清理办法）。
   - 若连接进程已退出，或使用的是不带命名管道的旧版本 exe，disconnect 会给出
     “连接进程可能已退出或不支持优雅断开”的提示，请升级客户端；临时可在连接
     窗口按 Ctrl+C 断开。程序绝不会因收不到确认而自动强杀进程。
   - 断开超时（默认 10 秒）时请回到连接窗口按 Ctrl+C，不要在 Windows 上找 ps 命令。

7) 基本用法（管理员终端）

   密码输入有三种方式（任选其一）：

   a) 交互式（推荐，密码不回显、不进命令历史）：
      govpn.exe connect --server vpn.example.com --username alice --password-stdin
      回车后终端提示"密码: "，输入时不显示，输完回车即可。

   b) 明文参数（最省事，但会进入进程列表与命令历史，不建议）：
      govpn.exe connect --server vpn.example.com --username alice --password 你的密码

   c) 管道（自动化脚本用；注意 echo 在部分 shell 会带尾随空格）：
      PowerShell:  "你的密码" | govpn.exe connect -s vpn.example.com -u alice --password-stdin
      CMD:         echo|set /p="你的密码"|govpn.exe connect -s vpn.example.com -u alice --password-stdin

   注意：--password 与 --password-stdin 不能同时使用（会报参数错误并退出）。

   其它命令：
   govpn.exe status
   govpn.exe disconnect


8) v1.8 后台运行与内置 Web（Windows）

   后台运行（降级模式：DETACHED_PROCESS 自重启；父进程等待子进程连接就绪，最长 30s）：
     govpn.exe connect --server vpn.example.com --username alice --password-stdin -D

   连接就绪确认：-D 不再在启动子进程时就报告成功；子进程连上后经命名管道回写 ready，
   父进程收到才报"已连接"。若连不上/超时，父进程强杀子进程、清理 PID/state 并明确报错，
   因此命令会阻塞至连上或失败（最长约 30s），不会"假成功"。

   -D 默认开启内置 Web，默认只监听回环： http://127.0.0.1:8300/
   可用 --web=false 关闭，--listen/--port 修改监听地址端口。
   密码与 Web token 绝不会写进子进程命令行；Windows 降级路径通过一次性环境变量把
   凭据交给子进程（读取后立即清除），因此仍请不要把 token 分享给本机其它账户使用。

   token 推荐先设置环境变量 GOVPN_WEB_TOKEN（PowerShell: set / env），或使用
   --token-file 指向 0600 权限文件；--token 明文会进入进程列表，仅用于排障。
   非回环 --listen 不再强制要求 token：不配 token 也能启动，但此时 Web 无鉴权、
   任何人可访问，请仅在可信网络暴露（风险自担）；配了 token 才会启用鉴权。

   路由策略：--route-mode tunnel_only|custom|global|global_exclude_lan|global_exclude_custom
   默认 tunnel_only（等价旧版）。其中 global_exclude_lan 为固定版（三段 RFC1918
   不可编辑），global_exclude_custom 为可编辑版（内置 Web 页增删局域网例外、走物理网关）。
   global 类在本平台是降级实现：主表默认路由 + 服务端/32 + LAN 例外，
   无法完全保护 SSH 回包，请只在物理控制台旁使用，页面会给出明确红色/橙色警示并要求二次确认。

   服务化：govpn.exe service install/start/stop/run 目前是 P1 骨架（返回未启用提示），
   生产请以管理员终端运行 -D，或等待 P1 的 Windows 服务完整生命周期。
