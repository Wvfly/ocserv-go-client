govpn 桌面端 — macOS 10.13 老系统兼容版（Intel/amd64）
================================================================

本包仅适用于 Intel 芯片、macOS 10.13.x 的 Mac。Apple Silicon（M1/M2/M3）
无法运行 macOS 10.13，请勿使用本包。

1) 安装 / 运行
   - 解压后把 govpn-desktop-legacy.app 拖到“应用程序”或任意目录，双击运行。
   - 首次运行如被 Gatekeeper 拦截（“来自身份不明的开发者”），在终端执行：

       xattr -d com.apple.quarantine /path/to/govpn-desktop-legacy.app

     然后重新打开；也可以在访达中右键点 app → 打开 → 确认。

2) 提权后端
   - app 内 Contents/MacOS/govpn 是提权后端。连接时系统会弹出账号密码框
     （osascript ... with administrator privileges），这是预期行为；
     输入当前 macOS 管理员账号密码即可，凭据不会被本程序保存。
   - 本包未签名、未公证；请勿从不可信来源获取。

3) 已知限制
   - 仅 amd64 单架构，不支持 Apple Silicon；也不支持 macOS 10.12 及以下。
   - 本包由 Go 1.22.5 + purego 构建（Mach-O minos=10.13.0），
     避免 Go 1.25+ 引入的 minos=12.0 与 SecTrustCopyCertificateChain 符号，
     因此在 10.13 上可直接启动。
   - 关闭主窗口只是隐藏，退出请用托盘菜单。
