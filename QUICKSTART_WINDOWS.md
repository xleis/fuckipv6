# Windows 客户端快速开始

`fuckipv6` 只有一个用户可执行文件，客户端界面严格只有两种运行形态：有可用桌面会话时为 Tauri 桌面界面；没有桌面会话时为 WebUI。CLI 子命令只是同一节点程序的控制接口，不是第三种客户端。

无桌面 WebUI 默认对外监听 TCP `41868`。自动 TLS 不可用时使用 `http://服务器IP或域名:41868`。没有设置所有者密码时可直接进入并配置。已设置密码时，用该密码登录。

1. 在普通 PowerShell 中构建唯一入口（不需要管理员权限）：

   ```powershell
   .\setup_windows.ps1
   ```

2. 首次安装系统网络服务时，从普通用户 PowerShell 执行安装脚本；脚本保留当前桌面用户 SID 并弹出 UAC：

   ```powershell
   .\install_windows.ps1
   ```

   这一步会创建由 SCM 管理的 LocalSystem 服务。以后连接/断开不需要管理员权限。

3. 关闭管理员终端。在仓库根目录的普通用户 PowerShell 中执行 `cargo run --release`，或直接启动发布包中的 `fuckipv6.exe`。程序会检测桌面环境并打开 Tauri 桌面界面；没有桌面会话时则启动 WebUI。不要启动 `fuckipv6-desktop.exe`，也不要以管理员身份运行桌面界面。

服务状态可用 `fuckipv6.exe service status` 查看；升级需管理员权限：`fuckipv6.exe service upgrade`。
