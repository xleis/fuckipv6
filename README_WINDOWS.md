# Windows 客户端安装与权限说明

## 工作方式

客户端严格只有两种运行形态：有桌面会话时为 Tauri 桌面界面，无桌面会话时为 WebUI。两种形态共用唯一的 `fuckipv6.exe` 用户程序；CLI 子命令是同一程序的控制接口，不是第三种客户端。桌面窗口以当前登录的普通用户运行，不要以管理员身份启动。需要管理员权限的网络操作由 Windows Service Control Manager (SCM) 管理的 `fuckipv6` 系统服务执行；服务以 LocalSystem 身份创建 Wintun、配置接口地址，并仅通过 ACL 限定到安装时指定的 Windows 用户 SID 的本地命名管道接受桌面控制。

管理员权限只用于首次安装、升级或卸载服务（会触发 UAC）。运行和连接网络不需要每次提权。Wintun DLL 已内嵌在节点程序中，服务将校验后的 DLL 写入仅管理员/SYSTEM 可访问的 ProgramData 缓存，不要下载或复制第三方 `wintun.dll`。

## 从源码构建

在普通 PowerShell 中运行；构建本身不需要管理员权限：

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\setup_windows.ps1
```

脚本只构建一个用户入口 `target\release\fuckipv6.exe`；Tauri 是该程序的桌面实现，不会产生独立的 `fuckipv6-desktop.exe`。也可从仓库根目录运行 `cargo build --release`。程序使用 `crates/client/src/webui/dist` 中的共享前端资源。修改 WebUI 后，先执行 `npm ci --prefix webui` 和 `npm run build --prefix webui`。需安装 Rust、Node.js 和 Windows WebView2 Runtime。

## 安装并启动

1. 解压发布包；在普通用户 PowerShell 中运行安装脚本。它先记录当前桌面用户 SID，再请求 UAC 安装系统服务：

   ```powershell
   .\install_windows.ps1
   ```

   若从源码构建，先运行 `setup_windows.ps1`；随后仍可从普通用户 PowerShell 执行同一个 `install_windows.ps1`，脚本会自动使用 `target\release\fuckipv6.exe` 并保留桌面账号 SID。
2. 安装完毕后关闭管理员终端，从普通用户会话运行同目录的 `fuckipv6.exe`；源码构建时在仓库根目录执行 `cargo run --release`，或启动 `target\release\fuckipv6.exe`。程序按桌面环境自动显示 Tauri 界面；没有桌面会话时提供 WebUI。不要另行启动桌面外壳，也不要以管理员身份运行界面。

服务默认在系统启动时启动，节点网络的创建、连接和停止由桌面界面控制。关闭桌面窗口不会自动停止已启动的网络。查询服务：

```powershell
# 发布 ZIP 解压目录
.\fuckipv6.exe service status
# 源码仓库
.\target\release\fuckipv6.exe service status
```

## 升级、停止和卸载

在提升的 PowerShell 中执行升级或系统服务操作（会触发 UAC）；升级从当前新版本二进制替换已安装程序并保留配置：

```powershell
# release ZIP 中的节点程序
.\fuckipv6.exe service upgrade
.\fuckipv6.exe service restart
.\fuckipv6.exe service stop
.\fuckipv6.exe service start
.\fuckipv6.exe service uninstall
```

卸载会保留 `%ProgramData%\fuckipv6` 中的服务配置、身份和状态数据。确认不再需要后，才手动删除该目录。不要在任务管理器中强制结束服务以清理 Wintun；优先使用桌面端断开或 `service stop`，以便恢复地址和网络资源。

## 故障排查

- **桌面提示系统服务不可用：** 在管理员 PowerShell 执行 `fuckipv6.exe service status`；确认安装服务时指定的是当前桌面账号 SID，且服务正在运行。
- **Wintun 或地址创建失败：** 确认服务以 LocalSystem 正常运行，再从事件查看器检查 `fuckipv6` 服务错误。不要以管理员身份运行 GUI 来绕过服务故障。
- **协调服务不可达：** 检查网络配置及防火墙策略；只按实际部署需要放行协调服务端口和 P2P 流量，不要无条件开放整机入站规则。
- **共享上网：** 启用共享上网时，客户端仅为当前可执行文件、TCP `41879` 和本机虚拟局域网地址添加 Windows 防火墙入站规则，并在 L4 代理退出时删除。若需手工排查，先确认这份窄范围规则存在，不要用整机放行替代。
- **服务更新后启动失败：** 重新运行 `service status`，检查 Windows 服务事件日志。服务升级失败时安装程序会尽力恢复旧程序；在验证服务恢复前不要删除 ProgramData 数据。

## 当前平台范围

Windows 的系统服务、桌面 IPC、Wintun 双栈地址、接口 MTU 适配和 L4 共享上网数据面已接入。共享上网由节点在虚拟局域网地址上监听并直接出站拨号，不依赖内核转发或 NAT；完整 Windows 实机上的 UAC 安装/升级、重启恢复、断开回收、共享上网与普通用户桌面验收仍需在 Windows 10/11 上完成。Linux 的策略路由/DoH DNS 实现目前不等于 Windows 的全局代理实现；节点仍会拒绝 Windows 上非 MeshOnly 的路由模式与 DNS 接管配置。
