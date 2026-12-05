# Windows 10/11 实机验收清单

Linux 交叉编译不能替代本清单。请在隔离的 Windows 10/11 虚拟机或测试机上，以普通用户桌面 + 显式 UAC 管理服务的模式记录结果。

## 首次安装与用户权限

- [ ] 记录 Windows 版本、架构、当前登录用户和桌面用户 SID。
- [ ] 解压发布 ZIP；确认同时包含 `fuckipv6.exe`、`fuckipv6-desktop.exe` 和 `install_windows.ps1`。
- [ ] 在非管理员 PowerShell 中运行 `./install_windows.ps1`；确认弹出 UAC，并且安装后 SCM 显示 `fuckipv6` 为 `LocalSystem` 自动服务。
- [ ] 以普通用户启动 `fuckipv6-desktop.exe`；用任务管理器确认 UI 不是提升的管理员进程。
- [ ] 使用一个未授权的本机账号尝试打开命名管道；确认被 ACL 拒绝。远程命名管道连接应被拒绝。
- [ ] 停止、断开、关闭桌面，再打开；确认节点生命周期符合界面操作，不因关闭窗口意外停止服务。

## 网络资源与恢复

- [ ] 连接双栈 Mesh Only 网络；确认 Wintun 接口、IPv4/IPv6 地址和预期路由。
- [ ] 断开网络；确认本次添加的地址和路由清理，服务退出或保留状态符合设计。
- [ ] 强制重启服务/测试机；确认无重复接口、旧地址或残留策略路由。
- [ ] 验证 P2P 和协调连接仅按部署需要通过防火墙。
- [ ] 在真实可用的出口节点存在时，验证 GlobalProxy / DNS 行为；在实现完成前将该项记为“未支持/未通过”，不能按 Mesh Only 成功推断。

## 服务升级与卸载

- [ ] 安装一个旧版测试包，再以新版管理员权限执行 `fuckipv6.exe service upgrade`；确认服务恢复、配置/身份/状态文件保留。
- [ ] 人为模拟升级中断；确认旧二进制可恢复，且服务能重新启动。
- [ ] 执行 `service uninstall`；确认服务与安装二进制删除，ProgramData 数据按设计保留。
- [ ] 检查 `%ProgramData%\fuckipv6`、`%ProgramFiles%\fuckipv6` 和 Wintun DLL cache 的 owner/DACL；确认普通用户不能写入。

## 测试记录

- Windows 版本/Build：
- 设备与架构：
- 测试账号 SID：
- 构建/包版本和 SHA-256：
- 通过项 / 未通过项：
- 事件查看器/服务日志：
- 测试日期与执行人：
