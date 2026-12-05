# 跨平台网络权限适配 TODO

目标架构：桌面窗口和用户偏好始终以当前用户运行；系统网络权限由 Linux systemd、macOS launchd、Windows SCM 或移动平台的系统 VPN 扩展承担。桌面端只经本机受限 IPC 提交现有节点命令。不能把管理员/root 身份交给整套 UI。

**整个平台项只有在对应操作系统的真实设备上通过连接、停止、重启/撤权及资源回收验收后才勾选。** 本机交叉编译、单元测试和 Android APK 构建单独列作证据，不等同于实机验收。

## 按顺序逐项处理

### 1. Linux

- [x] 让桌面端通过本机 Unix socket 控制 systemd 系统服务；根据对端 UID 授权，服务与桌面使用独立配置/状态目录。
- [x] 修复 `ProtectSystem=strict` 下 DNS 备份/锁及原子恢复所需目录访问和绑定 DNS 端口的 capability。
- [x] 普通用户连接/断开、关闭窗口后隧道持续、服务缺失诊断，以及路由规则/DNS 恢复实测。
- [ ] 若要验收 GlobalProxy/DoH 数据路径，提供可用出口节点并额外测真实流量（本次仅验证 Mesh Only 的系统资源恢复）。

### 2. Windows

- [x] 桌面 shell 改为普通用户进程，通过 SCM LocalSystem 服务的本地命名管道控制节点；管道 ACL 限定安装时绑定的账号 SID 和 LocalSystem，并拒绝远程客户端。
- [x] 服务安装/升级代码、Program Files/ProgramData 受保护目录、内嵌并校验的 Wintun DLL、双栈地址/MTU 适配与服务状态等待。
- [x] `fuckipv6-client` 与 Tauri 桌面端通过 `x86_64-pc-windows-gnu` 交叉 `cargo check`。
- [ ] 在 Windows 10/11 实机验收 UAC 安装/升级、普通用户桌面启停、服务重启/关机和双栈资源清理；确认真实 ACL 和 Wintun 驱动行为。
- [ ] 为 Windows 实现全局代理策略路由、DNS 设置/恢复及失败回滚。目前 Linux `routing`/DoH DNS 后端不能当作 Windows 支持。

### 3. macOS

- [x] 接入 launchd 系统服务和按 UID 限定的 Unix socket；新安装的数据目录受 root 管理；升级时兼容沿用旧版安装路径（尚未迁移旧数据）。
- [x] 修复 utun 自动编号、双栈帧格式、地址设置以及读任务关闭行为。
- [x] 独立 macOS 目标检查通过，覆盖实际 `tun/macos.rs` 模块；**不是整个应用/服务的完整 macOS 构建**。
- [ ] 在 Mac 实机验收 LaunchDaemon 安装/升级、普通用户启停、接口地址/路由/DNS 清理、切网与重启恢复。
- [ ] 实现并验证 macOS 全局代理的路由/DNS 变更和安全回滚。
- [ ] 对比有签名的 Network Extension 与 launchd/utun 的功能、权限和分发需求，再明确是否迁移；补齐签名/公证及安装文档。

### 4. Android

- [x] 由系统 `VpnService.prepare` 授权结果决定能否启动；服务端在每次建隧道时再次校验授权，撤权/停止时串行关闭 Rust 节点和 TUN。
- [x] 用 Host VPN callbacks 与 Rust `TunPump` 连接实际 descriptor；借用中的 JNI handle 与 stopRuntime 串行化；恢复偏好跟随实际隧道状态。
- [x] `:app:testDebugUnitTest :app:assembleDebug` 通过；Android/iOS Rust bridge 共 31 项单测通过。
- [ ] 在 Android 实机或可启动模拟器测试首次拒绝/允许/撤销、前后台、切网、进程恢复及路由/DNS 回收。本开发环境无 ADB 设备，且 `/dev/kvm` 不可用，暂不能完成设备验收。

### 5. iOS

- [x] 接入 `NEPacketTunnelProvider`、Rust bridge、系统网络设置和 packet-flow pump；启停串行化，超时后阻止重入并处理迟到回调，确保 endpoint 在 FFI 调用完成前不释放。
- [x] iOS Rust bridge 单测通过；entitlements、App Group、Rust iOS build script 与 XcodeGen target 已在工程中接线。
- [ ] 在 macOS/Xcode 主机完成 Swift / extension 构建、开发者团队签名和 provisioning profile 配置。
- [ ] 在 iPhone/iPad 实机验收 VPN 授权、双栈真实报文、停止/撤权、切网、前后台和系统网络设置清理。本开发环境没有 Apple SDK/Xcode 或实体设备。

## 验收记录

### Linux（2026-12-05）

在本机 Arch Linux 以普通用户 UID 1000 经 systemd 创建并停止临时 Mesh Only 网络。实际创建 `fk-desktop-linu`，取得 IPv4/IPv6 地址和路由；关闭桌面窗口后服务和隧道仍运行。停止后 TUN、双栈路由/规则、`resolv.conf`、`nsswitch.conf` 均恢复到基线；再次运行 smoke 脚本重复通过。服务暂停时 UI 显示诊断提示，恢复服务后桌面可重新打开。GlobalProxy/DoH 的出口流量未验收。

### Windows / macOS / 移动平台（2026-12-05）

Windows 节点与 Tauri 桌面 shell 的 x86_64 GNU 交叉检查通过，Tauri Windows release `.exe` 已成功交叉构建；没有 Windows 主机，UAC、SCM、ACL 和真实 Wintun 未验收。macOS utun 模块 Darwin 目标检查通过；完整工作区构建受限于本机缺少 Apple SDK/Apple C 工具链，launchd/utun 无法实测。Android 单测、APK 构建和 bridge Rust 单测通过，但 ADB 无设备；iOS bridge Rust 单测通过，Swift/Xcode 构建及 Network Extension 实测必须在 Mac 和 Apple 设备完成。iOS 当前系统设置明确拒绝非 MeshOnly 路由。
