# iOS Packet Tunnel 客户端

此工程已接入 `NetworkExtension` 的 `NEPacketTunnelProvider` 和 Rust `fuckipv6-ios-bridge`，由系统 VPN 授权管理 TUN 与路由。App 保存 `NETunnelProviderManager` 配置；Packet Tunnel 扩展承载节点运行时，通过 Rust host callback 建立 MeshOnly 系统隧道设置，并由 packet-flow pump 在 iOS 报文流和 Rust endpoint 之间转发。iOS bridge 当前拒绝 BypassMainland/GlobalProxy。桌面端的 root 服务模型不适用于 iOS。

## 工程和权限

- XcodeGen 配置：`project.yml`；App target 与 `FuckIpv6Tunnel` App Extension 均需要对应 entitlement。
- App 与扩展依赖 `group.com.lingxifox.fuckipv6` App Group；Packet Tunnel 能力需要 Apple Developer 账号启用 Network Extension capability，并给两个 target 配置匹配的 provisioning profile、bundle ID、团队和签名。
- 当前最低部署版本 iOS 17。该仓库中的团队和 bundle ID 是工程当前值；分发前必须换成发布者自己拥有且 profile 一致的标识。
- Rust 静态库由 `scripts/build-rust.sh` 在 Xcode build phase 生成。需要 macOS、Xcode、Rustup iOS 设备及 arm64 simulator targets。脚本支持 `iphoneos` 和 Apple Silicon `iphonesimulator`。

## 构建和测试

```bash
cd ios
xcodegen generate --spec project.yml --project .
xcodebuild -project FuckIpv6.xcodeproj -scheme FuckIpv6 \
  -destination 'generic/platform=iOS Simulator' build
xcodebuild -project FuckIpv6.xcodeproj -scheme FuckIpv6 \
  -destination 'platform=iOS Simulator,name=iPhone 16' test
```

在 Xcode 中设置个人开发团队和签名后，选择已授权的实体设备运行。首次启动时由系统提示 VPN 配置许可；App 通过系统 VPN 设置启停扩展。拒绝/撤销授权、切网、前后台恢复、真实双栈报文收发和系统清理必须在已签名的 iPhone/iPad 上验收，模拟器和 Rust unit tests 不能替代实机网络验证。

## 隧道生命周期

`PacketTunnelProvider` 串行化启动/停止；关闭顺序为停止 packet pump、停止节点、释放 endpoint，再清理系统网络设置。endpoint guard 会延后释放仍被线程使用的 FFI handle；设置操作超时后会阻止再次打开新隧道，迟到回调负责尝试清理。生命周期实现不能在本 Linux 工作站上用 Xcode/Apple NetworkExtension SDK 构建，相关 Swift/签名/实机验收保持未完成，见 `docs/PLATFORM_NETWORK_PRIVILEGES_TODO.zh-CN.md`。
