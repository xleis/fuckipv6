# W16 Android 页面挂载清单

> 状态：**导航契约里的 14 个页面全部挂载真实数据面**（2026-11-21）。`FuckIpv6App`/`MainActivity` 接收
> `settings`/`fileBrowse`/`fileBrowseActions`/`transfers`/`members`/`joinRequests`/`invitations` 以及
> `peers`/`activity`/`traffic`/`logs`/`identity`/`networks`/`routing`/`localExit`/`exitSelections`/`topology`/`blacklist`，
> 由 `SurfaceResolver` 与各自的 bridge 切片驱动；首次启动走 `OnboardingProjection` + `OnboardingPage` 引导。
> 仍未完成的是**真机**项（SAF 选择器交互、真机上传下载、VpnService 包转发与前台服务、进程被杀后恢复），
> 它们属于 W16-02/W16-04 的剩余验收，本清单不声称覆盖。

## 1. 已就绪的制品

| 制品 | 作用 | 测试 |
|---|---|---|
| `bridge/NodeApiConfig`、`HttpSnapshotSource`、`SnapshotJsonParser` | 快照读取与切片（File/Relay/Coordinator/网络标签/peers 原始对象） | `NodeBridgeTest`、`SnapshotJsonParserTest`、`RelaySnapshotParseTest`、`CoordinatorSnapshotParseTest` |
| `bridge/CommandJson`、`NodeCommandClient`、`NodeCommandBridge` | 命令提交与操作终态跟随（只认终态 `succeeded`） | `CommandBridgeTest` |
| `bridge/EventStream`、`NodeEventStream` | SSE 事件触发权威刷新 | `EventFrameParserTest` |
| `bridge/AdminRecoverySurface` | 管理员恢复提交/状态/列表/撤销/执行 | `AdminRecoverySurfaceTest` |
| `bridge/MemberSurface`、`MemberLifecycle`、`JoinRequestSurface`、`InvitationSurface` | 成员目录、生命周期、加入申请（含批量审批）、邀请 | `MemberSurfaceTest`、`MemberLifecycleTest`、`JoinRequestSurfaceTest`、`InvitationSurfaceTest` |
| `bridge/BlacklistSurface` | 客户端黑名单查询/封禁/解除 | `BlacklistSurfaceTest` |
| `bridge/RoutingSurface` | 路由摘要与 `update_routing` 热更新 | `RoutingSurfaceTest` |
| `bridge/ExitSurface` | 本机 Exit 能力（两侧同意分离）与 `set_local_exit_capability`、Exit 选择 | `ExitSurfaceTest` |
| `bridge/PeersSurface`、`TrafficSurface`、`ActivitySurface`、`LogsSurface`、`IdentitySurface`、`NetworksSurface`、`TopologySurface` | 只读观察面；隐藏字段保持 `null` 并显示「已按隐私策略隐藏」 | `PeersSurfaceTest`、`TrafficActivitySurfaceTest`、`LogsIdentitySurfaceTest`、`NetworksSurfaceTest`、`TopologySurfaceTest` |
| `bridge/FileBrowse`、`ui/FileWorkspaceState`、`ui/FileBrowseController` | 只读 File 浏览（目标/目录/分页/过期守卫） | `FileBrowseTest`、`FileWorkspaceStateTest`、`FileBrowseControllerTest` |
| `bridge/FileTransfer`、`ui/FileTransferController`、`bridge/DownloadFetcher`、`ui/DownloadSaver`、`platform/SafDocuments` | 上传/下载启动、暂停/恢复、token 下载落盘、SAF 文档写入与失败删除 | `FileTransferTest`、`FileTransferControllerTest`、`DownloadSaverTest` |
| `ui/SettingsProjection`、`ui/SettingsPage`、`ui/OnboardingProjection`、`ui/OnboardingPage` | 节点连接设置与首次启动引导 | `SettingsProjectionTest`、`OnboardingProjectionTest` |
| `ui/FileBrowsePanel`、`ui/AppSurfaces`、`SurfaceResolver` | 面板渲染与 bridge→页面数据解析 | `FileProjectionTest`、`AppSurfacesTest` |
| `service/TunnelState`、`TunnelEngine`、`FuckIpv6VpnService` | 隧道状态机与 VpnService 外壳（未绑定 seam 时失败关闭） | `TunnelStateTest`、`TunnelEngineTest` |

## 2. 挂载顺序与完成情况

1. ~~设置页~~：已完成 — `pageId == "settings"` 渲染 `SettingsPageContent`，保存/清除写本机偏好后 `recreate()`。
2. ~~File 浏览面板~~：已完成 — 目标选择/进入目录/上级/加载更多/刷新接到 `FileBrowseController`。
3. ~~传输列表~~：已完成 — 上传走 `ActivityResultContracts.OpenDocument`，下载走 `CreateDocument` + `SafDownloadSink`，
   失败删除部分写入的文档；`Uri` 只在 `platform/SafDocuments` 里处理。
4. ~~成员页~~：已完成 — 数据来自 `MemberSurface.listCommand(networkId)`；未拿到结果前显示「未观察」。
5. ~~事件驱动~~：已完成 — `MainActivity` 跑 `NodeEventStream`，刷新走同一套权威读取，没有第二套轮询判定。
6. ~~只读观察面~~：已完成 — peers/traffic/activity/logs/identity/networks/topology 全部由快照切片投影。
7. ~~可写治理~~：已完成 — 成员生命周期、加入申请（单个 + 批量）、邀请、黑名单、路由热更新、本机 Exit 开关、
   管理员恢复全流程；每次写操作都以节点答复为准，必要时重读快照。

## 3. 挂载时的硬性要求

- 页面数据只能来自 `SurfaceResolver.resolve(...)` 或对应 bridge 切片；不得在 Compose 里推导「可执行/成功」。
- 任何 `null` 切片都必须落到「未观察/不可用」状态，不能填默认值冒充实时数据；**隐藏字段与缺失字段必须区分**。
- 动作按钮只在回调非空且后端可用时启用；提交成功后以服务端返回的投影/快照为准，不用表单意图改本地状态。
- 新增字符串必须同时加入 zh-CN 与 en；能复用 `file.page.*` / `state.*` / `identity.hidden` 的不要新造。
- 运行时拼出来的键（`activity.action.<x>`、`state.capability.<x>`）必须走 `translateOr`，否则缺键会把键名打到屏幕上。
- 提交前跑：`:app:testDebugUnitTest`、`:app:lintDebug`、`:app:assembleDebug`、`scripts/check-docs.py`、
  `python3 scripts/check-android-i18n.py`、`python3 scripts/check-surface-state-parity.py`。

## 4. 验证基线（2026-11-21）

在 HEAD（不含其他会话未提交的 gpui/Tauri 改动）实测：

- `:app:testDebugUnitTest` → **196 项通过 / 0 失败**
- `:app:lintDebug`、`:app:assembleDebug` → 通过
- `scripts/check-android-i18n.py` → passed（165 个字面量键，0 问题）
- `scripts/check-surface-state-parity.py` → passed（Android 14 / WebUI 13 / 目录 14）
- `scripts/check-docs.py` → passed

真机项（SAF 选择器交互、真机传输、VpnService 包转发与前台服务、进程被杀/重启后的恢复）不在本清单内，
仍是 W16-01/W16-02 的剩余验收。

## 5. 真机验收矩阵（未执行，不得勾选）

这一节列出只有真机能证明的项目；本仓库目前**没有**这些证据，W16-02/W16-04 因此保持未完成。

隧道入口已于 2026-11-26 接线（概览页启停按钮 → `VpnService.prepare` 授权 → 前台服务 → `TunnelStateStore.updates` 回显），因此下面的场景现在**可以**在真机上执行，不再是“没有入口可测”。在没有绑定数据面的构建里，控制面显示 `UNAVAILABLE` 而不是给一个点了会立刻失败的按钮。

| 场景 | 判定标准 | 现状 |
|---|---|---|
| VpnService 建立与撤销 | `Builder.establish` 返回接口、`onRevoke` 后状态回到 `Stopped` 且通知消失 | 未执行 |
| 真实报文转发 | 设备经 TUN 访问网络，节点侧看到对应流量计数增长 | 未执行 |
| 前台服务存活 | 锁屏 / 切后台 10 分钟后隧道仍在，通知可停止 | 未执行 |
| 进程被杀后恢复 | 强杀进程再打开，隧道状态与 UI 一致且不残留接口 | 未执行 |
| 重启后恢复 | 设备重启后不自动接入（需显式启动），残留接口/路由已清理 | 未执行 |
| SAF 上传 | `OpenDocument` 选择文件后上传成功，`displayName` 正确 | 未执行 |
| SAF 下载 | `CreateDocument` 落盘，中断后不留下半截文件 | 未执行 |
| 深色模式 | 系统切换深色后界面可读（需先定义深色调色板） | 未实现 |

## 6. 跨端文件回归

`RealNetworkExitAndFileE2eDeviceTest#vpnExitFileAndLifecycleE2e` 默认跳过；仅在
传入 `e2e_coordinator_url` 时运行。测试只接受 `.handoff` 与 `.handoff.test` 包，且拒绝使用已有节点数据的安装。
x86_64 模拟器可用 `ANDROID_NATIVE_ABI=x86_64 scripts/build-android-native.sh` 构建 JNI，
再运行 `./gradlew -Pw16Isolated=true :app:assembleDebug :app:assembleDebugAndroidTest`（在 `android/` 下）。
从仓库根目录通过 `scripts/with-android-vpn-fixture.sh <serial> -- <运行脚本>` 执行：运行脚本使用
`ANDROID_SERIAL` 选定设备，在 Android 用户 0 安装两个隔离 APK、授予通知权限并执行有超时的测试。
请保持亮屏解锁并在系统弹窗确认测试 VPN。宿主包装脚本拒绝接管已有隔离安装或活动 VPN；退出时卸载
本次安装的两个测试包并核验无活动 VPN，不卸载正式包。调用脚本仍负责回收自己建立的 `adb reverse` 和 Linux 夹具。

- 本地文件回归：传入 `e2e_skip_exit=true` 和测试网络的 `e2e_network_name`、
  `e2e_network_id`、`e2e_owner_id`、`e2e_invite_id`、`e2e_invite_code`。测试共享目录须允许
  该成员列目录、下载和上传，并包含 `w16-e2e-sample.bin`。传入 `e2e_share_id` 和
  `e2e_sample_sha`（样本的 SHA-256）。测试从 `/api/v1/file/targets` 选中预期目标后才开始传输。
  宿主侧核对 `PHASE=FILE_UPLOADED` 中的摘要与落盘文件；
  默认文件名为 `w16-e2e-upload.bin`，可用 `e2e_upload_path` 指定未使用的路径。
- 签名发现索引：将测试网络发布到隔离的索引，再传入 `e2e_discovery_index_url`。本地 HTTP
  索引可由 `adb reverse` 转发到设备回环地址，不能用普通的 LAN HTTP 地址代替。测试要求索引
  状态为 `ready` 且预期网络的已验签记录可见；不传此参数时跳过索引检查，不计为通过。
- Exit 验证：另外传入 `e2e_exit_v6`，不设 `e2e_skip_exit`。等到 `PHASE=PROTECTED_READY`
  后由宿主执行探测，完成后在日志指定位置创建 `w16_e2e_proceed.flag`，测试才会继续停机检查。

模拟器通过只代表回归通过，不计入 W16-08 实机或公网 Exit 证据。若文件传输失败，优先看
`HttpStatus` 的 `errorCode`，不要记录邀请凭据或响应正文。
