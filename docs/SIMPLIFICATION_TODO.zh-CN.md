# 实现与界面整改 TODO

原审计的 30 项沿用原编号。第 31 至 35 项来自对 WebUI、Tauri 共用界面、移动端和项目文档的补查。补查时 `main` 位于 `b4644db`。文中的浏览器记录来自本地测试服务。

按编号逐项修复，核对验收后勾选。涉及整块删除、跨层重构、持久化格式或授权语义变更的方案，按用户要求先报告并取得批准。用户已批准下列整改范围。

## 原审计 01–08

- [x] **01 配置草稿与原始版本一起保存。** 重新进入设置时，已有草稿沿用编辑开始时的配置和版本。手动重新读取采用新配置，有草稿时显示“放弃修改并重新读取”。回归测试覆盖旧草稿、版本冲突、主动重读和干净编辑器刷新。Chrome 上验证了服务端版本变化后保存仍使用原版本，并能主动重新读取。 [加载配置](../webui/src/components/configuration-workflow.tsx) · [回归测试](../webui/src/components/configuration-workflow.test.tsx)
- [x] **02 返回命令真实结果。** 命令执行结束后，记录写入失败随真实回执返回 `activity_not_saved`。WebUI 与本地 IPC 保留实际结果和操作状态，重复提交原幂等键直接返回原回执。WebUI 显示可关闭的“未能保存操作记录”提示。必须在修改前完成的记录写入仍由业务命令检查。隔离源码验证了命令执行次数、完成事件、拒绝回执、HTTP/IPC 操作回执和 File 启用前的记录写入要求，相关 Rust 测试 131 项通过。WebUI 411 项测试、类型检查、协议生成及 TypeScript/Java 绑定测试通过。 [命令总线](../crates/client/src/node/command.rs)
- [x] **03 状态查询只读。** 成员、策略、服务观测和系统接口枚举改由生产者或刷新任务维护，查询只读取已有快照。数据源异常时其余状态仍可读取。Rust 定向测试与全量状态读取回归通过。 [状态查询](../crates/client/src/node/runtime_handler.rs)
- [x] **04 Coordinator 检查按命令实际影响范围执行。** 本机改名和身份轮换保留本机授权，不受 Coordinator 冻结拦截。网络管理写入按命令目标网络检查，配置与策略操作解析实际网络范围，多网络操作任一目标冻结时才阻止。补充了 Rust 授权回归和 WebUI 目标网络回归，`node::authorization::tests` 38 项、WebUI 合约 48 项及类型检查通过。 [前端判断](../webui/src/contract/invariants.ts) · [后端授权](../crates/client/src/node/authorization.rs)
- [x] **05 可选功能缺失只影响对应入口。** 前后端不再要求页面、动作全集或固定展示顺序，保留版本、未知项、命令映射、权限及结构校验。翻译缺失显示本地化的“暂不可用”，桌面和移动菜单只呈现清单中存在的页面。WebUI 定向 55 项测试、类型检查及 Rust 清单测试 26 项通过。HTTP adapter 正向测试验证缺少页面和动作并重排后仍可读取，负向测试继续拒绝未知页面。 [前端检查](../webui/src/contract/invariants.ts) · [菜单过滤](../webui/src/navigation.ts) · [后端清单](../crates/client/src/node/http_adapter.rs)
- [x] **06 批量审批与成员变更一致。** 保留可恢复提交，失败时恢复审批请求文件，已完成的成员变更由稳定幂等键识别。注入第二项成员变更失败后核对请求、成员，并重试整批，最终两份持久状态一致。 [批量审批](../crates/coordinator/src/signaling/join_requests.rs)
- [x] **07 回滚读取区分原文件缺失和读失败。** 复查邀请、入网申请、成员生命周期和管理员恢复的文件锁及回滚。备份读失败时保留原始数据和真实原因。验收覆盖一次性读错、确实缺文件、并行写入和恢复再次失败。 [邀请回滚](../crates/coordinator/src/signaling/invitations.rs) · [成员生命周期](../crates/coordinator/src/signaling/member_lifecycle.rs) · [管理员恢复](../crates/coordinator/src/signaling/admin_recovery.rs)
- [x] **08 让部署更新 systemd 实际执行的文件。** 清理旧路径、全局同名进程强杀和仅检查 active 的做法，统一到安装与更新入口。用隔离环境验证实际运行的构建及 WebUI 可用性，远程发布另按用户指示执行。 [部署脚本](../scripts/deploy_remote.sh) · [安装脚本](../scripts/install-node.sh) · [服务单元](../scripts/fuckipv6.service)

## 原审计 09–16

- [x] **09 删除加入和邀请的通用确认复选框。** 普通加入和接受邀请一次提交，应用自动附带对应预览记录。真实的新 Exit 义务有一次写明影响的同意。验收覆盖普通加入、邀请、可选 Exit 和必须贡献 Exit。 [加入与邀请](../webui/src/components/action-panel.tsx)
- [x] **10 从轮换表单移除可编辑当前指纹。** 使用界面当前所见身份生成并发校验值，服务端身份变化时仍按原有冲突逻辑拒绝旧请求。验收覆盖无输入框直接确认、指纹格式校验、授权和重新认证；WebUI 172 项定向测试、类型检查及 Rust 清单和轮换测试通过。 [身份操作](../crates/client/src/node/ui_manifest.rs) · [轮换表单](../webui/src/components/action-panel.tsx)
- [x] **11 用面向任务的表单替代裸协议输入。** Coordinator 候选改为选择网络节点并排序，生效和到期时间使用本地日期时间控件，管理员恢复请求从签名文件导入，成员生命周期版本随目录记录提交。移除通用动作菜单里缺少成员版本的入口。修复 Coordinator 结果状态漏入 WebUI 运行时白名单的问题。Chromium 实测了候选编辑和签名文件命令参数，Contract 51 项、ActionPanel 49 项、成员目录 10 项、类型检查、lint 和构建通过。 [动作清单](../crates/client/src/node/ui_manifest.rs) · [通用表单](../webui/src/components/action-panel.tsx)
- [x] **12 按资源处理操作等待和可编辑性。** 诊断与运行命令可同时等待，同一资源的重复提交受控，实时连接断开或清单读取失败时仍可提交已有邀请草稿。操作状态随目标网络保留，重试使用原提交参数，多个请求共用一次密码确认。回归覆盖并行操作、跨页和跨网络、断开与读取失败。WebUI 定向测试、类型检查、lint 和构建通过。 [操作跟踪](../webui/src/App.tsx) · [回归测试](../webui/src/App.test.tsx)
- [x] **13 收敛配置、访问权限和路由的重复保存流程。** 连接设置直接保存一次，服务端校验结果显示到对应字段，失败后保留草稿。访问权限在同一份变更预览上确认和保存。路由预览显示改动的路由、流量去向与风险，流量测试可以单独运行。回归覆盖保存请求数、字段错误、路由影响及版本冲突时保留草稿。45 项定向测试、类型检查、lint 和构建通过。 [连接配置](../webui/src/components/configuration-workflow.tsx) · [访问权限](../webui/src/components/policy-workflow.tsx) · [路由](../webui/src/components/traffic-routing-workflow.tsx)
- [x] **14 邀请到期时及时更新按钮。** 已打开的预览在到期时收起接受按钮，切回窗口时重新检查。重新预览以服务端返回的状态为准。回归覆盖到期前、到期时、无限期及重新预览。WebUI 124 项定向测试、类型检查、lint 和构建通过。 [邀请预览](../webui/src/components/action-panel.tsx)
- [x] **15 只刷新事件实际影响的数据。** 一批普通事件只读取一次节点状态，重连复用服务端发来的状态。动作清单只在权限或功能变化时重新读取。诊断回执直接更新对应面板。回归统计事件、重连和诊断完成后的请求数，WebUI 74 项定向测试、lint 和构建通过。 [事件与缓存](../webui/src/App.tsx)
- [x] **16 结束轮询时中止实际请求并释放操作键。** 超时、页面卸载及服务端确认取消时中止查询。已受理但读不到进度的操作可以重新查询原操作。仅回执未确认的同一提交沿用原幂等键，已确认失败后的重试与后续批量操作使用新键。WebUI 426 项测试、lint 和构建通过。 [操作轮询](../webui/src/api/client.ts) · [幂等键](../webui/src/App.tsx)

## 原审计 17–24

- [x] **17 读失败与真实空列表分别呈现。** 网络资料、成员、本机服务和接口读取失败时保留上次成功的数据，显示受影响的来源和读取时间。验证了资料损坏时列表保持可用、成员仍可读取，以及修复后提示消失。Rust 运行时 55 项、协议生成检查和 WebUI 428 项通过。 [网络资料和嵌入服务](../crates/client/src/node/runtime_handler.rs) · [运行时](../crates/client/src/node/runtime_control.rs)
- [x] **18 分别记录已保存和已生效的流量设置。** 启动同步失败时页面显示设置已保存、尚未生效。运行端重试并核对设置后才更新为已生效。重启测试覆盖首次失败和恢复后校验同一份设置。WebUI 流量编辑测试 14 项通过。 [流量设置恢复](../crates/client/src/node/runtime_handler.rs)
- [x] **19 热重载成功处理后再更新文件标记。** 读取或解析失败时保留具体原因，同一修改时间下仍可重新加载。相同失败只记一次。热重载测试 3 项通过。 [热重载](../crates/client/src/config_reload.rs)
- [x] **20 Relay 读取一份授权结果并用在状态和诊断中。** 同一次读取生成中继状态与授权明细，区分未配置、无权提供和读取失败。授权异常的类别变化时才记录日志。中继测试 31 项通过，覆盖共同读取次数、转发和授权变化。 [服务状态](../crates/client/src/symmetric/actor.rs) · [Relay 健康](../crates/coordinator/src/relay/server.rs)
- [x] **21 文件共享和网络资料报告恢复结果。** 文件共享分别报告保存的设置和运行状态是否恢复。网络资料恢复失败时提示重新读取。文件共享和配置测试共 34 项通过，覆盖更新记录写入失败、资料恢复失败、共享目录消失和恢复后的重试。 [File 恢复](../crates/client/src/file_share/owner_service.rs) · [资料保存](../crates/client/src/config_manager.rs)
- [x] **22 限制并行执行的命令。** 普通命令的等待队列和执行数均有上限，状态读取和退出有独立容量，任务异常写入日志。饱和测试覆盖命令排队、状态读取、退出回执和关闭前处理已接收命令。命令测试 45 项通过。 [命令调度](../crates/client/src/node/command.rs)
- [x] **23 收敛两种启动形态，清理 GPUI 残留。** 统一按会话选择 Tauri 或 WebUI，删除旧环境变量和输出字段。旧 IPC 的模式值在反序列化时转换。启动选择、CLI、服务启动和协议相关测试共 45 项通过。 [主入口](../crates/client/src/main.rs) · [启动模式](../crates/client/src/ui/mode.rs) 最终在虚拟桌面打开了 Tauri，并在无桌面的隔离环境用 `cargo run` 启动 WebUI，从非回环地址通过 HTTP `41868` 进入页面，无需输入密码。
- [x] **24 Tauri 显示桌面服务的实际错误。** 启动检查解析 HTTP 响应，区分服务未运行、账户无权连接、超时和响应错误。代理返回可读信息。两项 Tauri 回归通过，覆盖连接错误、超时、正常与异常 HTTP 响应。 [Tauri 服务代理](../src-tauri/src/desktop_backend.rs)

## 原审计 25–30

- [x] **25 Android 在必要路由或 DNS 安装失败时反馈失败。** 界面仍调用旧 Intent，保留该入口并与原生入口共用隧道设置。5 项 Android 单测通过，覆盖错误路由、系统拒绝、应用排除及成功建立。 [Android 隧道服务](../android/app/src/main/kotlin/cc/xlei/fuckipv6/android/service/FuckIpv6VpnService.kt)
- [x] **26 iOS 按类型准备网络和报告状态。** Rust、C 和 Swift 共用 `AlreadyExists`。重复准备验证已有配置并保留原地址和网络列表，路径出错返回存储错误。隧道建立后状态读取出错会单独提示。Rust 桥 26 项和 C 头语法检查通过。Swift 运行需在 iOS 验证。 [iOS 隧道](../ios/FuckIpv6Tunnel/PacketTunnelProvider.swift)
- [x] **27 区分 Linux 出口探测和清理结果。** IPv4 默认路由缺失有专门提示，IPv6 默认路由允许确实不存在，探测失败则返回系统错误。安装失败返回实际清理错误，并由仍持有资源的转发器在退出时重试。通过模拟探测、删除失败后重试及隔离网络的安装失败回滚测试。此测试机的内核无法创建 NAT 的 POSTROUTING 链，完整转发验证需要支持该链的环境。 [Linux Exit](../crates/client/src/routing/linux_exit.rs)
- [x] **28 拒绝无效 ACL 地址段。** 配置读取和提交校验复用 ACL 编译入口。源和目标地址段漏填时保留通配语义，误填时返回具体字段。有效地址段、缺省和误填的测试通过。 [ACL 编译](../crates/common/src/acl.rs) · [客户端配置](../crates/common/src/config.rs)
- [x] **29 记录加密工作池启动失败的原因。** 启动失败时仅记录一次具体错误，当前进程串行处理批次，重启会重新建立工作池。测试覆盖初始化失败、原因保留、新工作池启动及处理结果。 [工作池](../crates/secure-session/src/crypto_batch.rs)
- [x] **30 合并旧 Web API 的黑名单操作。** WebUI 和 Tauri 共用 `/api/v1`。已公开记录的旧地址继续提供兼容入口，封禁与解封调用同一命令和错误处理。测试覆盖空标识、无法读取黑名单、成功回执和重复提交。 [旧 Web API](../crates/client/src/webui/mod.rs) · [兼容说明](../API.md)

## 补查 31–35

- [x] **31 用实际用途组织菜单、页签和卡片。** 菜单叫“路由”，高级操作叫“高级路由设置”，权限入口叫“本机访问权限”。检查了概览、网络、节点、路由和设置的浏览器导航，以及 Android 路由和中继标题。 [导航](../webui/src/navigation.ts) · [文案表](../crates/common/assets/i18n.json)
- [x] **32 从日常界面移出协议字段和原始响应。** 路由编辑保留保存和历史入口，移除首页的版本标记。网络管理的投票数、任期与原因码收进诊断详情。iOS 主页面保留连接、断开及状态，DNS 用选择框，移除了 JSON 和 IPC 显示。WebUI 和 Android 测试通过，iOS 界面需要设备验收。 [路由界面](../webui/src/components/traffic-routing-workflow.tsx) · [iOS 主界面](../ios/FuckIpv6/App/RootView.swift)
- [x] **33 用具体对象、状态和下一步替换空泛提示。** 检查两种语言的页面读取、密码、网络管理、权限、出口、中继和文件错误。成员权限不足、缺少配置和暂时读取失败各有提示。用浏览器流程及 WebUI 定向测试验证按钮、登录和错误显示。 [文案表](../crates/common/assets/i18n.json) · [节点状态](../webui/src/components/page-content.tsx)
- [x] **34 删除凭缺省对象拼出的诊断和无操作价值的空面板。** 出口和泄漏检测取实际检查结果，区分尚未检测、检测失败、结果及其时间。保留检测按钮，删除空的出口设备列表、无吞吐量的占位文字和没有网络时的网络管理卡片。回归覆盖零网络、未启用、未检测、检测失败和受影响的检查项。 [诊断界面](../webui/src/components/page-content.tsx)
- [x] **35 清理旧 UI 规格、命名和固定布局检查。** 归档 GPUI 规格，移除无调用方的翻译和权限投影。跨端检查同时覆盖 WebUI 的主页面和网络详情页面。浏览器检查实际导航和操作，Java 检查绑定是否可用。协议生成物、文档链接、平台矩阵和译文检查通过，已重新构建内嵌 WebUI。 [旧 UI 规格](archive/PRODUCT_UI_REDESIGN.zh-CN.md) · [跨端检查](../scripts/check-surface-state-parity.py) · [浏览器流程](../webui/scripts/e2e-workflows.mjs)
