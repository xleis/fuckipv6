# WebUI 全 Tab 整改验收记录（2026-12-14）

> 对应需求：会话 m02802（YG 的 30+ 项清单）。
> 交付提交：`5c64bb9` → `7a7a7ed`（含 dist 刷新 `e070da9`/`182d918`/`22c1660`/`4dee65d`/`556497b`），均已推送 `origin/main`。
> 构建产物：`target/release/fuckipv6`（12-14 10:59，gnu）与 `target/x86_64-unknown-linux-musl/release/fuckipv6`（12-14 11:15，musl），两者内嵌 WebUI 标签均核对为 `46064d393683`（`strings | grep buildCommit`）。
> 构建环境：rustup stable 1.99.1；musl 构建必须 `RUSTC=$TC/bin/rustc $TC/bin/cargo build --release --target x86_64-unknown-linux-musl --bin fuckipv6`（PATH 上的 Arch rustc 1.100.1 缺 musl std，会报 E0463）。

## 验收方式

真实二进制（非 fixture）：`XDG_CONFIG_HOME=/tmp/fk-preview2/xdg ./target/release/fuckipv6 --webui --webui-port 41897 --host-port 6696 --host-relay-port 6697`（回环、免认证、隔离配置目录），用 Playwright 以 1440/2560/390 × 亮/暗逐页驱动 15 个导航项，截图存 `/tmp/real-<主题>-<宽>-<页面>.png`；同时用 DOM 度量内容轨居中：

| 视口 | 内容轨宽度 | 左/右留白 | 偏差 |
|---|---|---|---|
| 2560×1440 | 1600 | 377 / 377 | 0 |
| 1440×900 | 1176 | 29 / 29 | 0 |
| 390×844 | 366 | 12 / 12 | 0 |

15 页 × 6 组合全部无横向溢出（`scrollWidth == clientWidth`），消息页工作区（1160px）在 1600px 轨内居中（220/220）。

## 逐项对照（需求 → 实现 → 证据）

| 需求 | 提交 | 实测结果 |
|---|---|---|
| 内容区居中、左右留白对称（含最大化） | 布局审计系列（`372b44f` 等） | 上表：2560/1440/390 偏差均为 0 |
| 每个 tab 都检查 | 15 页全部走查 | 逐页截图 + DOM 度量，无溢出/无错位 |
| 活动页做表格 | `5c64bb9`/`983daa5` | 真机行：`2026/12/14 11:02:49｜启动节点/节点命令执行成功｜系统事件｜节点 xlei-archlinux｜xlei-archlinux 本机 所有者｜成功` |
| 筛选压缩为一行、删除"对象类型" | `5560cbb` | 真机筛选条 7 项 + 清除筛选，一行排布，无对象类型 |
| 对象 ID 改节点名称 | `983daa5`/`7a7a7ed`/`46064d3` | 活动行、协调者候选、中继授权均显示名称；事件名缺文案时回退 `action.*` |
| 节点默认名取操作系统用户名（全平台） | `983daa5`/`7a7a7ed` | 真机身份页显示 `xlei-archlinux`；取名顺序 USER/USERNAME/LOGNAME → 家目录名（通用名如 `home` 回退）→ getpwuid_r |
| 活动覆盖全网 + 来源标注 | `e1e0e09` | 操作者列显示"本机/网络"徽标；后端转发见 `crates/client/src/node/mesh/activity.rs` |
| 删除应用目录 | `d5865e0` | 真机导航 15 项，无应用目录 |
| 代理上网改开关 | `d153b36` | 开关 + 开启后选分流规则；`direct` 归入路由细节 |
| 流量统计图表 + 连接明细 | `556f722`/`e9b747f` | 带宽曲线 + 汇总表（含连接数列）+ 明细表；采样独立于概览页（`useOverviewSamples`），切页不再空图 |
| 消息默认群聊/免邀请/成员列表/响应式 | `6affc12` | 真机默认群聊选中、群聊/私聊切换；成员列表头像/名称/IP；入站自动接通（`notify:"1"` + 自动切换） |
| 文件顶部选网络/对象用名称/传输管理图标弹窗 | `ed7dfd8` | 顶部网络选择器、主区文件列表、不显示网络/节点 ID、传输管理为图标按钮 + 模态框 |
| 日志渲染重叠修复 | `983daa5` | 表格（级别/时间/来源/内容）四列对齐；副标题"显示最近 N 条，上限 256 条"与 `NODE_LOG_LIMIT` 对齐 |
| 连接页底层传输参数 | `b397006` | 三组 13 字段（传输与队列/链路降级阈值/NAT 检测/虚拟网卡），读写走 `get/preview/apply_configuration` |
| 路由设置平铺 | `559425d` | `<details>` 拆为平铺 section |
| DHCP/DNS 报错 | `559425d` | 只认协调者所在网络，非协调网络给提示，不再 `not_found` 弹错 |
| 异常描边 | 本轮 | 移除 `.workspace`/`.page-content-stack` 的 `outline: 1px solid var(--accent-soft)` |
| 中继可操作 + 归入节点设置 | `d1a519f` | `set_relay_role` 在 `node_runtime` 页（ui_manifest.rs:2299） |
| 网络拓扑重构（先调研） | `559425d` 及前序 | 调研结论：不引 three.js/d3/cytoscape（会破坏零依赖与主题 token，80 节点内自绘 SVG 已够）；改修真实数据链路（`topology-connections.ts` 聚合 `snapshot.connections`）+ 名称标注 |

## 未验收环节及原因

1. **本机系统服务升级**：当前会话步骤的 shell 带 `no_new_privs`，`sudo`/`pkexec` 全部被拒（后台进程同样受限）；`/opt/fuckipv6/fuckipv6` 为 root 属主。需由用户执行：
   `cd /home/xlei/project/fuckipv6 && sudo ./target/release/fuckipv6 service upgrade --scope system --webui-port 41868`
   （升级入口是 docs/DEPLOYMENT.md:97 的 `service upgrade`，必须由新二进制执行；service.rs:19 硬编码系统单元名。）
2. **xlei.cc 协调节点**：`relay.xlei.cc` 公钥认证被拒，`scripts/deploy_remote.sh` 需要 `SSHPASS`；且该脚本只升级 `fuckipv6.service`，公网入口 `fuckipv6-home.service` 需另行替换其 ExecStart 指向的二进制并重启（Caddy 保留节点身份/配置/代理设置）。
3. **真实多节点端到端**（群聊互通、文件共享、P2P 隧道、全网活动回传的数据面行为）：无 root 无法建 TUN，预览实例为免认证单机实例；后端逻辑经 `cargo check` + 契约审核，行为待双节点实测。
4. **桌面壳/Android/iOS/macOS/Windows 实机**：桌面壳仍是 12-06 构建（UI 由服务端内嵌 dist 提供，升级服务后自动生效）；其余平台仅代码级审核（getpwuid/USER/家目录回退链路）与 `cargo check`，未上设备。
5. **390/2560 深色只在真实二进制上核了布局与中心化**；表格内容数据（多行、长 ID、溢出省略）依赖 fixture 渲染器验证。

## 遗留

- 待部署后复核：桌面壳打开 http://127.0.0.1:41868/ 的 15 页视觉（1440/2560/390 + 暗色）。
- `docs/PRODUCT_UI_REDESIGN_TODO.zh-CN.md` 的对应勾选需按 0.2 的完成定义（部署 + 实测证据）另行签核，本记录不代勾。
