# 2026-12-15 连通性页修复验收

## 目标与改动

用户要求：切换网络控件改为自绘、补全网络信息并修正成员数、节点连接表不显示内部节点 ID 且显示实际连接方式。

- `0721913 fix(webui): 优化连通性页网络切换与成员信息展示 [skip ci]`：连通性页使用自绘的 `NetworkSwitcher` 下拉（Radix DropdownMenu），展示网络名称、在线状态点与状态文案；网络信息改为卡片事实网格。
- `9c4c1ab fix(webui): 修正连通性页实际连接路径与网络信息 [skip ci]`：
  - 成员总数取 `topology.boundaries.member_count`，在线成员取 `topology.nodes` 的在线 presence；不再使用单机 `peers` 数量推断成员数。
  - 网络信息新增可见性、加入方式，取自 `snapshot.network_profiles` 的 `visibility` / `join_mode`。
  - 新增 `peerConnectionPath`：离线返回空；`last_tx_path` 优先；本机与对端地址命中 120 秒内 `relay_connections` 判为 `relay`；否则 `p2p_active` 为真判 `direct`，否则 `relay`。节点列使用可读名称回退 IP，不显示内部 `peer_id`。

## 验证记录

### 构建与提交

- 在干净 detached worktree `.fk-deploy` 中构建前端：`pnpm --dir webui typecheck`、`pnpm --dir webui build` 均通过；`crates/client/src/webui/dist/assets/app.js` 生成。
- 主工作树存在其他会话未提交改动，未用于构建/提交。
- 提交 `9c4c1ab` 已推送到 `origin/main`，当前主分支已包含 `0721913` 与 `9c4c1ab`。

### 公网 WebUI

- 部署提交（验收时）：`1b2044b`，服务 `fuckipv6-home.service` active；二进制 SHA-256 `bd2c4a9639711590341dc5d4c86e9cf0a71b39ab4d36b13584fe4d3a07330ad0`。
- 访问 `https://xlei.cc:41868/`，进入“连通性”：
  - 网络 `home`：接口 `fk-home`、IPv4 `10.73.93.1`、IPv6 `fd6f:738d:8193::1`、MTU 1280。
  - 成员数 2、在线成员 2、成员角色 所有者、可见性 公开、加入方式 仅限邀请、连接时长正常刷新。
  - 节点连接 1 行：节点 `10.73.93.2`、IPv4 `10.73.93.2`、IPv6 `fd6f:738d:8193::2`、在线、RTT 47.2 ms、实际连接方式 `直连`。
  - 切换网络控件为自绘下拉，视觉与页面一致。
- 截图：`.fk-public-0a3dd14.png`（0a3dd14 时）、`.fk-new-dist-0a3dd14.png`（本地 dist 覆盖）。

### 本机 Tauri

- 使用从 `0a3dd14` 干净工作树构建的 glibc 桌面二进制（SHA-256 `9762ac41c08afe8d6d2483bcbe8a3b03df33c0fa1f3f86d92751515eb82787d9`）启动 Tauri，窗口 PID 2237603。
- 进入“连通性”：
  - 网络 `home`：接口 `fk-home`、IPv4 `10.73.93.2`、IPv6 `fd6f:738d:8193::2`、MTU 1280。
  - 成员数 2、在线成员 2、成员角色 管理员；可见性/加入方式显示 `—`，原因是本机成员快照 `network_profiles` 中没有该网络的 `visibility` / `join_mode` 数据。
  - 节点连接 1 行：节点 `10.73.93.1`、IPv4 `10.73.93.1`、IPv6 `fd6f:738d:8193::1`、在线、RTT 577 ms、实际连接方式 `直连`。
- 截图：`.fk-tauri-connectivity.png`。

## 未验收/说明

- 本机 `fuckipv6.service` 后续由并发会话升级到 `1b2044b` 的 musl 二进制（与公网相同）；musl 构建不编译 Tauri 桌面壳（`main.rs` 的桌面分支要求 `target_env = "gnu"`），因此本机 Tauri 的最终同提交复核需等待 `1b2044b` 的 glibc 桌面构建。本次 Tauri 实测使用 `0a3dd14` 的 glibc 构建，包含全部三项修复。
- 本机成员视角下可见性/加入方式缺失是快照数据本身没有该字段，不是渲染遗漏；所有者视角（公网）可完整显示。
- 本机网络切换器只有一个网络 `home`，多网络切换交互未实测。

## 后续交付：平铺全部网络卡片（1477b77 / 915a969）

用户追加要求：连通性页不再使用切换控件，改为平铺显示全部网络卡片与节点连接表。

- `1477b77 fix(webui): 连通性页平铺全部网络卡片 [skip ci]`：删除 `NetworkSwitcher`，`MeshNetworkPage` 遍历 `networkInventory(snapshot)` 渲染每张 `MeshNetworkCard`；每张卡片展示网络事实网格与该网络的节点连接表（按 `network_name` 过滤 peers）；成员数取 `boundary.member_count`，在线成员按 `topology.nodes` 统计；节点列显示可读名称回退 IP，保留“实际连接方式”列（`peerConnectionPath`）。
- `915a969 build: refresh embedded WebUI [skip ci]`：重新生成 `crates/client/src/webui/dist/assets/app.js`、`app.css`（`FUCKIPV6_BUILD_COMMIT=1477b77`）。
- 前端检查：`vite build`、`tsc -b`、`eslint` 通过。构建产物：musl 静态二进制 SHA-256 `17b57ae5…`（47M）；glibc 桌面二进制（`target/fix-gnu-915a969/release/fuckipv6`，54M，SHA-256 前缀 `b51393de`）。

### 公网 WebUI（验收时 915a969）

- `fuckipv6-home.service` active，二进制 `/opt/fuckipv6-managed/915a969…/fuckipv6`，入口 `https://xlei.cc:41868/`。
- 进入“连通性”：`home`、`hk-share` 两张卡片平铺；`home` 成员数 2、在线成员 2、IPv4 `10.73.93.1`、MTU 1280、可见性 公开、加入方式 仅限邀请、功能 Coordinator·Relay·Exit·File；节点连接 1 行：节点 `10.73.93.2`、在线、RTT 46.5 ms、实际连接方式 `直连`；`hk-share` 卡片展示空数据状态。
- 截图 `/tmp/fk-connectivity-915a969-public.png`。

### 本机 Tauri（验收时 915a969 桌面壳 + 当前本机服务）

- 以 `FUCKIPV6_WEBUI_URL=http://127.0.0.1:41869/` 启动 glibc 桌面二进制（避开并发会话占用的 41868），窗口 `1274×1340`。
- 进入“连通性”：`home` 卡片（接口 `fk-home`、IPv4 `10.73.93.2`、IPv6 `fd6f:738d:8193::2`、MTU 1280、成员数 2、在线成员 2、管理员、功能 Coordinator·Relay·Exit·File）；节点连接 1 行：节点 `10.73.93.1`、在线、RTT 49.6 ms。
- 说明：验收时本机服务已被并发会话升级到 `c5744f1`（13:49:53，SHA-256 前缀 `f38741db`），该提交将“实际连接方式”列从连通性卡片移入“网络路由”页面，因此本机窗口的连通性表显示 5 列（无实际连接方式列），与当前主线一致；公网服务也于 13:52:55 升级到 `c5744f1`。915a969 当时部署的公网页面已确认 6 列并显示 `直连`。
- 截图 `/tmp/fk-tauri-915a969-conn.png`。

### 未验收/说明（后续）

- 本机 glibc 桌面壳为 915a969 构建，而本机服务为并发会话的 c5744f1 musl 构建；桌面壳只负责承载 UI，界面来自服务。同提交（c5744f1）的 glibc 桌面构建未重新制作，由并发会话自行验收。
- 本机节点视角下 `可见性/加入方式` 仍为 `—`（快照无该字段）。

## 后续交付：精简网络卡片为表格并图标化能力（4035baa）

用户追加要求：删除“虚拟局域网互通”标题与说明；删除卡片背景色；恢复表格线条并压缩事实区域；删除可见性与加入方式；提供的功能用图标表示。

- `4035baa fix(webui): 连通性卡片改表格样式并图标化能力 [skip ci]`：`MeshNetworkPage` 移除 `mesh-network-toolbar` 标题/说明；`MeshNetworkCard` 删除 `field.visibility`、`field.join_mode` 两项事实，能力改用 `RadioTower`（Coordinator）、`Waypoints`（Relay）、`DoorOpen`（Exit）、`FileText`（File）图标，`title`/`aria-label` 保留能力名称；`styles.css` 去掉 `.mesh-network-card` 背景、事实网格改为带边框的紧凑单元格（`padding: 6px 10px`，值字号 `--font-size-sm`）。
- 构建：`pnpm run build`（tsc + vite）通过；musl 服务二进制 SHA-256 前缀 `93be5f51`；glibc 桌面二进制 `/home/xlei/project/fuckipv6/target/fix-gnu-915a969/release/fuckipv6`，SHA-256 前缀 `b7fd2880`。

### 公网 WebUI（验收时 4035baa）

- `fuckipv6-home.service` active，二进制 `/opt/fuckipv6-managed/4035baae0f6d6f239c7af9cca91b95ec87ab665d/fuckipv6`，入口 `https://xlei.cc:41868/`。
- 1440 宽“连通性”页：无“虚拟局域网互通”标题与说明；`home` 卡片无背景色，事实网格带细线，字段为 接口名称/IPv4/IPv6/MTU/成员数/在线成员/成员角色/提供的功能/连接时长（无可见性、加入方式）；提供的功能显示 4 个图标，`aria-label` 为 Coordinator、Relay、Exit、File。
- 截图 `/tmp/fk-conn-4035baa-public.png`。

### 本机 Tauri（验收时 4035baa 同提交桌面壳 + 本机服务）

- 以 `FUCKIPV6_WEBUI_URL=http://127.0.0.1:41869/` 启动 glibc 桌面二进制（窗口 `1274×1340`），点击侧栏“连通性”。
- `home` 卡片无背景色，事实网格带线，字段与公网一致；提供的功能显示 4 个图标；节点连接 1 行（节点 `10.73.93.1`、在线、RTT 44.1 ms）。
- 截图 `/tmp/fk-tauri-4035baa-conn.png`。
- 未验收：本机当前只有 `home` 一个网络，`hk-share` 空数据卡片的本机展示未单独复测；公网已验证两张卡片。

## 后续交付：节点连接表贴合事实网格（34dfdee）

用户追加要求：删除“节点连接”标题、说明文案与分割线，两个表格贴到一起。

- `34dfdee fix(webui): 节点连接表紧贴网络事实网格并移除标题分割线 [skip ci]`：`MeshNetworkCard` 移除 `mesh-network-peer-heading`（`network.peer.title`、`mesh_network.peer_detail`、计数徽标）；`styles.css` 删除 `.mesh-network-peer-heading` 与 `.mesh-network-peers .card-heading p` 规则，`.mesh-network-peers .table-shell` 的 `margin-top` 改为 `0`，空态 `.mesh-network-peers .empty-copy` 补左右下边框并去除外边距。
- 前端构建：`pnpm run build` 通过；musl 服务二进制 SHA-256 前缀 `9521fe40`；glibc 桌面二进制 `/home/xlei/project/fuckipv6/target/fix-gnu-915a969/release/fuckipv6`，SHA-256 前缀 `18b9197f`。

### 公网 WebUI（验收时 34dfdee）

- `fuckipv6-home.service` active，二进制 `/opt/fuckipv6-managed/9521fe4017b59a2f01160dbfd49edf7d6c4a2eae169f64f3ac8aa4056035ae94/fuckipv6`，入口 `https://xlei.cc:41868/`。
- 1440 宽“连通性”页：`home` 卡片事实网格与节点连接表之间无标题、无说明、无分割线、无间距（`factsBottom=345.47`、`tableTop=345.47`）；节点表表头紧接事实网格；`hk-share` 空数据卡片同样无标题与分割线。
- 截图 `/tmp/fk-conn-34dfdee-public.png`。

### 本机 Tauri（验收时 34dfdee 同提交桌面壳 + 本机服务）

- 以 `FUCKIPV6_WEBUI_URL=http://127.0.0.1:41872/` 启动 glibc 桌面二进制（窗口 `1274×1340`），点击侧栏“连通性”。
- `home` 卡片事实网格与节点连接表直接贴合，无“节点连接”标题/说明/分割线；节点连接 1 行（节点 `10.73.93.1`、在线、RTT 75.1 ms）。
- 截图 `/tmp/fk-tauri-34dfdee-conn.png`。
- 未单独复测：本机只有 `home` 一个网络，空数据卡片的本机展示未复测；公网已验证。

## 后续交付：移除连通性表格外层描边（cbd3b99、a90de7d）

用户追加要求：“表格不要有多余的外层描边,删掉它”。删除事实网格与节点连接表的闭合外框，保留内部行列分隔线与卡片自身边框。

- `cbd3b99 fix(webui): 移除连通性表格外层描边 [skip ci]`：`MeshNetworkCard` 在 `<dl className="mesh-network-facts">` 与 `<div className="mesh-network-peers">` 外套 `<div className="mesh-network-table">`；`styles.css` 新增 `.mesh-network-table { overflow: hidden; margin: var(--space-3) 0 0; }`，`.mesh-network-facts` 外边距改为 `-1px -1px 0`，`.mesh-network-peers .table-shell` 与 `.empty-copy` 外边距改为 `0 -1px -1px`，用裁剪隐藏 1px 外框。
- `a90de7d fix(webui): 裁剪连通性节点表右侧描边 [skip ci]`：`.mesh-network-peers .table-shell` 增加 `max-width: none`（全局 `max-width: 100%` 曾导致节点表右侧外框露出 1px）。
- 前端构建：`pnpm run build` 通过；musl 服务二进制 SHA-256 前缀 `8effdf7c`；glibc 桌面二进制 `/home/xlei/project/fuckipv6/target/fix-gnu-915a969/release/fuckipv6`，SHA-256 前缀 `85796065`。

### 公网 WebUI（验收时 a90de7d）

- `fuckipv6-home.service` active，二进制 `/opt/fuckipv6-managed/8effdf7caf030773ff98e2a26b944a62a6fb77bb4de372aec838ef58be8cfdd1/fuckipv6`，入口 `https://xlei.cc:41868/`。
- 1440 宽“连通性”页：`home` 卡片事实网格与节点连接表无外层闭合边框（`.mesh-network-table` overflow hidden；事实网格与节点表四边各超出裁剪容器 1px，外框被裁掉），内部行列分隔线保留，卡片自身圆角边框保留；`hk-share` 空数据卡片同样无表格外框。
- 截图 `/tmp/fk-conn-a90de7d-public.png`。

### 本机 Tauri（验收时 a90de7d 同提交桌面壳 + 本机服务）

- 以 `DISPLAY=:2 GDK_BACKEND=x11 FUCKIPV6_WEBUI_URL=http://127.0.0.1:41869/` 启动 glibc 桌面二进制（窗口 `1274×1340`），点击侧栏“连通性”。
- `home` 卡片事实网格与节点连接表无外层闭合边框，内部行列分隔线与卡片边框保留；节点连接 1 行（节点 `10.73.93.1`、在线、RTT 52.2 ms）。
- 截图 `/tmp/fk-tauri-a90de7d-conn2.png`。
- 未单独复测：本机只有 `home` 一个网络，空数据卡片的本机展示未复测；公网已验证。
