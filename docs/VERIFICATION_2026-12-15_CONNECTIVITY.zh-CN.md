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
