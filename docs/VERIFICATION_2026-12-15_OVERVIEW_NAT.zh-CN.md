# 2026-12-15 概览页 NAT 类型展示验收

## 目标与改动

需求：概览 Tab 展示本机 NAT/连接类型（会话 m00007）。

交付提交：`464afd9 feat(overview): 概览展示本机 NAT 类型与公网映射 [skip ci]`（父 `915a969`），已推送 `origin/main`；随后并发会话提交的 `c5744f1` 及之后的提交均包含它。

- 后端快照
  - `crates/client/src/node/state.rs`：新增 `NodeNatType`（`open` / `full_cone` / `restricted` / `port_restricted` / `symmetric` / `unknown`）与 `NodeNatSnapshot`（`nat_type`、`mapped_addresses`、`filtering_allows_changed_addr`、`detected_at_unix_ms`）；`NodeNetworkSnapshot` 增加 `nat: Option<NodeNatSnapshot>`（`skip_serializing_if = "Option::is_none"`）。数据来自 `p2p::punching::NatDetectionReport`（`NodeNatSnapshot::from_report`）。
  - `crates/client/src/node/runtime_control.rs`：`StartedNetworkRuntime` 携带 `nat`，网络进入 online 时写入 `Some(...)`，connecting / offline 为 `None`。
  - `crates/client/src/node/privacy_projection.rs`：`ProjectedNodeNetworkSnapshot.nat` 与真实地址字段同门控（`NodeRealNetworkAddresses`），隐藏真实地址时同样隐藏 NAT 映射。
  - 契约重新生成：`NodeContractV1.java`、JSON Schema、TypeScript 类型（`scripts/generate-contract-bindings.py --check` 通过，verified 2 artifact(s)）。
- 前端
  - `webui/src/components/page-content.tsx`：概览头部在「本机局域网 IP / 本机公网 IP」之后显示「NAT 类型」；取第一个 online 网络的 `nat`，tooltip 展示网络名、公网映射、过滤说明与检测时间。
  - `crates/common/assets/i18n.json`：en / zh-CN 新增 `nat.type.*`、`nat.filtering.*`、`overview.nat_type`、`overview.nat_mapped`、`overview.nat_detected`（如 `full_cone` → `Full cone NAT` / `全锥型 NAT`，`symmetric` → `Symmetric NAT` / `对称型 NAT`）。
  - `crates/client/src/webui/dist/` 已随提交重建。

## 构建与部署

- 构建：在干净 worktree（HEAD `c5744f1`，仅未跟踪构建目录）执行
  `RUSTC=$TC/bin/rustc $TC/bin/cargo build --release --target x86_64-unknown-linux-musl -p fuckipv6-client --bin fuckipv6`
  产出 musl 二进制，SHA-256 `f38741db7127bca8f78bbbb9608343b63e4d06689b91a8a2a50f1daa3cc19f34`（`strings` 含 `overview.nat_type`、`nat.type.full_cone`）。
- 本机：`sudo <上述二进制> service upgrade --scope system` → `/opt/fuckipv6/fuckipv6` 更新为同一 SHA-256，`fuckipv6.service` active（13:49:53 重启），配置未覆盖。
- 远端 `xlei.cc`：上传到 `/opt/fuckipv6-managed/c5744f1/fuckipv6`（SHA-256 校验一致），备份原 drop-in 为 `80-main-deploy.conf.pre-c5744f1`、配置目录备份 `/opt/fuckipv6-home/deploy-c5744f1/config-before.tar.gz`；drop-in `80-main-deploy.conf` 的 `ExecStart` 指向新二进制（`--config-dir /root/fuckipv6-hk-share/config` 保持不变），`daemon-reload` + `restart fuckipv6-home.service` 后 active。并发会话随后把同一二进制放到完整 SHA 目录 `/opt/fuckipv6-managed/c5744f1574269e24dedffbc6e5dd2c46ca1d97b4/fuckipv6`，远端仍运行该提交。
- 本机 Tauri：从同一提交 `c5744f1` 的干净工作树构建 glibc 桌面二进制（`/home/xlei/project/fk-nat-target-gnu/release/fuckipv6`，SHA-256 `15b64498012412168aa3f0241d72f4a1324c15f113c31cb3162bc6648251265e`），以桌面用户 `xlei` 启动；因 41868 被并发会话的旧 Tauri 占用，使用 `FUCKIPV6_WEBUI_URL=http://127.0.0.1:41931/` 启动桌面壳（仅改本机代理端口，界面仍来自本机服务控制面）。

## 验收结果（预期 → 实际）

### 公网 WebUI（https://xlei.cc:41868/）

- 运行版本：`fuckipv6-home.service` active，二进制 SHA-256 `f38741db…`（提交 `c5744f1`）。
- 预期：概览页头部显示「NAT 类型」及本机检测出的类型。
- 实际：右上显示「本机局域网 IP 10.7.53.243, fe80::5054:ff:fe95:d1d7」「NAT 类型 全锥型 NAT」；`title` 属性为「home · 公网映射: 101.36.116.21:42365 · 接受任意地址的入站连接 · 检测时间: 2026-12-15 13:52:57 UTC+08:00」。
- 快照 JSON：`snapshot.networks[0].nat = {"nat_type":"full_cone","mapped_addresses":["101.36.116.21:42365"],"filtering_allows_changed_addr":true,"detected_at_unix_ms":1797313977791}`。
- 截图：`/tmp/fk-nat-public-overview.png`。

### 本机 Tauri

- 运行版本：本机服务 `fuckipv6.service` active（14:19:54 由并发会话升级为 `57829b70…`，含 `nat.type.full_cone` 与 `settings.background.title`，为 `c5744f1` 之后的提交，含本功能）；Tauri 桌面壳为 `c5744f1` 的 glibc 构建（窗口 PID 429371）。
- 预期：概览页头部显示本机 NAT 类型。
- 实际：窗口显示「本机局域网 IP 10.0.0.243, fd59:e642:f5b9::338, fd59:e642:f5b9:0:fa8c:23a2:9ef3:f757, fe80::2944:4c87:8b21:dbdb」「本机公网 IP 2408:8220:911b:6c40::338, 2408:8220:911b:6c40:ca30:4633:60ab:1889」「NAT 类型 对称型 NAT」，页面正常渲染。
- 截图：`/tmp/fk-nat-tauri-overview.png`（全屏）、`/tmp/fk-nat-tauri-crop.png`（窗口头部裁剪）。

## 未验收/说明

- 本机 `fuckipv6 status --json` 在升级前后均报「控制进程未能在 60 秒内提供节点 IPC 服务」（非本次改动引入，既有问题），因此本机数据以 Tauri 界面为准，未从 CLI 读取本机快照 JSON。
- NAT 字段只在存在 online 网络且检测报告可用时显示（`nat` 为 `None` 时概览不显示该行），未在离线/检测失败场景单独截图验证。
- 验收期间其他会话持续向 `origin/main` 提交并部署新版本；本记录对应部署时为两端一致的 `c5744f1` 二进制，之后本机服务已运行更新提交（仍包含本功能），公网仍为 `c5744f1`。
- 本机 Tauri 的 tooltip 细节（公网映射/检测时间）未单独截图，仅验证了公网 WebUI 的 tooltip 与快照字段；两端共用同一前端代码。
