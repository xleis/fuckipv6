# 2026-12-16 概览 NAT 按 IPv4/IPv6 分族检测验收

## 目标与改动

修正概览页 NAT 判定：旧逻辑把单个双栈 socket 的通配本地地址（`[::]:port`）与 STUN 映射比较，公网 IPv6 直连节点被判为未知或对称型。现在按 IPv4 / IPv6 分族检测并展示。

交付提交：`e291e84 fix(nat): 按 IPv4/IPv6 分族检测 NAT 类型，公网 IPv6 判定为开放 [skip ci]`（父 `9ded4e1`），已推送 `origin/main`；随后并发会话的 `ede4e14`、`cb96295`、`fa697a6`、`16a8ef7`、`4743514` 均包含它。

- `crates/client/src/p2p/punching.rs`：`NatDetectionReport` 增加 `ipv4` / `ipv6: Option<NatFamilyReport>`（`NatFamilyReport { nat_type, mapped_addresses }`）；按族选择本机路由地址（`8.8.8.8:80` / `[2001:4860:4860::8888]:80`）与同族 STUN 服务器；本地为公网地址且无映射时判为 `Open`；顶层 `nat_type` 取各族中最小 rank（Open < FullCone < Restricted < PortRestricted < Symmetric < Unknown）；新增 `NatDetectionReport::unknown()`。
- `crates/client/src/p2p/connection.rs`：检测失败的兜底改用 `unknown()`。
- `crates/client/src/node/state.rs`：`NodeNatSnapshot` 增加 `ipv4` / `ipv6: Option<NodeNatFamilySnapshot>`（`nat_type` + `mapped_addresses`），`NodeNatSnapshot::from_report` 填充。
- 契约重新生成：`NodeContractV1.java`、JSON Schema、`node-contract-v1.ts`。
- `webui/src/components/page-content.tsx`：概览「NAT 类型」显示为 `IPv4 <类型> · 公网映射: … · IPv6 <类型>`，tooltip 列出族、过滤说明与检测时间；无族数据时回退顶层 `nat_type`。`crates/client/src/webui/dist` 已重建。

## 构建与部署

- 构建提交：`cb96295`（当时最新 `origin/main`，含 `e291e84` 与并发会话的 `ede4e14` 节点页合并）。
- musl 二进制：`/home/xlei/project/fk-nat-target/x86_64-unknown-linux-musl/release/fuckipv6`，SHA-256 `12c6163d68a20a9b56a1a3f38bc3efb3d5a96b28e68a3154470154a666cc8d44`。
- 本机：`sudo <上述二进制> service upgrade --scope system` → `fuckipv6.service` active（14:59:34 重启），运行二进制 SHA-256 一致，配置未覆盖。
- 远端 `xlei.cc`：上传到 `/opt/fuckipv6-managed/12c6163d68a20a9b56a1a3f38bc3efb3d5a96b28e68a3154470154a666cc8d44/fuckipv6`；备份 drop-in 为 `80-main-deploy.conf.pre-12c6163d`；`ExecStart` 指向新二进制（`--config-dir /root/fuckipv6-hk-share/config` 不变）；`daemon-reload` + `restart fuckipv6-home.service` active（15:02:15）。
- 本机 Tauri：同一提交 `cb96295` 的 glibc 构建 `/home/xlei/project/fk-nat-target-gnu/release/fuckipv6`（SHA-256 `c524cbb79caecc24c334050931e462f54fac76289aca786f04de389cdde997e7`），以桌面用户 `xlei` 启动，`FUCKIPV6_WEBUI_URL=http://127.0.0.1:41931/`（41868 / 8098 被其它实例占用）。

## 验收结果（预期 → 实际）

### 公网 WebUI（https://xlei.cc:41868/）

- 运行版本：`fuckipv6-home.service` active，二进制 `12c6163d…`。
- 快照 `/api/v1/snapshot`：`home` online，`nat = {"nat_type":"full_cone","mapped_addresses":["101.36.116.21:46433"],"filtering_allows_changed_addr":true,"ipv4":{"nat_type":"full_cone","mapped_addresses":["101.36.116.21:46433"]}}`（该机无 IPv6 族）。
- 页面（Playwright 无头浏览器，1440×900，zh-CN）：概览显示「NAT 类型 IPv4 全锥型 NAT · 公网映射: 101.36.116.21:46433」；`title` 含过滤说明与检测时间。截图 `/tmp/fk-nat-remote-overview.png`。

### 本机服务 WebUI（经 `/run/fuckipv6-desktop/control.sock` 临时代理到 127.0.0.1:18080）

- 快照：`home` online，`nat = {"nat_type":"open","mapped_addresses":["185.217.110.15:48823"],"ipv4":{"nat_type":"full_cone","mapped_addresses":["185.217.110.15:48823"]},"ipv6":{"nat_type":"open","mapped_addresses":[]}}`。
- 页面显示「NAT 类型 IPv4 全锥型 NAT · 公网映射: 185.217.110.15:48823 · IPv6 公网开放（无 NAT）」。截图 `/tmp/fk-nat-local-overview.png`。

### 本机 Tauri

- 窗口（PID 3635836，glibc 构建）显示「NAT 类型 IPv4 全锥型 NAT · 公网映射: 185.217.110.15:41771 · IPv6 公网开放（无 NAT）」，页面正常渲染。截图 `/tmp/fk-tauri-new-full.png`。

## 并发会话与未验收项

- 验收期间其它会话继续向 `origin/main` 推送并部署新构建：15:52 复核时本机 `fuckipv6.service` 已运行 `62d75a3d…`、远端 `fuckipv6-home.service` 已运行 `23e0e2d7…`（均包含本改动）；本机新版本快照仍输出 `ipv4` / `ipv6` 分族 NAT。
- 未单独验收：IPv6-only 节点、STUN 无结果（`nat` 为 `None`）时的界面降级、仅一族有映射时的 tooltip 细节。
