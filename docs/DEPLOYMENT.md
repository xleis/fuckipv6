# fuckipv6 部署指南

本文档说明如何以**节点**为单位部署 `fuckipv6`。产品层不再区分客户端和服务端，也不存在第二个用户需要安装或启动的协调程序。

## 部署模型

```text
一个 fuckipv6 二进制
├── 普通成员节点：加入一个或多个网络
├── 托管节点：为网络提供信令、地址分配、QUIC 中继
├── Exit Node：为指定网络提供出口转发
└── 同一节点可同时承担以上多个角色
```

角色属于“节点在某个网络中的成员状态”，不属于二进制类型、系统用户或权限等级。

客户端严格只有两种运行形态，且由环境自动决定：有可用桌面会话时启动 Tauri 桌面界面；无桌面会话时启动 WebUI。开发者在仓库根目录运行 `cargo run` 即进入对应形态。CLI 子命令和参数是同一个 `fuckipv6` 节点程序的管理/自动化控制接口，不是第三种客户端形态；Tauri 外壳不得作为单独的用户可执行文件构建、分发或启动。安装桌面系统服务时必须绑定当前桌面用户 UID/SID；无头服务不得代替桌面用户绑定。WebUI 的受控 API 无论来自公网还是回环都要求有效所有者会话。

## 目录

- [系统要求](#系统要求)
- [构建与安装](#构建与安装)
- [创建网络](#创建网络)
- [加入网络](#加入网络)
- [运行 WebUI](#运行-webui)
- [systemd 持久运行](#systemd-持久运行)
- [Docker 部署](#docker-部署)
- [安全边界](#安全边界)
- [监控与维护](#监控与维护)
- [故障排除](#故障排除)
- [发布与升级](#发布与升级)

---

## 系统要求

### 通用节点

- CPU：1 核及以上；
- 内存：128 MB 及以上；托管大型网络时建议 512 MB 及以上；
- 操作系统：Linux、macOS 或 Windows；
- IPv4 或 IPv6 传输路径至少一条可达；
- Linux 需要 root 或 `CAP_NET_ADMIN`；macOS 需要 sudo/root；Windows 需要管理员权限和 WinTun；
- 构建源码需要 Rust 1.90+。

### 托管网络服务的节点

- 建议具有稳定的公网 IPv4/IPv6 地址或可转发端口；
- 开放 TCP `6666`（WebSocket 信令）；
- 开放 UDP `6667`（QUIC 中继）；
- 无桌面 WebUI 默认在 TCP `41868` 监听双栈对外地址（IPv4 与 IPv6），不存在回环监听例外；Tauri 桌面服务通过受账户限制的 Unix socket 或 Windows 命名管道连接，桌面 WebView 桥接同样监听双栈对外地址并校验一次性随机 token，不绑定回环地址；
- 如果网络服务位于 NAT 后，应配置 TCP/UDP 端口映射。

IPv6 普及后，普通成员之间可以优先使用公网 IPv6 直连；但信令、NAT 穿透和中继仍可能需要可达端点。不要把“每个设备都有公网 IPv6”当作所有网络环境都已成立的假设。

---

## 生产节点清单

| 节点 | 地址 | 服务与配置 | 说明 |
| --- | --- | --- | --- |
| `xlei.cc` | 101.36.116.21 | `fuckipv6-home.service`，`/opt/fuckipv6-managed/<rev>/fuckipv6 --config-dir /root/fuckipv6-hk-share/config` | 公网 WebUI `https://xlei.cc:41868/`，`home` 网络 Exit Node |
| `relay.xlei.cc` | 185.217.110.15 | `fuckipv6-home.service`，`/opt/fuckipv6-managed/<rev>/fuckipv6 --config-dir /root/fuckipv6-home/config`，本地 WebUI `127.0.0.1:28991` | `home` 节点 |
| `香港出口1000M` | 45.39.198.48（`root@45.39.198.48`，Debian 13） | `fuckipv6.service`，`/opt/fuckipv6/fuckipv6 --options-file /etc/fuckipv6/service.json --config-dir /etc/fuckipv6`，drop-in `/etc/systemd/system/fuckipv6.service.d/10-local-admin.conf` | `home` 网络成员兼 Exit Node（`fuckipv6 exit enable`），节点 `node_QJ9BQuLHojvxxvLaXt0_IhYaHurws4O005SbXg_gKwU`，虚拟 `10.1.1.4` / `fd6f:738d:8193::4`，WebUI 对外监听双栈 TCP `41868`（不再设置回环绑定） |
| 本机 | archlinux | `fuckipv6.service` + 桌面用户 Tauri | 开发与日常使用节点 |

`香港出口1000M` 主机的 Exit 数据面使用 L4 出口代理，不再强制要求安装 `iptables`；主机存在 `iptables`、`ip` 与 `ip_forward` 时保留旧内核转发路径（需要时可 `apt-get install -y iptables`）。nftables-only 主机（例如 OpenWrt 25）无需安装 iptables 即可通过 Exit 能力检查并使用 L4 出口代理。drop-in 中的 `CAP_SYS_PTRACE` 用于让服务节点读取 CLI 进程的网络命名空间，使 `fuckipv6` 子命令能通过本地 IPC 连接该服务。在该主机上调用 CLI 时显式设置 `FUCKIPV6_RUNTIME_DIR=/run/fuckipv6` 和 `FUCKIPV6_CONFIG_DIR=/etc/fuckipv6`，否则 CLI 会在 `/root/.config/fuckipv6` 下另起一份用户节点。

每次发布都按 `AGENTS.md` 的交付流程把这台节点更新到同一提交：上传静态二进制到 `/opt/fuckipv6/fuckipv6`（0755）→ `systemctl restart fuckipv6.service` → 核对 `systemctl show -p MainPID`、`fuckipv6 exit status` 与 `home` 网络在线状态；保留 `/etc/fuckipv6`、节点身份和 drop-in，不重装身份。

---

## 构建与安装

### 从源码构建

```bash
git clone https://github.com/yourusername/fuckipv6.git
cd fuckipv6
cargo build --release
```

唯一用户程序为：

```text
target/release/fuckipv6
```

### Linux 安装脚本

在包含 `fuckipv6` 二进制和安装脚本的源码或 release 包目录运行：

```bash
sudo ./scripts/install-node.sh
```

脚本只调用统一二进制的 `service install`，由它原子安装二进制、创建默认配置并生成
systemd unit。安装内容包括：

- 唯一二进制 `/opt/fuckipv6/fuckipv6`；
- 命令入口 `/usr/local/bin/fuckipv6`；
- 系统服务 `fuckipv6.service`；
- 配置 `/etc/fuckipv6/service.json`。

安装后检查：

```bash
fuckipv6 --version
sudo fuckipv6 service status
```

升级时从新版本包运行 `sudo ./bin/fuckipv6 service upgrade`，不要用已安装的旧二进制原地
覆盖。卸载使用 `sudo /opt/fuckipv6/fuckipv6 service uninstall`；卸载会保留配置、身份和
状态数据。

### macOS 安装脚本

```bash
sudo ./scripts/install-macos-node.sh
sudo fuckipv6 service status
```

launchd 标签为 `cc.xlei.fuckipv6`，由 `service install --scope system` 生成。安装脚本不再
直接复制旧 plist，因此 stop/start、升级和卸载共享同一套服务生命周期语义。

### Windows

在管理员终端运行：

```powershell
fuckipv6.exe service install --scope system --webui-port 41868
fuckipv6.exe service status
```

服务进程会连接 Windows SCM 并上报 running/stopping/stopped 状态，Stop/Shutdown 控制会
触发与 Unix SIGTERM 相同的优雅关闭路径。当前只有交叉编译与单元测试证据，仍需在
Windows 实机完成安装、停止、崩溃恢复和 TUN 权限验证；不能把交叉编译等同于实机通过。

---

## 创建网络

先在可达节点上启动网络服务角色。以下命令直接创建网络、输出 `fk://` 票据，并让本节点加入该网络：

```bash
sudo fuckipv6 host \
  --name home \
  --port 6666 \
  --relay-port 6667 \
  --external-host 2001:db8::10 \
  --headless \
  --webui-port 41868
```

参数说明：

| 参数 | 作用 |
|------|------|
| `--name home` | 网络名称；不是进程级“服务端身份” |
| `--port 6666` | WebSocket 信令监听端口 |
| `--relay-port 6667` | QUIC 中继 UDP 端口 |
| `--external-host` | 写入邀请票据、其他节点可达的域名或地址 |
| 客户端界面 | 根据运行环境自动选择：桌面会话使用 Tauri，无桌面会话使用 WebUI |
| CLI 子命令/参数 | 同一节点程序的控制接口，不构成第三种客户端形态 |
| `--headless` | 供无桌面部署和自动化使用；不是独立程序或可选 UI 产品 |
| `--webui-port 41868` | WebUI 监听端口 |

当前 `host` 默认让本节点自动加入所创建网络。CLI 尚不能通过 `--auto-connect=false` 关闭这一行为；需要纯网络服务角色时，应等待运行时监督器完成该配置语义，不要把当前限制描述成最终设计。

保存输出的 `fk://...` 票据。它是加入网络所需凭证，不应发布到公共日志或工单系统。

### 使用全局 host 参数

也可以不进入子命令，直接启动默认应用并内嵌网络服务：

```bash
sudo fuckipv6 \
  --headless \
  --webui-port 41868 \
  --host \
  --host-name home \
  --host-port 6666 \
  --host-relay-port 6667 \
  --external-host 2001:db8::10
```

这只是前台交互入口。需要持久运行时先保存配置，再使用 `fuckipv6 service install`；
不要把 `--headless` 命令塞进服务 unit，否则会绕过 control 监督和 SCM/launchd 生命周期。

---

## 加入网络

在其他节点上执行：

```bash
sudo fuckipv6 join "fk://..." \
  --name home \
  --start \
  --headless \
  --webui-port 41868
```

或分开保存与启动：

```bash
fuckipv6 join "fk://..." --name home
sudo fuckipv6 connect home --headless --webui-port 41868
```

连接多个网络：

```bash
sudo fuckipv6 connect home office --headless
sudo fuckipv6 connect --all --headless
```

查看和修改已保存网络：

```bash
fuckipv6 list
fuckipv6 default home
fuckipv6 leave home
```

网络配置的兼容字段仍为 `coordinator_url`，但该字段只表示网络服务端点，不表示独立产品程序。

---

## 运行 WebUI

无桌面节点默认监听 `[::]:41868` 双栈对外地址，同时接受 IPv6 和 IPv4 连接。放行 TCP `41868` 后，浏览器可以访问启动日志或上述地址。WebUI 在任何模式下都不会绑定回环地址：`FUCKIPV6_WEBUI_BIND=127.0.0.1` 或 `::1` 会被拒绝启动；可用 `FUCKIPV6_WEBUI_BIND` 指定某个对外地址，但默认 `::` 已覆盖全部 IPv4/IPv6 地址。Tauri 桌面后端只通过受当前桌面账户限制的 Unix socket 或 Windows 命名管道提供界面，不使用回环 TCP。

程序优先使用自动签发的证书。默认尝试使用系统主机名（须为完整公网域名），也可设置 `FUCKIPV6_WEBUI_PUBLIC_ORIGIN=https://node.example.com:41868`。自动签发使用 Let's Encrypt ACME HTTP-01，域名需解析到节点，公网 TCP `80` 需能到达进程，且进程必须能绑定该端口。条件不足或启动时签发失败（最多等待 30 秒）时，由同一个 `fuckipv6` 二进制在同一端口提供 HTTP，下次启动会再尝试签发。有效证书会缓存并自动续期；续期失败时继续使用尚未到期的证书，过期后回退到 HTTP。

按启动日志打开 `https://服务器域名:41868` 或 `http://服务器IP:41868`（IPv6 地址加方括号）。回退到 HTTP 时优先用 IP：浏览器可能记住域名的 HSTS 策略，把域名的 HTTP 请求自动升级成 HTTPS。HTTP 直连不需要反向代理、客户端证书或 SSH 隧道。

未设置所有者密码时，任何能访问 WebUI 的浏览器都可以直接进入并配置节点，启动时不生成初始密码。在「设置 → 所有者与安全」设置密码后，新会话必须使用该密码登录。清除密码后恢复直接访问。HTTP 会明文传输密码与会话，高位端口仍可被扫描。

升级会识别旧版留下的 `owner/webui-initial-password`：只有文件中的密码仍与当前密码哈希匹配时，才自动清除这个旧版生成的密码并删除旧文件；已经手动更换过的所有者密码会保留。

用 `--webui-port` 覆盖默认值。已安装服务在升级后沿用 `service.json` 中的 `webui_port`。如需迁移，将该字段改为 `41868`，更新防火墙规则后重启服务。旧桌面服务若继续使用 `8080`，启动新版桌面客户端前可设置 `FUCKIPV6_WEBUI_URL=http://127.0.0.1:8080/`。

### 手工配置直接 HTTPS

手动启用 HTTPS 时同时设置证书、私钥和公网 origin。

```bash
export FUCKIPV6_WEBUI_BIND=::            # 默认值：同时接受 IPv4 与 IPv6
export FUCKIPV6_WEBUI_PUBLIC_ORIGIN=https://node.example.com:41868
export FUCKIPV6_WEBUI_TLS_CERT=/etc/fuckipv6/tls/fullchain.pem
export FUCKIPV6_WEBUI_TLS_KEY=/etc/fuckipv6/tls/privkey.pem
```

- `FUCKIPV6_WEBUI_TLS_CERT` 与 `FUCKIPV6_WEBUI_TLS_KEY` 必须同时设置；任一缺失、PEM 损坏或私钥不匹配都会使节点拒绝启动；
- 证书必须当前有效，叶证书 SAN 必须包含公网 origin 的 DNS 主机名；存在 EKU 时必须允许 `serverAuth`；
- 公网 origin 必须是 `https://` DNS 主机名，不能包含用户信息、路径、query、fragment、`localhost` 或 IP 地址；
- 证书/私钥应只允许 `root` 或专用服务用户读取，例如 `root:root`、目录 `0700`、文件 `0600`；运行用户必须保留可读权限；
- 直接 TLS 与 `FUCKIPV6_WEBUI_TRUSTED_PROXY_CIDRS` 互斥；直接 TLS 会拒绝 `Forwarded`、`X-Forwarded-For`、`X-Forwarded-Host`、`X-Forwarded-Proto` 和 `X-Real-IP`；
- 证书续期失败或新证书不匹配时，下次启动会失败关闭，不会回退到 HTTP；

手动 HTTPS 与自动 HTTPS 使用相同的所有者密码设置。

### 受信反向代理

WebUI 在反向代理模式下仍监听双栈对外地址，不存在回环监听例外；代理连接节点某个可达地址，同机代理可连接 `127.0.0.1:41868`，但 WebUI 自身仍监听 `[::]:41868`：

```bash
export FUCKIPV6_WEBUI_BIND=::
export FUCKIPV6_WEBUI_PUBLIC_ORIGIN=https://relay.example.com
export FUCKIPV6_WEBUI_TRUSTED_PROXY_CIDRS=127.0.0.1/32,::1/128
```

- 不要设置 `FUCKIPV6_WEBUI_BIND=127.0.0.1` 或 `::1`（程序会拒绝启动）；反向代理模式下非受信来源的 API 请求会被拒绝，仍应通过防火墙禁止绕过代理直连 `41868`；
- `FUCKIPV6_WEBUI_TRUSTED_PROXY_CIDRS` 只能填写实际代理地址，不能使用 `0.0.0.0/0` 或 `::/0`；
- 代理必须覆盖而不是追加 `Host`、`X-Forwarded-Host`、`X-Forwarded-Proto` 和 `X-Forwarded-For`；`Host` 与 `X-Forwarded-Host` 必须等于配置 origin 的主机，`X-Forwarded-Proto` 必须为 `https`；
- `X-Forwarded-For` 必须只包含一个由代理覆盖的真实客户端 IP；`Forwarded`、`X-Real-IP` 和重复转发头都会被拒绝；
- POST 必须带与配置 origin 完全匹配的 `Origin`；来源不明的跨站请求失败关闭；
- 不接受 HTTP 降级；代理到 WebUI 的链路只能位于受信回环或受控管理网。

普通 HTTPS 只验证服务端证书，浏览器不需要安装客户端证书。双向 TLS（mTLS）是代理可选的设备准入限制，不是 WebUI 的默认要求，也不替代已配置的所有者密码。

### 会话与安全响应头

- 所有者认证请求的最终 HTTP 状态写入配置目录下的安全审计，不记录密码、请求体或请求头；
- 手工配置的直接 HTTPS 和受信代理返回 HSTS。自动 TLS 不设置 HSTS，以免浏览器在 HTTP 回退时继续强制使用 HTTPS；
- 主界面的 CSP 只允许同源脚本和样式表，并允许组件使用运行时 `style` 属性；同时返回 `X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`Permissions-Policy` 与同源隔离响应头。

本地 IPC 默认监听 `127.0.0.1:6668`，可用 `FUCKIPV6_IPC_ADDR=[::1]:6668` 选择 IPv6 回环。由于 IPC 尚无认证握手，`FUCKIPV6_IPC_ALLOW_REMOTE=1` 只表示显式确认危险意图，非回环地址仍会拒绝启动；远程操作请使用 SSH 隧道。

---

## systemd 持久运行

推荐通过统一管理命令操作服务：

```bash
sudo fuckipv6 service install --scope system --webui-port 41868
sudo fuckipv6 service status
sudo fuckipv6 service restart
sudo fuckipv6 service stop
sudo fuckipv6 service start
sudo journalctl -u fuckipv6 -f
```

生成的 unit 执行：

```text
/opt/fuckipv6/fuckipv6 __service   --options-file /etc/fuckipv6/service.json   --config-dir /etc/fuckipv6
```

`__service` 持有 control 锁，监督 node 和 WebUI；不要改成 `--headless`、`host` 或其他
交互式子命令。网络创建、加入和默认连接应先用 CLI 写入配置，再重启服务。

无头 `service install` 与 `__service` 仅用于没有桌面会话的节点。桌面主机必须通过
`--desktop-uid`（Linux/macOS）或 `--desktop-sid`（Windows）安装服务，再以普通用户运行唯一入口
`fuckipv6`（开发环境为仓库根目录的 `cargo run`）；该绑定用于验证本机服务调用者。桌面和无桌面
界面都由同一入口按环境选择，不存在独立的桌面外壳二进制。

无桌面用户会话中的长期服务使用：

```bash
fuckipv6 service install --scope user --webui-port 41868
fuckipv6 service status --scope user
```

服务名只有 `fuckipv6.service`。旧 `fuckipv6-client.service` 和 `fuckipv6-coordinator.service` 已不再随发布物提供。

---

## Docker 部署

仓库只提供一个节点镜像：

```bash
docker build -f Dockerfile -t fuckipv6:local .
```

由于 TUN、路由和主机网络能力依赖宿主机，Docker 运行需要 `network_mode: host`、`NET_ADMIN` 和 `/dev/net/tun`：

```bash
docker run -d \
  --name fuckipv6 \
  --restart unless-stopped \
  --network host \
  --cap-add NET_ADMIN \
  --device /dev/net/tun:/dev/net/tun \
  -v fuckipv6-state:/var/lib/fuckipv6 \
  -v fuckipv6-config:/etc/fuckipv6 \
  fuckipv6:local
```

Compose 入口只有一个服务：

```bash
docker compose up -d node
docker compose logs -f node
```

容器默认启动 headless WebUI。托管网络服务或加入成员网络时，通过 WebUI、compose `command` 或挂载一致的节点配置选择角色。容器化部署不应复制出第二个协调镜像。

---

## 安全边界

### 身份与配置

- 节点身份由 Ed25519 私钥表示；私钥属于节点，不属于“客户端/服务端身份”；
- 配置文件可能包含网络端点、路径、策略和身份引用，应限制为 root 或专用服务用户可读；
- 使用 `FUCKIPV6_CONFIG_PASSPHRASE` 可加密兼容配置文件；
- 定期备份身份与配置，但不要把私钥放入镜像、制品或公开备份。

示例备份：

```bash
sudo install -d -m 0700 /var/backups/fuckipv6
sudo tar -C / -czf "/var/backups/fuckipv6/node-$(date +%F).tar.gz" etc/fuckipv6 var/lib/fuckipv6
sudo find /var/backups/fuckipv6 -type f -mtime +30 -delete
```

### 网络暴露面

- 无桌面 WebUI 默认监听双栈对外地址，默认无密码开放，设置所有者密码后新会话需要登录；
- WebUI 优先使用自动 TLS，失败时提供 HTTP，也支持手工证书和受信 TLS 反向代理；
- IPC 默认只监听回环且没有认证协议，远程 IPC 始终 fail-closed；
- 网络服务需开放的端口应只对预期成员地址开放；
- TLS client/server、握手 Initiator/Responder 是协议角色，不是节点权限等级；
- Exit Node 会改变转发和 NAT 行为，应只对受信网络启用并审计策略。

### 密码学状态

Secure Session v2 classic 已接入 UDP/TUN 生产数据面，但尚未完成独立密码学审计；后量子混合 profile 尚未接入生产控制通道和数据面，不能宣称已具备后量子安全。当前性能基线也未证明超越 WireGuard。具体边界见 `SECURITY_PERFORMANCE_TODO.md` 和 `SECURITY_TRACEABILITY.md`。

---

## 监控与维护

### 日志

```bash
sudo journalctl -u fuckipv6 -f
sudo journalctl -u fuckipv6 -n 200 --no-pager
sudo journalctl -u fuckipv6 --since "1 hour ago"
```

调整日志级别：

```bash
sudo systemctl edit fuckipv6
```

```ini
[Service]
Environment="RUST_LOG=debug"
```

修改后重启 `fuckipv6`。

### 运行状态

```bash
fuckipv6 status
fuckipv6 peers
fuckipv6 stats
fuckipv6 route
```

WebUI 提供在线成员、连接拓扑、流量、系统日志和网络操作。远程自动化应优先调用稳定的本地控制接口；不要在脚本中抓取 HTML。

### 资源检查

```bash
systemctl status fuckipv6
ps -o pid,%cpu,%mem,rss,cmd -C fuckipv6
ss -tlnp | grep -E ':(6666|41868)'
ss -ulnp | grep 6667
ip -6 addr show fuckipv6
ip -6 route show
```

---

## 故障排除

### 服务未启动

```bash
sudo systemctl status fuckipv6 --no-pager
sudo journalctl -u fuckipv6 -n 200 --no-pager
```

检查配置路径、私钥权限、端口占用和 TUN 权限。

### 无法加入网络

检查：

```bash
ping -6 <托管节点地址>
ss -tlnp | grep 6666
sudo systemctl status fuckipv6
```

确认邀请票据完整、`--external-host` 可从成员节点解析或访问、TCP `6666` 未被防火墙阻断。

### 无法创建 TUN

```bash
lsmod | grep tun
ls -l /dev/net/tun
ip link show type tun
ip link delete fuckipv6 2>/dev/null || true
```

确认进程具备 root 或 `CAP_NET_ADMIN`。服务文件中应保留 `CAP_NET_ADMIN` 和 `CAP_NET_RAW`。

### 能信令但无法 P2P

```bash
fuckipv6 peers
sudo ss -ulnp | grep 6667
```

检查 UDP 中继端口、NAT 映射、IPv6 防火墙和 Peer 的 Path/RTT/Loss。Relay 路径可用不代表直连失败。

### WebUI 无法访问

```bash
ss -tlnp | grep 41868
curl -v http://127.0.0.1:41868/
```

检查服务状态和生成的 service.json：

```bash
sudo fuckipv6 service status
sudo sed -n '1,80p' /etc/fuckipv6/service.json
sudo journalctl -u fuckipv6 -n 100 --no-pager
```

再确认端口未被占用，并检查监听地址和反向代理设置。

如果浏览器要求选择客户端证书，或 `curl` 报 `certificate required`，检查反向代理是否对该站点启用了 mTLS（例如 Caddy 的 `client_auth`）。如果预期是普通公网 HTTPS，只关闭该 WebUI 站点的客户端证书要求，保留服务端证书、来源检查和所有者会话；如果部署本来就限制设备接入，则应使用受信设备证书。

如果首页能打开但停在「正在连接节点」，在浏览器的网络面板分别检查 `/api/v1/auth/session`、`/api/v1/manifest` 和 `/api/v1/snapshot?schema_version=1`。前两个返回 `200`、快照超时，说明问题在节点状态读取，不是首页、端口或密码。使用同一个已登录的会话检查，单独请求快照没有会话会返回 `401`。如果代理后端也复现，查看该后端实际对应的 systemd 服务日志。

节点暂时无法提供实时接口或流量路由观测时，WebUI 仍应显示节点状态，并标明不可用的观测项；不把未验证的运行时信息标成正常。如果快照接口整体无响应，页面应在有界时间内结束等待，显示连接失败并允许重试。已有状态的页面应保留上一份数据并提示未能刷新。

实时连接中断时，WebUI 会通过 HTTP 定期刷新节点快照和操作清单。两项刷新成功后，可以继续在已打开的弹窗中提交操作。若刷新失败，页面会提示失败并保留草稿，工具栏的「刷新」按钮可以立即重试。

### 旧安装残留

旧版本可能遗留独立服务或配置：

```bash
sudo systemctl disable --now fuckipv6-client.service fuckipv6-coordinator.service 2>/dev/null || true
sudo rm -f /etc/systemd/system/fuckipv6-client.service /etc/systemd/system/fuckipv6-coordinator.service
sudo systemctl daemon-reload
```

迁移时保留节点身份和网络凭证，合并为 `fuckipv6.service` 与统一节点配置。

---

## 发布与升级

发布物只包含 `fuckipv6` 节点程序及对应示例、安装脚本和服务文件，不再提供独立协调二进制。

升级前：

1. 备份 `/etc/fuckipv6` 与 `/var/lib/fuckipv6`；
2. 阅读 `CHANGELOG.md` 的兼容性说明；
3. 在非生产网络验证票据、配置和身份保持可用；
4. 从新版本二进制执行带二进制备份和失败回滚的升级；
5. 检查服务状态、WebUI 和节点数据面。

```bash
sudo ./target/release/fuckipv6 service upgrade --webui-port 41868
sudo fuckipv6 service status
```

`service upgrade` 不覆盖已有 `service.json`，并会保持升级前的运行/停止状态。

发布门禁：

```bash
python3 scripts/release-gate.py run --platform linux --print-plan
python3 scripts/release-gate.py run --platform linux --toolchain stable
```

发布报告会把 `lifecycle-cleanup` 作为必需检查；Linux 还必须通过策略路由/路由表、
DoH DNS、TUN 和 Exit 规则的有界清理回归。缺少测试或任一清理回归失败都会阻断平台
报告和跨平台聚合，不能通过修改摘要或文案绕过。

Linux 变更涉及 TUN、策略路由或 DNS 接管时，还应在具备 `/dev/net/tun` 的主机执行特权
命名空间验收：

```bash
sudo ./scripts/test-lifecycle-cleanup-netns.sh
```

脚本会先构建测试，再进入 private network/mount namespace。实际 TUN、规则、路由表和
临时 `resolv.conf` 均只存在于该命名空间；退出后由内核自动销毁，不修改宿主网络配置。
该验收需要 root 和 namespace 权限，不属于无特权发布门禁。

门禁通过不替代独立密码学审计、真实跨公网/跨 NAT 验证、目标平台实机验证或 WireGuard 性能对等证明。

---

## 典型场景

### 家庭网络

- NAS、软路由或树莓派充当托管节点；
- 其他设备使用同一个 `fk://` 票据加入；
- 优先使用公网 IPv6 直连，NAT 环境使用 QUIC/信令中继 fallback；
- 所有设备运行同一个 `fuckipv6` 二进制。

### 云上可达节点

- 云主机承担信令和 QUIC 中继服务角色；
- 家庭和办公节点作为普通成员加入；
- 通过防火墙限制信令和 WebUI 访问范围；
- 可直接启用内置 TLS，或由受信反向代理终止 TLS；两种边界都需独立配置和审计。

### 多网络节点

同一个节点可并发加入家庭、办公室和测试网络；每个网络拥有独立 TUN、虚拟地址、Peer、路由和策略。网络服务角色和 Exit Node 角色按网络分别授予，不是进程级“客户端/服务端模式”。

---

## 最终检查清单

- [ ] 仅安装了 `fuckipv6` 一个用户程序；
- [ ] systemd/launchd 中只有 `fuckipv6.service` 或 `cc.xlei.fuckipv6`；
- [ ] 网络通过 `fk://` 票据或统一节点配置加入；
- [ ] WebUI 与桌面 WebView 桥接均未绑定回环地址，已验证公网 WebUI 的所有者登录和实际传输方式；
- [ ] 身份与配置已纳入加密备份；
- [ ] 日志、Peer 路径、路由和 Exit Node 策略已检查；
- [ ] 桌面客户端使用 Tauri 外壳，并绑定到当前桌面用户的系统服务；
- [ ] 没有宣称未经审计或基准证明的“超越 WireGuard”结论。
