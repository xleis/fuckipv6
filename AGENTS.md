非必要不要创建分支；默认直接在 `main` 上提交并推送，并在提交信息中添加 `[skip ci]` 跳过云端 CI。

## 开发与验收（所有 AI 助手和贡献者）
客户端重构遵循 [产品结构与工作区计划](docs/PRODUCT_WORKSPACE.zh-CN.md)：网络、应用、设置只是分组标签，所有导航 Tab 同级同尺寸，默认打开概览。按完整产品设计，不以 MVP 或无功能占位替代交付。

- 只写实现产品功能所需的代码。不要编写、生成、恢复或提交任何测试代码，包括单元测试、集成测试、模拟服务、测试夹具、截图基线、性能基准、模糊测试和自动化 E2E 脚本。不要添加对应依赖或 CI 任务。历史文档中的测试计划不作为开发指令。
- 先完成实现和构建，再用真实客户端、真实节点和实际网络手动走通受影响的端到端流程。记录版本、操作、预期与实际结果、未验收的环节和原因。构建、类型检查和静态检查不能替代功能验收。
- 可能中断用户网络或改写数据的操作只在获授权的独立环境进行。环境不足时明确报告未验收，不使用模拟结果代替。遵守 [Agent.md](Agent.md) 中的网络生命周期红线。

## 交付与部署

每次交付仓库改动或按用户要求发布，都从最新 `origin/main` 的同一提交构建，部署目标为 `xlei.cc`、`香港出口1000M`（45.39.198.48）、本机、路由器、`relay.xlei.cc` 五端（**注意：`relay.xlei.cc` 暂时宕机，预计 23 号恢复，在此之前暂不处理、跳过 `relay.xlei.cc`，只部署其余四端**）。交付前确认各端实际运行的版本，并打开公网 WebUI 和本机 Tauri 检查界面。回复中给出部署提交、访问入口和未通过的检查。

- `xlei.cc` 公网 WebUI 入口为 `https://xlei.cc:41868/`，由 Caddy 转发到 `fuckipv6-home.service`（`/opt/fuckipv6-managed/<rev>/fuckipv6 --config-dir /root/fuckipv6-hk-share/config`）。更新该服务的版本时保留节点身份、配置和代理设置。
- `香港出口1000M` 是 `root@45.39.198.48`（Debian 13，主机名 `hkg17-20270101012150aa12f7`），运行 `fuckipv6.service`（`/opt/fuckipv6/fuckipv6 --options-file /etc/fuckipv6/service.json --config-dir /etc/fuckipv6`，`home` 网络成员兼 Exit Node，节点 `node_QJ9BQuLHojvxxvLaXt0_IhYaHurws4O005SbXg_gKwU`，虚拟 `10.1.1.4` / `fd6f:738d:8193::4`）。每次发布把同版本静态二进制推到 `/opt/fuckipv6/fuckipv6`（0755）并 `systemctl restart fuckipv6.service`，保留 `/etc/fuckipv6` 的节点身份和配置，以及 drop-in `/etc/systemd/system/fuckipv6.service.d/10-local-admin.conf`（不再设置 `FUCKIPV6_WEBUI_BIND=127.0.0.1`，保留 CLI 本地 IPC 所需 `CAP_SYS_PTRACE`）；Exit 数据面使用 L4 出口代理，不强制安装 `iptables`（主机存在 iptables/ip/ip_forward 时保留旧内核转发路径）；在服务器上操作该服务节点时用 `FUCKIPV6_RUNTIME_DIR=/run/fuckipv6`，避免 CLI 在 `/root/.config/fuckipv6` 拉起另一份用户节点。
- 本机更新 `fuckipv6.service` 的已安装程序，再以当前桌面用户启动同一构建的 `fuckipv6` 查看 Tauri。构建只使用已提交文件，避免把用户工作区里的未提交改动带入部署。
- 路由器（OpenWrt）每次发布同步推送同一提交构建的对应架构静态二进制并重启路由器上的 `fuckipv6` 服务，保留节点身份、配置和代理设置；严格遵守 [Agent.md](Agent.md) 红线，不得修改、重载或关闭路由器 OpenClash。
- `relay.xlei.cc`（**暂缓：当前暂时宕机，预计 23 号恢复，恢复前发布跳过该节点**）恢复后运行 `fuckipv6-home.service`（`/opt/fuckipv6-managed/<rev>/fuckipv6 --config-dir /root/fuckipv6-home/config`，本地 WebUI `127.0.0.1:28991`，`home` 节点）。每次更新同步推送静态二进制并切换 `/etc/systemd/system/fuckipv6-home.service.d/80-main-deploy.conf`，保留节点身份、配置和代理设置。
