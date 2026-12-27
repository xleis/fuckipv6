非必要不要创建分支；默认直接在 `main` 上提交并推送，并在提交信息中添加 `[skip ci]` 跳过云端 CI。

## 开发与验收（所有 AI 助手和贡献者）
客户端重构遵循 [产品结构与工作区计划](docs/PRODUCT_WORKSPACE.zh-CN.md)：网络、应用、设置只是分组标签，所有导航 Tab 同级同尺寸，默认打开概览。按完整产品设计，不以 MVP 或无功能占位替代交付。

- 只写实现产品功能所需的代码。不要编写、生成、恢复或提交任何测试代码，包括单元测试、集成测试、模拟服务、测试夹具、截图基线、性能基准、模糊测试和自动化 E2E 脚本。不要添加对应依赖或 CI 任务。历史文档中的测试计划不作为开发指令。
- 先完成实现和构建，再用真实客户端、真实节点和实际网络手动走通受影响的端到端流程。记录版本、操作、预期与实际结果、未验收的环节和原因。构建、类型检查和静态检查不能替代功能验收。
- 可能中断用户网络或改写数据的操作只在获授权的独立环境进行。环境不足时明确报告未验收，不使用模拟结果代替。遵守 [Agent.md](Agent.md) 中的网络生命周期红线。

## 交付与部署

每次交付仓库改动或按用户要求发布，都从最新 `origin/main` 的同一提交构建，部署到 `xlei.cc`、`relay.xlei.cc` 和本机三端。交付前确认三端实际运行的版本，并打开公网 WebUI 和本机 Tauri 检查界面。回复中给出部署提交、访问入口和未通过的检查。

- `xlei.cc` 公网 WebUI 入口为 `https://xlei.cc:41868/`，由 Caddy 转发到 `fuckipv6-home.service`（`/opt/fuckipv6-managed/<rev>/fuckipv6 --config-dir /root/fuckipv6-hk-share/config`）。更新该服务的版本时保留节点身份、配置和代理设置。
- `relay.xlei.cc` 运行 `fuckipv6-home.service`（`/opt/fuckipv6-managed/<rev>/fuckipv6 --config-dir /root/fuckipv6-home/config`，本地 WebUI `127.0.0.1:28991`，`home` 节点）。每次更新同步推送静态二进制并切换 `/etc/systemd/system/fuckipv6-home.service.d/80-main-deploy.conf`，保留节点身份、配置和代理设置。
- 本机更新 `fuckipv6.service` 的已安装程序，再以当前桌面用户启动同一构建的 `fuckipv6` 查看 Tauri。构建只使用已提交文件，避免把用户工作区里的未提交改动带入部署。
