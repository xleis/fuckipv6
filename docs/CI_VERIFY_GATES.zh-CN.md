# Verify 工作流的依赖链与失败模式

本文记录 `.github/workflows/verify.yml` 在 2026-11-21 逐个修通时学到的依赖顺序。
它的用途是让下一个人不必再从"第一个 crate 就失败"开始重走一遍。

## 一、当前 job 真正需要的系统依赖

当前工作流已删除旧的 GPUI 原生窗口冒烟和双 UI 截图对比；桌面客户端由 Tauri 提供，桌面测试还未自动化。

| job | 需要的包 | 为什么 |
|---|---|---|
| `docs` | 无（仅 Python） | 只跑文档与单二进制边界检查 |
| `contracts` / `governance` / `api-security` | 无额外原生 GUI 依赖 | 运行 Rust 单元测试与安全检查 |
| `webui-e2e` | Node.js 22、Chrome、`xvfb` | 在虚拟显示中运行 WebUI 浏览器 E2E 与键盘/触控测试 |
| `linux` | `mingw-w64`、`musl-tools`、`pkg-config` | 交叉检查 Windows GNU 与 musl；musl 需要 `x86_64-linux-musl-gcc` 命令名 |
| `android` | JDK 21 + Android SDK 36 + Gradle 缓存 | `assembleDebug`、`testDebugUnitTest`、`lintDebug` |
| `windows` / `macos` | 平台自带 | 运行 `release-gate.py run --platform …` |

旧 GPUI 依赖导致的 fontconfig/freetype/XCB 链接问题只适用于此前的依赖图，不再是当前 job 的前置条件。

## 二、历史踩坑（GPUI 依赖移除前）

1. **pkg-config 阶段**：旧桌面 UI 依赖的 fontconfig 构建脚本要求 `fontconfig.pc`。
2. **链接阶段**：旧客户端测试二进制需要 XCB/xkbcommon 开发包；运行时包不包含链接所需的头文件和元数据。
3. **桌面冒烟检查**：旧窗口冒烟曾在构建后才检查 X11 工具，浪费了失败前的编译时间。相关 job 与脚本已删除。
4. **交叉工具名**：`aws-lc-sys` 按名字探测 `x86_64-linux-musl-gcc`，而 `musl-tools`
   只装 `musl-gcc`，需要 `ln -sf /usr/bin/musl-gcc /usr/local/bin/x86_64-linux-musl-gcc`。
5. **时限**：全 workspace 的 `check + test + clippy + release-build + 两条 cross-check`
   在三核 runner 上超过 2 小时；Linux 150 分钟、Windows/macOS 240 分钟、visual 120 分钟
   是按实测给的预算，不是估算。
6. **阻塞读**：测试基建里把握手失败的 piped stderr 读到 EOF，而 control 会**故意 detach**
   一个 node 进程、那个孙进程握着管道写端，EOF 永不到来——`test` 步骤因此挂 147 分钟，
   表现为"卡住"而不是"红"。stderr 落文件、诊断读文件即可。

## 三、定位顺序（先看什么）

1. `[gate] <step>: FAIL/PASS` 行给出第一步失败的位置，比 grep `error` 快；
2. 若失败在 `check` 之前，几乎总是系统依赖（pkg-config 或链接器）；
3. 若失败在 `test` 且耗时异常长，先怀疑阻塞读或超时预算，而不是断言；
4. 若 job 是 `cancelled` 而非 `failure`，先看 `timeout-minutes`，不要当成内容失败。

## 四、发布工作流的步骤与注意点

`release.yml` 的 package job 现在依次做这些事，每一步都有踩过的理由：

1. `Install Rust`（pin `1.100.0`）与 `Install Node.js`——后者是必需的，因为下面要重建 webui；
2. **用发布 commit 重建嵌入式 webui**：`FUCKIPV6_BUILD_COMMIT="${GITHUB_SHA}" npm run build --prefix webui`。
   检入的 `dist` 故意只写 `buildCommit="unknown"`（否则产物会跟踪 HEAD，每提交一次就要重建一次），
   真正可追溯的 commit 由发布这一步注入，`cargo build` 通过 `include_str!` 把它带进二进制；
3. `Build`（`cargo build --release --workspace`）；
4. `Package` → tar/zip；
5. `Generate release notes`：`scripts/release-notes.py`，**任何未填写的节都会失败**（`--allow-placeholder-migration`
   只用于草稿），避免发布说明停在骨架；
6. `Record WebUI asset hashes`：`scripts/record-webui-assets.sh`，对 `dist` 逐文件 sha256；
7. `Scan the binary for development credentials`：PEM 私钥头、token 形态与 `client_key.pem` 的实际密钥体；
8. `Generate SBOM, provenance, and checksums`：`scripts/release-material.py`，provenance 里带
   `materials.contract_schemas`（7 份契约，均 v1）；
9. **签名**：`cosign sign-blob --yes --bundle dist/<package>.sigstore.json <artifact>`。用 bundle 而不是
   `--output-signature`/`--output-certificate`——后者已从当前的 sigstore 文档示例里消失，而这里无法本地验证，
   按文档写法风险更低。

已知的、尚未在真实 CI 上验证的部分：上面第 2、5、6、7、9 步都是 2026-11-21 之后加的，**一次都没运行过**
（凭据失效）。审查方式只有静态对照（YAML 解析、脚本干跑、上游文档），所以第一次真跑时要优先看这五步。

## 五、一次成功的基线

run `44879084747`（commit `ec596ab`）的 Linux gate 全绿，可作为对照：

```
format 4.9s · helper-tests 0.2s · single-binary 0.07s · docs 0.17s
check 194.5s · test 667.5s · lifecycle-cleanup 134.6s · clippy 63.8s
release-build 818.1s · cross-check musl 169.9s · cross-check windows-gnu 185.9s
lifecycle-cleanup-route/dns/tun/exit-rules · benchmark 39.3s
```

该历史提交上的旧 GPUI 冒烟 job 曾通过；该 job 已从当前工作流移除。