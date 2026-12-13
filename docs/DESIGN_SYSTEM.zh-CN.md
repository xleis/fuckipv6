# 视觉约定（ fuckipv6 UI Design Constitution ）

本文件是全部界面审美的单一事实来源。任何界面改动（WebUI、Tauri 桌面、窄屏）都必须先对照这里的约定，再动手写样式。与 `docs/PRODUCT_WORKSPACE.zh-CN.md` 冲突时以更新的一方为准。

对应实现：

- 令牌源：`crates/common/src/design_tokens.rs`（唯一允许出现颜色/圆角/间距字面量的地方）。
- 基础层：`crates/common/assets/webui.css`（随令牌一起注入）。
- 应用层：`webui/src/styles.css`、`webui/src/workspace.css`（只允许引用令牌变量）。

## 1. 弱边界，强沉浸

- 页面永远只有一个背景（`--bg`）。禁止在页面里再铺一层"前景板"：`.panel/.card` 一律退化为间距 + 小标题组织，不得自带底色、描边、阴影。
- 一个元素不得同时拥有背景与描边（`div 不得嵌套背景和描边`）。例外白名单见 §5。
- 允许细线的位置只有：密集数据表（表头下沿 + 行分隔线，`--border-soft`）、浮层外沿（`--border`）、文本输入控件边框（`--border-soft`）、概览实时流量图组外沿、读数之间的短竖线。其余一律用间距。
- 密集数据表配方（`.overview-network-table` / `.network-table` / `.connection-table` / `.table-shell table`，统一在 `webui/src/workspace.css:60`）：表头铺 `--bg-soft` 色带并压一条 `--border-soft` 下沿，行与行之间同样一条 `--border-soft`，列与列之间再一条竖线（末列不画），构成完整网格；不做圆角、不上斑马纹。一个单元格只放一个值（"在线 / 总数"要拆成两列，列头承担语义，格内不再塞图标），数字一律 `tabular-nums`，空值写 `—`。单元格内边距 `var(--space-1) var(--space-2)`，行高走 `--control-md-h`，紧凑优先。窄屏不折叠表头，交给 `overflow-x: auto` 横向滚动——折叠成卡片就不再是表格。
- `box-shadow` 只允许出现在浮层（`--layer-shadow`）；常驻界面阴影一律 `none`。

## 2. 方圆有道

语义分工，不做装饰性圆角：

- **方（0px）**：一切结构与控件 —— 容器、按钮、输入、选择框、对话框、菜单、抽屉、表格、标签。
- **圆（`--radius-full`）**：只有天然圆的东西 —— 状态点、头像、开关滑块、进度条端帽、品牌徽标，以及只装一个状态词的胶囊标签（`.routing-kind`、`.message-status`、`.traffic-chip` 一类，无底色、纯文字）。拓扑画布内 60×18 的节点标签同理。

令牌即法律：`--radius-xs/sm/md/lg/xl` 全部为 0，`--radius-full` 为 9999。样式表禁止出现非 0 圆角字面量：结构一律写 `border-radius: 0`，天然圆的元素写 `var(--radius-full)`（`50%` 仅限状态点/头像）。拓扑画布内的 SVG 微字号（7–9px）是唯一允许脱离字号阶的地方。

## 3. 注意力管理

- 每个页面最多一个焦点对象（如概览的实时流量图）与一个主行动（主按钮）。
- 字重即层级：正文 400、分组标题与标签 500、页面标题 700；`--font-weight-semibold`（600）在界面层已停用，只保留给拓扑 SVG。
- 小标签不再靠大写与字距制造层级：`text-transform: uppercase` 与 `letter-spacing` 已从样式表清除，次要标签一律 `--font-size-xs` + `--text-muted`。
- 状态色只渲染为"小点 + 文字"（`--font-size-xs`），不得做成大面积色块；选中态用 `--accent` 文字色，不铺底色。

## 4. 色彩

主色恰好 4 个，全局统一：

| 语义 | 令牌 | 用途 |
| --- | --- | --- |
| 当前 / 正常 / 主行动 | `--accent`（绿，`--success` 同值） | 选中、主按钮、健康状态 |
| 需要注意 | `--warning`（琥珀） | 降级、待处理 |
| 失败 / 危险 | `--danger`（红） | 错误、不可恢复动作 |
| 中性提示 | `--info`（蓝） | 进行中、下载流量、说明 |

- 不再存在第五种色相（violet 已并入 `--info`）。
- 拓扑画布内的编码色是数据可视化配色，取值一律来自 `--data-1..--data-4` 与 `--cap-coordinator/relay/exit/file`（刻意避开绿/琥珀/红，色相不承担健康语义），仅限画布内部使用，不得外溢到界面组件。`webui/src/topology.ts` 在渲染时读取这些令牌，网络身份仍由 dash 图案 + 文字标签共同表达。
- 中性纸墨阶（`--bg/--text/--border` 系列）不算色相；禁止硬编码十六进制色值。

## 5. 统一窗口与组件

一套浮层配方，模态框、菜单、气泡、抽屉、Toast 共用：

```css
background: var(--layer-bg);      /* 同色不透明底 */
border: var(--layer-border);      /* 一圈细线 */
border-radius: var(--layer-radius); /* 0 —— 方 */
box-shadow: var(--layer-shadow);  /* 仅暗色下有投影 */
padding: var(--layer-pad);
```

一套控件配方：

```css
background: var(--control-bg);
border: var(--control-border);
border-radius: var(--control-radius); /* 0 —— 方 */
height: var(--control-sm-h);        /* 32px */
```

按钮：主按钮 = `--accent` 文字 + `--accent` 1px 描边；次按钮 = `--text-secondary` 文字、悬停 `--surface-hover`；危险 = `--danger` 文字。全部方角。

焦点：唯一配方 `outline: var(--focus-ring)`（2px `--accent`，offset 1px）；禁止 box-shadow 型焦点环，禁止逐处手写 `2px solid var(--accent)`。

浮层内边距分三档，不再各写各的：菜单 `--space-1`、画布内面板 `--space-3`、对话框与抽屉 `--layer-pad`；遮罩统一 `background: var(--layer-scrim)`，禁止就地写 `color-mix`。层级用 `--z-canvas 70 / --z-nav-scrim 110 / --z-nav 120 / --z-modal-scrim 225 / --z-modal 230 / --z-modal-elevated 250 / --z-menu 1000 / --z-toast 1010`，样式表内禁止整数 `z-index`（画布内局部堆叠除外）。

## 6. 令牌清单（`crates/common/src/design_tokens.rs` 生成，两套主题各一份）

| 组 | 令牌 | 值 |
| --- | --- | --- |
| 间距 | `--space-1..8` | 4 / 8 / 12 / 16 / 20 / 24 / 32 / 40 |
| 字号 | `--font-size-xs..xxl` | 11 / 12 / 13 / 14 / 16 / 20 / 24 |
| 字重 | `--font-weight-regular/medium/semibold/bold` | 400 / 500 / 600 / 700 |
| 圆角 | `--radius-xs..xl` = 0；`--radius-full` = 9999 | 方圆二分 |
| 控件 | `--control-sm-h/md-h/lg-h`、`--control-bg`、`--control-border`、`--control-radius` | 32 / 40 / 44px |
| 浮层 | `--layer-bg`、`--layer-border`、`--layer-radius`、`--layer-shadow`、`--layer-pad` | 一套配方 |
| 强调 | `--accent`、`--accent-2`、`--accent-strong`、`--accent-soft`、`--accent-pressed` | 绿阶 |
| 编码色 | `--data-1..4`、`--cap-*` | 拓扑专用 |
| 宽度 | `--content-measure` 760（表单/说明）、`--content-wide` 1600（数据画布） | 阅读宽度 vs 数据画布 |
| 状态 | `--disabled-opacity` 0.55、`--focus-ring` | 唯一禁用/焦点配方 |
| 层级 | `--z-canvas` 70、`--z-nav-scrim` 110、`--z-nav` 120、`--z-modal-scrim` 225、`--z-modal` 230、`--z-modal-elevated` 250、`--z-menu` 1000、`--z-toast` 1010 | 菜单必须压过所有堆叠上下文 |
| 遮罩 | `--layer-scrim` | 对话框与抽屉共用同一遮罩 |

样式表里出现新的字面量（颜色、圆角、字号、字重、控件高度、层级）即为违规，改为令牌；确需新令牌，先加到 `design_tokens.rs` 再引用。

## 7. 验收

改完样式必须真渲染看：`cargo check -p fuckipv6-common` → `pnpm --dir webui build`（同时刷新 `crates/client/src/webui/dist`）→ 浅色与深色各截一遍概览 / 网络 / 流量 / 常规设置 / 任一浮层，逐条对照 §1–§5。构建与类型检查不能替代看图。

新增组件前先查本文件；没有对应约定的，先补约定再写样式。
