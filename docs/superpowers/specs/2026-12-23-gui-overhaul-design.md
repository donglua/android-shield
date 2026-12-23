# Design Spec: shield-gui 桌面端重构与全面完善

- 日期：2026-12-23
- 范围：`crates/shield-gui`、`crates/shield-runner`（新增 `Config::to_yaml`）、`docs/rfc-gui.md` 同步修订
- 状态：待最终审阅

## 1. 背景与目标

`shield-gui` 已通过进程内 `shield-runner` 跑通基础加固、配置检查、签名档案与 MD3 深浅双主题，但存在五类结构与体验缺口：

1. **代码集中度过高**：[crates/shield-gui/src/main.rs](../../../crates/shield-gui/src/main.rs) 达到 4457 行单文件，主题、状态、后台任务、小组件、控制台与设置页全部耦合。
2. **状态机与安全守卫不完整**：缺少 `Empty / Ready / Confirming` 严格区分，运行中未锁定表单，缺少关窗守卫；五步流程条副标题写死、结束后耗时继续跳动、依赖检测条未动态探测且未识别 PEM 签名模式。
3. **日志、报告与排障闭环薄弱**：日志仅截断显示 8 行且不可滚动/展开/复制；加固完成后未直接渲染结构化 `ProtectReport`；缺少等价 `shield-cli` 命令复制。
4. **规则与配置能力未打通**：控制台挂载 YAML 后无法在界面编辑 `include / exclude / annotations`，缺少 Effective Rules 实时预览及写回 YAML / 放弃改动闭环。
5. **桌面端形态与已具备能力的暴露不足**：窗口内文字菜单栏与 4 个占位页破坏桌面应用一致性；`shield-runner` 已具备的 `inspect_file` / `verify_file` 能力尚未接入独立「检查与审计」页。

本次升级的目标是按 **先拆分模块骨架、再分块落地全部能力** 的方式，将 `shield-gui` 完善为对齐并演进 [docs/rfc-gui.md](../../rfc-gui.md) 契约的 3 页原生桌面应用，严格守住口令零落盘、进程内 runner、真实数据呈现与无静默写盘边界。

## 2. 模块架构与职责边界

### 2.1 `crates/shield-gui/src/` 模块树

```text
crates/shield-gui/src/
├── main.rs            # 应用启动、窗口创建、原生菜单与快捷键注册、--smoke-protect 无头冒烟入口
├── actions.rs         # GPUI actions! 定义与键位绑定
├── theme.rs           # MD3 色彩角色 token、state_layer、深/浅主题切换、WCAG AA 对比度单测
├── widgets.rs         # 通用组件：card、pill_button（含禁用/悬停态）、toggle、badge、path_field（中间省略+Tooltip+复制）、icon、ring
├── settings.rs        # 既有 gui-settings.toml 原子持久化与签名档案（保持向前兼容）
├── state.rs           # App 状态、8 态 RunState、ApkSummary、RuleDraft、InspectState、表单锁定与状态转换方法
├── backend.rs         # 后台线程任务：APK 元信息解析、dist 探测、签名加载/alias 枚举、配置诊断、protect/inspect/verify 封装
├── cli_cmd.rs         # 等价 shield-cli 命令构造器（纯函数，不接收任何口令值）
├── chrome.rs          # 极简标题栏与 3 页精简侧边栏
├── modals.rs          # 弹窗与抽屉：运行前确认弹窗、离开设置三选一弹窗、关窗守卫弹窗、规则编辑与 Effective Rules 抽屉
└── pages/
    ├── mod.rs
    ├── console.rs     # 加固控制台
    ├── inspect.rs     # 检查与审计页（Inspect & Verify）
    └── settings.rs    # 全局系统设置页
```

单文件目标保持在 200–550 行，模块依赖单向收敛：`theme / settings / cli_cmd` 无 UI 状态依赖，`widgets` 仅依赖 `theme`，`backend` 仅依赖 `settings / shield-runner / shield-apk / shield-dex`，`state` 汇总模型与业务动作，`chrome / modals / pages` 只负责渲染与事件分发。

### 2.2 `crates/shield-runner` 增量能力

在 [crates/shield-runner/src/config.rs](../../../crates/shield-runner/src/config.rs) 新增：

```rust
impl Config {
    pub fn to_yaml(&self) -> String
}
```

- 按 `Config::parse` 接受的规范 YAML 子集序列化所有字段：`version: 1`、`abiFilter`、`optimize`、`vmp.{enabled, scope, rules.{annotations, include, exclude}, skipUnsupported, skipTrivial, skipHotUi, skipThirdParty}`、`dexEncrypt.{enabled, skipProcesses}`。
- `scope == None` 时省略 `vmp.scope` 行，与解析语义一致。
- 配套单元测试验证默认配置、全字段自定义、`scope: None`、非空规则列表、`dex_skip_processes` 等场景满足 `Config::parse(&cfg.to_yaml()) == Ok(cfg)`。

## 3. 严格八态状态机与守卫

### 3.1 状态定义与迁移

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunState {
    Empty,
    Ready,
    Confirming,
    Running,
    Cancelling,
    Succeeded,
    Failed,
    Cancelled,
}
```

| 状态 | `is_form_locked()` | 主按钮文案 | 主按钮可用 | 取消按钮可用 | 说明 |
| --- | --- | --- | --- | --- | --- |
| `Empty` | `false` | 开始加固 | 否 | 否 | 未选 APK |
| `Ready` | `false` | 开始加固 | 是（签名必填项齐备时高亮；缺项点击在日志提示具体缺失项） | 否 | 已选 APK，待执行 |
| `Confirming` | `true` | 确认执行（弹窗内） | 弹窗内「确认执行 / 返回修改」 | 否 | 开启 `confirm_before_run` 后弹出摘要确认 |
| `Running` | `true` | 加固中… | 否 | 是 | runner 事件流驱动 |
| `Cancelling` | `true` | 取消中… | 否 | 否 | 已发 `CancelToken::cancel()`，等待阶段边界停机 |
| `Succeeded` | `false` | 再次加固 | 是 | 否 | 展示同源 `ProtectReport` 结果卡 |
| `Failed` | `false` | 再次加固 | 是 | 否 | 展示失败原因并定位到警告日志 |
| `Cancelled` | `false` | 再次加固 | 是 | 否 | 无半成品产物 |

- 表单锁定生效范围：在 `Confirming | Running | Cancelling` 下禁用 APK 选择/拖放、scope 切换、VMP/DEX 加密开关、YAML/mapping 挂载与清除、规则抽屉入口、签名模式与签名档案全部操作、签名材料选择与 alias 枚举。
- `Empty` 与 `Ready` 由 `sync_idle_state()` 维护：选入 APK 时 `Empty -> Ready`；清除 APK 时回到 `Empty`。
- 终态（`Succeeded / Failed / Cancelled`）进入后立即记录 `finished_elapsed = started.map(|t| t.elapsed())` 冻结计时。

### 3.2 弹窗与窗口关闭守卫

1. **运行前确认弹窗（`Confirming` 态）**：展示目标 APK、输出路径、生效 `scope`、VMP/DEX 加密开关、挂载 YAML/mapping、本次覆盖项列表、签名方式；提供「确认执行」（转入 `Running`）与「返回修改」（退回 `Ready` 或原非运行态）。
2. **离开设置三选一弹窗**：设置页存在未保存改动且切换页面时弹出（保存并离开 / 放弃改动 / 取消）。
3. **窗口关闭守卫（`window.on_window_should_close`）**：
   - 当 `run_state` 为 `Running | Cancelling`：返回 `false` 拦截关窗，显示关窗守卫弹窗；点「终止并退出」时调用 `cancel_run()` 并置位 `quit_after_cancel = true`，待后台线程返回 `GuiEvent::Done` 后执行真正关窗退出；点「继续运行」取消拦截。
   - 当设置页存在未保存改动：返回 `false` 拦截关窗，弹出三选一弹窗（保存并退出 / 放弃并退出 / 取消）。
   - 其他状态直接放行关闭。

## 4. 原生桌面外壳与三页信息架构

### 4.1 原生系统菜单栏与快捷键（`actions.rs` + `main.rs`）

移除窗口内手绘文字菜单栏，使用 GPUI `cx.set_menus(...)` 注册原生菜单，并通过 `cx.bind_keys(...)` 绑定跨平台 `secondary-*` 快捷键（macOS 为 `⌘`，Windows/Linux 为 `Ctrl`）：

- **android-shield**：全局设置（`⌘,`）、退出（`⌘Q`）
- **文件**：打开 APK（`⌘O`）、挂载项目 YAML、挂载 R8 mapping、选择输出目录
- **操作**：开始加固（`⌘R`）、终止加固（`⌘.`）、配置检查（`⌘⇧K`）、规则编辑与预览（`⌘E`）、复制等价 CLI 命令（`⌘⇧C`）
- **视图**：加固控制台（`⌘1`）、检查与审计（`⌘2`）、全局系统设置（`⌘3`）、仅看警告日志
- **通用**：`Esc` 关闭当前打开的抽屉或确认弹窗（非强制态）。

### 4.2 极简标题栏与精简侧边栏（`chrome.rs`）

- **标题栏**（高度 36px）：macOS 左侧预留红绿灯宽度（78px），中间/左侧展示当前页面标题与轻量运行态胶囊（如「运行中 · 方法虚拟化」「后台检查中…」），右侧放置高频轻量动作（控制台页显示「复制 CLI 命令」图标按钮）。
- **侧边栏**（宽度 220px）：仅保留 3 个真实可用页：
  1. `Page::Console` — 加固控制台（Protect Workbench）
  2. `Page::Inspect` — 检查与审计（Inspect & Verify）
  3. `Page::Settings` — 全局系统设置（Settings）
- 删除 `Page::Placeholder` 与 4 个未实现占位导航项。

## 5. 加固控制台详细设计（`pages/console.rs`）

### 5.1 APK 实时后台解析（`ApkSummary`）

导入或拖放 APK 后，后台线程读取文件并解析 `ZipArchive::parse` 与 `AndroidManifest.xml`（`manifest_info`），回传 `ApkSummary`：

```rust
pub struct ApkSummary {
    pub package_name: Option<String>,
    pub min_sdk: Option<u32>,
    pub dex_count: usize,
    pub abis: Vec<String>,
    pub is_split: bool,
    pub has_signing_block: bool,
    pub has_existing_payload: bool,
    pub parse_error: Option<String>,
}
```

- APK 卡片实时渲染包名、`minSdk`、DEX 数与 ABI 摘要；若 `is_split` 或 `has_existing_payload` 为 `true`，显示黄色非阻断警示徽章。
- `parse_error` 非空时以红色提示文件损坏或非合法 APK，不阻塞用户重新选包。

### 5.2 动态依赖与签名状态条

- 维护后台刷新缓存 `RuntimeProbeStatus`（在应用启动、保存设置、更换 APK 后于后台线程更新）：
  - `bridge_source: ProbeSource`（`Explicit(PathBuf) | Dist(PathBuf) | Missing`）
  - `native_source: ProbeSource` 及探测到的 ABI 列表 `native_abis: Vec<String>`
- 状态条动态展示：
  - 桥接/native 探测结果（例如 `✓ 运行时就绪 (dist)` 或按 APK ABI 比对发现缺失时 `⚠ 缺少 armeabi-v7a native 库`）；
  - 签名状态同时支持 **JKS/PKCS#12**（检查 `keystore.is_some()`）与 **PEM**（检查 `pem_cert.is_some() && pem_key.is_some()`），缺项准确提示；
  - 右侧保留「进程内 shield-runner」标识。

### 5.3 五步流程条与进度区

- 五步流程条每一步的副标题根据 `RunState` 与 `active_step` 动态渲染 `[已完成]` / `[进行中]` / `[失败]` / `[已取消]` / `[待执行]`。
- 进度圆环百分比仍只由 runner 真实阶段事件推导（已完成阶段 / 6），下方仅展示真实已耗时（运行中更新，终态冻结），彻底移除「预计剩余: --:--」占位文案。

### 5.4 可滚动、可展开、可复制日志控制台

- 日志容量上限 2000 条（`Vec<LogEntry>`，含序号、时间戳/相对耗时、警告标记、消息文本）。
- 顶部工具行：`全部 N` / `警告 M` 过滤 chips + 「复制日志」 + 「清空」。
- 列表区使用带 `ScrollHandle` 的纵向可滚动容器渲染全部匹配行，新增日志自动滚到底部。
- 点击任意日志行选中并在日志区底部展开详情栏（自动换行展示完整原文 + 「复制此行」按钮），再次点击收起。

### 5.5 结构化结果区（同源 `ProtectReport`）

`GuiEvent::Done` 改为回传 `Result<Box<ProtectReport>, String>`：

- `App` 持有 `last_report: Option<Box<ProtectReport>>`；加固成功后直接渲染结构化结果卡：
  1. **三桶覆盖率**：突出「自有代码虚拟化率」，配三段比例条展示自有虚拟化 / 自有仅加密 / 自有明文（旁注框架排除数与整包占比参考）；
  2. **体积拆分**：原包大小 → 产物大小（净增量、`assets/shield.dat` 载荷、注入 native）；
  3. **告警与跳过原因**：展示 `report.warnings` 与 `skip_reasons` Top 3；均为空时整段隐藏；
  4. **快捷操作**：
     - 「显示产物」：调用系统文件管理器定位输出 APK（macOS `open -R`、Windows `explorer /select,`、Linux `xdg-open` 父目录）；
     - 「送入检查与审计」：切换到 `Page::Inspect` 并自动加载 `output_path` 执行 inspect + verify；
     - 「查看磁盘报告」：保留按路径读取 `report.json` 能力。

### 5.6 等价 `shield-cli` 命令生成（`cli_cmd.rs`）

纯函数 `build_cli_command(input: &CliCommandInput) -> String`：

- 输入结构只包含路径、配置字段、环境变量名（`ks_pass_env` / `key_pass_env`），**绝对不接受口令明文**。
- 输出经 shell 安全转义的 `shield-cli protect` 命令（严格使用真实 CLI 参数：`--input`、`--output`、`--config`、`--r8-mapping`、`--keystore`、`--ks-key-alias`、`--ks-pass`、`--key-pass`、`--cert`、`--key`、`--bridge-dex`、`--native-lib-dir`、`--scope`、`--include`、`--exclude`、`--optimize`、`--dex-encrypt`）：
  - 若填写了 `ks_pass_env` 输出 `--ks-pass env:VAR`；否则 JKS 模式输出 `--ks-pass env:SHIELD_KS_PASS` 占位符；
  - 若存在控制台当次覆盖（未写回 YAML），自动附加对应 `--scope` / `--include` / `--exclude` / `--dex-encrypt` / `--optimize` 参数，使 CLI 执行行为与 GUI 一致。

## 6. YAML 规则抽屉与写回（`modals.rs` + `state.rs`）

### 6.1 精确覆盖追踪

`App` 维护当次生效配置草稿（`Config` 视图），并与基准（已挂载 `yaml_config` 或全局默认生成的 `Config`）逐字段比对：

- 覆盖追踪字段：`scope`、`vmp_enabled`、`dex_encrypt_enabled`、`optimize`、`abi_filter`、`rules.include`、`rules.exclude`、`rules.annotations`。
- `override_notes()` 返回可读差异列表（如 `scope`、`include`、`exclude`、`DEX加密`、`optimize`），当且仅当存在差异时在控制台显示当次覆盖角标以及显式「写回 YAML」/「放弃改动」按钮。

### 6.2 右侧规则编辑与 Effective Rules 预览抽屉

- 宽 540px，半透明遮罩覆盖，支持点击遮罩或按 `Esc` 关闭（`Running/Cancelling` 时不可打开）。
- **上半区（编辑）**：
  - 三个分区：`include`、`exclude`、`annotations`，各自带规则标签列表（含单条删除 `×`）+ 输入框 + 「添加」按钮（支持回车提交）。
  - 即时校验：`include` / `exclude` 通过 `shield_dex::rules::MethodPattern::parse` 校验；`annotations` 校验非空且不含空白/控制字符的合法类名格式；不合法时行内标红提示。
  - 紧凑行展示 `optimize`（`off / conservative / strict`）和 `abiFilter`（`auto / arm64-only`）分段选择。
- **下半区（Effective Rules 实时预览）**：
  - 调用 `effective_config().resolve_effective_rules(apk_package)` 实时计算并展示：
    - `rules_source`、生效 `scope`、包名基线（已选 APK 显示真实 `<package>.*`）；
    - 最终合并后的 `include` / `exclude` / `annotations` 清单与内置自动排除说明；
    - 黄色警示：`scope: all` 且规则全空（整包选中 `*`）、包名漂移（规则包前缀均不匹配当前 APK 包名）。
- **底部动作栏**：
  - **「应用到本次」**：提交抽屉内草稿为第 4 层当次覆盖，不写盘；
  - **「写回 YAML」**：已挂载 YAML 时原子写回（`.tmp` + `rename`）并刷新基准清除覆盖标记；未挂载 YAML 时通过 `cx.prompt_for_new_path` 另存为 `shield-config.yaml` 并自动挂载；
  - **「放弃改动」**：丢弃全部当次覆盖，恢复到 YAML 或全局默认。

## 7. 检查与审计页（`pages/inspect.rs`）

### 7.1 交互流

- 支持选包、窗口拖放 `.apk`、一键「载入控制台输入 APK」以及加固结果区「送入检查与审计」。
- 提供 `strict 16KB` 开关、可选「预期证书 SHA-256」输入框与「开始检查与验签」按钮。
- 后台线程并行/顺序执行 `ApkSummary` 解析、`shield_runner::inspect_file(&path)`、`shield_runner::verify_file(&path, expect_sha256, strict_16kb)`，完成后一次性回传 `InspectReportView`。

### 7.2 结构化解析与展示

编写纯函数 `parse_inspect_output(raw: &str)` 与 `parse_verify_output(result: &Result<String, String>)`，将 `shield-runner` 输出结构化为 4 张信息卡：

1. **验签与对齐结论**：通过（绿）/ 失败（红）主状态卡，展示 `v2 signers`、`v3 signers`、叶子证书 SHA-256（带一键复制）以及对齐通过或违规列表；
2. **APK 结构摘要**：包名、`minSdk`、Split 标识、ZIP 条目数、DEX 列表、原生 ABI 列表；
3. **SHLD 载荷与区段**：存在 `assets/shield.dat` 时展示大小/压缩方式（非 STORED 标黄警告）、SHLD 版本与区段明细表；不存在时明确标示「无 SHLD 载荷」；
4. **64 位 ELF 16KB 审计**：列出所有审计到的 `.so` 及通过/findings 状态。

底部提供可展开的原始文本查看器与「复制原始输出」按钮。

## 8. 视觉与交互基线、文档同步与验证计划

### 8.1 通用组件与设置页打磨

- `path_field`：提供纯函数 `ellipsize_middle(path, max_chars)`，保留路径首尾关键段；配合悬浮 Tooltip 显示完整路径 + 一键复制路径按钮。
- `pill_button`：统一 Primary / Tonal / Outlined / Danger 四类按钮样式，明确 `disabled` 态视觉降权、禁用手型光标并短路点击事件。
- 设置页补充工具链真实探测来源与路径展示，增加「恢复内置默认」（仅改草稿，须显式保存）。

### 8.2 RFC 同步

按 [docs/rfc-gui.md](../../rfc-gui.md) 要求，同步修订 RFC：
- 将「v1 两页 + 顶栏菜单」修订为「三页（加固控制台 / 检查与审计 / 全局设置）+ 系统原生菜单栏 + 极简标题栏」；
- 补充规则编辑抽屉与 `Config::to_yaml` 写回契约；
- 核对并更新 §8 验收清单（口令零落盘、八态机锁定表、语义色与三桶对齐、AA 对比度校验）。

### 8.3 验证与测试门禁

- **`shield-runner`**：`Config::to_yaml` 全字段往返单元测试 + 全量既有单测。
- **`shield-gui`**：
  - 状态机测试：8 态迁移、`is_form_locked()`、计时冻结；
  - 安全边界测试：`cli_cmd` 构造覆盖与口令零明文断言、`settings` 口令零落盘断言；
  - 纯函数测试：`ellipsize_middle`、覆盖差异 `override_notes`、`parse_inspect_output` / `parse_verify_output`、三桶摘要解析、MD3 深浅双主题 WCAG AA 对比度与 `state_layer`；
  - 全量门禁：`cargo test -p shield-runner -p shield-gui` 与 `cargo clippy -p shield-runner -p shield-gui -- -D warnings` 全绿，且无头 `--smoke-protect` 链路验证通过。
