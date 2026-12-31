# ADR-0002: GUI 桌面端（shield-gui）

- 状态：Accepted（已实现并随 v0.2.0 发布，实机人工冒烟待完成）
- 来源：由 `docs/rfc-gui.md` 迁移（2026-12-28）；RFC 原文保留在 git 历史中
- 适用范围：桌面 GUI、执行层解耦（shield-runner）、配置与口令边界
- 关联文档：`docs/architecture.md`、`docs/rules.md`、`shield-config.example.yaml`

## Status

Accepted。执行层解耦（shield-runner）与三页桌面端已按本文落地，并随 v0.2.0 发布。未完成项只有实机人工冒烟（见 Consequences），属验证事项，不改变决策本身。本文技术内容以原 RFC 为准，迁移只做结构重排与状态标注，不改技术结论。

## Context

### 1. 背景与目标

CLI 已覆盖 protect / inspect / verify 全流水线，但商业交付的主要形态是
GUI：选包、配规则、看进度与报告、处理签名，都应在图形界面内闭环，
不要求客户拼命令行。GUI 的风险不在画界面，而在三处：执行层与界面
耦合后取消/进度/错误语义失控；配置多来源（全局设置、项目 YAML、
界面当次修改）优先级不清导致「界面上看到的」与「实际生效的」不一致；
口令等敏感信息经界面落盘。

目标：

- GUI 与 CLI 同为流水线订阅者，行为一致；同一份配置两边产出等价结果。
- 界面只呈现真实能力与真实数据：无假开关、无营销式安全等级；
  未实现能力（如代码混淆）只能以禁用「规划中」标示，不得可点。
- 稳定优先：默认保守、显式开启、不假开启，GUI 不得放宽 CLI 的任何
  校验与硬报错。

非目标（v1）：

- 批量任务、密钥管理中心、授权/账号体系。
- 策略区未实现能力（代码混淆、RASP）仅以禁用「规划中」徽章标示，不可点击；
  主导航不预留空壳占位页。
- 暂停任务：流水线只有协作式取消，不做暂停。


## Decision

### 2. 架构契约

#### 2.1 执行层解耦：shield-runner

流水线执行拆为独立 crate `shield-runner`（或并入 `shield-core` 的
runner 模块，以实现时依赖关系为准），GUI 与 CLI 均调用同一入口：

- 输入为结构化 `ProtectRequest`（输入/输出路径、生效配置、签名参数、
  桥接与 native 产物路径），不拼命令行字符串，不解析 stdout。
- 输出为结构化事件流 `ProgressEvent`：阶段切换、阶段内计数
  （已处理/总数）、日志（级别 + 文本 + 可选详情）、告警与降级、
  完成摘要（与 `report.json` 同源）。
- 协作式取消：`CancellationToken`（`Arc<AtomicBool>`），在每个 Pass
  与方法级循环边界检查；取消后干净停机、清理临时文件、不产出
  半成品 APK。禁止粗暴 kill 进程作为取消手段。
- GUI 进程内直接链接 runner，不以子进程方式套壳调用 `shield-cli`。
  界面可提供「复制等价 shield-cli 命令」供复现与支持排查，命令中
  口令一律以 `env:VAR` 形式出现，不含明文。

#### 2.2 配置优先级

四层单向覆盖，低到高：

1. 内置默认（与 CLI 默认一致，如 `dexEncrypt.enabled: false`、
   `optimize: off`、`vmp.scope: core`）。
2. 全局设置：仅作为新建任务的初始值，不回写、不影响已打开的项目配置。
3. 项目 YAML（`shield-config.yaml`）：规则与保护参数的事实来源。
4. 控制台当次覆盖：只影响本次运行，界面须明确标示哪些字段被当次
   改动，并提供「写回 YAML」与「放弃改动」两个显式动作，不静默落盘。

生效结果可预览：运行前可查看 effective rules（与 `report.json` 的
`rules_source` / `scope` 同口径），零命中、包名漂移等告警在运行前
与运行后同一口径呈现。

配置序列化契约：`Config::to_yaml()` 输出 `Config::parse` 接受的规范
YAML 子集并覆盖全部字段，须满足往返等价
`Config::parse(&cfg.to_yaml()) == Ok(cfg)`（含默认配置、全字段自定义、
非空规则列表与 `dexEncrypt.skipProcesses`）；`scope` 未设置时省略
`vmp.scope` 行，与解析语义一致。写回 YAML 与保存全局设置均采用
同目录临时文件 + `rename` 的原子写，写失败保留原文件，不静默落盘；
目标 YAML 不可解析时拒绝覆盖，防止误毁用户配置。

#### 2.3 口令与敏感信息

- 口令零明文落盘：不写入全局设置、项目 YAML、日志与报告；不自研本地加密 vault 文件。
- GUI 默认使用系统钥匙串持久化（通过 `SecretStore` 抽象，默认勾选「记住口令到系统钥匙串」）；
  取消勾选或非钥匙串平台时降级为仅会话内存（`SecretBuf` 退出作用域自动清零）。
- CLI 继续只接受 `env:VAR` 环境变量引用；GUI 仅在折叠的「高级 / 兼容」区保留旧版环境变量档案的迁移入口，
  主流程不暴露环境变量名配置。
- macOS MVP 使用传统登录钥匙串（不启用 Data Protection Keychain；
  `service = io.github.donglua.android-shield.signing`、`account = {profile_id}:ks` / `{profile_id}:key`；
  读写删均显式关闭 iCloud 同步，条目只进本机非同步存储）。
  `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` 无法经 `security-framework` 高层 API 设置，
  MVP 靠传统登录钥匙串默认访问控制（登录会话解锁 + 条目 ACL 授权提示），硬保证待签名方式升级后评估。
  因当前 ad-hoc 签名 `.app` 缺少 entitlement，不启用 Data Protection Keychain 与生物识别 ACL（会触发 `-34018`）；
  应用升级覆写导致 CDHash 变化时，macOS 可能再次弹出系统授权提示。
- 钥匙串读取失败（授权被拒、钥匙串未解锁）必须在界面明示，禁止静默回退环境变量；
  条目不存在视为正常未保存。取消勾选「记住口令」并保存档案时，删除钥匙串中该档案双槽条目。
- 密钥库口令与私钥口令在存储层保持两个独立槽位；界面默认勾选「私钥口令与密钥库相同」以简化日常输入。
- 切换、新建或删除签名档案时强制清空口令输入框；删除档案时级联幂等删除钥匙串条目。
- 日志与「复制等价命令」中绝不出现口令明文；未设置旧版自定义变量名时统一输出固定占位符
  `env:SHIELD_KS_PASS`（使用独立私钥口令时追加 `env:SHIELD_KEY_PASS`）。

#### 2.4 全局设置存放

`gui-settings.toml` 固定存放于平台配置目录
（`dirs::config_dir()/android-shield/`），禁止相对路径与工作目录
依赖；路径类设置保存时归一化为绝对路径。设置页有未保存改动时，
离开页面须三选一拦截：保存 / 放弃 / 取消。

### 3. 信息架构（三页原生桌面端）

应用采用三页工作台布局：「加固控制台（Protect Workbench）」「检查与审计（Inspect & Verify）」
与「全局系统设置（Settings）」，配合系统原生菜单栏（`android-shield` / `文件` / `操作` / `视图`
及全局快捷键 `⌘1/2/3`、`⌘E`、`⌘R` 等）与极简 36px 标题栏（含 macOS 左上角红绿灯留白、
`v0.2.0` 版本徽章、运行阶段/忙碌/未保存徽章、短提示 toast 与「复制 CLI 命令」快捷入口），不保留不可用占位页。
默认窗口 1080×680，紧凑密度（内容区独立滚动）；视觉采用 2026-12-30 定稿的中性黑灰深色板
（底色 `#060708` / `#0A0B0E`、面板 `#20232B` / `#272C38` / `#323849`、日志底 `#050607`、
品牌强调蓝 `#1E5DDC` 仅作强调位、语义绿/黄/红 `#2FBF8F` / `#F0B23E` / `#F26076`、中性透明描边）
与同布局浅色版（次级文本与徽章满足 WCAG AA ≥ 4.5:1），靠明度阶梯分层，不用窗口毛玻璃；
导航 pill 全圆角、Filled Card 圆角 12、按钮全圆角、开关滑块带勾选标记、scope 单选卡强调蓝描边、
对话框圆角 28，深浅同布局。左侧 200px 导航栏上方放「加固控制台」「检查与审计」，底部锚定「设置」。
原生菜单与快捷键为固定契约（macOS `⌘`、Windows/Linux `Ctrl`，下以 `⌘` 记）：
应用菜单（全局设置 `⌘,`、退出 `⌘Q`）；文件（打开 APK `⌘O`、挂载项目 YAML、
挂载 R8 mapping、选择输出目录）；操作（开始加固 `⌘R`、终止加固 `⌘.`、
配置检查 `⌘⇧K`、规则编辑与预览 `⌘E`、复制等价 CLI 命令 `⌘⇧C`）；
视图（三页切换 `⌘1/2/3`、仅看警告日志）；`Esc` 关闭非强制抽屉与弹窗。
窗口内不另绘文字菜单栏。
控制台顶部五步流程条与进度圆环由 runner 阶段事件推导（已完成阶段 / 6），不做伪精确 ETA。

#### 3.1 加固控制台（Protect Workbench）

单页完成从选包、配规则、签名到执行与报告复核的闭环：

- 输入 APK 与实时元信息解析：支持选择或整页拖放 `.apk`，后台异步解析并即时展示
  包名、`minSdk`、DEX 数量、原生 ABI 列表、Split APK 告警及二次加固
  （已含 `assets/shield.dat`）提示；输出路径默认同目录 `<输入>-protected.apk`（可指定输出目录）。
- 项目 YAML 挂载、scope 联动与规则编辑抽屉：支持挂载 `shield-config.yaml` 与 scope
  （`core` / `app` / `all`）联动；点击「规则编辑与预览」（或 `⌘E`）滑出 540px 右侧抽屉，
  可在线增删 `include` / `exclude` / `annotations`、调整 `optimize` 与 `abiFilter`，
  并实时预览 `Config::resolve_effective_rules` 生效规则、第 4 层覆盖标示、包名漂移提示与
  `scope: all` 且规则为空的黄色整包提示。支持通过 `Config::to_yaml` 原子写回
  （`save_yaml_atomic`）到已挂载 YAML 或另存为，并对不可解析 YAML 执行防误覆盖保护，
  同时提供「放弃覆盖」还原基线。
- 覆盖追踪与抽屉校验：当次覆盖按字段与基准（已挂载 YAML 或全局默认）
  逐项比对，追踪范围为 `scope`、`vmp_enabled`、`dex_encrypt_enabled`、
  `optimize`、`abi_filter` 与 `rules.{include,exclude,annotations}`；
  存在差异才显示覆盖角标与「写回 YAML」/「放弃改动」。抽屉内规则即时校验：
  `include` / `exclude` 须通过方法模式解析，`annotations` 须为合法类名
  （非空、无空白与控制字符），不合法行内标红且不得应用。抽屉底部三动作
  语义固定：「应用到本次」仅提交为第 4 层当次覆盖不写盘；「写回 YAML」
  原子写回已挂载文件（未挂载时另存为并自动挂载）并清除覆盖标记；
  「放弃改动」恢复基准。运行中（Running / Cancelling）不得打开抽屉。
- R8 `mapping.txt` 挂载（可选）：支持手动挂载或随设置自动关联同目录 `mapping.txt`，
  用于还原原名后匹配跳过规则。
- 交互频率分层（2026-12-30 定稿）：高频配置与执行留在控制台，低频配置（签名档案 CRUD、
  默认输出与桥接运行时来源）收进「全局系统设置」；控制台仅保留单行签名与输出摘要条
  （口令已存钥匙串时只显示摘要与「配置」跳转；未存钥匙串或读取失败时就地提供会话口令输入）。
- 配置态 / 运行态 / 报告态视图切换：
  - **配置态（`Empty / Ready / Confirming`）**：左栏放输入 APK 卡、加固范围卡（右上角含
    「挂载 YAML」与「规则编辑与预览 `⌘E`」，存在覆盖时底部展开角标与「写回 YAML / 放弃改动」）、
    防护策略卡（VMP 开关、默认关的 DEX 整包加密开关、只读「运行时反调试：内置启用 · 随运行时生效」、
    三档分段选择器 `裁剪模式 (optimize)`: `关闭 / strict / conservative`）、单行签名与输出摘要条
    及通栏「开始加固」按钮；右栏放「环境自检」（桥接运行时内嵌零 pepper / 自备 `dist`、输出目录可写状态、
    可选 R8 `mapping.txt` 关联）、「执行预览」（对齐后端 6 阶段，关闭 DEX 加密时标「已关闭 · 跳过」）
    与「报告口径」说明卡。
  - **运行态（`Running / Cancelling / Failed / Cancelled`）**：左栏展示 6 阶段执行列表、
    本次配置标签与「终止加固」按钮（无暂停）及阶段说明；右栏展示进度圆环、已耗时（不做伪精确 ETA、
    不展示未生成的载荷体积）与最多 2000 行的可过滤/展开/复制日志控制台。
  - **报告态（`Succeeded`）**：作为加固控制台的完成态视图展示（不占左侧「检查与审计」导航），
    包含顶部快捷操作（「导出 report.json」「复制等价 CLI 命令」「送入检查与审计」「在文件夹中显示」）、
    4 张 KPI 指标卡、三段式覆盖构成条（自有虚拟化 / 自有仅加密 / 自有明文）、跳过与降级明细、
    产物校验（「SHLD 载荷校验通过」「V2 + V3 验签通过」，不含输入侧「二次加固检测」或未比对的
    「与原包一致」断言）与产物信息（含可复制 SHA-256）。

#### 3.2 全局系统设置（Settings）

- 签名档案管理（2026-12-30 收进设置页上半区）：展示档案列表（标记当前使用、支持新建、
  导入 PEM 证书+私钥、编辑、设为当前）与档案详情表单（名称、JKS/PKCS#12 vs PEM 分段切换、
  文件路径、alias 枚举点选、私钥口令与库口令相同切换、记住口令到系统钥匙串开关、保存/删除档案，
  以及旧版环境变量档案迁移入口）。签名档案增删改直接保存生效并维护钥匙串双槽，绝不写入明文口令。
- 默认输出与桥接运行时：收口默认输出目录（与输入 APK 同目录 / 指定目录，命名固定 `<输入>-protected.apk`）
  与桥接运行时来源（默认内嵌零 pepper 预构建 / 选择自备 `dist` 目录），同时保留后台异步探测状态与
  显式路径（`bridge_dex` / `native_lib_dir`）兼容展示。
- 新建任务默认值：默认加固范围（`core` / `app` / `all`）、默认配置文件（`--config`）、
  默认 DEX 加密开关、选包自动关联 `mapping.txt`。
- 外观与交互、输出与审计：深色 / 浅色 / 跟随系统三模式主题切换（设置页实时预览草稿主题）、
  执行加固前汇总确认、完成自动导出 `report.json` 与 `vmp-mapping.txt`、严格校验生成产物
  （签名与对齐，`strict_verify`）。
- 恢复内置默认：仅改设置草稿，须显式保存才生效，不直接写盘。
- 持久化与未保存拦截：`gui-settings.toml` 原子写入 `dirs::config_dir()/android-shield/`
  （测试可通过 `SHIELD_GUI_SETTINGS` 覆盖），路径归一化为绝对路径；有未保存改动时切页或关窗
  触发「保存 / 放弃 / 取消」三选一弹窗。

#### 3.3 检查与审计（Inspect & Verify）

独立只读审计工作台，复用 `shield_runner::inspect_file` 与 `shield_runner::verify_file`，
可在不启动加固流水线的前提下独立核验任意原包或加固产物：

- 输入与导入：支持整页拖放 `.apk`、系统文件弹窗选择，或从控制台 / 结果卡一键
  「载入控制台 APK / 送入检查与审计」导入并自动触发检查。
- 校验选项：提供 `strict 16KB` 开关与可选的「预期叶子证书 SHA-256」输入框。
- 四张结构化审计卡（解析失败时如实显示 `—` / `未知`，不以 `0` 伪装正常）：
  1. **签名与对齐结论**：验签通过/失败、16KB/ZIP 对齐结论（优先采用 `verify` 结果，失败时回退
     `inspect` 对齐结果，均缺失时标「对齐状态未知」）、V2/V3 签名者数量、预期证书匹配与叶子证书 SHA-256 列表。
  2. **APK 与 DEX 结构**：包名、`minSdk`、Split APK 状态、条目总数、签名块状态、DEX 文件芯片列表与原生 ABI 芯片列表。
  3. **SHLD 载荷与区段明细**：`assets/shield.dat` 存在性、是否为 `STORED`（非 `STORED` 标红黄警告）、
     SHLD 容器合法性、版本号/目录区段数/加密 DEX 区段数与区段明细表（类型 / Crypto / Offset / Raw / Enc）。
  4. **64 位 ELF 16KB 审计**：逐条目展示 64 位 `STORED` `.so` 的 16KB 页对齐与 LOAD 段审计结论（通过 / 异常 / 审计失败）。
- 可折叠原始输出：默认折叠，支持展开查看合并后的 `inspect` / `verify` 原始文本并一键复制。

### 4. 状态机

控制台状态严格八态，逐状态锁定表单与按钮可用性：

| 状态 | 表单 | 主按钮 | 说明 |
| --- | --- | --- | --- |
| Empty | 可编辑 | 开始加固（禁用） | 未选输入包 |
| Ready | 可编辑 | 开始加固（可点） | 输入包已就绪 |
| Confirming | 锁定 | 确认中…（禁用）；弹窗提供「确认执行 / 返回修改」 | 运行前摘要确认（含当次覆盖清单） |
| Running | 锁定 | 加固中…（禁用）；独立「终止加固」按钮可点 | 事件流驱动进度与日志 |
| Cancelling | 锁定 | 取消中…（禁用）；「终止加固」禁用 | 已发取消，等待 runner 干净停机 |
| Succeeded | 可编辑 | 再次运行（可点） | 结果区展示结构化报告摘要 |
| Failed | 可编辑 | 再次运行（可点） | 失败原因与日志定位 |
| Cancelled | 可编辑 | 再次运行（可点） | 无半成品产物 |

状态迁移与锁定范围：选入输入包 Empty → Ready、清除回到 Empty；
Confirming 仅在开启「执行前汇总确认」时进入，弹窗展示目标包、输出路径、
生效 scope、策略开关、挂载文件、当次覆盖清单与签名方式，
「确认执行」转 Running、「返回修改」退回原非运行态。
Confirming / Running / Cancelling 三态锁定全部表单与拖放：
输入包选择、scope 与策略开关、YAML/mapping 挂载、规则抽屉入口、
签名模式/档案/材料与 alias 枚举均不可操作。进入终态
（Succeeded / Failed / Cancelled）立即冻结已耗时显示，不再跳动。

窗口关闭守卫：Running / Cancelling 时拦截关窗并弹窗，
「终止并退出」先发协作式取消、待后台停机完成后再真正退出，
「继续运行」取消拦截；设置页有未保存改动时同样拦截（见 §2.4），
三选一为保存并退出 / 放弃并退出 / 取消。

### 5. 语义色与报告对齐

#### 5.1 语义色

- 软降级（功能降级但产物可用）：黄。
- 硬失败（无产物或产物不可用）：红。
- 通过：绿。跳过 / 待执行：中性灰。
- 软降级不得标为 `[ERROR]`，诊断行不得顶替阶段通过清单。
- 深浅两套 MD3 主题同布局、同一一种子色派生色彩角色；开关 ON/OFF
  以高对比轨道 + 位置双重区分，不只靠颜色。文本与控件
  对比度达到 WCAG AA（文本 ≥ 4.5:1），深浅双主题均以单测校验。

#### 5.2 与 report.json 对齐

结果区数据全部来自同一次运行的 `report.json`，不另算口径：

- 覆盖率三桶：框架 / 自有虚拟化 / 自有仅加密（及明文），
  以自有代码口径为主数字，整包占比仅作参考。
- 体积构成拆分（原包、产物、载荷增量）。
- 诊断与告警清单：零命中、包名漂移、safety overrides 等，
  无内容时整段隐藏，不留空占位。
- effective rules 预览抽屉，字段与报告一一对应。

### 6. 技术选型与落地门禁

- 框架：GPUI（与既有 GPUI 工程经验复用）；`shield-gui` 作为
  workspace 成员但排除出 `default-members`，CLI 构建不被 GUI
  依赖拖慢或污染。
- 定制组件控制在小集合内（按钮、开关、输入框、下拉、徽章、
  进度条、日志控制台、抽屉、对话框、路径选择、阶段列表），
  不引入重型组件库。
- 日志控制台：独立可滚动列表（上限 2000 条）+「全部 / 警告」过滤，
  点击单行展开完整详情栏（支持单行/全量复制）；事件以约 40ms
  节流合并刷新，避免高频事件打爆界面线程。
- 路径展示中间省略 + Tooltip 全路径 + 一键复制。
- 键盘基线：焦点可见、常用快捷键、日志与报告文本可复制。
- 模块边界：`theme` / `settings` / `cli_cmd` 无 UI 状态依赖，
  `widgets` 只依赖 `theme`，`backend` 只依赖设置与 runner/apk/dex
  执行层，`state` 汇总模型与业务动作，`chrome` / `modals` / `pages`
  只负责渲染与事件分发；依赖单向收敛，不回环。
- 自动化门禁：`cargo test -p shield-runner -p shield-gui` 与
  `cargo clippy -p shield-runner -p shield-gui -- -D warnings` 全绿，
  且无头 `--smoke-protect` 链路验证通过，方可发版。
- 冒烟门禁（开工前与发版前各一轮）：中文输入与 IME、文件弹窗、
  长日志滚动、深浅主题、Windows 核显渲染；任一不过不发版。


## Consequences

### 7. 分阶段推进

1. 本 RFC 冻结（本文）。✅
2. shield-runner 解耦：CLI 先切到 runner 入口并全量回归，
   证明事件流与取消语义等价，再接 GUI。✅
3. 三页桌面端全面落地与架构拆分：✅
   - 模块化拆分为 `main.rs`（221 行入口/渲染根/无头 `--smoke-protect`）、`state.rs`、`backend.rs`、
     `chrome.rs`、`modals.rs`、`actions.rs`、`cli_cmd.rs`、`theme.rs`、`widgets.rs`、
     `settings.rs` 与 `pages/{console,inspect,settings}.rs`；
   - 控制台闭环（动态五步流程条、实时 APK 元信息、540px 规则编辑与 Effective Rules 预览抽屉、
     `Config::to_yaml` 原子写回、2000 行可滚动可展开日志、同源 `ProtectReport` 结构化结果卡、
     无口令等价 CLI 命令复制、八态锁定与 `SecretBuf` 口令清零）已落地；
   - 独立「检查与审计」页（整页拖放、`strict 16KB`、预期证书 SHA-256、4 张结构化卡片与
     解析失败真实未知态处理）与「全局系统设置」页（异步探测、草稿预览、未保存离开拦截）已落地；
   - 自动化单测全绿（含口令零落盘、八态锁定矩阵、三桶口径、
     WCAG AA 深浅对比度、配置往返等价）；
   - 待完成：真实 APK + 密钥库点验及 §6 实机人工冒烟门禁（IME / 文件弹窗 / 长日志 / Windows 核显）。
4. 真机矩阵与等价 harness 仍优先于 GUI 功能扩张；
   GUI 不得阻塞兼容性验证排期。

### 8. 验收清单

- [x] runner 入口与事件流类型定义评审通过，CLI 回归全绿
- [x] 配置四层优先级与当次覆盖标示有界面稿对照
- [x] 口令零落盘路径逐项核对（设置 `no_password_fields_in_serialized_form` / YAML / 日志 / 报告 / 复制命令 `cli_cmd::tests` / `SecretBuf` 与 `backend::tests::loaders_zeroize_password_buffers_on_ok_and_err`）
- [x] 八态状态机逐状态按钮/表单锁定表与实现一致（`state::tests::eight_state_lock_matrix`、`pages::console::tests::primary_button_spec_matches_eight_state_matrix`、`step_statuses_follow_all_eight_run_states`）
- [x] 语义色与三桶口径与 `report.json` 字段逐项映射（`backend::tests::three_bucket_summary`、`pages::console::tests::runtime_indicator_and_report_badge_stay_truthful`）
- [x] 深浅主题对比度 AA 校验（`theme::md3_tests::wcag_aa_contrast_both_themes`）
- [ ] GPUI 实机人工冒烟：IME、文件弹窗、长日志、Windows 核显


### 后续演变（迁移时补记）

- §7、§8 中未完成项只剩实机人工冒烟（IME、文件弹窗、长日志滚动、Windows 核显渲染），仍未完成，属验证欠账；其余分阶段推进与验收项均已落地。
- v0.2.0 之后签名档案录入继续按 §2.3 的边界迭代：密钥库改为选文件后输口令、枚举 alias 供点选（单条目自动选中），密钥库与钥匙串加载失败按错误类型区分提示；口令只进系统钥匙串与会话内存、不落盘的约束未变。
- 2026-12-30 视觉与交互定稿修订：默认窗口收紧为 1080×680，深色主题由 MD3 深蓝灰调整为中性黑灰 + `#1E5DDC` 强调蓝（浅色版同步加深弱文本与徽章至 WCAG AA）；按使用频率分层将签名档案管理、默认输出与桥接运行时收进设置页；控制台拆分为配置态 / 运行态 / 报告态三套视图，移除「规划中」假开关，新增 `运行时反调试` 只读状态与 `裁剪模式 (optimize)` 三档分段选择器，执行预览与运行阶段统一对齐后端 6 阶段。
