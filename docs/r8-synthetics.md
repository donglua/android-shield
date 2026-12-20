# R8 / D8 合成类与合成方法处理策略

基线：`275412e6f4c5e3b8ad00134b859a9ea08cf58c44f181514a537b55668b4d815e`（已合入 `invoke-custom` Phase 1 `crates/shield-dex/src/call_site.rs`）。

## 1. 现状核查（代码证据）

- **方法级 `ACC_SYNTHETIC` / `ACC_BRIDGE`**：
  - `crates/shield-dex/src/rules.rs:3000-3003` 的 `check_trivial_method` 在 `vmp.skipTrivial` 为 `true`（默认，`crates/shield-runner/src/config.rs:297`）时，直接以 `SkipReason::TrivialMethod`（`TRIVIAL_METHOD`）跳过全部带 `ACC_SYNTHETIC` 或 `ACC_BRIDGE` 的方法。
  - `crates/shield-dex/src/rules.rs:2128` 对命中热路径特征的 `ACC_BRIDGE` 转发方法额外追踪并排除真实目标方法。
  - `crates/shield-optimize/src/lib.rs:656-657` 保护所有带 `ACC_SYNTHETIC | ACC_BRIDGE` 的 `private` 方法，不做死代码消除。
- **类级 `is_generated_class_name`（`crates/shield-dex/src/rules.rs:743-762`）**：
  - 修改前仅匹配 `databinding.*`、`R`/`R$*`/`BR`/`BuildConfig`、`*$serializer` 以及 Dagger/Hilt 命名模式。
  - 未覆盖 R8/D8 的 `$$ExternalSynthetic*`、`$$LambdaGroup$*`、`GeneratedOutlineSupport`、`$SwitchMap$*` 与 `j$.*`，因此当 `vmp.skipTrivial: false` 或 R8 清除 `ACC_SYNTHETIC` 标志时，这些合成类/方法可能被误纳入 VMP 虚拟化。

## 2. 分类处置矩阵

| 产物类型 | 修改前现状 | 推荐处置 | 风险与理由 |
| :--- | :--- | :--- | :--- |
| `$$ExternalSynthetic*`（`Lambda` / `Outline` / `Backport` / `Throw` / `Cond` / `Record` / `APIConversion`） | 类级未识别；仅靠 `skipTrivial` 兜底 | **`scope: core` 自动跳过**（`is_generated_class_name`） | 高频跨类分发与 API backport，虚拟化带来大量 JNI 往返与载荷膨胀 |
| `$$LambdaGroup$*`（Kotlin/R8 lambda 分组分发） | 类级未识别 | **`scope: core` 自动跳过** | 单类聚合多处 lambda `switch` 分发，极易包含 UI/回调热路径 |
| `GeneratedOutlineSupport`（R8 共享 outline） | 类级未识别 | **`scope: core` 自动跳过** | 被全包多处共享调用，跨类热路径明显 |
| `$SwitchMap$*`（枚举 switch 映射表） | `<clinit>` 已跳过（`rules.rs:99`）；类级未识别 | **`scope: core` 自动跳过** | 纯静态映射表初始化，无保护价值且依赖静态初始化顺序 |
| `j$.*`（D8 核心库 desugar backport） | 未识别 | **`scope: core` 自动跳过** | JDK backport 基础设施，与业务保护目标无关 |
| `ACC_SYNTHETIC` / `ACC_BRIDGE` 方法 | 默认由 `check_trivial_method` 跳过；`shield-optimize` 保留 | **维持默认跳过** | 保留桥接/访问语义，避免无收益 JNI 开销与访问控制差异 |
| `$r8$lambda$*` / `access$*` 方法名 | 依赖 `ACC_SYNTHETIC` 标志 | **提供 `is_r8_synthetic_method_name` 只读判定**（不改动 `report.json` 契约） | 当 R8 清除标志或关闭 `skipTrivial` 时可供诊断/后续规则前端识别；与 `call_site::CallSiteKind::Lambda` 协同区分脱糖 lambda 与原生 `invoke-custom` lambda |
