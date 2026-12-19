# `invoke-custom` 分阶段支持方案

基线：`0e926cca3b4fd64c42bf98831f6d6b940dc3b89e0097b5ce6c28725312f57c52`。

## 1. 现状（代码证据）

- **解析层已就绪**：`crates/shield-dex/src/parser.rs:600-660` 已解析 `call_site_ids`（`encoded_array_item`）与 `method_handles`（校验 `handle_type` `0..=3` 为字段、`4..=8` 为方法）；模型字段位于 `crates/shield-dex/src/model.rs:75, 261-262`。
- **解码层已就绪**：`crates/shield-dex/src/opcode.rs:328-333` 已登记全部 6 条动态调用指令（`0xfa..=0xff`）及其索引操作数类型（`IndexKind::CallSite`、`IndexKind::MethodHandle`、`IndexKind::Proto`）。
- **准入与降级层一刀切跳过**：`crates/shield-dex/src/opcode.rs:86-90` 的 `OpcodeInfo::is_supported` 排除 `0xfa..=0xff`；`crates/shield-dex/src/rules.rs:109-119` 与 `crates/shield-dex/src/extractor.rs:1103, 1307, 2294, 2588` 将这 6 条指令与畸形指令流统一归入 `SkipReason::UnsupportedOpcode`（`UNSUPPORTED_OPCODE`）。
- **可观测性缺口**：`report.json` 当前无法区分 `invoke-custom` 的引导方法类型（字符串拼接 / Lambda / Record `ObjectMethods` / 自定义引导）与 `invoke-polymorphic` / `const-method-*`，因此无法按真实样本量化收益。

## 2. 真实 APK 典型形态

1. **`StringConcatFactory.makeConcatWithConstants` / `makeConcat`**：Java 9+ 字符串拼接，在 `minSdk >= 26` 或未完全 desugar 的字节码中常见；静态 recipe 由常量字符串与参数槽组成，纯编译期可等价展开。
2. **`LambdaMetafactory.metafactory` / `altMetafactory`**：Java 8 lambda 与方法引用，是 `minSdk >= 26` 下 `UNSUPPORTED_OPCODE` 的主要来源之一；涉及生成实现类或运行时 `CallSite` 缓存与捕获字段。
3. **`java.lang.runtime.ObjectMethods.bootstrap`**：Java `record` 的 `equals` / `hashCode` / `toString` 引导方法。
4. **自定义引导与签名多态调用**：用户自定义 bootstrap 方法、`invoke-polymorphic*`（`MethodHandle` / `VarHandle`）、`const-method-handle` / `const-method-type`。

## 3. 支持范围与分阶段路线

| 阶段 | 范围 | 策略 | 风险/前置条件 |
| :--- | :--- | :--- | :--- |
| **Phase 1（本轮落地）** | `invoke-custom` / `invoke-custom/range` 引导方法分类器 | 新增 `crates/shield-dex/src/call_site.rs` 纯 Rust 只读分类器（不改变现有 `SkipReason::UnsupportedOpcode` 安全跳过行为） | 零运行时变更、零新依赖 |
| **Phase 2** | `StringConcatFactory.makeConcatWithConstants` / `makeConcat` | 编译期降级为现有 `StringBuilder` + `append` + `toString` IR 序列，不新增 Canonical ISA 操作码 | 需在 `cargo` 与真机上验证 `null` 格式化与 ``/`` recipe 转义等价性 |
| **Phase 3** | `LambdaMetafactory.metafactory` / `altMetafactory` | 评估两条路径：(a) 优先走 DEX 抽取层保护含 lambda 方法；(b) 若需进 VMP，在主机端合成静态桥接类或由 `CallSite` 缓存绑定 | 需真机 ART（API 26–35）验证序列化 lambda、捕获变量与接口默认方法 |
| **明确拒绝** | `ObjectMethods.bootstrap`、自定义引导、`invoke-polymorphic*`、`const-method-handle/type` | 保持安全跳过并输出明细原因；避免在无完整 `MethodHandle` 类型转换语义下产生静默错误或 `VerifyError` | — |

## 4. 与现有规则、访问控制和兼容性的衔接

- **规则兼容**：Phase 1 不改变 `SkipReason::as_str()` 的现有 `report.json` 输出字符串，避免破坏 `sample-matrix.sh` 与既有断言。
- **ART 版本差异**：`invoke-custom` 仅自 Android 8.0（API 26）DEX v38 起原生支持；`minSdk 24–25` 依赖 D8 desugar，产物中通常已无 `0xfc`/`0xfd`。
- **访问控制**：Phase 2 展开为标准 `StringBuilder` 调用，不引入额外的 JNI 绕过访问控制面；Phase 3 若涉及动态 `CallSite`，必须复用现有 `app_class_loader()` 并遵守 `CallerClassLoaderSensitive` 规则。
- **性能与体积**：Phase 1 为纯静态诊断；Phase 2 无额外 runtime opcode 膨胀，但会轻微增加单方法 IR 指令数，需以方法级体积上限兜底。
