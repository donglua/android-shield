# `shield-dex` 技术规格说明书

本文档定义纯 Rust DEX 解析、规则匹配、VMP 字节码降级、Stub 替换、`SHLD` 载荷编码与外科手术式写回引擎 `crates/shield-dex` 的完整技术规格，覆盖主机端 **Pass 1（规则匹配与资格校验）** 与 **Pass 2（Dex-VMP 虚拟化）**。总体上下文见 [系统总体架构设计](architecture.md)，APK 容器封装与签名见 [`shield-apk` 技术规格](shield-apk.md)。

## 1. 模块职责、输入输出与源码结构

`crates/shield-dex` 负责零 JVM 依赖地解析与改写 DEX v35–v40 文件，严格满足 Android ART `DexFileVerifier` 与字节码校验器（Verifier）的全部约束，并为后续 DEX 加密与方法抽取扩展提供底层读写接口。

- **输入**：`ApkWorkspace` 中的全部 `classes*.dex` 原始字节流、YAML 策略配置（`vmp.rules`）、可选 R8 `mapping.txt`，以及构建随机种子（固定种子时输出完全确定，便于回归与 Golden 测试）。
- **输出**：
  - 改写并重算校验和的源 `classes*.dex`；
  - 作为 `classes{N+1}.dex` 追加的预编译桥接包 `vmp-bridge.dex`；
  - 符合 `protocol/shld_spec.toml` 规范的明文载荷节区（`SEC_VMP_ISA`、`SEC_VMP_POOLS`、`SEC_VMP_METHODS`，及可选 `SEC_VMP_DISPATCH`），交由 `shield-core`（`shld` / `crypto` 模块）完成 ChaCha20-Poly1305 AEAD 封装；
  - 可观测性产物 `vmp-mapping.txt` 与 `report.json` 明细。

```text
crates/shield-dex/src/
├── lib.rs              # 对外入口：DexFile::parse / DexMutator / DexWriter / VmpPass
├── leb128.rs           # ULEB128 / ULEB128p1 / SLEB128 编解码与防越界校验
├── mutf8.rs            # MUTF-8 编解码与严格 UTF-16 码元字典序比较器
├── header.rs           # DEX Header (0x70) 与 MapList 解析、校验与回写
├── model.rs            # 无损内存模型（ID 表、ClassDef、ClassData、CodeItem、Annotation、DebugInfo、CallSite、MethodHandle）
├── parser.rs           # DEX v35–v40 全段解析器（显式识别并拒绝未支持的 v41 多容器格式）
├── opcode.rs           # 全量 Dalvik 指令格式表、伪指令 payload 跳过与支持度白名单
├── rules.rs            # R8 mapping 反查、注解/通配符匹配、资格校验与 64K 槽位预检
├── extractor.rs        # 轻量 CFG 类型推断、Peephole 融合、VMP 规范 IR 降级与 try-catch 偏移转换
├── shld_emit.rs        # SEC_VMP_ISA / SEC_VMP_POOLS / SEC_VMP_METHODS 零拷贝二进制序列化
├── stub.rs             # 低区寄存器防越界转发 Stub 的 Dalvik 字节码生成器
├── remap.rs            # 全 DEX 10 类含索引结构的统一重映射引擎（RemapTable）
└── writer.rs           # 规范排序、4 B / 1 B 对齐布局、MapList 生成与 SHA-1 / Adler-32 回填
```

## 2. DEX 二进制不变量（ART 校验零报错准则）

写回的 DEX 必须严格满足以下格式不变量，任一违背均会导致安装失败、DEX 加载拒绝或 `VerifyError`：

| 数据区域 | 强制不变量 | `shield-dex` 实现保障 |
| :--- | :--- | :--- |
| **Header 校验值** | `checksum` = Adler-32(`bytes[12..]`)；`signature` = SHA-1(`bytes[32..]`) | 序列化收尾阶段先算 SHA-1 再算 Adler-32 回填 |
| **`string_ids` 排序** | 按解码后的 **UTF-16 码元序**升序排列（非标准 UTF-8 字节序；`U+0000` 编码为 `0xC0 0x80`，增补字符按代理对比较） | `mutf8.rs` 实现 `cmp_mutf8_utf16()`，统一用于全部字符串排序 |
| **未配对代理** | Java 字符串是 UTF-16 码元序列，真实 DEX 中可出现未配对代理（如混淆字符串常量），运行时容忍 | 解码为 Rust `String` 时未配对代理以 U+FFFD 容错、不整包失败；原始 MUTF-8 字节为往返依据，重映射按原始字节去重，避免与真实 U+FFFD 或另一未配对代理合并改写 |
| **`type_ids` 排序** | 按 `descriptor_idx` 升序，禁止重复 | 重映射后排序去重 |
| **`proto_ids` 排序** | 按 `(return_type_idx, parameters_type_list)` 字典序（空参数列表排在非空之前） | 显式实现全序比较，自动合并相同 `type_list` |
| **`field_ids` 排序** | 按 `(class_idx, name_idx, type_idx)` 升序 | 重映射后排序并产出 `field_remap` |
| **`method_ids` 排序** | 按 `(class_idx, name_idx, proto_idx)` 升序 | 重映射后排序并产出 `method_remap` |
| **`class_defs` 拓扑序** | 同 DEX 内父类与接口必须位于子类之前 | 改写过程不增删类定义，原样保留原始 `class_defs` 顺序 |
| **`class_data_item`** | `static_fields`、`instance_fields`、`direct_methods`、`virtual_methods` 必须按新索引严格升序后执行差值 ULEB128 编码 | 写回前按新索引重排再编码 `idx - prev_idx` |
| **注解排序** | `annotations_directory_item` 内 `field_annotations`、`method_annotations`、`parameter_annotations` 分别按 `field_idx` / `method_idx` 升序；`annotation_set_item` 按 `type_idx` 升序；`encoded_annotation` 内元素按 `name_idx` 升序 | 所有注解段写回前强制重排 |
| **map 段连续性** | `map_list` 每个段的全部条目必须在文件内形成一段连续区间：ART 校验器自段偏移起逐条顺序走读，段间交错（如 `annotation_set_ref_list` 与 `annotations_directory_item` 按类交替、`debug_info_item` 与 `code_item` 按方法交替）会使走读错位并拒绝整个 DEX | `writer.rs` 按段分批写出：全部 ref list 一段、全部 directory 一段、全部 debug item 一段、全部 code item 一段，其余段同理 |
| **段边界对齐** | `code_item`、`type_list`、`annotation_set_item`、`annotation_set_ref_list`、`annotations_directory_item`、`call_site_ids`、`method_handles` 必须 4 字节对齐；`string_data_item`、`class_data_item`、`debug_info_item`、`annotation_item`、`encoded_array_item` 为 1 字节对齐 | `writer.rs` 按段类型统一补齐 `0x00` 对齐填充 |
| **`code_item.tries` 对齐** | 当 `tries_size` 大于 `0` 且 `insns_size` 为奇数时，`insns[]` 与 `tries[]` 之间必须插入 2 字节 `0x0000` padding | 根据 `(insns_size & 1) != 0` 自动补齐 |
| **64K 索引容量与 `21c` 约束** | `type_ids`、`proto_ids`、`field_ids`、`method_ids` 各自不超过 `65535`；同时 `string_ids` 重排后不得导致任意未修改方法内 `21c` 格式 `const-string` 的目标索引达到或超过 `65536` | Pass 1 按目标 DEX 实际待保护方法所需的 `exec*`/位转换入口精确预检（只注入用到的桥接符号，已有引用去重共享），超限时跳过该 DEX 并在 `report.json` 告警中给出溢出表与计数；emit 前再以真实重映射预检兜底（含 `21c` 约束）；预检溢出时先回收虚拟化后无引用的字符串（仅被待虚拟化方法代码引用的字符串随 Stub 替换失去引用、其值由 payload 携带，删除后保留方法的 `const-string` 索引整体下移）并重试一次，仍溢出才整 DEX 跳过、其余 DEX 继续，不整包失败 |
| **DEX v39+ 隐藏 API 段** | `TYPE_HIDDENAPI_CLASS_DATA_ITEM (0xF000)` 内部标志位顺序与 `class_data_item` 的字段/方法顺序严格绑定 | 一期不重排：检测到 `0xF000`（或任何未建模的 map section、标识符字符串含未配对代理）时整 DEX 安全降级跳过并在报告中记 `UNSUPPORTED_DEX_FEATURE`，避免标志位错位或段被静默丢弃 |

## 3. 全 DEX 索引重映射清单（`remap.rs`）

向源 DEX 注入 `com.shield.rt.VmpRuntime` 符号（及原 DEX 尚未引用的 `Float`/`Double` 位转换方法与 `[J`、`[Ljava/lang/Object;` 类型）会触发 ID 表重新排序。`RemapTable` 必须对以下 **10 类含索引结构** 完整执行重映射：

1. **`type_ids`**：`descriptor_idx`（`string`）。
2. **`proto_ids`**：`shorty_idx`（`string`）、`return_type_idx`（`type`）、`parameters_type_list`（`type[]`）。
3. **`field_ids`**：`class_idx`（`type`）、`type_idx`（`type`）、`name_idx`（`string`）。
4. **`method_ids`**：`class_idx`（`type`）、`proto_idx`（`proto`）、`name_idx`（`string`）。
5. **`class_defs`**：`class_idx`（`type`）、`superclass_idx`（`type`）、`interfaces`（`type_list`）、`source_file_idx`（`string`）、`static_values_off`（`encoded_array`）。
6. **`class_data_item`**：`static_fields` 与 `instance_fields`（`field`）、`direct_methods` 与 `virtual_methods`（`method`）。
7. **`code_item`**：
   - 未保护方法的 `insns[]`：按指令格式表扫描并改写携带 `string@`、`type@`、`field@`、`method@`、`proto@`、`call_site@`、`method_handle@` 的操作数，同时准确跳过伪指令 payload；若 `const-string`（`21c`）映射后越过 `65535`，Pass 1 已提前拦截，严禁原位截断。
   - `encoded_catch_handler_list`：全部异常类 `type_idx`（`type`）。
8. **`debug_info_item`**：
   - `parameter_names[]`（ULEB128p1 `string_idx`）；
   - 调试字节码中的 `DBG_START_LOCAL`（`name_idx`、`type_idx`）、`DBG_START_LOCAL_EXTENDED`（`name_idx`、`type_idx`、`sig_idx`）、`DBG_SET_FILE`（`name_idx`）；
   - 已被 VMP 虚拟化的方法直接将 `debug_info_off` 置为 `0`，消除原局部变量名与行号泄露，并避免寄存器数量失配。
9. **注解与 `encoded_value`（递归重映射 + 变长宽度重算）**：
   - `annotations_directory_item`（`field_idx`、`method_idx`）、`encoded_annotation`（`type_idx`、`name_idx`）；
   - `encoded_value` 全部索引变体：`VALUE_STRING (0x17)`、`VALUE_TYPE (0x18)`、`VALUE_FIELD (0x19)`、`VALUE_METHOD (0x1a)`、`VALUE_ENUM (0x1b)`、`VALUE_METHOD_TYPE (0x15)`、`VALUE_METHOD_HANDLE (0x16)`，以及递归节点 `VALUE_ARRAY (0x1c)`、`VALUE_ANNOTATION (0x1d)`；
   - **变长宽度重算约束**：上述索引变体采用去高阶零字节的 1–4 字节小端编码（`value_arg = byte_len - 1`）。重映射后索引跨字节边界（如 `0x00F0` 变为 `0x0110`）时，必须由 `writer.rs` 按新值重新计算 `value_arg` 与字节长度，严禁原位覆写。
10. **DEX v38+ 动态调用段与 v39+ 扩展段**：
    - `call_site_ids`：指向 `encoded_array_item`，复用第 9 项递归重映射；
    - `method_handles`：按 `method_handle_type` 分别映射为新 `field_idx` 或新 `method_idx`；
    - `hiddenapi_class_data_item (0xF000)`：一期整 DEX 跳过（见上）；同步重排为后续项。

## 4. Pass 1：规则匹配、伪指令跳过与资格校验

### 4.1 规则匹配优先级与 R8 反查

- **R8 映射反查**：若传入 `--r8-mapping`，将 ProGuard/R8 映射解析为「原始类名 / 方法签名 → 混淆后 DEX 描述符」索引表；`include` / `exclude` 规则优先按原始名匹配并自动翻译为混淆后条目，同时兼容直接写混淆后名称。
- **注解匹配**：若配置 `rules.annotations`，解析 `annotations_directory_item` 中的方法级与类级 `RuntimeVisibleAnnotations`（类级注解默认覆盖该类下全部非合成成员方法）。
- **集合求值**：`(annotations ∪ include) \ exclude`。
- **保护档位（`vmp.scope`）**：支持 `core`（默认：`<manifest包名>.*` ∪ `include` ∪ `annotations`，并启用跨 DEX UI 继承树与生成代码自动排除）、`app`（同基线但关闭自动排除）与 `all`（`include` 与 `annotations` 均为空时选 `*`，有规则时只选规则本身）。无配置文件且传入 `--include`（未传 `--scope`）时自动切为 `all`；`--exclude` 始终为追加语义。
- **系统强制排除（不可关闭）**：运行时桥接包 `com.shield.rt.*`、AndroidX（`androidx.*` 全部包，显式 `include` 也不覆盖）、Jetpack Compose（含 `Landroidx/compose/runtime/Composer;` 参数或 `@Composable` 注解的业务方法、`ComposableSingletons` 合成类）与 Flutter（`io.flutter.*` 全部包，及任意包下实现 `FlutterPlugin`、`ActivityAware`、`MethodChannel$MethodCallHandler`、`PlatformViewFactory` 的类，按跨 MultiDex 继承闭包与 R8 原名识别）内置强制排除，无需写入 YAML；命中且未被用户 `exclude` 的 AndroidX 方法记入 `coverage.androidx_excluded_methods`，业务 Compose 方法记入 `coverage.compose_excluded_methods`，Flutter 方法记入 `coverage.flutter_excluded_methods`。同级还有 UI 热路径强制排除（`HotPathExcludeIndex`，与 `scope` 无关，显式 `include` 与注解打标均不覆盖，命中记入 `coverage.hotpath_excluded_methods`）：ConstraintLayout solver 内部类被 R8 改名逃出 `androidx.*` 前缀后，以已定义的 `androidx.constraintlayout.*` 类为种子沿字段/签名/父类接口/代码引用做深度上限 8 的有界引用闭包整类排除（只进已定义类，平台与已排除包止步，计入 framework 桶）；pager/recycler adapter、ViewHolder、LayoutManager、ItemDecoration、`CoordinatorLayout$Behavior`、binding 生成类整类排除（父类链被改名时以特征签名组合识别）；`View`/`Fragment`/`Activity` 子类仅排除框架入口签名（measure/layout/draw/scroll/触摸/attach 与生命周期入口，名+参数+返回值精确匹配），类内其余业务方法仍可选中，被其引用的业务类不因此排除。
- **`core` 自动排除（`AutoExcludeIndex`）**：跨全 APK MultiDex 构建类继承闭包（结合 `--r8-mapping`），自动排除 `Activity`/`Fragment`/`View`/`Dialog`/`PopupWindow`/`Adapter`/`RecyclerView$*`/`PagerAdapter`/`ViewBinding`/`ViewDataBinding`/`Application` 及其 `$*` 内部类，并排除全包 `*.R`/`*.R$*`/`*.BR`/`*.BuildConfig`/`*.databinding.*` 与 Dagger/Hilt/`*$serializer` 胶水生成类（显式注解选中 `via_annotation` 可穿透此层）；被此排除的方法记入 `coverage.auto_excluded_methods`。
- protect 控制台打印 `rules_source`、`scope`、生效 include/exclude 清单与 coverage；用户规则命中 0 个方法或 `core`/`app` manifest 包名未命中任何类时，在控制台与 `report.json` 输出告警。

### 4.2 伪指令 Payload 长度规则（`opcode.rs`）

遍历 `insns: &[u16]` 时，遇到高字节非零的 `0x00` 族标识必须按以下 16-bit code-unit 长度整体跳过，防止将常量数据误解析为指令：

- `0x0000`（`nop`）：`1` unit
- `0x0100`（`packed-switch-payload`）：`size = insns[pc + 1]`，长度 `size * 2 + 4` units
- `0x0200`（`sparse-switch-payload`）：`size = insns[pc + 1]`，长度 `size * 4 + 2` units
- `0x0300`（`fill-array-data-payload`）：`width = insns[pc + 1]`，`size = u32_le(insns[pc + 2..pc + 4])`，长度 `(size * width + 1) / 2 + 4` units

### 4.3 方法资格校验与安全降级枚举

命中规则的方法进入 `check_eligibility()`，不满足条件且 `skipUnsupported: true` 时保留原字节码，并在 `report.json` 记录对应 `skip_reason`：

| `skip_reason` 枚举 | 触发条件 | 原因与约束 |
| :--- | :--- | :--- |
| `CONSTRUCTOR_OR_CLINIT` | 方法名为 `<init>` 或 `<clinit>` | ART 校验器禁止 `<init>` 外部转发；`<clinit>` 虚拟化易引发类初始化环路死锁与 CheckJNI `static final` 风险 |
| `NATIVE_OR_ABSTRACT` | 含 `ACC_NATIVE`、`ACC_ABSTRACT` 或无 `code_item` | 无 Dalvik 字节码体 |
| `REGISTER_LIMIT_EXCEEDED` | `registers_size` 大于 `240` | VMP 寄存器操作数为 `u8`，且 Stub 需预留 6 个低区工作槽位（`6 + ins_size` 不超过 `246`） |
| `UNSUPPORTED_OPCODE` | 含 `invoke-custom*`、`invoke-polymorphic*`、`const-method-handle`、`const-method-type` | 防止运行时语义缺失 |
| `INVOKE_SUPER_INTERFACE_DEFAULT` | `invoke-super` 目标声明类为接口 | 规避 Java 8 接口默认方法分派边界 |
| `STRING_INIT_UNPAIRABLE` | `new-instance Ljava/lang/String;` 与构造调用跨分支合并，无法静态确定唯一配对路径 | 防止 ART 6.0+ 对 `String` 调用 `AllocObject` 异常 |
| `AMBIGUOUS_ZERO_TYPE` | 极少数混淆手写字节码中 `const/4 0` 槽位在标量与引用语义间无法唯一消歧 | 防止 JNI `IsSameObject` / `DeleteLocalRef` 误操作标量 |
| `DEX_INDEX_OVERFLOW` | 源 DEX 新增按需 Stub 引用后，`type`/`proto`/`field`/`method` 任一表超过 `65535`，或回收虚拟化后无引用的字符串后 `string_ids` 重排仍使保留方法的 `21c` `const-string` 索引达到 `65536` | 避免写回触发 64K 溢出或破坏未改写方法偏移 |
| `UNSUPPORTED_DEX_FEATURE` | DEX 版本为 v41 多容器格式，或含暂未启用重排的 `0xF000` 段、未建模的 map section、标识符未配对代理 | 保障写回产物 100% 合法 |

> **同步方法标志保留**：方法级 `ACC_SYNCHRONIZED` / `ACC_DECLARED_SYNCHRONIZED` 完整保留在 `class_data_item` 上，由 ART 在进出 Stub 时自动完成锁获取与释放。

## 5. Pass 2：Dalvik 到 VMP 规范 IR 降级（`extractor.rs`）

### 5.1 虚拟寄存器 1:1 映射与入参解包规则

VMP 保留与原 Dalvik 字节码 1:1 一致的寄存器编号（`v0 .. v{registers_size - 1}`），消除宽寄存器重排偏移风险：

- 设备端每个槽位 `VReg` 统一为 64-bit 标量联合体 + 引用标记 + 别名引用计数；`long` / `double` 直接写入起始槽位 `regs[r]`，`regs[r + 1]` 留空不读写。
- 入参解包与第 6 节的 3 参数 Stub 严格对齐：起始槽位 `reg = registers_size - ins_size`。非静态方法先将独立传入的 `jobject thiz` 放入 `regs[reg]` 并 `reg += 1`；随后依次解包 `jobjectArray args`（`args[0..param_count]`），遇到 `LONG` 或 `DOUBLE` 时 `reg += 2`，其余类型 `reg += 1`（基本类型从包装对象拆箱）。

### 5.2 轻量 CFG 类型流分析与指令消歧

Dalvik 对 `const/4 vA, 0` 与 `if-eq`/`if-eqz` 不区分标量与引用，而 JNI 必须严格分离标量比较与引用句柄管理。`extractor.rs` 构建基本块 CFG 执行前向类型推断：

- **槽位抽象状态**：`Unknown`、`Scalar32`、`Scalar64`、`Ref`、`NullConst`、`UninitializedString(alloc_site_id)`。
- **指令消歧**：
  - `const/4 vA, 0` 仅被引用上下文消费时降级为 `CONST_NULL (0x06)`，否则降级为 `CONST_32(0) (0x04)`；
  - `if-eq` / `if-ne` / `if-eqz` / `if-nez` 任一操作数为 `Ref` 或 `NullConst` 时降级为 `IF_OBJ (0x17)` / `IF_OBJZ (0x18)`（设备端走 `JNI->IsSameObject`），否则降级为 `IF_I32 (0x15)` / `IF_I32Z (0x16)`。

### 5.3 规范化降级、Peephole 融合与偏移回填

| 转换类别 | 原 Dalvik 形态 | 规范 VMP IR 形态 |
| :--- | :--- | :--- |
| **常量与算术** | `const/4`, `/16`, `/high16`, `*-int/lit8`, `/lit16`, `/2addr` | 归一化为 `CONST_32` / `CONST_64` 与三操作数 `*_I32` / `*_I64` |
| **方法调用** | `invoke-*` 与 `invoke-*/range` | 统一编码为 `method_idx:u32, argc:u8, argv[argc]:u8`（32 位全局索引，解除 MultiDex 64K 限制） |
| **伪指令内联** | `packed-switch`、`sparse-switch`、`fill-array-data` | 剥离尾部伪载荷，直接内联为按 key 升序排列的 `SWITCH` 与定长字节块 `FILL_ARRAY` |
| **对象构造融合** | 紧邻的 `new-instance vA, T` + `invoke-direct <init>(vA, ...)`（无中间异常边/逃逸） | 融合为单条 `NEW_OBJECT (0x51)`，设备端直走 `JNI->NewObjectA` |
| **非紧邻 String 构造** | `new-instance Ljava/lang/String;` 经 `move-object` 传播后调用 `<init>` | 追踪 `UninitializedString` 别名集合；可配对时保留 `NEW_INSTANCE`，在 `INVOKE_DIRECT` 时由解释器走 `NewObjectA` 并回填全部别名槽位 |
| **跳转与异常表** | 相对 16/32 位 code-unit 偏移与 `encoded_catch_handler_list` | 两遍扫描生成 `orig_pc → vmp_pc` 表，定长 `i32` 相对当前指令首字节回填；`tries` 按声明顺序映射为 `[start_pc, end_pc) → handler_pc` |

### 5.4 Canonical ISA v1 规范指令分段速查

全部规范号由 `protocol/shld_spec.toml` 单源维护并同步生成 Rust（`crates/shield-core/src/shld/isa.rs`）与 C++17（`runtime-native/include/shld_isa.h`）枚举。统一 `value_kind: u8` 编码为 `0=OBJ`, `1=BOOL`, `2=BYTE`, `3=CHAR`, `4=SHORT`, `5=INT`, `6=LONG`, `7=FLOAT`, `8=DOUBLE`（返回类型额外定义 `9=VOID`）：

- `0x00–0x08`（移动与常量）：`NOP`、`MOVE_32`/`64`/`OBJ`、`CONST_32`/`64`/`NULL`/`STR`/`CLASS`；
- `0x10–0x1B`（返回、分支与异常）：`RETURN_VOID`/`32`/`64`/`OBJ`、`GOTO`、`IF_I32`/`I32Z`/`OBJ`/`OBJZ`、`SWITCH`、`THROW`、`MOVE_EXC`；
- `0x20–0x43`（算术与转换）：32 位整数运算 `ADD_I32..USHR_I32`（`0x20–0x2A`）、64 位整数运算 `ADD_I64..USHR_I64`（`0x2B–0x35`，设备端须防有符号溢出 UB 与 `INT_MIN / -1` 硬件 SIGFPE）、浮点运算 `ADD_F32..REM_F32`（`0x36–0x3A`）与 `ADD_F64..REM_F64`（`0x3B–0x3F`）、`CMP_WIDE`（`0x40`，`cmp_kind` 子码）、`UNARY_OP`（`0x41`，`unary_op` 子码）、`CAST_NUM`（`0x42`，`cast_op` 子码，浮点转整须遵循 Java 饱和语义）、`BIN_I32_IMM`（`0x43`，`bin_op` 子码 + 立即数侧标志，承载 `*-int/lit*` 归一形态）；
- `0x50–0x59`（对象与数组）：`NEW_INSTANCE`、`NEW_OBJECT`、`CHECK_CAST`、`INSTANCE_OF`、`NEW_ARRAY`、`ARRAY_LEN`、`AGET`、`APUT`、`FILL_ARRAY`、`FILLED_NEW_ARRAY`；
- `0x60–0x6B`（字段与调用）：`IGET`/`IPUT`/`SGET`/`SPUT`、`INVOKE_VIRTUAL`/`DIRECT`/`STATIC`/`INTERFACE`/`SUPER`、`MOVE_RESULT_32`/`64`/`OBJ`；
- `0x70–0x71`（二期预留）：`MONITOR_ENTER` / `MONITOR_EXIT`；
- `0x80–0xFF`（预留）：后续扩展的复合融合指令与花指令空间。

### 5.5 emit 与解释器逐指令对照清单（`validate_ir`）

主机发射（`shld_emit.rs`）与设备解释器（`vmp_interpreter.cpp`）是同一 wire 契约的两端；任一端长度/操作数理解差一字节，pc 即错位并在真机以 invalid opcode 或 register out of bounds 暴露。降级完成后、发射前，`extractor.rs::validate_ir` 逐项校验下表不变量，失败的方法以 `VALIDATION_FAILED` 跳过（不虚拟化），不把会在设备端 fault 的字节码写进包。真实 dx 大样本（`test_fixtures/vmp_fixture.*`）覆盖全部指令族做 lowering+校验+host 参考执行等价回归；C++ 侧由 mock-JNI 测试覆盖字段/调用/寄存器 fault 诊断。

| 维度 | 不变量 |
| :--- | :--- |
| 寄存器文件 | `1 <= registers_size <= 240`，`ins_size <= registers_size`；参数槽位（this + 参数，宽类型 2 槽）不超过 `ins_size`，入参基址两侧统一 `registers_size - ins_size` |
| 寄存器操作数 | 全部指令（含 invoke/filled-new-array 的 argv、不可达块）的寄存器操作数 `< registers_size`；`move-result*`/`move-exception` 是 11x 格式，目标寄存器在高字节（漏解码会静默降到 v0） |
| wire 长度 | 每条指令发射长度与解释器 pc 步进逐指令一致（字段访问 SGET/SPUT 7 字节、IGET/IPUT 8 字节为典型）；变长指令（SWITCH/FILL_ARRAY/调用类）由 count/argc/byte_len 决定，两端同公式 |
| 跳转偏移 | GOTO/IF/SWITCH 的 `i32` 相对偏移以指令首字节为基准；目标必须落在指令边界（switch 的 default 亦然） |
| 异常表 | try 的 start/handler 落在指令边界，`end >= start`；设备端按声明顺序匹配，typed catch 按 catch 类型判定 |
| invoke 参数搬运 | `argc` 为槽位数（宽参数 2 槽），等于 receiver（非静态）+ 参数槽位总数；解释器 `build_args` 以 param_kinds 步进且要求恰好消费完 argc |
| 宽类型 | long/double 值存起始槽、下一槽不读写；`filled-new-array` 的 Dalvik 计数是字数，IR 只列每元素一个寄存器（宽元素步长 2） |
| 常量索引 | string/type/field/method 池索引为 `u32` 全局索引；`const-class` 基本类型经包装类 `TYPE` 字段解析（FindClass 无基本类型名） |
| 子码范围 | branch_condition 0–5、bin_op 0–10、cmp_kind 0–4、unary/cast 子码与 spec 表一致；条件码映射 eq/ne/lt/ge/gt/le → 0/1/2/3/5/4 |
| 数组 | aget/aput 的 value_kind 不区分 int/float、long/double（位模式同宽）；fill-array-data 的 width ∈ {1,2,4,8} 且数据长度为 width 整数倍 |
| native 版本 | payload 与解释器同包发布；`libshield.so` 内嵌 ABI marker，protect 注入时校验，旧库直接报错要求重编，避免新 payload 配旧解释器在真机以误导性 opcode/寄存器错误暴露 |
| fault 诊断 | 解释器 fault 消息带 method/pc/opcode/reg/regs/native marker，不带 payload 内容 |
| 浮点位模式 | 寄存器槽中 float/double 存位模式；字段 put、invoke 参数、数组 put 必须按位重解释（`f32_of`/`f64_of`），禁止把位模式整数数值转换为 float/double（48.0f 的位模式数值转换约为 1.1e9，以该字段为界的循环会跑到 step limit） |
| 控制流可达性 | 校验器从入口走后继（fallthrough、分支/switch 目标、try handler）；可达指令 fallthrough 越过末尾指令即 `VALIDATION_FAILED` 跳过，不在设备端以 kMissingReturn 暴露；不可达块合法不拒绝 |
| step limit | 防跑飞护栏而非工作量预算：默认 1 亿步（合法长循环如哈希、文本测量、图像处理常超百万步），真死循环仍 fault 并带 method/pc/opcode |

## 6. `vmp-bridge.dex` 与 Stub 生成规范（`stub.rs`）

### 6.1 桥接类统一契约（`vmp-bridge.dex`）

仅启用 VMP 时，预编译的 `vmp-bridge.dex` 追加为 `classes{N+1}.dex`（默认 `dexEncrypt` `standalone-shell` 模式下作为唯一 `classes.dex`）。桥接类名统一定义于 `protocol/shld_spec.toml`（当前固定为 `com.shield.rt.VmpRuntime`），供 `vmp-bridge.dex`、`shield-dex` 与 `runtime-native` 的 `RegisterNatives` 三端共享。Native ABI 标记为 `shield-native-abi-10`，`protect` 拒绝注入不带该标记的预编译 `libshield.so`。

标量参数以原始 `long` 位模式免装箱传递（`float` 位模式占低 32 位，经 `Float.floatToRawIntBits` / `Double.doubleToRawLongBits` 转换，保留 NaN 载荷与符号零），引用参数直接传递。按参数形态分三档、按返回通道分三类（`V` = `void`、`J` = 全部标量返回的规范化 `long` 位模式、`L` = 引用），共 9 个入口：

| 档位 | 适用条件 | 入口 | 工作寄存器 | `outs_size` | 调用指令 |
| :--- | :--- | :--- | ---: | ---: | :--- |
| Tier 0 | 无参数 | `exec0{V,J,L}(int id, Object thiz)` | 2 | 2 | `invoke-static`（`35c`） |
| Tier 1 | 标量 ≤ 4 且引用 ≤ 2 | `execFast{V,J,L}(int id, Object thiz, long s0..s3, Object r0, Object r1)` | 12 | 12 | `invoke-static/range {v0..v11}`（`3rc`） |
| Tier 2 | 标量 > 4 或引用 > 2 | `execArr{V,J,L}(int id, Object thiz, long[] scalars, Object[] refs)` | 7 | 4 | `invoke-static`（`35c`） |

Tier 0 与 Tier 1 全程零 Java 堆分配；Tier 2 按需分配数组，某类参数为空时对应数组传 `null`。完整契约注入 13 个方法（9 个 `exec*` + 4 个 `Float`/`Double` 位转换）与 5 个类型（`VmpRuntime`、`[J`、`[Ljava/lang/Object;`、`Ljava/lang/Float;`、`Ljava/lang/Double;`）；实际注入按每个 DEX 内待保护方法的签名逐方法选择档位，只注入被引用的子集。

```java
package com.shield.rt;

public final class VmpRuntime {
    static {
        System.loadLibrary("shield");
        nativeInit(VmpRuntime.class.getClassLoader());
    }

    private static native void nativeInit(ClassLoader appClassLoader);

    // 供 Native 在 Split APK 或 assets 被外部工具误压缩为 DEFLATED 时回调兜底
    private static byte[] readPayloadFallback() { /* getResourceAsStream("assets/shield.dat") */ }

    public static native void   exec0V   (int methodId, Object thiz);
    public static native long   exec0J   (int methodId, Object thiz);
    public static native Object exec0L   (int methodId, Object thiz);
    public static native void   execFastV(int methodId, Object thiz,
                                          long s0, long s1, long s2, long s3,
                                          Object r0, Object r1);
    public static native long   execFastJ(int methodId, Object thiz,
                                          long s0, long s1, long s2, long s3,
                                          Object r0, Object r1);
    public static native Object execFastL(int methodId, Object thiz,
                                          long s0, long s1, long s2, long s3,
                                          Object r0, Object r1);
    public static native void   execArrV (int methodId, Object thiz,
                                          long[] scalars, Object[] refs);
    public static native long   execArrJ (int methodId, Object thiz,
                                          long[] scalars, Object[] refs);
    public static native Object execArrL (int methodId, Object thiz,
                                          long[] scalars, Object[] refs);
}
```

Native 侧入口（`execute_jni_fast` / `execute_jni_arrays`）按 `MethodMeta` 的参数种类顺序分别推进标量流与引用流装帧：标量入参按声明种类规范化（`boolean` 取 `& 1`、窄整数符号/零扩展、`float` 取低 32 位），标量返回在 `jlong` 通道同样规范化后由 Stub 再窄化。Tier 2 的标量数组以单次 `GetLongArrayRegion` 批量拷贝（≤ 32 个标量用栈缓冲），引用逐个 `GetObjectArrayElement`；不做数组长度预读，短数组由 JNI 边界异常暴露。寄存器入口收到超出其槽位容量的方法时以 `kInvalidArgument` 失败关闭。

### 6.2 Stub 寄存器布局

原方法签名、类归属、访问标志（含 `ACC_SYNCHRONIZED`）及注解全部保持不变，仅替换 `code_item`（`tries_size = 0`、`debug_info_off = 0`）。设原方法入参占用 `ins_size` 个寄存器（实例方法含 `this`，`J`/`D` 占 2 槽位），工作寄存器位于低区、原入参位于 `vW .. v(W + ins_size - 1)`（`W` 为档位工作寄存器数），使所有 `35c` 操作数恒在 4-bit 寄存器范围：

- **Tier 0（`W = 2`）**：`v0` = `method_id`（`const` `31i`）；`v1` = `thiz`（静态方法 `const/4 v1, 0`，实例方法 `move-object/from16 v1, v2`）。
- **Tier 1（`W = 12`）**：`v0` = `method_id`，`v1` = `thiz` 或 `null`；标量槽 `s0..s3` 依次占 `v2..v3`、`v4..v5`、`v6..v7`、`v8..v9`，引用槽 `r0..r1` 占 `v10`、`v11`。打包规则按声明顺序分别推进标量/引用下标：`Z/B/C/S/I` 先 `move/from16` 再 `int-to-long`；`J` 用 `move-wide/from16`；`F` 经 `floatToRawIntBits` 后 `int-to-long`；`D` 经 `doubleToRawLongBits`；引用用 `move-object/from16`。未用标量槽写 `const-wide/16 0`、未用引用槽写 `const/4 0`，保证 ART 校验器定值检查通过。
- **Tier 2（`W = 7`）**：`v0` = `method_id`，`v1` = `thiz` 或 `null`，`v2` = `long[] scalars` 或 `null`，`v3` = `Object[] refs` 或 `null`，`v4..v5` 为打包暂存对，`v6` 为数组长度/下标（长度用 `const/16`，下标 `0..7` 用 `const/4`、`8` 及以上用 `const/16`，防止 4-bit 有符号立即数溢出）。标量经暂存对打包后 `aput-wide v4, v2, v6`，引用 `aput-object v4, v3, v6`。

### 6.3 返回解码

- **`V` 通道**：`return-void`。
- **`L` 通道**：`move-result-object v0`；返回描述符不是 `Ljava/lang/Object;` 时紧跟 `check-cast v0, <ReturnType>`，随后 `return-object v0`。
- **`J` 通道**：`move-result-wide v0` 后按返回种类解码——`J` 直接 `return-wide v0`；`D` 经 `Double.longBitsToDouble`；`I` 经 `long-to-int`；`F` 经 `long-to-int` + `Float.intBitsToFloat`；`Z` 经 `long-to-int` + `and-int/lit8 v0, v0, 1`；`B/C/S` 经 `long-to-int` + `int-to-byte/char/short`。显式窄化保证各版本 ART 校验器无需类型放宽即可通过，并保留原始符号/零扩展语义。

以实例方法 `public String sign(int a, long b, String c)`（2 标量 + 1 引用，Tier 1，`ins_size = 5`）为例：

```text
const v0, <METHOD_ID>
move-object/from16 v1, p0
move/from16 v2, p1
int-to-long v2, v2              ; s0 = a
move-wide/from16 v4, p2         ; s1 = b
const-wide/16 v6, 0             ; s2 未用
const-wide/16 v8, 0             ; s3 未用
move-object/from16 v10, p4      ; r0 = c
const/4 v11, 0                  ; r1 未用
invoke-static/range {v0 .. v11}, Lcom/shield/rt/VmpRuntime;->execFastL(ILjava/lang/Object;JJJJLjava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;
move-result-object v0
check-cast v0, Ljava/lang/String;
return-object v0
```

## 7. `SHLD` 容器 VMP 节区二进制格式与运行时契约

以下明文节区均采用 Little-Endian 字节序、头部与定长数组按 4 字节对齐，供设备端在 ChaCha20-Poly1305 AEAD 解密认证后直接零拷贝寻址。

### 7.1 `0x0001 SEC_VMP_ISA`（256 字节置换表）

固定长度 256 字节，存储本次打包随机生成的双射逆置换表 `decode_table[256]`：主机端编码查正向表 `wire_op = encode_table[canonical_op]`；设备端取指以 $O(1)$ 查表还原 `canonical_op = decode_table[wire_op]`（当前解释器查表还原；预留给定制编译时的内联 Computed Goto 表）。

### 7.2 `0x0002 SEC_VMP_POOLS`（全局常量与符号池）

所有 `*_off` 均为相对于 `SEC_VMP_POOLS` 明文起始位置的字节偏移：

```text
+-----------------------------------------------------------------------+
| PoolHeader (48 bytes)                                                 |
|  string_count(u32) | type_count(u32) | field_count(u32) | method_count(u32)
|  string_tbl_off(u32) | type_tbl_off(u32) | field_tbl_off(u32) | method_tbl_off(u32)
|  param_kinds_off(u32)| param_kinds_len(u32) | str_blob_off(u32) | str_blob_len(u32)
+-----------------------------------------------------------------------+
| StringEntry[string_count] (8 bytes each)                              |
|  blob_off(u32) : 相对 str_blob_off 的字节偏移                          |
|  byte_len(u32) : MUTF-8 有效字节数（不含尾置 '\0'）                    |
+-----------------------------------------------------------------------+
| TypeEntry[type_count] (8 bytes each)                                  |
|  desc_str_idx(u32)      : 完整 JNI 描述符，如 "Ljava/lang/String;"     |
|  findclass_str_idx(u32) : 预归一化 FindClass 名称，如 "java/lang/String"|
+-----------------------------------------------------------------------+
| FieldEntry[field_count] (16 bytes each)                               |
|  owner_type_idx(u32) | name_str_idx(u32) | desc_str_idx(u32)          |
|  flags(u16) [bit0: is_static] | value_kind(u8) | reserved(u8)         |
+-----------------------------------------------------------------------+
| MethodRefEntry[method_count] (24 bytes each)                          |
|  owner_type_idx(u32) | name_str_idx(u32) | desc_str_idx(u32)          |
|  param_kinds_rel_off(u32) : 相对 param_kinds_off 的 u8[param_count]    |
|  flags(u16) [bit0: is_static, bit1: is_ctor, bit2: is_interface]      |
|  ret_kind(u8) | param_count(u8) | reserved(u16)                       |
|  dispatch_idx_plus_1(u32) : SEC_VMP_DISPATCH 切片下标 + 1，0 = 无切片 |
+-----------------------------------------------------------------------+
| ParamKinds Blob (u8 数组，尾部 4 字节对齐填充)                          |
+-----------------------------------------------------------------------+
| String Blob (MUTF-8 字符串连续存放，每条末尾附带 '\0' 终止符)           |
+-----------------------------------------------------------------------+
```

- **零转码直传 JNI**：字符串池沿用 DEX 原生 MUTF-8 编码并附带尾置 `\0`，可直接将 `const char*` 传入 `NewStringUTF`、`FindClass`、`GetMethodID`、`GetFieldID`。
- **零签名解析**：`findclass_str_idx`（剥离 `L...;`，保留数组 `[...`）与展开后的 `param_kinds` 均在主机端预计算完成。

### 7.3 `0x0003 SEC_VMP_METHODS`（虚拟化方法表、指令流与异常表）

按 `method_id`（从 `0` 递增）定长索引：

```text
+-----------------------------------------------------------------------+
| MethodsHeader (32 bytes)                                              |
|  method_count(u32)    | dir_off(u32)                                  |
|  param_kinds_off(u32) | param_kinds_len(u32)                          |
|  code_blob_off(u32)   | code_blob_len(u32)                            |
|  try_blob_off(u32)    | try_entry_count(u32)                          |
+-----------------------------------------------------------------------+
| MethodMeta[method_count] (32 bytes each, 下标即 method_id)            |
|  declaring_class_idx(u32) : 定义类 TypePool 索引（供 INVOKE_SUPER 锚定）|
|  code_off(u32)            : 相对 code_blob_off 的字节偏移               |
|  code_len(u32)            : VMP 指令流字节长度                         |
|  try_start_idx(u32)       : 在 TryEntry 数组中的起始下标               |
|  param_kinds_rel_off(u32) : 相对 param_kinds_off 的业务入参类型偏移    |
|  registers_size(u16)      : 虚拟寄存器槽位数（不超过 240）              |
|  ins_size(u16)            : Dalvik 原始入参槽位数（含 this 与宽槽位）   |
|  try_count(u16)           : 本方法 TryEntry 条数                       |
|  flags(u16)               : bit0=is_static, bit1=has_string_uninit,   |
|                            bit2=is_synchronized                       |
|  ret_kind(u8) | param_count(u8) | reserved(u16)                       |
+-----------------------------------------------------------------------+
| MethodParamKinds Blob (u8 数组，尾部 4 字节对齐填充)                    |
+-----------------------------------------------------------------------+
| Bytecode Blob (各方法已置换 wire_op 的变长 VMP 指令流)                  |
+-----------------------------------------------------------------------+
| TryEntry[try_entry_count] (16 bytes each，严格按声明顺序排列)           |
|  start_pc(u32)       : 覆盖起始 VMP 字节偏移（含）                      |
|  end_pc(u32)         : 覆盖结束 VMP 字节偏移（不含）                    |
|  handler_pc(u32)     : 异常处理器入口 VMP 字节偏移                     |
|  catch_type_idx(u32) : TypePool 索引；0xFFFF_FFFF 表示 catch_all      |
+-----------------------------------------------------------------------+
```

### 7.4 `0x0004 SEC_VMP_DISPATCH`（可选闭世界分派表）

主机端跨全部 MultiDex 构建类层次索引，按池方法引用去重发射切片；
无受保护目标的引用不占切片（`dispatch_idx_plus_1 = 0`）。段布局：

```text
+-----------------------------------------------------------------------+
| DispatchHeader (16 bytes)                                             |
|  slice_count(u32) | slices_off(u32) | entry_count(u32) | entries_off(u32)
+-----------------------------------------------------------------------+
| DispatchSlice[slice_count] (16 bytes each)                            |
|  exact_owner_vmp_id(u32) : static/direct/super 精确目标，              |
|                            0xFFFF_FFFF = 无（接口引用常见）            |
|  entries_start(u32) | entries_count(u32)                              |
|  flags(u16) [bit0: monomorphic_final] | reserved(u16) = 0             |
+-----------------------------------------------------------------------+
| DispatchEntry[entry_count] (8 bytes each)                             |
|  receiver_type_idx(u32) : TypePool 下标，切片内严格升序                |
|  target_vmp_id(u32)                                                   |
+-----------------------------------------------------------------------+
```

- 精确目标按引用 owner 沿超类链解析；虚/接口条目只收录解析实现为
  受保护方法的具体接收者类，未虚拟化的重写刻意缺席，运行时回退
  JNI 虚分派；接口默认方法取最具体候选，歧义时不入表。
- 单态 final（owner 类或解析方法为 `ACC_FINAL` 且有精确目标）只记
  标记、不发射条目，虚调用直达精确目标。
- 设备端加载时校验偏移、保留字段、flags 子集、条目升序与全部
  下标范围；池引用指向不存在的切片（或无段却有引用）整包拒绝。
  无此段的旧载荷照常加载。

### 7.5 设备端解释器对接不变量（C++17 侧边界）

- **并发懒缓存**：`TypePool`（`jclass` GlobalRef）、`FieldPool`（`jfieldID`）与 `MethodRefPool`（`jmethodID`）按数组下标懒加载，采用原子槽位与一次性解析锁保证多线程安全；类查找统一经由 `nativeInit` 缓存的 `appClassLoader`，规避原生后台线程 `FindClass` 失败。
- **invoke 解析类**：`invoke-virtual`/`invoke-interface`/`invoke-static`/`invoke-direct` 按 method ref 的 owner 类解析（`GetMethodID`/`GetStaticMethodID`），`invoke-direct` 再以 owner 类 `CallNonvirtual*MethodA`。`invoke-super` 例外：DEX 的 super 分派自执行方法定义类的父类起查找最近实现，不得按 owner 解析——owner 可能命名具体实现之上的抽象祖先（引用重绑定），`GetMethodID` 在其上返回抽象声明，`CallNonvirtual` 将抛 `AbstractMethodError`。运行时以 `declaring_class_idx` 锚定定义类、取其父类解析并 `CallNonvirtual`；owner 为接口时（`Interface.super.m()`，以 `Class.isInterface` 判定）仍按 owner 解析。严禁 `GetObjectClass(this)` 虚分派。字段解析按 field ref owner 类，`const-class`/`check-cast`/`instanceof` 按 type 索引解析。
- **显式空指针保护与异常流**：对字段、数组与实例调用前必须显式判空并主动抛 `NullPointerException`（防止 CheckJNI abort）；每次可能抛异常的 JNI 调用后统一执行 `ExceptionCheck` → `ExceptionOccurred` → `ExceptionClear` 并按 `TryEntry` 声明顺序线性匹配。
- **LocalRef 确定性回收**：每个引用槽维护别名计数，在槽位覆写、指令临时对象销毁及帧退出时精准 `DeleteLocalRef`，防止长循环触发 JNI LocalRef 表溢出。
- **VMP→VMP 直调**：invoke 带分派切片时先按 opcode 尝试直调——static/direct/super 用精确目标，virtual/interface 用单态标记或 2 槽线程本地 PIC（键含 program id、切片下标、ClassLoader 代际；回退结果缓存）；未命中条目、目标元信息与池签名不一致、构造器与空接收者一律回退既有 JNI 路径。严禁按池条目 flags 分派（同一条目可被多种 invoke 形态共享）。参数以借用方式传子帧（不增删 LocalRef），标量按声明种类规范化；静态直调以原子位图保证 `<clinit>` 仅首次经 JNI 解析触发；`MethodMeta.flags` bit2 的 synchronized 目标在子帧持锁（实例锁为接收者、静态锁为声明类），正常与异常退出均释放；子帧未捕获异常回传父帧 try 表路由，不经 `Throw`。直调深度上限 128。

## 8. 可观测性输出与验证标准

### 8.1 `vmp-mapping.txt` 与 `report.json`

`vmp-mapping.txt` 按 `method_id` 升序逐行输出：

```text
# android-shield vmp-mapping v1
0 -> com.example.security.Signer#sign([B)[B | dex=classes.dex | vmp_bytes=148 | tries=1
1 -> com.example.risk.Engine#eval(II)Z | dex=classes2.dex | vmp_bytes=92 | tries=0
```

`report.json` 记录各 DEX 槽位增量、受保护方法数与每个被跳过方法的精确 `skip_reason` 与定位详情，供 CI 审计与告警。其中 `coverage` 字段给出虚拟化覆盖率：总定义方法数、规则选中数、已虚拟化数及占总数/选中数的百分比、跳过数、未选中数（规则排除或不在范围内，保持明文 DEX）、AndroidX 排除数（`androidx_excluded_methods`）、Compose 排除数（`compose_excluded_methods`）、Flutter 排除数（`flutter_excluded_methods`）、UI 热路径排除数（`hotpath_excluded_methods`）与 `core` 自动排除数（`auto_excluded_methods`，均为未选中数的子集；其中 solver 引用闭包方法同时计入 framework 桶，UI 入口方法计入自有明文，三桶口径不变），以及按 DEX 分项与跳过原因计数（降序，含最多 5 个定位示例签名）。`protect` 控制台只打印一行 coverage 摘要（计数与 Top 跳过原因），被跳过方法签名只写 `report.json`。

### 8.2 五级自动化验证门禁

1. **基础编码单元测试**：覆盖 ULEB128 / ULEB128p1 / SLEB128 边界值，以及 MUTF-8 对 `U+0000`、BMP 中文与 Emoji 代理对（如 `U+1F600`）的 UTF-16 码元排序正确性。
2. **真实 MultiDex 恒等往返验证**：对真实编译的多 DEX 样本执行「解析 → 无业务修改直接写回」，使用 Android SDK `dexdump -c` 校验零错误，且类、方法、字段签名清单与原文件完全一致。
3. **重映射与容量压力验证**：构造同时包含静态初值、运行时注解、参数注解、跨字节宽度 `encoded_value`、Lambda（`call_site` / `method_handle`）、`packed-switch`、`sparse-switch`、`fill-array-data`、`try-catch` 及超过 `16` 个参数方法的样本 DEX，注入 `VmpRuntime` 符号触发全表重排，验证 `dexdump -c` 零错误，并单独构造逼近 `65535` `string_ids` 阈值的负样本验证 `DEX_INDEX_OVERFLOW` 安全降级。
4. **ART 真机 Verifier 与 Stub 全覆盖门禁**：覆盖全部 10 种返回类型、静态与实例方法、无参/超 8 参/超 16 参方法、`synchronized` 方法及高寄存器号方法；除 `dexdump -c` 外，必须安装至真机执行 `adb shell cmd package compile -m verify -f <pkg>` 拉起 `dex2oat` 全量跑通 ART Verifier，确保零 `VerifyError`。
5. **跨语言 Golden 与等价性回归**：在 `protocol/golden/` 固化边界向量（`INT32_MIN / -1`、浮点饱和转换、`switch`、数组填充、`new-instance String`、`invoke-super` 多态继承、嵌套 `try-catch-finally`），确保 Rust 序列化输出与 C++17 宿主机解码逐字段一致，且加固前后在 API 24 与 Android 15/16（16 KB 页设备）上的 `androidTest` 返回值、副作用与抛出异常类型完全一致。

### 7.6 指令操作数编码（`shld_emit.rs`）

小端序，寄存器为 `u8`（`registers_size <= 240`）。M1.1 切片编码保持不变（`MOVE_32 dst src`、`CONST_32 dst i32`、`GOTO i32` 相对指令首字节、`IF_I32 lhs rhs cond i32`、`IF_I32Z src cond i32`、`ADD_I32 dst lhs rhs`）；其余指令同构：寄存器操作数在前，其后 `u8` 子码/`value_kind`，再 `u32` 池索引或立即数。`SWITCH` 为 `src u32_count (key i32, rel i32)* default_rel i32`（case 按 key 升序）；调用类为 `pool_idx u32 argc u8 argv[argc] u8`；`BIN_I32_IMM` 为 `dst reg imm i32 bin_op u8 imm_side u8`（0=立即数为右操作数，1=左操作数，承载 `rsub`）；`FILL_ARRAY` 为 `array width u16 byte_len u32 data`；数组访问为 `value_kind u8` 前置后接三寄存器；字段访问为寄存器后接 `field_idx u32 value_kind u8`（`SGET`/`SPUT` 共 7 字节，`IGET`/`IPUT` 多一个对象寄存器共 8 字节；设备端解释器指令长度必须与主机端发射逐指令一致，长度差一字节即 pc 错位，后续字节被误读为操作码）。数组操作码不区分 int/float、long/double 元素类型，`value_kind` 分别记 `INT`/`LONG`（宽度与位模式相同，窄类型 bool/byte/char/short 精确）。
