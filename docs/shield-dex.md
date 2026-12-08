# `shield-dex` 技术规格说明书

本文档定义纯 Rust DEX 解析、字节码抽取、Stub 替换与外科手术式写回引擎 `shield-dex` 的内部结构、二进制不变量、重映射规则与验证标准。总体上下文见 [系统总体架构](architecture.md)。

## 1. 模块职责与源码结构

`shield-dex` 负责零 JVM 依赖地解析与改写 DEX v35–v40 文件，严格满足 Android ART `DexFileVerifier` 的全部格式约束，并为后续 DEX 加密与方法抽取能力提供底层读写接口。

```text
crates/shield-dex/src/
├── lib.rs              # 对外入口：DexFile::parse / DexMutator / DexWriter
├── leb128.rs           # ULEB128 / ULEB128p1 / SLEB128 编解码与防越界校验
├── mutf8.rs            # MUTF-8 编解码与严格 UTF-16 码元字典序比较器
├── header.rs           # DEX Header (0x70) 与 MapList 解析、校验与回写
├── model.rs            # 无损内存模型（ID 表、ClassDef、ClassData、CodeItem、Annotation、DebugInfo、CallSite、MethodHandle）
├── parser.rs           # DEX v35–v40 全段解析器（显式识别并拒绝未支持的 v41 多容器格式）
├── opcode.rs           # 全量 Dalvik 指令格式表、伪指令 payload 跳过与支持度白名单
├── extractor.rs        # 目标方法字节码抽取、32 位全局符号池归一化与 try-catch 偏移转换
├── stub.rs             # 通用方法转发 Stub 的 Dalvik 字节码生成器
├── remap.rs            # 全 DEX 10 类含索引结构的统一重映射引擎（RemapTable）
└── writer.rs           # 规范排序、4 B / 1 B 对齐布局、MapList 生成与 SHA-1 / Adler-32 回填
```

## 2. DEX 二进制不变量（ART 校验零报错准则）

写回的 DEX 必须严格满足以下格式不变量，任一违背均会导致安装失败或 `VerifyError`：

| 数据区域 | 强制不变量 | `shield-dex` 实现保障 |
| :--- | :--- | :--- |
| **Header 校验值** | `checksum` = Adler-32(`bytes[12..]`)；`signature` = SHA-1(`bytes[32..]`) | 序列化收尾阶段统一计算回填 |
| **`string_ids` 排序** | 按解码后的 **UTF-16 码元序**升序排列（非标准 UTF-8 字节序；`U+0000` 编码为 `0xC0 0x80`，增补字符按代理对比较） | `mutf8.rs` 实现 `cmp_mutf8_utf16()`，统一用于所有字符串排序 |
| **`type_ids` 排序** | 按 `descriptor_idx` 升序，禁止重复 | 重映射后排序去重 |
| **`proto_ids` 排序** | 按 `(return_type_idx, parameters_type_list)` 字典序（空参数列表排在非空之前） | 显式实现全序比较，自动合并相同 `type_list` |
| **`field_ids` 排序** | 按 `(class_idx, name_idx, type_idx)` 升序 | 重映射后排序并产出 `field_remap` |
| **`method_ids` 排序** | 按 `(class_idx, name_idx, proto_idx)` 升序 | 重映射后排序并产出 `method_remap` |
| **`class_defs` 拓扑序** | 同 DEX 内父类与接口必须位于子类之前 | 改写过程不增删类定义，原样保留原始 `class_defs` 顺序 |
| **`class_data_item`** | `static_fields`、`instance_fields`、`direct_methods`、`virtual_methods` 必须按索引严格升序后进行差值 ULEB128 编码 | 写回前按新索引重排再编码 `idx - prev_idx` |
| **注解排序** | `annotations_directory_item` 内各项按 `field/method_idx` 升序；`annotation_set_item` 内按 `type_idx` 升序；`encoded_annotation` 内元素按 `name_idx` 升序 | 注解段写回前强制排序 |
| **`code_item.tries` 对齐** | 当 `tries_size > 0` 且 `insns_size` 为奇数时，`insns[]` 与 `tries[]` 之间必须插入 2 字节 `0x0000` padding | 根据 `(insns_size & 1) != 0` 自动补齐 |
| **64K 索引容量** | `type_ids`、`proto_ids`、`field_ids`、`method_ids` 各自不得超过 `65535` | Pass 1 资格校验阶段按该 DEX 实际待保护方法所需 `exec*` 与装箱引用做**按需槽位预检**（最多约 12 项），超限时自动跳过该 DEX 并在 `report.json` 中告警 |

## 3. 全 DEX 索引重映射清单（`remap.rs`）

向 DEX 注入 `VmpRuntime`（及原 DEX 尚未引用的基本类型装箱方法，如 `Integer.valueOf`）会触发 `string_ids`、`type_ids`、`proto_ids`、`method_ids` 重新排序。`RemapTable` 必须对以下 **10 类含索引结构** 完整执行重映射：

1. **`type_ids`**：`descriptor_idx`（`string`）
2. **`proto_ids`**：`shorty_idx`（`string`）、`return_type_idx`（`type`）、`parameters_type_list`（`type[]`）
3. **`field_ids`**：`class_idx`（`type`）、`type_idx`（`type`）、`name_idx`（`string`）
4. **`method_ids`**：`class_idx`（`type`）、`proto_idx`（`proto`）、`name_idx`（`string`）
5. **`class_defs`**：`class_idx`（`type`）、`superclass_idx`（`type`）、`interfaces`（`type_list`）、`source_file_idx`（`string`）、`static_values_off`（`encoded_array`）
6. **`class_data_item`**：`static_fields` 与 `instance_fields`（`field`）、`direct_methods` 与 `virtual_methods`（`method`）
7. **`code_item`**：
   - 未保护方法的 `insns[]`：按指令格式表扫描并改写携带 `string@`、`type@`、`field@`、`method@`、`proto@`、`call_site@`、`method_handle@` 的操作数，同时准确跳过伪指令 payload。
   - `encoded_catch_handler_list`：所有异常类 `type_idx`（`type`）。
8. **`debug_info_item`**：
   - `parameter_names[]`（ULEB128p1 `string_idx`）。
   - 调试字节码中的 `DBG_START_LOCAL`（`name_idx`、`type_idx`）、`DBG_START_LOCAL_EXTENDED`（`name_idx`、`type_idx`、`sig_idx`）、`DBG_SET_FILE`（`name_idx`）。
   - 已被 VMP 虚拟化的方法直接将 `debug_info_off` 置为 `0`，消除原局部变量名与行号泄露并避免寄存器数量失配。
9. **注解与 `encoded_value`（递归重映射）**：
   - `annotations_directory_item`（`field_idx`、`method_idx`）、`encoded_annotation`（`type_idx`、`name_idx`）。
   - `encoded_value` 全部变体：`VALUE_STRING (0x17)`、`VALUE_TYPE (0x18)`、`VALUE_FIELD (0x19)`、`VALUE_METHOD (0x1a)`、`VALUE_ENUM (0x1b)`、`VALUE_METHOD_TYPE (0x15)`、`VALUE_METHOD_HANDLE (0x16)`，以及递归节点 `VALUE_ARRAY (0x1c)`、`VALUE_ANNOTATION (0x1d)`。
10. **DEX v38+ 动态调用段**：
    - `call_site_ids`：指向 `encoded_array_item`，复用第 9 项递归重映射。
    - `method_handles`：按 `method_handle_type` 分别映射为新 `field_idx` 或新 `method_idx`。

## 4. 指令解码、资格校验与 VMP IR 抽取

### 4.1 伪指令 Payload 长度规则

遍历 `insns: &[u16]` 时，遇到高字节非零的 `0x00` 族标识必须按以下 16-bit code-unit 长度整体跳过，防止将常量数据误解析为指令：

- `0x0000`（`nop`）：`1` unit
- `0x0100`（`packed-switch-payload`）：`size = insns[pc + 1]`，长度 `size * 2 + 4` units
- `0x0200`（`sparse-switch-payload`）：`size = insns[pc + 1]`，长度 `size * 4 + 2` units
- `0x0300`（`fill-array-data-payload`）：`width = insns[pc + 1]`，`size = u32_le(insns[pc + 2..pc + 4])`，长度 `(size * width + 1) / 2 + 4` units

### 4.2 方法资格校验与安全降级

`check_eligibility()` 在改写前过滤不适合虚拟化的方法，跳过结果统一记入 `report.json`：

- 跳过 `abstract`、`native` 或无 `code_item` 的方法。
- 跳过 `<init>` 构造函数（ART 校验器强制要求 `<init>` 在当前方法内直接对 `p0` 执行 `invoke-direct` 调用父类或同类构造函数，不可替换为外部 Stub）。
- 跳过包含当前运行时暂未实现或未启用指令的方法（例如 `invoke-custom`、`invoke-polymorphic`，以及在解释器块级锁支持启用前的 `monitor-enter` / `monitor-exit`）。
- 跳过跨分支控制流导致无法安全配对 `new-instance` 与 `<init>` 的 `java.lang.String` 构造场景（正常可配对场景经 IR 标记/融合走 `JNI->NewObjectA`）。
- 跳过 `registers_size > 240` 的极端方法，避免 Stub 寄存器编码越界。
- 若所在 DEX 扣除已有条目后不足以容纳本次按需新增的 `VmpRuntime` / 装箱索引，Pass 1 跳过该 DEX 并在报告中记录容量告警。
- 保留 `ACC_SYNCHRONIZED` / `ACC_DECLARED_SYNCHRONIZED` 访问标志在 `class_data_item` 上，由 ART 在进出 Stub 时自动完成方法级锁管理。

### 4.3 VMP 字节码规范化编码

抽取进入 `SHLD` 载荷时，不直接复用 DEX 16-bit 局部索引，而是重新编码为规范 VMP 指令流：

- 操作码经本次打包随机生成的 `opcode_map[256]` 重映射为自定义字节。
- 所有 `string`、`type`、`field`、`method` 引用均解引用为规范符号并写入 `SHLD` 全局去重池，在 VMP 指令流中使用 **32 位全局索引**，彻底解除 MultiDex 跨文件 65535 索引限制。
- 所有跳转偏移与 `try-catch` PC 区间通过 `orig_pc -> vmp_pc` 映射表在两遍编码中精确回填。

## 5. Stub 字节码生成规范（`stub.rs`）

原方法签名与类归属保持不变，仅替换其 `code_item`。

### 5.1 寄存器防越界布局

设原方法入参占用 `ins_size` 个寄存器（实例方法包含 `this`，`J`/`D` 占 2 个连续槽位），Stub 固定配置 `registers_size = 6 + ins_size`、`outs_size = 3`、`tries_size = 0`、`debug_info_off = 0`：

- `v0`：`int method_id`
- `v1`：`Object thiz`（静态方法置 `0`，实例方法执行 `move-object/from16 v1, p0`）
- `v2`：`Object[] args`（无业务参数时置 `0`，否则新建 `Object[arg_count]`）
- `v3`：数组长度与当前写入下标
- `v4, v5`：装箱暂存寄存器（恒小于 `16`，确保所有 `35c` 格式的 `invoke-static` 仅使用合法的 4-bit 寄存器号 `v0..v15`，即使原方法参数总数超过 16 也不会越界）
- `p0 .. p{ins_size - 1}`：位于高区 `v6 .. v{6 + ins_size - 1}`

### 5.2 生成字节码示例

以实例方法 `public String sign(int a, long b, String c)`（`ins_size = 5`，`p0=this`、`p1=a`、`p2..p3=b`、`p4=c`）为例：

```text
const v0, <METHOD_ID>
move-object/from16 v1, p0
const/4 v3, 3
new-array v2, v3, [Ljava/lang/Object;

move/from16 v4, p1
invoke-static {v4}, Ljava/lang/Integer;->valueOf(I)Ljava/lang/Integer;
move-result-object v4
const/4 v3, 0
aput-object v4, v2, v3

move-wide/from16 v4, p2
invoke-static {v4, v5}, Ljava/lang/Long;->valueOf(J)Ljava/lang/Long;
move-result-object v4
const/4 v3, 1
aput-object v4, v2, v3

move-object/from16 v4, p4
const/4 v3, 2
aput-object v4, v2, v3

invoke-static {v0, v1, v2}, Lcom/shield/rt/VmpRuntime;->execObject(ILjava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
move-result-object v0
check-cast v0, Ljava/lang/String;
return-object v0
```

返回值分发规则：

- `V` / `Z` / `B` / `C` / `S` / `I` / `J` / `F` / `D` 分别调用 `VmpRuntime` 对应基本类型重载（`execVoid`、`execBoolean`、`execByte`、`execChar`、`execShort`、`execInt`、`execLong`、`execFloat`、`execDouble`），直接 `return` / `return-wide` / `return-void`，避免装箱拆箱。
- 对象与数组类型调用 `execObject` 后，除返回类型本身为 `Ljava/lang/Object;` 外，**必须紧跟 `check-cast v0, <ReturnType>`**，以满足 ART 字节码校验器的类型安全检查。

## 6. 验证标准

1. **基础编码单元测试**：覆盖 ULEB128 / SLEB128 边界值，以及 MUTF-8 对 `U+0000`、BMP 中文与 Emoji 代理对（如 `U+1F600`）的 UTF-16 码元排序正确性。
2. **真实 MultiDex 恒等往返验证**：对真实编译的多 DEX 样本执行「解析 -> 无业务修改直接写回」，使用 Android SDK `dexdump -c` 校验零错误，且类、方法、字段签名清单与原文件完全一致。
3. **重映射压力验证**：使用同时包含静态初值、运行时注解、参数注解、Lambda（`call_site` / `method_handle`）、`packed-switch`、`sparse-switch`、`fill-array-data`、`try-catch` 与超 16 个参数方法的样本 DEX，注入 `VmpRuntime` 符号触发全表重排，验证 `dexdump -c` 校验通过。
4. **Stub 覆盖矩阵验证**：覆盖全部 10 种返回类型、静态与实例方法、`synchronized` 方法及高寄存器号参数方法，确认 `dexdump -c` 与真机 ART 加载均无 `VerifyError`。
