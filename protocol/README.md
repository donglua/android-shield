# SHLD v1：里程碑 1.1 契约

本文固定里程碑 1.1 的双端交互格式。常量数值以 `shld_spec.toml` 为唯一来源；本文只解释字段、编码和验收向量。

## 1. 容器与加密

所有整数均为 Little-Endian。`File Header` 固定为 32 字节：

| 偏移 | 字段 | 长度 |
| --- | --- | --- |
| 0 | `magic = "SHLD"` | 4 |
| 4 | `version = 1` (`u16`) | 2 |
| 6 | `flags` (`u16`) | 2 |
| 8 | `section_count` (`u16`) | 2 |
| 10 | `reserved = 0` (`u16`) | 2 |
| 12 | `base_nonce[12]` | 12 |
| 24 | `salt[4]` | 4 |
| 28 | `header_flags` (`u32`) | 4 |

每个 Directory Entry 固定为 32 字节：

| 偏移 | 字段 | 长度 |
| --- | --- | --- |
| 0 | `section_type` (`u16`) | 2 |
| 2 | `crypto_id` (`u8`) | 1 |
| 3 | `flags` (`u8`) | 1 |
| 4 | `offset` (`u32`，相对文件起点） | 4 |
| 8 | `raw_size` (`u32`) | 4 |
| 12 | `enc_size` (`u32`，密文长度，不含认证标签） | 4 |
| 16 | `auth_tag[16]` | 16 |

- ChaCha20-Poly1305 使用 32 字节密钥和 12 字节 Nonce，密文长度与明文长度一致。
- 第 `i` 个 Section 的 Nonce 为 `base_nonce` 与 `le_u96(i)` 逐字节异或，即只将 `i` 的 `u32` Little-Endian 表示异或到 `base_nonce[0..4]`。
- AEAD AAD 为 `header[0..32] || directory[0..16]`。`auth_tag` 不属于 AAD，目录偏移和长度仍全部纳入认证。
- 加密与解密使用同一份原始 Header 和 Directory 元数据。解密后必须校验 `raw_size == enc_size`。
- 里程碑 1.1 的 Golden 测试直接传入固定的 32 字节测试密钥。快速模式与强加固模式的密钥派生不属于本次验收范围。

## 2. 里程碑 1.1 指令编码

每条指令首字节为经过 `SEC_VMP_ISA` 置换的 `wire_op`，操作数不置换。寄存器编号为 `u8`，立即数为 Little-Endian。跳转偏移为相对当前指令首字节的 `i32` 字节偏移。

| 规范指令 | 操作数 | 长度（含 Opcode） |
| --- | --- | --- |
| `NOP` | 无 | 1 |
| `MOVE_32` | `dst:u8, src:u8` | 3 |
| `CONST_32` | `dst:u8, value:i32` | 6 |
| `RETURN_VOID` | 无 | 1 |
| `RETURN_32` | `src:u8` | 2 |
| `GOTO` | `offset:i32` | 5 |
| `IF_I32` | `lhs:u8, rhs:u8, condition:u8, offset:i32` | 8 |
| `IF_I32Z` | `src:u8, condition:u8, offset:i32` | 7 |
| `ADD_I32` / `SUB_I32` / `MUL_I32` | `dst:u8, lhs:u8, rhs:u8` | 4 |

`IF_I32` 和 `IF_I32Z` 的 `condition` 使用 `branch_condition` 表：`EQ=0`、`NE=1`、`LT=2`、`GE=3`、`LE=4`、`GT=5`。`IF_I32Z` 将 `src` 与零比较。整数加减乘使用 Java `int` 的二进制补码回绕语义，不允许触发 C++ 有符号整数溢出。

解释器必须检查指令边界、寄存器边界、跳转目标和最大执行步数。遇到未知指令、非法操作数或非法跳转时返回错误，不得越界读取。

## 3. DEX 加密段（`0x0100`）

`dexEncrypt` 开启时，每个被抽取的 DEX 占一个
`DEX_ENCRYPTED` Section，按原 DEX 序号升序排列。段 `flags`：
`0` = 原文，`1` = raw DEFLATE（向后兼容），`2` = raw LZ4 block
（主机端优先，无体积收益时回退 `0`）。段明文布局（Little-Endian）：

| 偏移 | 字段 | 长度 |
| --- | --- | --- |
| 0 | `dex_index` (`u32`，>= 1 且严格递增） | 4 |
| 4 | `raw_size` (`u32`，DEX 原始字节数） | 4 |
| 8 | `compressed_size` (`u32`，其后载荷流长度） | 4 |
| 12 | `crc32` (`u32`，原始 DEX 的 ZIP CRC-32） | 4 |
| 16 | 载荷流（整包 DEX，按 flags 解码） | `compressed_size` |

运行时逐段校验 flags、序号单调、尺寸、CRC 与 DEX magic，任一失败
整包拒绝。容器可只有 DEX 段（无虚拟化方法）或 VMP 段与 DEX 段共存。

## 4. VMP Sections

Golden 载荷包含三个独立加密的 Section：

1. `SEC_VMP_ISA`：256 字节 `decode_table`。`decode_table[wire_op] = canonical_op`，编码表为其逆置换。
2. `SEC_VMP_POOLS`：48 字节空池 Header。计数与长度均为零，各表偏移均为 48。
3. `SEC_VMP_METHODS`：遵循 `docs/shield-dex.md` 的 32 字节 Header 和 32 字节 `MethodMeta`，无参数和异常表。

## 5. 跨语言 Golden 验收

Rust `shield-core` 的 `emit_golden` Example 使用确定性的 Header、Section 数据和 Opcode 置换生成两个方法：

- `method_id = 0`：整数算术，返回 `42`。
- `method_id = 1`：从 `5` 递减到 `0` 的循环并累加，返回 `5`。

调用约定：

```bash
cargo run -p shield-core --example emit_golden -- <output-file> <64-hex-test-key>
shield_cross_lang_golden_test <output-file> <64-hex-test-key>
```

C++ 测试必须独立完成解密、三个 Section 的解析、Opcode 反映射和解释执行，并断言两个返回值分别为 `42` 与 `5`。`scripts/verify-cross-lang.sh` 串联生成、构建和运行检查。
