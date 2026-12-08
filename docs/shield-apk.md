# `shield-apk` 技术规格说明书

本文档定义纯 Rust APK 解包、4 B / 16 KB 页对齐 ZIP 重打包与 APK Signature Scheme v2/v3 签名校验模块 `shield-apk` 的二进制格式与验证标准。总体上下文见 [系统总体架构](architecture.md)。

适用基线：`minSdk >= 24`（Android 7.0 及以上），不生成旧式 v1（JAR）签名，不依赖外部 `apksigner` 或 JVM 环境。

## 1. 模块职责与源码结构

```text
crates/shield-apk/src/
├── lib.rs              # 对外入口：ApkArchive / ApkRepacker / ApkSigner / ApkVerifier
├── zip_reader.rs       # 逆向定位 EOCD、解析 Central Directory 与 Local File Header（自动跳过旧 Signing Block）
├── zip_writer.rs       # 确定性无 Data Descriptor 写入、保留压缩属性、4 B / 16 KB 边界对齐
├── keystore.rs         # 纯 Rust 加载私钥与 X.509 证书链（PEM / PKCS#12 / JKS）
├── digest.rs           # 1 MiB 分块内容摘要引擎（SHA-256 / SHA-512，严格 0xa5 / 0x5a 前缀）
├── signing_block.rs    # APK Signing Block 构造、v2 (0x7109871a) 与 v3 (0xf05368c0) 编码及 4096 B 填充
├── elf_audit.rs        # 轻量 ELF64 PT_LOAD 16 KB 对齐巡检（默认告警，支持 --strict-16kb 门禁）
└── verify.rs           # 纯 Rust v2/v3 签名自检与叶子证书 SHA-256 提取
```

## 2. ZIP 解包、条目清理与页对齐规范

### 2.1 读取与清理规则

1. **定位 EOCD**：从文件末尾逆向搜索签名 `0x06054b50` 并验证 `comment_len` 精准落于文件尾，据此读取 Central Directory 偏移与长度，自动跳过输入 APK 中已有的 APK Signing Block。
2. **清理旧签名残留**：重打包阶段过滤原 `META-INF/MANIFEST.MF`、`META-INF/*.SF`、`META-INF/*.RSA`、`META-INF/*.DSA`、`META-INF/*.EC` 与 `META-INF/SIG-*`，避免残留失效的 v1 签名条目。
3. **条目压缩策略**：
   - `resources.arsc`：强制 `STORED`（不压缩）。
   - 原 APK 既有的 `lib/<abi>/*.so`：**保留原压缩方式**。原为 `STORED` 的，64 位 ABI（`arm64-v8a` / `x86_64`）按 16 KB 偏移对齐，32 位 ABI（`armeabi-v7a` / `x86`）按 4 KB 偏移对齐；原为 `DEFLATED`（如 `extractNativeLibs="true"` 场景）的保持 `DEFLATED`，避免强行展开导致包体积大幅膨胀。
   - 新增注入的 `libshield.so`：强制 `STORED`，64 位 ABI 按 16 KB 偏移对齐，32 位 ABI 按 4 KB 偏移对齐（体积较小，在 `extractNativeLibs` 为 `true` 或 `false` 模式下均可正常加载）。
   - `classes*.dex`：沿用原 `classes.dex` 的压缩模式；追加的 `classes{N+1}.dex` 与之保持一致。
   - `assets/shield.dat`：存放于标准 `assets/` 目录，强制 `STORED`（不压缩）并按 4 B 对齐，便于 Native 层直接解析 ZIP 并 `mmap` 读取，同时原生兼容后续 AAB（`base/assets/`）布局。

### 2.2 精确对齐算法（兼容 `zipalign -P 16 4`）

为保证文件偏移完全可预测，所有写入条目均置 General Purpose Bit Flag bit 3 = `0`（不写尾部 Data Descriptor），CRC32 与长度直接写入 30 字节 Local File Header。

| 条目类型 | 压缩方式 | 对齐边界 `A` | 适用要求 |
| :--- | :--- | :--- | :--- |
| `lib/<64-bit abi>/*.so`（`arm64-v8a` / `x86_64`） | `STORED` | **`16384`（16 KB）** | 同步满足 Android 6–14（4 KB）与 Android 15+（16 KB）页大小要求 |
| `lib/<32-bit abi>/*.so`（`armeabi-v7a` / `x86`） | `STORED` | **`4096`（4 KB）** | 满足历史 32 位设备的 4 KB 页大小要求，避免纯 32 位老包冗余填充 |
| `resources.arsc` 及其他 `STORED` 条目 | `STORED` | **`4`** | Android `AssetManager` mmap 强制要求 |
| `DEFLATED` 条目 | `DEFLATED` | `1`（无需对齐） | 常规压缩条目 |

计算步骤：

1. 剥离该条目原 Local File Header `extra` 字段末尾的旧零填充字节（保留有效的 TLV 扩展记录）。
2. 记当前 Local File Header 起始文件偏移为 `lfh_offset`，未填充时数据区起始偏移为：
   `raw_data_offset = lfh_offset + 30 + name_len + clean_extra_len`
3. 计算填充字节数：
   `pad = (A - (raw_data_offset % A)) % A`
4. 仅在 **Local File Header 的 `extra` 字段末尾**追加 `pad` 个 `0x00` 字节（Central Directory 对应条目的 `extra` 字段保持不加填充，与 AOSP `zipalign` 一致）。
5. 写入前断言 `(raw_data_offset + pad) % A == 0`。

## 3. APK Signature Scheme v2 与 v3 二进制线格式

### 3.1 签名后的完整 APK 布局

```text
Offset 0
+-------------------------------------------------------------------+
| Section 1: ZIP Entries (Local File Headers + File Data)           |
|            [.so 按 16 KB 对齐，其余 STORED 条目按 4 B 对齐]        |
+-------------------------------------------------------------------+  <- orig_cd_offset (signing_block_offset)
| APK Signing Block (总长度为 4096 B 倍数，不影响前面任何条目偏移)    |
|   uint64_le  size_of_block  (= total_size - 8)                    |
|   Pair[0]:   ID = 0x7109871a (APK Signature Scheme v2)            |
|   Pair[1]:   ID = 0xf05368c0 (APK Signature Scheme v3)            |
|   Pair[2]:   ID = 0x42726577 (Verity Padding，按需补齐 4096 B)     |
|   uint64_le  size_of_block  (与顶部长度字段完全一致)               |
|   bytes[16]  "APK Sig Block 42"                                   |
+-------------------------------------------------------------------+  <- new_cd_offset = orig_cd_offset + total_size
| Section 2: ZIP Central Directory                                  |
+-------------------------------------------------------------------+  <- new_eocd_offset
| Section 3: ZIP End of Central Directory (EOCD)                    |
|            [EOCD + 16 处的 cd_offset 已更新为 new_cd_offset]       |
+-------------------------------------------------------------------+
```

由于 APK Signing Block 插入在所有 ZIP 条目之后、Central Directory 之前，前面全部 `.so` 的 16 KB 对齐偏移与 `resources.arsc` 的 4 B 对齐偏移均保持不变。

### 3.2 1 MiB 分块内容摘要算法（`digest.rs`）

摘要计算基于插入 Signing Block 之前的已对齐 ZIP 三段切片：

- `S1 = zip[0 .. orig_cd_offset]`
- `S2 = zip[orig_cd_offset .. orig_eocd_offset]`
- `S3 = zip[orig_eocd_offset .. zip.len()]`（此时 `EOCD + 16` 的 `cd_offset` 为 `orig_cd_offset`，与 Android 系统校验器在验签前还原的 EOCD 内容一致）

设 `CHUNK_SIZE = 1_048_576`（1 MiB）：

1. 分别将 `S1`、`S2`、`S3` 按最多 1 MiB 切分（各段独立切分，不跨段合并），记总分块数为 `N`。
2. 对每个分块 `chunk` 计算叶摘要（单字节前缀 `0xa5`）：
   `leaf_digest[i] = Hash( 0xa5 || u32_le(chunk.len()) || chunk )`
3. 汇总全部叶摘要计算顶层摘要（单字节前缀 `0x5a`）：
   `content_digest = Hash( 0x5a || u32_le(N) || leaf_digest[0] || ... || leaf_digest[N - 1] )`

### 3.3 签名算法 ID 映射

| 密钥类型 | `signature_algorithm_id` | 摘要类型 | 签名算法 |
| :--- | :--- | :--- | :--- |
| RSA（默认兼容最优） | `0x0103` | `CHUNKED_SHA256` | RSASSA-PKCS1-v1_5 with SHA-256 |
| RSA（可选） | `0x0101` | `CHUNKED_SHA256` | RSASSA-PSS with SHA-256（MGF1-SHA256，salt 长度 32） |
| ECDSA P-256 | `0x0201` | `CHUNKED_SHA256` | ECDSA with SHA-256（ASN.1 DER 编码 `(r, s)`） |

### 3.4 v2 Block（`ID = 0x7109871a`）编码结构

记长度前缀编码 `LP(x) = u32_le(x.len()) || x`：

```text
v2_value = LP( signers )
  signer = LP( signed_data )
         || LP( signatures )
         || LP( subject_public_key_info_der )

  signed_data = LP( digests )
              || LP( certificates )
              || LP( additional_attributes )

    digests               = LP( u32_le(sig_alg_id) || LP(content_digest) )
    certificates          = LP( leaf_cert_der ) [ || LP( intermediate_cert_der ) ... ]
    additional_attributes = LP( u32_le(0xbeeff00d) || u32_le(3) )

  signatures = LP( u32_le(sig_alg_id) || LP( sign(private_key, signed_data) ) )
```

两项必须严格遵守的细节：

- 私钥签名对象为 `signed_data` 的原始字节内容，**不含**外层 4 字节长度前缀。
- 当 APK 同时包含 v2 与 v3 签名时，v2 的 `additional_attributes` 必须写入防降级属性 `ID = 0xbeeff00d`、值 `u32_le(3)`，否则 Android 9 及以上系统与 `apksigner verify` 会因防剥离保护校验未通过而拒签。

### 3.5 v3 Block（`ID = 0xf05368c0`）编码结构

```text
v3_value = LP( signers )
  signer = LP( signed_data )
         || u32_le(min_sdk)           // 默认 28 (Android 9.0)
         || u32_le(max_sdk)           // 0x7fffffff (i32::MAX)
         || LP( signatures )
         || LP( subject_public_key_info_der )

  signed_data = LP( digests )
              || LP( certificates )
              || u32_le(min_sdk)      // 必须与外层 min_sdk 一致
              || u32_le(max_sdk)      // 必须与外层 max_sdk 一致
              || LP( additional_attributes )
```

### 3.6 4096 字节对齐填充（Verity Padding `0x42726577`）

若不含填充的 Signing Block 总长度 `cur_size` 不是 `4096` 的整数倍，则追加 ID 为 `0x42726577` 的全零 Pair：

1. 计算 `rem = (4096 - (cur_size % 4096)) % 4096`。
2. 因单个 Pair 头部至少占 12 字节（`8 B pair_len + 4 B id`），若 `0 < rem < 12`，令 `rem += 4096`。
3. 写入 `pair_len = rem - 8`、`id = 0x42726577` 与 `rem - 12` 字节 `0x00`，使最终块总长度为 `4096` 的整数倍。

## 4. 密钥库加载规范（`keystore.rs`）

为兼容现有 Android 开发与发布签名资产，纯 Rust 原生支持三种输入格式：

| 格式 | CLI 参数形式 | 实现要点 |
| :--- | :--- | :--- |
| **PEM** | `--cert cert.pem --key key.pem` | 解析 PKCS#8 私钥与 X.509 证书链，适合自动化流水线密钥管理 |
| **PKCS#12**（`.p12` / `.pfx`） | `--keystore release.p12 --ks-pass env:SHIELD_KS_PASS --ks-key-alias ...` | 现代 `keytool` 默认格式，按 alias 提取私钥与证书链；口令支持 `env:<VAR>`、`file:<PATH>`、`pass:<VALUE>`（推荐前两者） |
| **JKS**（`.jks`） | `--keystore debug.jks --ks-pass env:SHIELD_KS_PASS --ks-key-alias ... --key-pass file:/path/to/key.pass` | 实现 Java KeyStore v2（Magic `0xfeedfeed`）读取器：校验尾部 `SHA-1(password || "Mighty Aphrodite" || body)`，并使用 `SunKeyProtector` SHA-1 密钥流解密 PKCS#8 `EncryptedPrivateKeyInfo` |

## 5. 第三方 `.so` 的 ELF 16 KB 巡检策略（`elf_audit.rs`）

APK 的 16 KB 兼容由两个独立层级组成：**ZIP 容器文件偏移对齐**与 **ELF 内部 `PT_LOAD` 段对齐（`p_align >= 0x4000`）**：

- **ZIP 层**：`shield-apk` 仅对 64 位 ABI（`arm64-v8a` / `x86_64`）的 `STORED` `.so` 执行 16 KB 文件偏移对齐，32 位 ABI（`armeabi-v7a` / `x86`）维持 4 KB 偏移对齐。即使原 64 位 `.so` 是按 4 KB 页大小编译的，16 KB 偏移因是 4 KB 的整数倍而完全兼容，不影响正常加载。
- **ELF 层**：第三方历史 4 KB `.so` 不可通过简单改写二进制头无损转换为 16 KB（段间虚拟地址偏移已固化在指令与重定位表中），`shield-apk` 原样保留其内容不作破坏；同时在打包与 `inspect` 时解析所有 `arm64-v8a` `.so` 的 ELF64 Program Header 检查 `PT_LOAD.p_align`：
  - **默认模式（`warn`）**：检测到原 APK 含非 16 KB 的第三方 `.so` 时正常完成打包，仅在控制台与 `report.json` 中列出对应库清单并注明来源为原包自带。
  - **严格门禁模式（`--strict-16kb`）**：用于 Google Play 上架前 CI 校验，检出任意非 16 KB 的 `arm64-v8a` `.so` 即中止并报错。
- **壳体自身约束**：`runtime-native` 编译 64 位 `libshield.so`（`arm64-v8a` / `x86_64`）时强制传入 `-Wl,-z,max-page-size=16384`，确保注入的 64 位运行时库自身始终满足 16 KB ELF 对齐；32 位 `armeabi-v7a` 保持常规 4 KB 页对齐链接。

## 6. 验证标准

1. **对齐校验**：对纯 64 位或含 `arm64-v8a` 检验场景，使用 `shield-apk` 校验器确认全部 64 位 `STORED` `.so` 满足 16 KB 对齐、32 位 `STORED` `.so` 满足 4 KB 对齐、`resources.arsc` 满足 4 B 对齐；对仅含 64 位 `.so` 的产物直接运行 Android SDK `zipalign -c -P 16 -v 4 output.apk`，对含 32 位 `.so` 的产物运行 `zipalign -c -v 4 output.apk` 验证全部条目通过。
2. **官方 `apksigner` 交叉校验**：分别使用 RSA-2048（JKS）、RSA-4096（PKCS#12）与 ECDSA P-256（PEM）证书签名测试 APK，执行 `apksigner verify --min-sdk-version 24 --verbose --print-certs output.apk`，断言 `v1 = false`、`v2 = true`、`v3 = true`。
3. **篡改负向验证**：分别篡改 ZIP 条目区 1 bit、Central Directory 1 bit、EOCD 1 bit 或剥离 v3 Block，确认 `shield-apk` 内置校验器与 `apksigner verify` 均准确报校验未通过。
4. **真机安装验证**：在 Android 7.0+（v2 路径）与 Android 9.0+ / Android 15+（v3 路径与 16 KB 页大小设备）上通过 `adb install` 正常安装运行。
