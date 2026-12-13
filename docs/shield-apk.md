# `shield-apk` 技术规格说明书

本文档定义纯 Rust APK 工作区建模、运行时资产注入、4 B / 16 KB 页对齐 ZIP 重打包、APK Signature Scheme v2/v3 纯 Rust 签名器，以及 `inspect` / `verify` 门禁模块 `crates/shield-apk` 的二进制格式与验证标准。总体上下文见 [系统总体架构设计](architecture.md)，DEX 改写与 VMP 载荷规范见 [`shield-dex` 技术规格](shield-dex.md)，公共配置、报告与 `SHLD` 容器协议均统一复用 `shield-core`。

适用基线：`minSdk` 不小于 `24`（Android 7.0 及以上），不生成旧式 v1（JAR）签名，不依赖外部 `apksigner`、JDK 或 `zipalign`。

## 1. 模块职责与源码结构

`crates/shield-apk` 承接主机端管道的 **Pass 0（`ApkWorkspace` 装载）**、**Pass 6（运行时注入、对齐重打包与 v2/v3 签名）**，以及 CLI 的 `inspect` 与 `verify` 命令实现。

```text
crates/shield-apk/src/
├── lib.rs              # 对外入口：ApkArchive / ApkWorkspace / ApkRepacker / ApkSigner / ApkVerifier
├── workspace.rs        # 统一内存模型（MultiDex、ABI 列表、Manifest、资产条目与运行时注入编排）
├── zip_reader.rs       # 逆向定位 EOCD、解析 Central Directory 与 Local File Header（自动跳过旧 Signing Block）
├── zip_writer.rs       # 确定性无 Data Descriptor 写入、保留压缩属性、4 B / 4 KB / 16 KB 边界对齐
├── keystore.rs         # 纯 Rust 加载私钥与 X.509 证书链（PEM / PKCS#12 / JKS v2）及口令源解析
├── digest.rs           # 1 MiB 分块内容摘要引擎（SHA-256 / SHA-512，严格 0xa5 / 0x5a 前缀）
├── signing_block.rs    # APK Signing Block 构造、v2 (0x7109871a) / v3 (0xf05368c0) 编码及 4096 B 填充
├── elf_audit.rs        # 64 位 ELF64 16 KB 完整合规巡检（自研壳体硬阻断，原包三方库分级告警）
└── verify.rs           # 纯 Rust v2/v3 签名自检、叶子证书 SHA-256 提取与 SHLD 载荷只读体检
```

## 2. `ApkWorkspace` 内存模型与运行时注入规则（`workspace.rs`）

`ApkWorkspace` 实现 `shield-core` 的管道上下文视图，使各 `ProtectionPass` 无需关心底层 ZIP 偏移与压缩细节：

- **条目索引**：保留原始条目的路径、压缩方式（`STORED` / `DEFLATED`）、原始字节载荷及原始有效 TLV `extra` 元数据，同时建立 `classes*.dex`（按数字序排列）与 `lib/<abi>/*.so` 索引视图。
- **运行时与载荷注入规则（Pass 6）**：
  - **桥接 DEX 追加**：将预编译的 `vmp-bridge.dex` 追加为 `classes{N+1}.dex`（`N` 为原 APK 已有 DEX 总数），沿用原 `classes.dex` 的压缩方式。
  - **`SHLD` 载荷写入**：接收 `shield-core` 封装好的 ChaCha20-Poly1305 AEAD 字节流，写入标准路径 `assets/shield.dat`，强制 `STORED`（不压缩）并按 4 B 对齐（设备端 Native 层按 `sysconf(_SC_PAGESIZE)` 向下页对齐后执行 `mmap` 切片零拷贝直读），原生兼容未来 AAB（`base/assets/`）目录规范。
  - **`libshield.so` ABI 严格匹配**：仅向原 APK `lib/` 目录下已存在的 ABI 注入对应架构的 `libshield.so`；当原 APK 不含任何 `.so`（纯 Java/Kotlin 应用）时，按 `shield-core` 配置中的 `abiFilter` 决定注入策略——默认 `auto` 同时注入 `arm64-v8a` 与 `armeabi-v7a`，设为 `arm64-only` 时仅注入 `arm64-v8a`。注入的 `libshield.so` 强制 `STORED` 写入。

## 3. ZIP 解包、条目清理与页对齐规范

### 3.1 读取与清理规则（`zip_reader.rs`）

1. **定位 EOCD**：从文件末尾逆向搜索签名 `0x06054b50` 并验证 `comment_len` 精准落于文件尾，据此读取 Central Directory 偏移与长度，自动跳过输入 APK 中已有的 APK Signing Block。
2. **清理旧签名与旧渠道块**：
   - 过滤原 `META-INF/MANIFEST.MF`、`META-INF/*.SF`、`META-INF/*.RSA`、`META-INF/*.DSA`、`META-INF/*.EC` 与 `META-INF/SIG-*`，避免残留失效的 v1 签名条目。
   - 旧 APK Signing Block（含 Walle / VasDolly 等自定义渠道 Pair）在重打包重签名时统一丢弃；渠道写入必须在 `shield-cli protect` 之后执行，或通过后续扩展的自定义 Signing Block Pair 接口写入。
3. **条目压缩策略**：
   - 未改动的 `DEFLATED` 条目**原样复制原始压缩流**，不重新压缩（压缩字节与文件偏移无关，对齐填充可独立变化）；任何改写都会丢弃保留的压缩流。被改写条目使用动态 Huffman DEFLATE（按块在 stored/fixed/dynamic 中取最小），压缩率与原工具链同级。
   - `resources.arsc`：强制 `STORED`（不压缩）。
   - 原 APK 既有的 `lib/<abi>/*.so`：**保留原压缩方式**。原为 `STORED` 的，64 位 ABI（`arm64-v8a` / `x86_64`）按 16 KB 偏移对齐，32 位 ABI（`armeabi-v7a` / `x86`）按 4 KB 偏移对齐；原为 `DEFLATED`（如 `extractNativeLibs="true"` 场景）的保持 `DEFLATED`，避免强行展开导致包体膨胀。
   - 新增注入的 `libshield.so`：强制 `STORED`（体积较小，在 `extractNativeLibs="true"` 与 `"false"` 下均可正常加载），64 位按 16 KB 对齐、32 位按 4 KB 对齐。
   - `classes*.dex`：沿用原 `classes.dex` 的压缩模式；追加的 `classes{N+1}.dex` 与之保持一致。
   - `assets/shield.dat`：强制 `STORED` 并按 4 B 对齐。

### 3.2 精确对齐算法（`zip_writer.rs`，兼容 `zipalign`）

为保证文件偏移完全可预测，所有写入条目均置 General Purpose Bit Flag bit 3 为 `0`（不写尾部 Data Descriptor），CRC32 与压缩/原始长度直接写入 30 字节 Local File Header。

| 条目类型 | 压缩方式 | 对齐边界 `A` | 适用要求 |
| :--- | :--- | :--- | :--- |
| `lib/<64-bit abi>/*.so`（`arm64-v8a` / `x86_64`） | `STORED` | **`16384`（16 KB）** | 同步满足 Android 6–14（4 KB）与 Android 15+（16 KB）页大小要求 |
| `lib/<32-bit abi>/*.so`（`armeabi-v7a` / `x86`） | `STORED` | **`4096`（4 KB）** | 满足历史 32 位设备的 4 KB 页大小要求，避免纯 32 位老包冗余填充 |
| `resources.arsc`、`assets/shield.dat` 及其他 `STORED` 条目 | `STORED` | **`4`** | Android `AssetManager` mmap 强制要求 |
| `DEFLATED` 条目 | `DEFLATED` | `1`（无需对齐） | 常规压缩条目 |

计算步骤：

1. 解析并剥离该条目原 Local File Header `extra` 字段末尾的旧零填充字节（严格保留有效的标准 TLV 扩展头，如 ZIP64 或时间戳记录）。
2. 记当前 Local File Header 起始文件偏移为 `lfh_offset`，未填充时数据区起始偏移为：
   `raw_data_offset = lfh_offset + 30 + name_len + clean_extra_len`
3. 计算填充字节数：
   `pad = (A - (raw_data_offset % A)) % A`
4. 校验 `clean_extra_len + pad` 不超过 ZIP Local File Header `extra_len` 的 `u16` 上限（`65535`）；仅在 **Local File Header 的 `extra` 字段末尾**追加 `pad` 个 `0x00` 字节（Central Directory 对应条目的 `extra` 字段不追加填充，与 AOSP `zipalign` 行为完全一致）。
5. 写入前断言 `(raw_data_offset + pad) % A == 0`。

## 4. APK Signature Scheme v2 与 v3 二进制线格式

### 4.1 签名后的完整 APK 布局

```text
Offset 0
+-------------------------------------------------------------------+
| Section 1: ZIP Entries (Local File Headers + File Data)           |
|            [64-bit .so 16 KB 对齐 / 32-bit .so 4 KB / STORED 4 B] |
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

由于 APK Signing Block 插入在全部 ZIP 条目之后、Central Directory 之前，前面全部 `.so` 的 16 KB / 4 KB 对齐偏移与 `resources.arsc`、`assets/shield.dat` 的 4 B 对齐偏移均保持不变。

### 4.2 1 MiB 分块内容摘要算法（`digest.rs`）

摘要计算基于插入 Signing Block 之前的已对齐 ZIP 三段切片：

- `S1 = zip[0 .. orig_cd_offset]`
- `S2 = zip[orig_cd_offset .. orig_eocd_offset]`
- `S3 = zip[orig_eocd_offset .. zip.len()]`（此时 `EOCD + 16` 的 `cd_offset` 为 `orig_cd_offset`，与 Android 系统校验器验签前还原的 EOCD 内容一致）

设 `CHUNK_SIZE = 1_048_576`（1 MiB）：

1. 分别将 `S1`、`S2`、`S3` 按最多 1 MiB 独立切分（不跨段合并），每段分块数为 `(seg_len + CHUNK_SIZE - 1) / CHUNK_SIZE`（空段为 0 块），记总分块数为 `N`。
2. 对每个分块 `chunk` 计算叶摘要（单字节前缀 `0xa5`）：
   `leaf_digest[i] = Hash( 0xa5 || u32_le(chunk.len()) || chunk )`
3. 汇总全部叶摘要计算顶层摘要（单字节前缀 `0x5a`）：
   `content_digest = Hash( 0x5a || u32_le(N) || leaf_digest[0] || ... || leaf_digest[N - 1] )`

### 4.3 签名算法 ID 映射

| 密钥类型 | `signature_algorithm_id` | 摘要类型 | 签名算法 |
| :--- | :--- | :--- | :--- |
| RSA（默认兼容最优，推荐不小于 2048 bit） | `0x0103` | `CHUNKED_SHA256` | RSASSA-PKCS1-v1_5 with SHA-256 |
| RSA（可选） | `0x0101` | `CHUNKED_SHA256` | RSASSA-PSS with SHA-256（MGF1-SHA256，salt 长度 32） |
| ECDSA P-256 | `0x0201` | `CHUNKED_SHA256` | ECDSA with SHA-256（ASN.1 DER 编码 `(r, s)`） |

### 4.4 v2 Block（`ID = 0x7109871a`）与 v3 Block（`ID = 0xf05368c0`）编码结构

记长度前缀编码 `LP(x) = u32_le(x.len()) || x`：

```text
# v2 Block (ID = 0x7109871a)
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

# v3 Block (ID = 0xf05368c0, 一期单签不轮换; v3.1 0x1b93ad61 留待后续轮换扩展)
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

必须严格遵守的签名不变量：

- 私钥签名输入为 `signed_data` 原始字节，**不含**外层 4 字节长度前缀；
- `digests` 与 `signatures` 中的 `sig_alg_id` 必须严格成对一致，且 `subject_public_key_info_der` 必须与 `certificates[0]`（叶子证书）中的公钥 SPKI 完全一致；
- 同时签发 v2 与 v3 时，v2 的 `additional_attributes` 必须写入防降级属性 `ID = 0xbeeff00d`、值 `u32_le(3)`，否则 Android 9+ 系统与 `apksigner verify` 会因防剥离保护校验未通过而拒签。

### 4.5 4096 字节对齐填充（Verity Padding `0x42726577`）

若不含填充的 Signing Block 总长度 `cur_size` 不是 `4096` 的整数倍，则追加 ID 为 `0x42726577` 的全零 Pair：

1. 计算 `rem = (4096 - (cur_size % 4096)) % 4096`。
2. 因单个 Pair 头部至少占 12 字节（`8 B pair_len + 4 B id`），若 `rem` 大于 `0` 且小于 `12`，令 `rem += 4096`。
3. 写入 `pair_len = rem - 8`、`id = 0x42726577` 与 `rem - 12` 字节 `0x00`，使最终 Signing Block 总长度严格为 `4096` 的整数倍。

## 5. 密钥库加载与口令安全规范（`keystore.rs`）

纯 Rust 原生支持三种 Android 发布签名格式；口令参数统一支持 `env:VAR`、`file:PATH`、`pass:VALUE`（推荐前两者，避免泄露于 CI 日志与 `ps` 进程表），私钥内存缓冲区在签名结束后执行 `zeroize` 擦除且严禁写入任何日志或报告。

| 格式 | CLI 参数形式 | 实现要点 |
| :--- | :--- | :--- |
| **PEM** | `--cert cert.pem --key key.pem` | 解析 PKCS#8 私钥与 X.509 证书链，适合自动化流水线密钥管理 |
| **PKCS#12**（`.p12` / `.pfx`） | `--keystore release.p12 --ks-pass env:SHIELD_KS_PASS --ks-key-alias ...` | 现代 `keytool` 默认格式，按 friendlyName alias 提取私钥与证书链（localKeyId 匹配叶子证书）；MAC 校验支持 SHA-1/256/512，保护方案支持 PBES2/PBKDF2（HMAC-SHA1/256/512）+ AES-CBC/3DES-CBC 与 legacy `pbeWithSHA1And*`（3DES/2DES/RC2/RC4，PKCS#12 KDF），不支持的算法明确报错 |
| **JKS**（`.jks`） | `--keystore debug.jks --ks-pass env:SHIELD_KS_PASS --ks-key-alias ... --key-pass file:/path/to/key.pass` | 实现 Java KeyStore v2（Magic `0xfeedfeed`）读取器：按 OpenJDK `JavaKeyStore` 算法校验尾部完整性摘要 `SHA-1(password_utf16be \|\| "Mighty Aphrodite" 的 UTF-8 字节 \|\| body)`（口令为 Java `char[]` 编码、短语为 UTF-8，两者编码不同），私钥条目为 `EncryptedPrivateKeyInfo` DER（算法 OID `1.3.6.1.4.1.42.2.17.1.1`），其 OCTET STRING 内为 `salt || XOR 密文 || SHA-1 校验摘要`，用 `SunKeyProtector` SHA-1 密钥流（口令 UTF-16BE）解密得到 PKCS#8；非 ASCII alias 按 modified UTF-8 解码；私钥口令可与库口令不同（`keytool -list` 只校验库口令），未提供 `--key-pass`（别名 `--key-password`）时默认用库口令解密，失败时报错明确提示单独提供私钥口令；交互模式下私钥口令在库口令之后提前隐藏输入询问，留空表示与库口令相同 |

## 6. 16 KB ELF 巡检与自研壳体硬门禁（`elf_audit.rs`）

APK 的 16 KB 兼容由 **ZIP 容器偏移对齐** 与 **ELF64 内部段对齐** 两层构成。`elf_audit.rs` 对全部 64 位 ABI（`arm64-v8a` 与 `x86_64`）的 `.so` 执行完整 Android 15+ Bionic Linker 合规检查：

### 6.1 ELF64 16 KB 合规检查项

- **段对齐值**：所有 `PT_LOAD` 段的 `p_align` 必须不小于 `0x4000`（16 KB）；
- **偏移与虚址同余**：所有 `PT_LOAD` 段满足 `p_offset % 0x4000 == p_vaddr % 0x4000`；
- **段权限与 RELRO 边界**：不同内存权限的 `PT_LOAD` 段（如 RX 代码段与 RW 数据段）不得共享同一个 16 KB 物理页，且 `PT_GNU_RELRO` 结束边界符合 16 KB 页隔离要求；
- **W^X 安全红线**：不存在同时具有 `PF_R | PF_W | PF_X`（`RWX`）权限的 `PT_LOAD` 段。

### 6.2 分级门禁策略（严控增量、不破坏存量）

- **自研注入的 64 位 `libshield.so`（硬阻断，不可豁免）**：`runtime-native` 链接 64 位库时强制传入 `-Wl,-z,max-page-size=16384`（32 位维持 4 KB 对齐），构建脚本 strip 后校验 `PT_LOAD` 对齐。`protect` 对注入库执行上述页对齐检查，任一项不达标直接阻断打包并提示重编；动态导出符号表（仅允许暴露 `JNI_OnLoad`）为告警项。`report.json` 的 `sizes.shield_16kb_ok` 记录结论。
- **原 APK 自带的第三方 64 位 `.so`（原样保留，分级告警）**：历史闭源 4 KB `.so` 不可无损强改 ELF 头，`shield-apk` 严格保持其字节原样不作破坏：
  - **默认模式（`warn`）**：检出不合规三方 `.so` 时正常完成打包，并在控制台与 `report.json` 列出问题库清单（`sizes.preexisting_non_16kb_libraries`）、具体违规项并注明来源为原包自带。APK Analyzer 的 16 KB 警告若只涉及这些库，来源即原包，与注入运行时无关；
  - **严格门禁模式（`--strict-16kb`）**：用于 Google Play 上架前 CI 校验，检出任意不合规的 64 位 `.so` 即返回非零退出码并中止打包。

## 7. `inspect` 与 `verify` 命令契约（`verify.rs`）

对应 [系统总体架构设计](architecture.md) 第 5 节的 CLI 命令，`shield-apk` 提供两项独立体检入口：

- **`shield-cli verify --input app-protected.apk [--strict-16kb] [--expect-cert-sha256 <hex>]`**：
  - 校验 ZIP 容器对齐不变量（64 位 `STORED` `.so` 16 KB、32 位 `STORED` `.so` 4 KB、`resources.arsc` 与 `assets/shield.dat` 4 B）；
  - 解析 APK Signing Block，验证 v2（`0x7109871a`）与 v3（`0xf05368c0`）的 1 MiB 分块摘要、私钥签名、证书链一致性及 v2 防降级属性 `0xbeeff00d`；
  - 计算并输出叶子证书 SHA-256（若传入 `--expect-cert-sha256` 则执行严格比对）；
  - 执行 `elf_audit.rs` 16 KB 巡检与自研 `libshield.so` 符号门禁。
- **`shield-cli inspect --input app-protected.apk`**：
  - 输出 APK 概览（MultiDex 清单、ABI 分布、`extractNativeLibs` 推断、ZIP 对齐摘要与 ELF 16 KB 审计报告）；
  - 若包内存在 `assets/shield.dat`，校验其压缩模式是否为 `STORED`（若被外部重打包工具误压为 `DEFLATED` 则输出显著告警），并调用 `shield-core::shld` 解析明文 File Header（32 B）与 Section Directory（各 `section_type`、`crypto_id`、`raw_size`、`enc_size`）供排障与审计。

## 8. 验证标准

1. **分架构对齐校验**：使用 `shield-cli verify` 确认全部 64 位 `STORED` `.so` 满足 16 KB 对齐、32 位 `STORED` `.so` 满足 4 KB 对齐、`resources.arsc` 与 `assets/shield.dat` 满足 4 B 对齐；对仅含 64 位 `.so` 的产物直接运行 Android SDK `zipalign -c -P 16 -v 4 output.apk`，对含 32 位 `.so` 的产物运行 `zipalign -c -v 4 output.apk` 验证全部条目通过。
2. **官方 `apksigner` 交叉校验**：分别使用 RSA-2048（JKS）、RSA-4096（PKCS#12）与 ECDSA P-256（PEM）证书签名测试 APK，执行 `apksigner verify --min-sdk-version 24 --verbose --print-certs output.apk`，断言 `v1 = false`、`v2 = true`、`v3 = true` 且证书 SHA-256 与 `shield-cli verify` 完全一致。
3. **篡改与 16 KB 负向验证**：
   - 分别篡改 ZIP 条目区 1 bit、Central Directory 1 bit、EOCD 1 bit 或剥离 v3 Block，确认 `shield-cli verify` 与 `apksigner verify` 均准确报校验未通过；
   - 构造含 4 KB 第三方 `.so` 与伪造 `p_align = 0x4000` 但同余/RELRO 不合规的负样本，确认默认模式准确告警、`--strict-16kb` 准确阻断。
4. **真机安装与加载验证**：在 Android 7.0+（v2 路径）、Android 9.0+（v3 路径）与 Android 15+ 16 KB 页大小设备上通过 `adb install` 正常安装运行，确认 Native 层可成功 `mmap` 直读 `assets/shield.dat` 且 `libshield.so` 正常加载。
