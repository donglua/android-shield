# 系统总体架构设计

本文档描述 `android-shield` 的总体技术架构、双端职责划分、二进制容器协议与商业化扩展接缝，供核心开发与架构评审使用。具体模块二进制细节见 [`shield-dex` 技术规格](shield-dex.md) 与 [`shield-apk` 技术规格](shield-apk.md)。

## 1. 架构定位与设计原则

1. **脱离目标构建系统**：作为独立单二进制 CLI 运行，直接处理已编译或已混淆（R8 / ProGuard）的成品 APK，不要求目标 App 引入 Gradle 插件或修改业务源码结构。完全零侵入时可通过 `R8 mapping.txt`（`--r8-mapping`）配合 `include/exclude` 规则匹配目标方法；若采用注解标记（`rules.annotations`），仅需在 R8 混淆期保留对应注解类与注解元数据（如 `-keepattributes RuntimeVisibleAnnotations`）。
2. **主机端全 Rust + 设备端 C/C++17 混合选型**：
   - 主机端（`crates/`）采用纯 Rust 实现，交付单一原生可执行文件，不依赖 JVM 与外部 `apksigner`，同时获得安全的二进制解析性能与便于服务化的代码底座。
   - 设备端（`runtime-native/`）采用纯 C/C++17（关闭 RTTI 与 C++ 异常），可直接接入 Android NDK Clang 或 OLLVM / Hikari / Polaris 混淆编译器，保持极小 `.so` 体积，并支持 Clang Computed Goto 间接跳转分发与内联汇编系统调用。
3. **分层兼容性承诺（默认基线零 ART/Bionic 私有结构依赖）**：
   - **默认高稳定基线（`Core + Dex-VMP`）**：解释器与运行时交互完全基于标准 JNI 与标准 DEX，严格零 `libart.so` / Bionic Linker 私有结构依赖，保障 Android 7.0 至高版本及厂商定制 ROM 的稳定性。
   - **可选高对抗扩展引擎（DEX 方法抽取 / SO 自定义装载）**：默认关闭，按需启用；启用时单独声明支持的 Android API 版本矩阵、架构边界与回退策略。
4. **高版本签名与合规基线**：面向 `minSdk >= 24`，采用纯 Rust 实现 APK Signature Scheme v2 与 v3 签名，放弃旧式 v1 JAR 签名；针对 64 位 ABI（`arm64-v8a` / `x86_64`）强制满足 Android 15 及以上设备的 ELF 与 ZIP 双重 16 KB 页对齐要求，历史 32 位 ABI（`armeabi-v7a` / `x86`）维持常规 4 KB 对齐，运行时不采集隐私敏感设备标识。

## 2. 总体数据流与组件关系

```mermaid
flowchart TD
    subgraph Frontend["输入与策略层"]
        I1["输入制品: APK / 未来扩展 AAB、AAR、DEX"]
        I2["策略配置: YAML 分级规则 / R8 mapping / 签名与风控策略"]
    end

    subgraph Host["主机端加固引擎 (Rust 单二进制 shield-cli)"]
        P0["Workspace 模型: MultiDex / ABI / Manifest / ZIP Entry"]
        P1["Pass 1: 规则匹配与资格校验"]
        P2["Pass 2: Dex-VMP 虚拟化 Pass"]
        P3["Pass 3: DEX 整体加密与方法抽取 Pass (扩展)"]
        P4["Pass 4: SO 段加密与符号隐藏 Pass (扩展)"]
        P5["Pass 5: RASP 策略与签名证书绑定 Pass (扩展)"]
        P6["Pass 6: 运行时注入 + 4 B / 16 KB 对齐打包 + v2/v3 签名 + 映射表输出"]
        P0 --> P1 --> P2 --> P3 --> P4 --> P5 --> P6
    end

    subgraph Contract["单源协议契约 (protocol/)"]
        C1["SHLD TLV 容器规范 + VMP 规范 Opcode 表 + 跨语言 Golden 向量"]
    end

    subgraph Device["设备端 Native 运行时 (C/C++17 + NDK / OLLVM Clang)"]
        R1["Core: SHLD 容器解析与可插拔加密"]
        R2["Engine A: Dex-VMP JNI 解释器"]
        R3["Engine B: DEX 加载与解密还原引擎 (扩展)"]
        R4["Engine C: SO 自定义装载引擎 (扩展)"]
        R5["RASP: 内联 SVC 反调试 / 反注入 / 防 Dump / 签名校验 (扩展)"]
        R6["Self-Hardening: OLLVM 控制流平坦化 / 虚假控制流 / 字符串加密"]
    end

    Frontend --> Host
    Host -.-> Contract
    Device -.-> Contract
    Host -->|注入 libshield.so + vmp-bridge.dex + assets/shield.dat| Device
```

## 3. 核心架构接缝

### 3.1 Pass 驱动加固流水线

主机端 CLI 将加固流程抽象为按序执行的 `ProtectionPass` 管道：

- 每个 Pass 仅读写统一的 `ApkWorkspace` 内存模型（包含所有 `classes*.dex`、`lib/<abi>/` 条目、资源与清单元数据）。
- 新增保护能力（例如 DEX 加密壳、ELF/SO 加固、资源混淆、AAB 支持）只需实现新的 `ProtectionPass` 并注册到管道，无需重写主框架。

### 3.2 单源协议契约与 `SHLD` TLV 容器

为防止 Rust 主机端与 C/C++ 设备端之间出现二进制格式漂移，所有协议常量、Section 类型、加密算法 ID 与规范 Opcode 编号统一维护在 `protocol/shld_spec.toml`，通过代码生成脚本同步产出 Rust 模块（`crates/shield-core/src/shld/isa.rs`）与 C/C++ 头文件（`runtime-native/include/shld_isa.h`），并由跨语言 Golden 测试向量持续校验。

`SHLD` 载荷文件统一使用 Little-Endian 字节序，采用 **ChaCha20-Poly1305（AEAD）** 对各 Section 独立加密与认证，同时将 `File Header` 与对应 `Section Directory` 元数据纳入 Poly1305 的 **AAD（附加认证数据）**，防止载荷内容或目录偏移被恶意篡改：

```text
+------------------------------------------------------------------+
| File Header (32 bytes, 明文, 纳入各 Section AEAD AAD)             |
|  magic[4]="SHLD" | ver(u16)=1 | flags(u16) | section_count(u16)  |
|  reserved(u16)   | base_nonce[12] | salt[4] | header_flags(u32)  |
+------------------------------------------------------------------+
| Section Directory (section_count * 32 bytes, 元数据纳入 AAD)      |
|  section_type(u16) | crypto_id(u8) | flags(u8)                   |
|  offset(u32)       | raw_size(u32) | enc_size(u32)               |
|  auth_tag[16]      (Poly1305 128-bit 认证标签)                    |
+------------------------------------------------------------------+
| Section Payloads (AEAD 加密，按独立派生 Nonce 加密)               |
|  0x0001 SEC_VMP_ISA     : 256 字节随机 Opcode 置换表              |
|  0x0002 SEC_VMP_POOLS   : 全局 String / Type / Field / Method 池 |
|  0x0003 SEC_VMP_METHODS : 方法元信息 + 规范 VMP 指令流 + 异常表   |
|  0x0100+ (预留)         : 加密 DEX / SO 元数据 / RASP 与证书策略  |
+------------------------------------------------------------------+
```

Nonce 与密钥派生约定：

- **防 Nonce 复用**：各 Section 严禁共用 `(Key, Nonce)`，统一按 `section_nonce = base_nonce XOR le_u96(section_index)` 为第 `section_index` 个 Section 派生唯一 96-bit Nonce。
- **双模式密钥来源与威胁模型**：
  - **快速模式（`mode: fast`）**：定位为本地联调与快速出包。由预编译通用 `libshield.so` 内置根密钥结合容器 `salt`（及可选 APK 签名证书摘要）派生每次打包的会话密钥，实现抗 `jadx` 静态反编译与 AEAD 防篡改；明确**不抗针对通用 `.so` 的离线通用脱壳**。
  - **强加固模式（`mode: hardened`）**：定位为一包一壳的商用高对抗模式。每次打包生成独立主密钥并拆分为密钥碎片，直接混编嵌入现场编译的专属 `libshield.so` 控制流与常量逻辑中，与 OLLVM 混淆及定制 Opcode 分发深度耦合。

### 3.3 双模式后端（快速模式与强加固模式）

抽取层生成的 VMP 中间表示（IR）与最终 Stub / 运行时后端解耦，支持两种打包模式：

- **快速模式（`mode: fast`）**：使用预编译的通用双 ABI `libshield.so`（通过 `include_bytes!` 内嵌在 `shield-cli` 中）与 Java Stub 转发。每次打包生成随机 Opcode 置换表与 ChaCha20-Poly1305 会话密钥，打包机无需 NDK，耗时在秒级。
- **强加固模式（`mode: hardened`，扩展模式）**：复用同一份 VMP IR，由 Rust 代码生成器输出本次打包专属的 C++ Opcode 分发逻辑（随机化 Computed Goto 表、复合指令与内嵌密文），调用本地 OLLVM Clang 现场编译专属 `libshield.so`，实现「一包一壳、一包一指令集」。

### 3.4 零 `Application` 侵入加载与 MultiDex / ABI 兼容

- **载荷加载（`assets/shield.dat` 双通道）**：载荷统一存放在标准 `assets/shield.dat`（强制 `STORED` 不压缩），原生兼容 APK 与未来 AAB（`base/assets/`）目录规范。`VmpRuntime` 静态块执行 `System.loadLibrary("shield")` 后仅调用 `nativeInit(appClassLoader)`，不依赖 `Context`，无需修改 `AndroidManifest.xml` 或代理 `Application`：
  - **主通道（Native 零拷贝直读）**：Native 层通过 `/proc/self/maps` 或 `ClassLoader` 定位 `base.apk` 路径，直接解析 ZIP Local File Header 并以 `mmap` 只读映射 `assets/shield.dat`（RASP 扩展阶段无缝切换为内联 `SVC #0` `openat`/`mmap` 绕过 `libc` Hook），避免 Java 堆整包拷贝峰值，也消除 `nativeInit(byte[], ...)` 入参被 Java 层 Hook 直接截获的风险；同时缓存 `appClassLoader` 避免后台线程 `FindClass` 查找业务类失败。
  - **回退通道（`ClassLoader` 流式兜底）**：仅当 Split APK 或定制容器导致 Native 无法直接定位主 APK 时，回退至 `VmpRuntime.class.getClassLoader().getResourceAsStream("assets/shield.dat")` 读取。
- **MultiDex 注入与 64K 槽位预检**：不向原 `classes.dex` 追加桥接类，而是将预编译的 `vmp-bridge.dex` 追加为 `classes{N+1}.dex`。但将源 DEX 内的受保护方法改写为调用 `VmpRuntime.exec*` 的 Stub 时，仍会在源 DEX 中按需新增 `VmpRuntime` 与基本类型装箱的 `method_ids` / `type_ids` / `proto_ids` 引用；因此 **Pass 1 资格校验**会按目标 DEX 实际待保护方法精确估算新增引用数并核查 65535 剩余槽位，不足时自动跳过该 DEX 并在 `report.json` 输出告警。
- **ABI 严格匹配与过滤开关**：仅向原 APK `lib/` 目录下已存在的 ABI 注入对应架构的 `libshield.so`；当原 APK 不包含任何 `.so`（纯 Java/Kotlin 应用）时，按 `abiFilter` 配置决定注入策略——默认 `auto` 同时注入 `arm64-v8a` 与 `armeabi-v7a`，设为 `arm64-only` 时仅注入 `arm64-v8a` 以节省 32 位原生库体积。

### 3.5 可观测性与安全降级

- **映射表输出**：每次加固生成 `vmp-mapping.txt`（记录 `method_id` 与原始类/方法签名映射）及 `report.json`（记录已保护方法、跳过方法及具体原因），便于线上崩溃排查与自动化审计。
- **安全降级策略**：遇到 `<init>` 构造函数、`native` / `abstract` 方法、源 DEX 64K 索引剩余槽位不足、无法安全追踪配对的复杂 `String` `<init>` 控制流、当前运行时暂不支持的 Dalvik 指令（如 `invoke-custom` / `invoke-polymorphic`，以及块级 `monitor-enter` / `monitor-exit` 支持启用前）时，自动跳过并在 `report.json` 中标明原因，避免产生 `VerifyError`、索引溢出或运行时崩溃。

## 4. 设备端 Native 运行时设计要点

- **编译与符号收敛**：`runtime-native/CMakeLists.txt` 默认启用 `-fno-rtti -fno-exceptions -fvisibility=hidden -ffunction-sections -fdata-sections -Wl,--gc-sections`，通过 version script 仅暴露 `JNI_OnLoad`，同时预留 `-DSHIELD_CLANG_BIN` 与 `-DSHIELD_OLLVM_FLAGS` 开关以平滑切换 OLLVM Clang。
- **虚拟寄存器与 LocalRef 管理**：每个虚拟寄存器槽位维护标量值、引用句柄与别名引用计数；在寄存器覆写与解释器帧退出时精准调用 `DeleteLocalRef`，防止高频循环触发 JNI LocalRef 表溢出。
- **面向对象、同步锁与异常语义**：
  - **`new-instance` 与 `java.lang.String` 构造特判**：普通类若 `new-instance` 与对应 `invoke-direct <init>` 紧邻，由 Rust IR 层 Peephole 融合为单条 `VMP_NEW_OBJECT`（直走 `JNI->NewObjectA`）；非紧邻场景走 `AllocObject` + `CallNonvirtualVoidMethodA`。针对 `java.lang.String`（ART 6.0+ 上对其调用 `AllocObject` 会直接异常或产生非法空串），IR 与解释器标记为 `UNINITIALIZED_STRING` 状态并延迟至 `<init>` 时调用 `JNI->NewObjectA` 回填所有别名槽位；若跨分支控制流导致无法安全配对，由 Pass 1 自动降级跳过。
  - **方法级与块级同步锁语义**：方法级 `ACC_SYNCHRONIZED` 保留在 `class_data_item` 上，由 ART 在进出 Stub 时自动管理锁；块级 `monitor-enter` / `monitor-exit` 在未启用运行时锁支持前由 Pass 1 自动跳过；启用后，执行 `JNI->MonitorEnter` 前必须显式判空（为 `null` 则主动抛出 `NullPointerException`，防止 CheckJNI abort），并在解释器帧内维护已持锁列表与 `catch_all` 异常展开路径，确保正常返回、异常跳转或帧退出时 100% 配对调用 `MonitorExit`。
  - `invoke-super` 按 method ref 的 owner 类（父类或接口默认方法的接口）解析并调用 `CallNonvirtual*MethodA`。
  - 每次可能抛出异常的 JNI 调用后均执行 `ExceptionCheck()`、`ExceptionOccurred()` 与 `ExceptionClear()`，按方法异常表匹配 `try-catch` 处理器跳转或向上重抛至 Java 层。

## 5. CLI 接口与配置约定

配置文件可选。无 `--config` 时规则默认取 APK manifest 的应用包名，
收窄到核心业务包：include `<包名>.*`（三方库在自有包名下，天然不入选；
被 shade/relocate 进应用包的库与业务代码不可区分，需显式 `--exclude`），
exclude 运行时包 `com.shield.rt.*`、Jetpack Compose `androidx.compose.*`、
UI 层（包名段 `ui`/`compose`/`activity`/`activities`/`fragment`/`fragments`/
`view`/`views`/`widget`/`widgets`/`screen`/`screens`，及包内任意位置的
`*Activity` / `*Fragment` 类名）与生成代码（`databinding` 包、`R`、`BR`、
`BuildConfig`），mode `fast`，VMP 启用。protect 控制台打印生效的
include/exclude 清单与 coverage，`report.json` 同步记录。扩大覆盖用显式
`--include <glob>`（以用户为准，默认 exclude 不再叠加，仅运行时包与
Compose 强制排除保留）；`--exclude` 单独使用时在默认清单上继续收窄。
`--output` 默认同目录 `<输入>-protected.apk`，
`report.json` 与 `vmp-mapping.txt` 默认落在 output 同目录。
`--include <glob>` / `--exclude <glob>`（可重复）与 `--mode` 覆盖
配置文件对应字段，CLI 优先；`report.json` 的 `rules_source` 记录
生效规则来源（`default` / `config` / `cli`）及生效规则列表。

```bash
# 最简加固（无配置文件）
shield-cli protect \
  --input app.apk \
  --bridge-dex dist/bridge/vmp-bridge.dex \
  --native-lib-dir dist/native \
  --keystore release.p12 \
  --ks-pass env:SHIELD_KS_PASS \
  --ks-key-alias release

# 完整参数（未混淆包可省略 --r8-mapping；口令推荐使用 env:/file: 避免泄露于 CI 日志与 ps 进程表）
shield-cli protect \
  --input app.apk \
  --output app-protected.apk \
  --config shield-config.yaml \
  --r8-mapping r8-mapping.txt \
  --keystore release.p12 \
  --ks-pass env:SHIELD_KS_PASS \
  --ks-key-alias release \
  --key-pass file:/path/to/key.pass \
  --mapping-out vmp-mapping.txt \
  --report report.json

# 交互式补齐：stdin 为终端时，缺失的 input / keystore / 库口令与
# 私钥口令（隐藏输入，私钥口令提前询问、留空同库口令）/ alias
#（从 keystore 列出选择）逐项提示，dist/ 预编译产物
# 提示确认；非终端不提示、缺参报错，--no-interactive 显式关闭。
shield-cli protect

# 检查加固产物与载荷段信息
shield-cli inspect --input app-protected.apk

# 校验 APK v2/v3 签名完整性
shield-cli verify --input app-protected.apk
```

配置文件 `shield-config.yaml` 示例：

```yaml
version: 1
mode: fast
abiFilter: auto # auto | arm64-only（仅对纯 Java/Kotlin 无原生库 APK 生效）

vmp:
  enabled: true
  rules:
    annotations:
      - com.example.VmpProtect
    include:
      - com.example.security.Signer#sign(*)
      - com.example.risk.*#*
    exclude:
      - com.example.risk.HotLoop#fastCalc(*)
  skipUnsupported: true

# 后续扩展配置块占位
# dexEncrypt: { enabled: false }
# soProtect:  { enabled: false }
# rasp:       { antiDebug: false, antiHook: false, certSha256: "" }
```
