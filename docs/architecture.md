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
|  0x0004 SEC_VMP_DISPATCH: 可选闭世界分派表（VMP→VMP 直调）       |
|  0x0100 SEC_DEX_ENCRYPTED: 每抽取 DEX 一段（见 §3.6）             |
|  0x0101+ (预留)         : SO 元数据 / RASP 与证书策略             |
+------------------------------------------------------------------+
```

VMP 各段在 AEAD 加密前先做 raw DEFLATE 压缩（密文不可压缩，
顺序不可交换）：压缩后更小时段 flags=1，明文为
`reserved(0) | raw_size | compressed_size | crc32`（各 u32）加
DEFLATE 流，与 §3.6 抽取段同一信封；无体积收益的小段保持
flags=0 明文。运行时解密后按 flags 解压并校验 CRC，未知
flags 直接拒绝。

Nonce 与密钥派生约定：

- **防 Nonce 复用**：各 Section 严禁共用 `(Key, Nonce)`，统一按 `section_nonce = base_nonce XOR le_u96(section_index)` 为第 `section_index` 个 Section 派生唯一 96-bit Nonce。
- **密钥来源与威胁模型**：
  - 每次 `protect` 在所有注入 ABI 的 `libshield.so` 均携带可回填密钥槽位（`SHLD_KSLOT_V1`）时，使用 CSPRNG 生成每包独立的 32 字节主密钥，拆分为随机份额槽位回填至各 ABI 的 `.so`（旧库无槽位时回退内置根密钥），并结合容器 `salt` 派生 ChaCha20-Poly1305 会话密钥。
  - 可选的 `SHIELD_PRIVATE_PEPPER` 编译期发版因子将 `libshield.so` 与构建/CI 环境绑定（并通过 `SHLD_PFP_V1` 指纹标记校验，避免错配），提高离线提取门槛；仍明确**不抗针对 `.so` 的完整逆向与动态脱壳**。

### 3.3 原生运行时后端（外部注入 `libshield.so`）

抽取层生成的 VMP 中间表示（IR）与最终 Stub / 运行时后端解耦。当前 CLI 无 `mode` 开关，统一通过 `--native-lib-dir` 与 `--bridge-dex` 注入经 `scripts/build-native.sh` 与 `scripts/build-bridge-dex.sh` 预编译的产物（产物不入仓，不通过 `include_bytes!` 内嵌）：

- 每次打包生成随机 Opcode 置换表、每包独立主密钥（槽位回填）与 ChaCha20-Poly1305 会话密钥。
- 如需进一步提高原生库逆向成本，可在构建 `libshield.so` 时通过 `SHIELD_CLANG_BIN` 与 `SHIELD_OLLVM_FLAGS` 传入 OLLVM 兼容 Clang 及混淆参数。

### 3.4 零 `Application` 侵入加载与 MultiDex / ABI 兼容

- **载荷加载（`assets/shield.dat` 双通道）**：载荷统一存放在标准 `assets/shield.dat`（强制 `STORED` 不压缩），原生兼容 APK 与未来 AAB（`base/assets/`）目录规范。仅启用 VMP（未开启 `dexEncrypt`）时，`VmpRuntime` 静态块执行 `System.loadLibrary("shield")` 后仅调用 `nativeInit(appClassLoader)`，不依赖 `Context`，无需修改 `AndroidManifest.xml` 或代理 `Application`（开启 `dexEncrypt` 时会改写 `AndroidManifest.xml` 并注入 `StubAppComponentFactory` / `StubApplication` 或 `ShieldProvider`，见 §3.6）：
  - **主通道（Native 零拷贝直读）**：Native 层通过 `/proc/self/maps` 或 `ClassLoader` 定位 `base.apk` 路径，直接解析 ZIP Local File Header 并以 `mmap` 只读映射 `assets/shield.dat`（RASP 扩展阶段无缝切换为内联 `SVC #0` `openat`/`mmap` 绕过 `libc` Hook），避免 Java 堆整包拷贝峰值，也消除 `nativeInit(byte[], ...)` 入参被 Java 层 Hook 直接截获的风险；同时缓存 `appClassLoader` 避免后台线程 `FindClass` 查找业务类失败。
  - **回退通道（`ClassLoader` 流式兜底）**：仅当 Split APK 或定制容器导致 Native 无法直接定位主 APK 时，回退至 `VmpRuntime.class.getClassLoader().getResourceAsStream("assets/shield.dat")` 读取。
- **MultiDex 注入与 64K 槽位预检**：不向原 `classes.dex` 追加桥接类；仅启用 VMP 时将预编译的 `vmp-bridge.dex` 追加为 `classes{N+1}.dex`（开启 `dexEncrypt` 时：默认 `standalone-shell` 模式下桥接 DEX 成为唯一的 `classes.dex`，已弃用 `provider` 模式下次级 DEX 已移除、桥接 DEX 顺延为 `classes2.dex`，见 §3.6）。但将源 DEX 内的受保护方法改写为调用 `VmpRuntime.exec*` 的 Stub 时，仍会在源 DEX 中按需新增 `VmpRuntime` 与 `Float`/`Double` 位转换的 `method_ids` / `type_ids` / `proto_ids` 引用（完整契约 13 方法 + 5 类型，按签名逐方法选档只注入子集）；因此 **Pass 1 资格校验**会按目标 DEX 实际待保护方法精确估算新增引用数并核查 65535 剩余槽位，字符串表因 `const-string`（`21c`）操作数越界时，先回收仅被待虚拟化方法代码引用的字符串（Stub 替换后无引用）重试重映射；仍不足时自动跳过该 DEX 并在 `report.json` 输出告警。
- **ABI 严格匹配与过滤开关**：仅向原 APK `lib/` 目录下已存在的 ABI 注入对应架构的 `libshield.so`；当原 APK 不包含任何 `.so`（纯 Java/Kotlin 应用）时，按 `abiFilter` 配置决定注入策略——默认 `auto` 同时注入 `arm64-v8a` 与 `armeabi-v7a`，设为 `arm64-only` 时仅注入 `arm64-v8a` 以节省 32 位原生库体积。

### 3.5 可观测性与安全降级

- **映射表输出**：每次加固生成 `vmp-mapping.txt`（记录 `method_id` 与原始类/方法签名映射）及 `report.json`（记录已保护方法、跳过方法及具体原因），便于线上崩溃排查与自动化审计。
- **安全降级策略**：遇到 `<init>` 构造函数、`native` / `abstract` 方法、源 DEX 64K 索引剩余槽位不足、无法安全追踪配对的复杂 `String` `<init>` 控制流、当前运行时暂不支持的 Dalvik 指令（如 `invoke-custom` / `invoke-polymorphic`，以及块级 `monitor-enter` / `monitor-exit` 支持启用前）时，自动跳过并在 `report.json` 中标明原因，避免产生 `VerifyError`、索引溢出或运行时崩溃。

### 3.6 DEX 加密抽取层（`dexEncrypt`，默认关）

配置 `dexEncrypt.enabled: true` 或 CLI `--dex-encrypt` 开启。默认入口模式为 `standalone-shell`（双入口独立壳，`dexEncrypt.entryMode: provider` 已弃用）：

- **默认 `standalone-shell` 模式**：在虚拟化 Stub 改写与保守优化之后，将包含主 DEX（`classes.dex`）在内的全部 `classes*.dex` 整包抽取；桥接 DEX（须含 `StubAppComponentFactory` 与 `StubApplication`）成为 APK 中唯一的 `classes.dex`。二进制 Manifest 将 `appComponentFactory` 与 Application `name` 改写为壳入口、原值存入 meta-data：API 28+ 由 `StubAppComponentFactory` 挂载并委托原工厂/Application，API 24–27 由 `StubApplication` 降级挂载。
- **已弃用 `provider` 模式**：保留 `classes.dex` 明文，仅抽取 `classes2.dex` 起次级 DEX（单 DEX 应用直接报错，不产出产物），并注入最高 `initOrder` 的 `com.shield.rt.ShieldProvider` 作为 `<application>` 首个子元素（若已声明同类 Provider 或 authority 冲突、缺 `<application>` 或 Manifest 无法解析则报错）。
- **主机端打包格式**：每个抽取 DEX 以最终字节优先做 raw LZ4 block 压缩（无体积收益时原文），写入 `SHLD` 容器 `0x0100` 段（每 DEX 一段，按原 DEX 序号升序，段 `flags=2` 为 LZ4，`flags=0` 为原文，`flags=1` DEFLATE 保留向后兼容）；段明文为 `dex_index | raw_size | compressed_size | crc32`（各 u32）加对应载荷流，与 VMP 段共用同一容器、会话密钥与 AEAD。开启抽取时 `--bridge-dex` 与 `--native-lib-dir` 为硬性要求。
- **运行时**：默认 `standalone-shell` 模式下，API 28+ 由 `StubAppComponentFactory`、API 24–27 由 `StubApplication` 在业务类加载与 `Application.onCreate` 之前触发安装并委托回原工厂/Application；已弃用 `provider` 模式下，由 `ShieldProvider` 以最高 `initOrder` 在其他 Provider
  与 `Application.onCreate` 之前安装。两者共用同一套解密与装载流程：读 `assets/shield.dat`，
  Native 侧解密容器、逐段解压（LZ4/DEFLATE/原文）并校验序号单调、尺寸、CRC 与
  DEX magic（任一失败整包拒绝并抛错，不做部分装载），同时发布
  VMP 程序（无虚拟化方法时容器只有抽取段，程序为空表）；
  Java 侧把解密 DEX 合并进应用 `ClassLoader` 的 `dexElements`
  （原有元素顺序不变，抽取元素追加在后）。API 26+ 用
  `InMemoryDexClassLoader`（直接缓冲区，明文不落盘：API 26 仅支持单参 `(ByteBuffer, ClassLoader)` 按缓冲区逐个装载后按序合并 `dexElements`，API 27–28 用 `(ByteBuffer[], ClassLoader)`，API 29+ 用 `(ByteBuffer[], String, ClassLoader)`）；API
  24/25 回退为写入私有 code cache（只读）后 `DexClassLoader`
  装载，明文 DEX 在该版本段会落盘。`dexElements` 合并依赖
  `BaseDexClassLoader.pathList` 反射（灰名单隐藏 API），未来
  Android 版本若收紧，安装会显式抛错而非静默缺类；多版本真机
  矩阵验证尚未完成，启用前应在目标版本实测。
- **边界**：`Application` 子类、`AppComponentFactory` 在
  Provider 安装前就被系统实例化/加载，且类加载与验证会
  触达其传递引用闭包（超类/接口、字段与方法签名类型、
  注解、内部类仅种子类展开，代码引用只取
  `<init>`/`<clinit>`/`attachBaseContext`（`onCreate` 在
  Provider 安装后执行，不算启动边）；深度上限 6、总量
  上限 8192 类，超限
  豁免全部次级 DEX）。定义闭包内类的 DEX 不能抽取：
  protect 前置扫描闭包，相关次级 DEX 自动豁免抽取、保留
  明文在 APK 中（console 警告含闭包规模，`report.json` 的
  `dex_encrypt.exempted[]` 与 `coverage.per_dex[].exempted_dex`
  明示豁免 DEX 与原因），其余次级 DEX 照常加密，豁免 DEX
  不进入解密载荷（不重复挂载）；保留 DEX 重编号连续
  （豁免 `classes3.dex` 而抽取 `classes2.dex` 时前者改名
  `classes2.dex`、桥接 DEX 顺延），避免原生 MultiDex
  断号停载。声明 `initOrder >= 2147483647` 的 Provider 与
  解密 Provider 同级、可能先实例化，按启动类同等豁免其
  闭包；更低 `initOrder` 的 Provider 在解密后安装，只
  警告。全部次级 DEX 都被豁免（实际加密数为 0）时
  protect 直接报错不产出产物，报错含闭包规模、每 DEX
  豁免因果路径、截断边界与加密率审计，避免假开启全明文；启动类
  未在任何 DEX 定义时同样报错。注意
  `minSdk >= 21` 原生 MultiDex 下 AGP/D8 忽略
  `multiDexKeepProguard`、`-keep` 只防裁剪混淆不控制分包，
  构建侧把启动类放进主 DEX 只能靠 AGP 8+ DEX 布局优化
  （Baseline/Startup Profile），属可选优化而非接入前提。
  Known Gap：attach 阶段经反射（如 `Class.forName`）触达的类静态扫描不到，仍可能位于被
  抽取 DEX，需真机冷启动验证；次级 DEX 中的 Manifest
  组件与其他 Provider 在抽取装载后解析。后续规划（未
  实施）：精准 Boot DEX 启动闭包剥离（只剥离启动类闭包、
  其余整包加密）；`AppComponentFactory` 代理入口仅覆盖
  API 28+，目标 `minSdk` 24 时必须保留本豁免/Boot DEX
  作为低版本降级双轨。抽取不
  改变虚拟化选中口径：被虚拟化方法的 Stub 随所在 DEX 一起加密，
  未选中/跳过方法以明文字节码形态存放在加密段内。coverage 按
  虚拟化 / 抽取 / 明文三划分总方法数（见
  `docs/compatibility.md` §9），抽取段字节计入 `sizes` 的载荷与
  总体积。每包密钥与容器模型不变：抽取抗静态反编译与篡改，不抗
  针对通用运行时库的离线脱壳。

## 4. 设备端 Native 运行时设计要点

- **编译与符号收敛**：`runtime-native/CMakeLists.txt` 默认启用 `-fno-rtti -fno-exceptions -fvisibility=hidden -ffunction-sections -fdata-sections -Wl,--gc-sections`，通过 version script 仅暴露 `JNI_OnLoad`，同时预留 `-DSHIELD_CLANG_BIN` 与 `-DSHIELD_OLLVM_FLAGS` 开关以平滑切换 OLLVM Clang。
- **虚拟寄存器与 LocalRef 管理**：每个虚拟寄存器槽位维护标量值、引用句柄与别名引用计数；在寄存器覆写与解释器帧退出时精准调用 `DeleteLocalRef`，防止高频循环触发 JNI LocalRef 表溢出。
- **运行时内存常驻与缓存上限**：解密后的 VMP 程序（池明文、方法目录、代码与 try 表、分派表）进程内常驻，量级随虚拟化方法数与载荷体积增长，不随调用释放；解密/解析的瞬时副本在加载后释放并 `malloc_trim` 归还分配器页。各类缓存均有界：类/成员解析缓存 8192 条 LRU（每条至多一个 GlobalRef）、intern 字符串缓存 4096 条（超限仍走 `String.intern()` 保身份语义、只不缓存）、线程本地 PIC 64 槽、帧 arena 在最外层帧退出时回收至每线程保留 2+2 chunk（深递归高水位不终身钉住）。重复 `load_payload` 会保留旧程序供并发读者使用，正常流程经 provider/`nativeInit` 守卫只加载一次。
- **面向对象、同步锁与异常语义**：
  - **`new-instance` 与 `java.lang.String` 构造特判**：普通类若 `new-instance` 与对应 `invoke-direct <init>` 紧邻，由 Rust IR 层 Peephole 融合为单条 `VMP_NEW_OBJECT`（直走 `JNI->NewObjectA`）；非紧邻场景走 `AllocObject` + `CallNonvirtualVoidMethodA`。针对 `java.lang.String`（ART 6.0+ 上对其调用 `AllocObject` 会直接异常或产生非法空串），IR 与解释器标记为 `UNINITIALIZED_STRING` 状态并延迟至 `<init>` 时调用 `JNI->NewObjectA` 回填所有别名槽位；若跨分支控制流导致无法安全配对，由 Pass 1 自动降级跳过。
  - **方法级与块级同步锁语义**：方法级 `ACC_SYNCHRONIZED` 保留在 `class_data_item` 上，由 ART 在进出 Stub 时自动管理锁；块级 `monitor-enter` / `monitor-exit` 在未启用运行时锁支持前由 Pass 1 自动跳过；启用后，执行 `JNI->MonitorEnter` 前必须显式判空（为 `null` 则主动抛出 `NullPointerException`，防止 CheckJNI abort），并在解释器帧内维护已持锁列表与 `catch_all` 异常展开路径，确保正常返回、异常跳转或帧退出时 100% 配对调用 `MonitorExit`。
  - `invoke-super` 自执行方法定义类的父类起解析最近实现并调用 `CallNonvirtual*MethodA`（owner 可能命名抽象祖先，按 owner 解析会命中抽象声明）；owner 为接口默认方法时按接口解析。
  - **VMP→VMP 直调分派**：主机端跨全部 MultiDex 构建闭世界类层次索引，为每个池方法引用发射可选 `SEC_VMP_DISPATCH` 切片（`PoolMethodEntry.dispatch_idx_plus_1`，偏移 20..24，0 表示无切片）。切片含精确目标（static/direct/super 的解析结果）、虚/接口分派条目（接收者类型 → 受保护实现）与单态 final 标记；未虚拟化的重写不入表，运行时按构造回退 JNI。分派严格按 invoke opcode 判定，不读池条目 flags（同一池条目可被 invoke-super 与 invoke-virtual 共享）。虚分派经线程本地 2 槽 PIC（键含 program id、切片下标与 ClassLoader 代际，回退结果亦缓存）；静态直调以原子位图保证 `<clinit>` 仅首次经 JNI 解析触发；synchronized 目标在子帧持锁执行、异常退出亦配对释放；子帧未捕获异常以本地引用形式回传父帧 try 表，不经 `Throw`。直调深度上限 128，超限抛 `StackOverflowError` 并可被帧内 handler 捕获。无分派段的旧载荷照常加载，全部调用走 JNI。
  - 每次可能抛出异常的 JNI 调用后均执行 `ExceptionCheck()`、`ExceptionOccurred()` 与 `ExceptionClear()`，按方法异常表匹配 `try-catch` 处理器跳转或向上重抛至 Java 层。

## 5. CLI 接口与配置约定

配置文件可选。带注释的精简示例为仓库根目录 `shield-config.example.yaml`，
`protect --init-config [--input app.apk]` 在当前目录生成可编辑副本
`shield-config.yaml`（已存在时拒绝覆盖，生成名已加入 `.gitignore`）。
`--output` 默认同目录 `<输入>-protected.apk`，`report.json` 与
`vmp-mapping.txt` 默认落在 output 同目录。

### 5.1 保护范围（`scope`）与命令行组合规则

规则来源由 `rules_source`（`default` / `config` / `cli`）记录，保护档位由
`vmp.scope`（`core` / `app` / `all`）决定：

| `scope` | 入选范围 | 自动排除（UI 继承树 + 生成代码） | 系统强制排除（`com.shield.rt.*` + `androidx.*` + Compose + Flutter + UI 热路径） |
| :--- | :--- | :---: | :---: |
| **`core`**（无配置时 CLI 默认） | `<manifest包名>.*` ∪ `include` ∪ `annotations` | ✅ 开启 | ✅ 不可关闭 |
| **`app`** | `<manifest包名>.*` ∪ `include` ∪ `annotations` | ❌ 关闭 | ✅ 不可关闭 |
| **`all`** | `include` 与 `annotations` 均为空时选 `*`（整 APK）；否则只选 `include ∪ annotations` | ❌ 关闭 | ✅ 不可关闭 |

命令行与配置文件的组合规则：

- **无 `--config`**：默认 `scope: core`（按 manifest 包名生效，包名读不到且无规则时置空并在 `report.json` 告警）。若单独传 `--include` 且未显式传 `--scope`，自动切为 `scope: all`（只选所传规则）；要在 `core` 上追加其他业务包，显式写 `--scope core --include ...`。
- **有 `--config`**：YAML 写明 `scope` 按文件生效；**省略 `scope`** 时仅按文件内 `rules` 生效（有规则相当于 `all`，全空则不选任何方法，避免空配置误触整包虚拟化）。
- **CLI `--include` / `--exclude`**：`--include` 替换 `rules.include`；**`--exclude` 永远追加**到已有 `rules.exclude`，不会清空配置文件的排除项。
- protect 控制台会打印生效 `rules_source`、`scope`、include/exclude 清单与 coverage；`report.json` 同步记录并在规则命中 0 个方法或 manifest 包名未命中任何类时输出告警。

### 5.2 优先级与规则语法

生效优先级从高到低：

1. **系统强制排除**（内置，不可关闭，无需写进 YAML）：
   - 运行时桥接包 `com.shield.rt.*`
   - AndroidX：`androidx.*` 全部包（含 Compose 包），与 Compose 同级强制排除，显式 `include` 也不覆盖；命中规则但被此排除的方法计入 `coverage.androidx_excluded_methods`。
   - Jetpack Compose：业务 `@Composable`（按 `Composer` 参数、`@Composable` 注解、`ComposableSingletons` 合成类识别），命中规则但被此排除的方法计入 `coverage.compose_excluded_methods`（`androidx.*` 包内方法计入上一项，不重复计数）。
   - Flutter：`io.flutter.*` 全部包（含 embedding、plugin-common 通道编解码、PlatformView/纹理与 `io.flutter.plugins.*` 注册类），以及任意包下实现 Flutter 插件入口接口（`FlutterPlugin`、`ActivityAware`、`MethodChannel$MethodCallHandler`、`PlatformViewFactory`，含经子接口/插件基类传递与 `$*` 内部类）的类——第三方插件与宿主通道 handler 不在 `io.flutter.*` 下，按跨 MultiDex 继承闭包识别（结合 `--r8-mapping` 原名）；显式 `include` 也不覆盖，命中规则但被此排除的方法计入 `coverage.flutter_excluded_methods`。Dart 业务代码在 AOT 产物中、不在 DEX 内，不受此排除影响。
   - UI 热路径（`HotPathExcludeIndex`）：框架每帧/启动期调用的入口留在明文 DEX，与 `scope` 无关，显式 `include` 与 `annotations` 打标均不覆盖；命中规则但被此排除的方法计入 `coverage.hotpath_excluded_methods`。识别分三路，均跨 MultiDex 并结合 `--r8-mapping` 原名：(a) ConstraintLayout 求解器内部类——widget 类因布局膨胀保留类名、solver 内部类被 R8 改名后逃出 `androidx.*` 前缀排除，故以已定义的 `androidx.constraintlayout.*` 类为种子，沿字段类型、方法签名类型、父类/接口与代码中的类型/字段/方法引用做有界引用闭包（只进已定义类，平台与已排除包止步，深度上限 8）；整类排除且计入 framework 桶。种子不存在（widget 类名亦被改名且未提供 mapping）时此路不生效。(b) Adapter 类整类排除：`PagerAdapter`/`FragmentPagerAdapter`/`FragmentStatePagerAdapter`、`RecyclerView$Adapter`/`ViewHolder`/`LayoutManager`/`ItemDecoration`/`ItemAnimator`、`BaseAdapter` 等及 `Adapter` 接口实现类、`CoordinatorLayout$Behavior`、`ViewBinding`/`ViewDataBinding` 实现类与 `*.databinding.*` 生成类（含 `$*` 内部类）——其 override 方法可能被 R8 改名，方法名清单不足以识别，故整类；父类链亦被改名时以特征签名组合识别（pager 至少两个特征签名、recycler 需 create+bind+count 齐备、layout manager 至少两个）。(c) `View`/`Fragment`/`Activity` 子类仅排除框架入口签名（`onMeasure`/`onLayout`/`onDraw`/`dispatchDraw`/`onSizeChanged`/`computeScroll`/触摸与 attach 等、`Fragment` 与 `Activity` 生命周期入口），按继承闭包（框架 widget 类名为根）加精确签名（名+参数+返回值）识别，继承链被改名时以至少两个特征签名识别 view/fragment 类；类内其余业务方法仍可选中，被 View 子类引用的业务类不因此排除。传 `--r8-mapping` 时被改名的 `androidx.*` 内部类（含 solver）直接按原名命中 AndroidX 强制排除，成品包建议同时传入构建产出的 `mapping.txt`；无 mapping 时靠上述引用闭包与签名识别，不做无界调用图传播（混淆后自有包与库包同为短名，边界不可靠，易误排除业务代码）。排除审计：`report.json` 的 `coverage.hotpath_examples` 给出至多 20 条 `类#方法(参数)返回值` 样例（DEX 顺序），与 `hotpath_excluded_methods` 计数对照。
2. **用户显式 `exclude`**：永远优先于 `include` 与 `annotations`；规则之间无先后顺序。
3. **`scope: core` 自动排除**（命中规则但被此排除的方法计入 `coverage.auto_excluded_methods`；被 `annotations` 如 `@VmpProtect` 显式打标的方法可穿透此层）：
   - **跨 MultiDex UI 继承树**：扫描全部 `classes*.dex` 的 `superclass` / `interfaces` 传递闭包（结合 `--r8-mapping`），自动识别继承/实现自 `Activity`、`Fragment`、`View`、`Dialog`、`PopupWindow`、`Adapter`、`RecyclerView$Adapter` / `ViewHolder` / `ItemDecoration` / `LayoutManager`、`PagerAdapter`、`ViewBinding`、`ViewDataBinding`、`Application` 的类及其 `$*` 内部类/匿名类。不依赖包名启发式，抗 R8 混淆且兼容多模块。
   - **全模块生成代码与框架胶水**：识别任意包层级的 `*.R`、`*.R$*`、`*.BR`、`*.BuildConfig`、`*.databinding.*`，以及 Dagger/Hilt（`Dagger*`、`Hilt_*`、`*_Factory`、`*_MembersInjector`、`*_HiltModules*`）与 Kotlinx Serialization（`*$serializer`）。
4. **入选集合**：`scope` 默认基线（`core`/`app` 为 `<manifest包名>.*`，`all` 空规则时为 `*`）∪ `rules.include` ∪ `rules.annotations`。
5. **资格校验降级**：构造器 `<init>`、`<clinit>`、`native`、`abstract` 等方法保持明文并记入跳过原因（见 `docs/shield-dex.md` §4.3）。

每条规则形如 `类名通配[#方法名通配[(参数描述符)返回值描述符]]`：

| 写法 | 含义 |
| :--- | :--- |
| `com.example.app.*` | 包内全部类（含子包、内部类）的全部方法 |
| `com.example.app.security.*` | 只选 `security` 包（含子包） |
| `com.example.app.Signer` | 指定类的全部方法（无 `#` 后缀） |
| `com.example.app.Signer#sign` | 指定方法，任意参数（任意重载） |
| `com.example.app.Signer#sign(*)` | 同上，`(*)` 显式表示任意参数 |
| `com.example.app.Signer#sign()` | 只选无参的 `sign()` |
| `com.example.app.Signer#sign([BLjava/lang/String;)[B` | 精确签名，参数与返回值均为 Dalvik 描述符 |
| `com.example.app.*Repository#save*` | 类名与方法名都可用通配 |

通配符 `*` 匹配任意长度字符（包括 `.` 与 `$`，故 `com.example.app.*` 覆盖子包与内部类；末尾 `.` 是字面量，`com.example.app*` 还会误伤 `com.example.application` 等同前缀包，不要这样写），`?` 匹配恰好一个字符，其余字符按字面匹配且大小写敏感。类名写点分形式，斜杠形式与描述符形式（`Lcom/example/app/Signer;`）也可识别并归一化；内部类用 `$` 连接。参数部分省略、写 `(*)` 或只写方法名都表示任意参数；写了具体描述符必须与 DEX 参数列表逐字相等（不是 Java 类型名），返回值描述符可省略、写了必须相等。混淆包以 DEX 中实际名称为准；传 `--r8-mapping` 后可用原始名书写，混淆名同时有效。

`annotations` 写注解类型全限定名，支持通配；只认运行时可见注解（`RuntimeVisibleAnnotations`，R8 需保留注解类与 `-keepattributes RuntimeVisibleAnnotations`）：方法级注解选中该方法，类级注解选中该类全部非 synthetic 方法。

常见写法：开箱默认 `scope: core`；本包全量（含 UI）用 `--scope app`；整 APK 全量用 `--scope all`；只保护核心几个包时将 `scope` 设为 `all` 并在 `include` 中列出目标包（或直接在 `annotations` 标 `@VmpProtect`）；需要多模块也享受自动 UI 排除时用 `scope: core` 并在 `include` 追加子模块包。

### 5.3 配置字段

配置文件是 YAML 子集：只支持缩进映射、`- item` 字符串列表、普通或引号标量与 `#` 注释；不支持 tab、锚点、流式集合（`[ ]` / `{ }`）与多行字符串。未知键、重复键、拼错的键直接报错，不静默忽略。省略字段取默认值。

| 字段 | 取值与默认值 | 语义 |
| :--- | :--- | :--- |
| `version` | 只支持 `1` | 配置格式版本，其他值报错 |
| `abiFilter` | `auto`（默认）/ `arm64-only` | 只影响 `libshield.so` 注入哪些 ABI，不删除原有原生库：APK 已含原生库时向其已有每个 ABI 注入，本字段不生效；无原生库时 `auto` 注入 `arm64-v8a` + `armeabi-v7a`，`arm64-only` 只注入 `arm64-v8a`（产物不能在纯 32 位设备运行） |
| `optimize` | `off`（默认）/ `strict` / `conservative` | 虚拟化前优化（`shield-optimize`）。成品 APK 缺少 ProGuard `-keep` 规则，默认关闭、显式开启；`strict` 按最保守推断：跨 DEX 类层次分析后，仅删除在 DEX、manifest 与原生 `.so` 中均无任何引用痕迹的 `private` 方法——无 invoke/handle/call-site/注解引用，方法名与类名（点分/描述符/JNI 斜杠/相对形式）不出现在字符串常量与 manifest 字符串池中，未被 `const-class` 引用，类及其祖先无 `native` 方法、未调用 APK 内 `native` 方法、无反射/动态加载调用点、类与方法均无注解、非构造器/序列化回调/synthetic/enum，且方法名、类名、JNI 签名与 `Java_...` 符号均不出现在任一既有 `.so` 的 C 字符串中；manifest 不可扫描时全部保留并警告。`conservative` 只做 DEX 内守卫（原含 `.so` 时警告核对报告）。删除清单与保留原因计数见 `report.json` 的 `optimize` 段，覆盖率分母为优化后方法数。运行时动态拼接/解密或外部配置中的名字无静态痕迹，任何档位都无法证明不存在，此残余风险靠 `off` 规避。任一 DEX 优化后无法安全重写时该 DEX 保持原样并警告 |
| `dexEncrypt.enabled` | `false`（默认）/ `true`；CLI `--dex-encrypt` 等价开启 | DEX 整包压缩加密抽取（§3.6）：默认使用 `standalone-shell` 双入口独立壳，将含主 DEX 在内的全部 `classes*.dex` 抽进 `assets/shield.dat`、桥接 DEX 成为唯一 `classes.dex`；开启时必须提供 `--bridge-dex` 与 `--native-lib-dir` |
| `dexEncrypt.skipProcesses` | 列表，默认空 | 跳过 `shield.dat` 解密挂载的辅助进程名或 `:suffix`（如 `:push`、`:webview`）；隔离进程（`Process.isIsolated()`）始终自动跳过 |
| `dexEncrypt.entryMode` | `standalone-shell`（默认）/ `provider`（已弃用）；CLI `--dex-entry-mode` 等价 | `standalone-shell` 为默认双入口独立壳：Manifest 的 `appComponentFactory` 与 Application `name` 改写为壳入口、原值存入 meta-data，API 28+ 由 `StubAppComponentFactory` 挂载并委托原工厂/Application，API 24-27 由 `StubApplication` 降级挂载。`provider` 为旧版 `ShieldProvider` 兼容模式（仅抽取 `classes2.dex` 起次级 DEX，主 DEX 保留明文） |
| `vmp.enabled` | `true`（默认）/ `false` | `false` 时不选中、不虚拟化任何方法并给出警告；重打包、签名照常，显式传入的 bridge dex / native 库仍注入 |
| `vmp.scope` | `core` / `app` / `all`（无配置文件时默认 `core`；配置文件省略时仅按 `rules` 生效） | 控制入选基线与 `core` 自动 UI/生成代码排除开关 |
| `vmp.rules.annotations` | 列表，默认空 | 按注解选方法，见 §5.2（`core` 下可穿透自动 UI 排除） |
| `vmp.rules.include` | 列表，默认空 | 入选/追加范围，见 §5.2 |
| `vmp.rules.exclude` | 列表，默认空 | 排除范围，优先于一切选中与 `scope` |
| `vmp.skipTrivial` | `true`（默认）/ `false` | `true` 时自动跳过 `ACC_SYNTHETIC`/`ACC_BRIDGE`、空 `return-void`、常量返回、简单字段 getter/setter 与单次调用转发等极小方法（记为 `TRIVIAL_METHOD`），避免无收益的 JNI 往返开销 |
| `vmp.skipHotUi` | `true`（默认）/ `false` | `true` 时自动跳过 `onDraw`/`onMeasure`/`onLayout`/`onTouchEvent`/`onBindViewHolder`/`getView`/`onAnimationUpdate`/`doFrame`/`onDrawFrame` 等每帧高频 UI 回调（记为 `HOT_UI_METHOD`），避免全量 VMP 下列表滑动与图表绘制掉帧 |
| `vmp.skipThirdParty` | `true`（默认）/ `false` | `true` 时在 `scope: all` 下默认跳过 `androidx.*`、`android.support.*`、`kotlin.*`、`kotlinx.*`、`com.google.android.material.*`、`com.google.gson.*`、`com.google.protobuf.*`、`okhttp3.*`、`okio.*`、`retrofit2.*`、`io.netty.*`、`io.reactivex.*`、`org.conscrypt.*`、`com.google.common.*`、`org.jetbrains.*` 等常见开源三方库（记为 `THIRD_PARTY_LIBRARY`）；显式 `vmp.rules.include` 或注解仍可穿透入选 |
| `vmp.skipUnsupported` | `true`（默认）/ `false` | `true` 时无法虚拟化的选中方法跳过、保留原字节码、原因写入 `report.json`；`false` 时字节码降级阶段失败整单报错（适合 CI 要求选中即保护），但资格校验跳过（构造器/clinit、native/abstract、寄存器超限、不支持指令等）与整 DEX 跳过（索引溢出、不支持的 DEX 特性）两种取值下都只跳过记录 |

```bash
# 最简加固（无配置文件，默认 scope=core）
shield-cli protect \
  --input app.apk \
  --bridge-dex dist/bridge/vmp-bridge.dex \
  --native-lib-dir dist/native \
  --keystore release.p12 \
  --ks-pass env:SHIELD_KS_PASS \
  --ks-key-alias release

# 切换 scope（如整包全量或本包含 UI 全量）或临时追加排除
shield-cli protect --input app.apk --scope all --exclude 'com.example.legacy.*' ...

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

# 交互式补齐：stdin 为终端时，所有确认都在开跑前一次完成——
# 缺失的 input / keystore / 库口令与私钥口令（隐藏输入，私钥口令
# 提前询问、留空同库口令）/ alias（从 keystore 列出选择）逐项
# 提示，dist/ 预编译产物自动探测，签名材料先验证解密，然后
# 汇总清单（输入/输出/配置/scope/规则数/签名/bridge/native/
# report/mapping，覆盖与自动探测均标注）。只有实际走过交互
# 补齐时汇总后才确认一次；参数齐全的命令打印汇总后直接执行，
# 覆盖已有文件只标注不拦截。确认后全程不再打断。--yes 跳过
# 该确认，--no-bridge-dex /
# --no-native-lib-dir 关闭自动探测；非终端不提示、缺参报错，
# --no-interactive 显式关闭。
shield-cli protect

# 检查加固产物与载荷段信息
shield-cli inspect --input app-protected.apk

# 校验 APK v2/v3 签名完整性
shield-cli verify --input app-protected.apk
```

配置文件示例（完整注释版见 `shield-config.example.yaml`）：

```yaml
version: 1
abiFilter: auto
optimize: off
dexEncrypt:
  enabled: false

vmp:
  enabled: true
  scope: all
  rules:
    annotations:
      - com.example.app.VmpProtect
    include:
      - com.example.app.security.Signer#sign(*)
      - com.example.app.risk.*
    exclude:
      - com.example.app.risk.HotLoop#fastCalc(*)
  skipUnsupported: true
```

后续扩展配置块（`soProtect`、`rasp`）尚未实现，
当前写入配置文件会按未知键报错。`dexEncrypt` 支持 `enabled`、`minRatio` 与 `entryMode` 子键，未知子键报错。
`minRatio`（默认 `0.5`，合法范围 `0.0..=1.0`）仅在已弃用 `provider` 分支下作为次级 DEX 字节
提取率门禁（`standalone-shell` 整包抽取不走此门禁）：实际提取率低于阈值时 protect fail-fast，错误中列出
实际提取率、被豁免的 DEX 路径与 `truncated_frontier` 审计信息；
确需放行时显式调低该值。

> 威胁模型说明：`SHIELD_PRIVATE_PEPPER_HEX` 仅将发布版 `.so` 绑定到构建/CI 环境并提高离线提取成本，并非针对完整反汇编的不可提取秘密。
