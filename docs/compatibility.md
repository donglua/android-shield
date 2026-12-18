# 兼容性边界与适配说明

本文档说明 `android-shield` 在 Android 系统版本、CPU 架构、语言特性、MultiDex、性能资源及应用商店合规方面的支持范围与已知边界，供集成评审、规则配置与故障排查参考。总体架构见 [系统总体架构](architecture.md)。

## 1. Android 系统版本与厂商 ROM

| 项目 | 支持范围与行为 | 说明 |
| :--- | :--- | :--- |
| **最低系统版本** | Android 7.0（API 24）及以上 | 采用纯 Rust APK Signature Scheme v2/v3 签名，不生成旧式 v1（JAR）签名 |
| **高版本系统** | Android 7.0 至 Android 16+（API 24–37+） | 默认基线（`Core + Dex-VMP`）仅依赖标准 DEX、标准 JNI 与标准 APK 签名规范，严格零 ART/Bionic 私有结构与 `@hide` API 依赖；若启用可选 DEX 方法抽取或 SO 自定义装载扩展引擎，按各自支持矩阵单独声明兼容范围 |
| **厂商定制 ROM** | HyperOS、EMUI / HarmonyOS 兼容层、ColorOS、OriginOS、OneUI | 不替换 `Application`，不使用 `RWX` 可执行内存，受 ROM 魔改影响极低 |
| **16 KB 页大小设备** | 壳体原生支持（Android 15 及以上） | 64 位 `libshield.so`（`arm64-v8a` / `x86_64`）编译强制启用 `-Wl,-z,max-page-size=16384` 且全部未压缩 64 位 `.so` 按 16 KB 文件偏移对齐；历史 32 位 `.so`（`armeabi-v7a` / `x86`）维持常规 4 KB 对齐；原包自带的非 16 KB 第三方 `.so` 保留原内容不破坏，详见第 2.1 节 |

> 若业务确有兼容 Android 5.0–6.0（API 21–23）的历史设备需求，需在 `shield-apk` 扩展可选的 v1 签名模式，默认基线不启用。

## 2. CPU 架构（ABI）

- **标准支持架构**：默认预编译 `arm64-v8a` 与 `armeabi-v7a`。
- **ABI 严格匹配策略**：
  - 原 APK 含有 `lib/<abi>/` 目录时，仅向其已存在的 ABI 目录注入对应 `libshield.so`，不额外新增无关 ABI，避免干扰系统的 32/64 位进程选择。
  - 原 APK 不含任何 `.so`（纯 Java / Kotlin 应用）时，默认（`abiFilter: auto`）同时注入 `arm64-v8a` 与 `armeabi-v7a`；若在 YAML 中设置 `abiFilter: arm64-only`，则仅注入 `arm64-v8a`，避免为纯 64 位分发应用引入额外的 32 位 `.so` 体积。
- **x86 / x86_64 模拟器与云手机**：
  - 具备 ARM 转译层（如 `libndk_translation` / `libhoudini`）的环境可直接运行 ARM 架构产物。
  - 纯 `x86_64` 无转译环境需额外编译并打包 `x86_64` 目标的 `libshield.so`（C/C++ 运行时源码无需改动）。若输入 APK 包含 `lib/x86_64/` 而 CLI 未内置对应库，打包阶段应显式报错提示，避免运行期出现 `UnsatisfiedLinkError`。
- **后续 RASP 阶段注意事项**：引入内联 `SVC #0` 系统调用后，需按 `aarch64`、`arm`、`x86_64` 分别维护系统调用号与汇编指令，并在 ARM 转译环境中单独回归测试。

### 2.1 第三方非 16 KB `.so` 的兼容边界

Android 15 及以上的 16 KB 要求分为「ZIP 容器偏移对齐」与「ELF 内部 `PT_LOAD` 段对齐」两层：

- **不影响现有 `.so` 加载**：对 `STORED` 状态的第三方 4 KB `.so` 执行 16 KB ZIP 偏移对齐后，因 16 KB 为 4 KB 的整数倍，在 4 KB 页设备上可正常加载；原为 `DEFLATED` 压缩的 `.so` 会保留压缩属性不强制展开，不额外增大包体积。
- **不改写第三方 ELF 二进制**：已编译的 4 KB 第三方 `.so` 无法通过离线修改头部安全转为 16 KB，若在真 16 KB 页设备上运行或提审 Google Play，需由原库提供方使用 `-Wl,-z,max-page-size=16384` 重新编译链接（Android 15+ 系统对含 4 KB 库的旧应用提供兼容模式回退）。
- **内置巡检与告警**：加固与 `inspect` 过程会自动扫描原 APK 中全部 `arm64-v8a` `.so` 的 ELF `PT_LOAD` 对齐状态，默认仅在 `report.json` 中告警列出非 16 KB 第三方库而不阻断打包；需要上架前强校验时可显式开启 `--strict-16kb`。

## 3. 语言特性、字节码与框架生态

| 类别 | 兼容状态 | 边界说明与处理建议 |
| :--- | :--- | :--- |
| **Kotlin 特性（协程、inline、data class）** | 完全支持 | 作用于最终 DEX 层，兼容协程状态机及各类合成方法 |
| **AndroidX / Jetpack Compose UI** | 系统强制排除，不虚拟化 | `androidx.*` 全部包（含 `androidx.compose.*`）与业务 `@Composable`（按 `Composer` 参数、`@Composable` 注解与 `ComposableSingletons` 合成类识别）内置强制排除，与 `scope` 及规则来源无关，显式 `include` 也不覆盖。restartable 函数与 slot table 状态读写留在明文 DEX；`report.json` 的 `coverage.androidx_excluded_methods` 记录命中规则但被 AndroidX 排除的方法数，`coverage.compose_excluded_methods` 记录业务 `@Composable` 的对应计数。`scope: core` 下其余 UI 组件（`Activity`/`Fragment`/`View`/`Dialog`/`Adapter`/`ViewHolder`/`ViewBinding`/`Application` 及其内部类）与生成代码（含 Dagger/Hilt/`*$serializer`）另由跨 DEX 继承树自动排除并计入 `auto_excluded_methods`（显式 `@VmpProtect` 注解可穿透）；需保护 UI 可切 `--scope app`，但 UI 热路径强制排除（下一行）在所有 `scope` 下生效、不可切回 |
| **UI 热路径（measure/layout/draw、分页与列表绑定、生命周期入口）** | 系统强制排除，不虚拟化 | 与 `scope` 及规则来源无关，显式 `include` 与注解打标均不覆盖：ConstraintLayout solver 内部类被 R8 改名后按 `androidx.constraintlayout.*` 种子的有界引用闭包（深度上限 8，只进已定义类）整类排除并计入 framework 桶；pager/recycler adapter、ViewHolder、LayoutManager、ItemDecoration、`CoordinatorLayout$Behavior` 与 binding 生成类整类排除；`View`/`Fragment`/`Activity` 子类仅框架入口签名（measure/layout/draw/scroll/触摸/attach、生命周期）排除，类内其余业务方法仍可虚拟化。`report.json` 的 `coverage.hotpath_excluded_methods` 记录命中规则但被此排除的方法数（未选中数的子集；solver 部分同时在 framework 桶，UI 入口部分在自有明文桶），`coverage.hotpath_examples` 给至多 20 条排除样例签名供审计；传 `--r8-mapping` 时改名的 AndroidX 内部类按原名直接命中强制排除 |
| **Flutter 框架与插件** | 系统强制排除，不虚拟化 | `io.flutter.*` 全部包（embedding、plugin-common 通道编解码、PlatformView/纹理、`io.flutter.plugins.*` 注册类）与任意包下实现 `FlutterPlugin`、`ActivityAware`、`MethodChannel$MethodCallHandler`、`PlatformViewFactory` 的类（第三方插件、宿主通道 handler，含经子接口/插件基类传递与 `$*` 内部类）内置强制排除，与 `scope` 及规则来源无关，显式 `include` 也不覆盖；按跨 MultiDex 继承闭包识别，结合 `--r8-mapping` 原名。框架热路径（每帧 VSYNC、PlatformView 合成、文本输入、无障碍桥、通道编解码）与引擎回调留在明文 DEX；`report.json` 的 `coverage.flutter_excluded_methods` 记录命中规则但被此排除的方法数。Dart 业务代码在 AOT 产物中、不在 DEX 内，不在此列 |
| **R8 / ProGuard 混淆产物** | 完全支持 | 传入 `--r8-mapping` 可将 `include/exclude` 中的原始类/方法名解析为混淆后符号；若使用 `rules.annotations`，R8 需保留注解类与 `-keepattributes RuntimeVisibleAnnotations`；同时注意为目标受保护方法保留防内联规则，避免被 R8 直接内联进调用方导致方法消失 |
| **反射与注解框架（Retrofit、Room、Dagger、Gson）** | 完全支持 | 原类名、方法签名、修饰符与运行时注解均保留在 DEX 中，外部反射与注解读取无感知 |
| **多进程与后台线程** | 完全支持 | 初始化阶段已缓存应用 `ClassLoader`，子线程与 Native 附着线程均可正常解析业务类 |
| **同步方法与同步块（`synchronized`）** | 支持虚拟化 | dx/D8 把 synchronized 方法编译为 `monitor-enter`/`monitor-exit` 块并清除 `ACC_SYNCHRONIZED` 标志，方法级与块级在 DEX 中不可区分；含 monitor 指令的方法可虚拟化，解释器以 MonitorEnter/MonitorExit 执行并在帧退出时兜底释放（等价回归覆盖四种同步形态）。若 DEX 中保留 `ACC_SYNCHRONIZED` 标志（其他生产者），stub 不改 access flags，由 ART 进出 Stub 自动管理锁 |
| **构造函数（`<init>`）** | 自动跳过 | ART 字节码校验器强制要求 `<init>` 内直接执行 `invoke-direct` 调用父类或同类构造，Phase 1 由资格校验自动跳过并记入报告 |
| **`invoke-custom` / `invoke-polymorphic`** | 自动跳过 | 高 `minSdk` 下部分 Java 8+ 动态调用指令，遇到时自动跳过该方法，避免运行时异常 |
| **强依赖调用栈深度的方法** | 不建议纳入规则 | 进入 VMP 后 Java 调用栈会多出一层 `VmpRuntime.exec*`，且目标方法行号信息已擦除；依赖固定 `getStackTrace()[N]` 索引的逻辑应通过 `exclude` 排除 |
| **打破双亲委派的插件化框架** | 需隔离处理 | 宿主与动态插件若各自独立加固，需避免桥接类名与静态运行时状态冲突；后续通过桥接包名随机化与按 `ClassLoader` 隔离实例支持 |

## 4. MultiDex 与 DEX 版本边界

1. **64K 方法数上限**：
   - `vmp-bridge.dex` 追加为独立 `classes{N+1}.dex`，不占用原主 DEX 的方法数配额。
   - 被改写方法所在的源 DEX 仍需按需新增 `VmpRuntime` 与 `Float`/`Double` 位转换的 `method_ids` / `type_ids` / `proto_ids` 引用（完整契约 13 方法 + 5 类型，实际按签名选档注入子集）；**Pass 1 资格校验**在改写前精确核查源 DEX 剩余槽位，若已逼近 `65535` 上限则自动跳过该 DEX 并在 `report.json` 给出拆分告警，防止产出越界文件。
2. **DEX 加密抽取（`dexEncrypt`，默认关）**：
   - 默认采用 `standalone-shell` 双入口独立壳：将含主 DEX 在内的全部 `classes*.dex` 压缩加密进 `assets/shield.dat` 并从 APK 移除，桥接 DEX 作为唯一 `classes.dex`，改写 Manifest 的 `appComponentFactory`（API 28+ `StubAppComponentFactory`）与 `application@name`（API 24-27 `StubApplication`）并将原值存入 `<meta-data>`；启动时解密并挂载原 DEX（API 26 `InMemoryDexClassLoader(ByteBuffer, ClassLoader)` 逐缓冲区内存装载并按序合并 `dexElements`，API 27–28 `InMemoryDexClassLoader(ByteBuffer[], ClassLoader)`，API 29+ `InMemoryDexClassLoader(ByteBuffer[], String, ClassLoader)`；API 24/25 经私有 code cache 文件 + `PathClassLoader` 替换挂载）。旧版 `ShieldProvider` 入口已退居弃用状态，仅在显式配置 `entryMode: provider` 时启用。机制与边界见 `docs/architecture.md` §3.6。
   - `Application` 子类、`AppComponentFactory` 及其传递引用闭包（超类/接口、字段与签名类型、注解、内部类、启动方法代码引用，深度≤6/总量≤8192 类）在 Provider 前被系统加载/验证：定义闭包内类的次级 DEX 自动豁免抽取并保留明文（`report.json` `dex_encrypt.exempted[]` 明示，豁免 DEX 不进解密载荷），其余次级 DEX 照常加密，保留 DEX 重编号连续防断号；`initOrder >= 2147483647` 的 Provider 同等豁免闭包，更低者只警告；全部次级 DEX 被豁免（加密数为 0）或启动类未定义时报错不产出产物。Known Gap：反射触达类静态扫描不到。`minSdk >= 21` 时 `multiDexKeepProguard` 被 AGP/D8 忽略、`-keep` 不控制分包，不要靠它把启动类挪进主 DEX（构建侧 DEX 布局优化为 AGP 8+ Baseline/Startup Profile，可选）。attach 阶段反射触达的类可能位于被抽取 DEX；`dexElements` 合并依赖灰名单反射，未来 Android 版本收紧时显式报错。多 Android 版本真机矩阵尚未验证，启用前应在目标版本与厂商 ROM 实测冷启动、其他 Provider 顺序与多进程场景。规划：精准 Boot DEX 闭包剥离；`AppComponentFactory` 入口仅 API 28+，`minSdk` 24 需保留豁免/Boot DEX 低版本降级。
3. **DEX 格式版本**：
   - 完整支持主流 AGP / D8 产出的 **DEX v35–v40** 单文件格式。
   - Android 15 及以上引入的 **DEX v41 多容器单文件格式**（多个 DEX 合并存放于同一文件中）在当前基线中会显式识别并拒绝处理，留待后续阶段扩展支持。

## 5. 性能与资源边界

- **执行耗时约束**：标准 JNI 解释器的执行速度约为 ART JIT/AOT 的 1/20 至 1/100。
  - **推荐纳入 VMP**：签名计算、加解密协议、鉴权校验、核心风控、License 验证等低频高价值逻辑（单次耗时通常在微秒至毫秒级）。
  - **禁止纳入 VMP**：UI 布局绘制、列表滑动回调、音视频编解码、高频行情计算循环等热路径，避免引起掉帧或 ANR。
- **JNI LocalRef 上限**：低版本 Android 7 对单线程局部引用表容量较为敏感。运行时通过 `VReg` 别名引用计数与确定性 `DeleteLocalRef` 回收机制，保证高频循环与深层调用不触发 LocalRef 表溢出。
- **包体积增量**：增量由四部分构成，`protect` 控制台与 `report.json` 的 `sizes` 字段逐项给出（原包/产物/各部分增量）：
  - **未改动条目零增量**：原 APK 的原生库、资源、assets 等未改动 `DEFLATED` 条目原样复制其压缩流，不重新压缩；被改写的 DEX 使用动态 Huffman DEFLATE 重压，与原工具链压缩率同级。此前全量重压（固定 Huffman）会让压缩条目整体膨胀约一到两成，是大包增量的主要来源，已消除。
  - **VMP 载荷 `assets/shield.dat`**：与被虚拟化方法总量成正比，AEAD 密文不可压缩、强制 `STORED`；规则覆盖面越大增量越大。只保护低频高价值逻辑时通常为 KB 到低 MB 量级；默认规则收窄到核心业务包（排除 UI 层与生成代码），显式 `--include` 扩到全包时可达数 MB 至十余 MB。VMP 段明文先压缩再加密列为后续优化；抽取 DEX 段已先 LZ4 压缩（无收益时原文，DEFLATE 保留向后兼容）再加密，运行时含对应解压实现；多段解密与解压最多 4 线程并行。
  - **运行时注入**：`libshield.so` 按原 APK 已有 ABI 注入（不新增 ABI、不重复打包），构建脚本 strip 后单 ABI 约百 KB 量级；`vmp-bridge.dex` 数 KB。开启 `dexEncrypt` 时次级 DEX 条目被移除、其压缩加密段计入载荷（`sizes.extracted_payload_bytes`，已含在 `payload_bytes` 内），总体积变化以 `sizes` 为准。
  - **容器开销**：ZIP 头、对齐填充与 v2/v3 签名块，KB 量级。
  - 合理预期：窄规则（核心方法）增量在 1 MB 以内；默认核心包规则增量主要由载荷决定，以 `sizes.payload_bytes` 与 coverage 为准评估是否进一步收窄或扩大。

## 6. 应用商店合规与第三方集成

- **商店审核合规**：
  - 不动态下载或释放外部可执行代码（所有 DEX 与 `.so` 均静态打包于安装文件内）。
  - 默认基线不调用系统非公开 API；可选 `dexEncrypt` 的 `dexElements` 合并使用灰名单反射（见 §4），启用时需自行评估目标商店与系统版本政策。不采集设备隐私标识，原生满足 16 KB `.so` 页对齐规范。
  - Google Play 新应用发布要求使用 **AAB** 格式，当前基线支持 APK，AAB 输入输出在第二阶段补齐。
- **热修复框架（Tinker / Sophix 等）**：若补丁对比依赖原基线 DEX，应在加固前保留基线映射，或排除频繁热修的业务类进入 VMP 规则。
- **多壳叠加**：不建议将本工具与第三方整体 DEX 加密壳叠加使用（尤其是篡改 `ClassLoader` 或拦截 APK 资源读取路径的壳），避免载荷读取失效或符号冲突；多引擎复合保护应使用平台内置的 DEX / SO 扩展 Pass 统一编排。

## 7. 配置规则前排查清单

为目标应用编写 `shield-config.yaml` 前，按以下顺序核对可避开绝大多数兼容性问题：

1. 核对目标应用的 `minSdkVersion >= 24`，并检查原 APK `lib/` 目录包含的 ABI 列表。
2. 检查目标保护方法是否已被 R8 内联或裁剪，必要时为关键类或入口方法补充 ProGuard / R8 keep 规则。
3. 排查目标方法是否位于渲染/音视频/大循环热路径，或强依赖精确 Java 调用栈层数，存在上述情况的通过 `exclude` 排除。
4. 加固完成后检查 `report.json` 中的跳过方法清单，确认核心受保护方法均已实际生效，并保留 `vmp-mapping.txt` 用于线上崩溃排查。

## 8. 真实格式兼容矩阵

下表按「已覆盖 / 已修复 / 明确不支持（报错清晰）」记录真实工具产物与
边界形态的处理。夹具原则：格式细节以真实工具（keytool、OpenSSL、
aapt2、apksigner、smali）产物为准，独立实现生成的夹具只作补充，
避免实现与夹具犯同一错误互相掩盖。

### 8.1 DEX

| 项目 | 状态 | 说明 |
| :--- | :--- | :--- |
| DEX v35–v40 | 已覆盖 | 主流 AGP/D8/R8 产物；v41 多容器明确拒绝（`UnsupportedVersion`） |
| map_list 异常顺序/重复 | 已覆盖 | 按 type_code 查找不依赖顺序；重复 section 明确报错；map_list 尺寸先按文件长度校验再分配 |
| debug_info / annotation 边界 | 已覆盖 | 计数先按剩余字节校验；未知 encoded_value 类型明确报错 |
| call_site / method_handle | 已覆盖 | 解析与重映射；`invoke-custom` 等方法按资格校验跳过 |
| hiddenapi 段（0xF000） | 明确不支持 | 检测到即跳过该 DEX 虚拟化并在 report 标注，不静默改写 |
| 超大字符串表 / 64K 溢出 | 已修复 | 桥接符号按需注入；字符串表溢出先回收虚拟化后无引用的字符串重试，仍溢出的 DEX 整体跳过并报告溢出表与计数，其余 DEX 继续 |
| 未配对代理字符串 | 已修复 | MUTF-8 容错解码，原始字节往返保留 |
| 空 DEX / 仅资源 DEX | 已覆盖 | 0 class_defs 正常解析；无方法可选时不注入载荷 |
| 非规范 ULEB128 | 已修复 | 5 字节内填充编码容忍（与 ART 一致，热修复/补丁工具产物可处理），写回规范化；溢出与截断明确报错 |
| hiddenapi 段 / 未知 map section | 明确不支持 | 整 DEX 跳过并记 `UNSUPPORTED_DEX_FEATURE`，不静默丢段 |
| 标识符未配对代理 | 明确不支持 | 类型描述符/成员名/shorty 含孤代理时整 DEX 跳过，避免身份键碰撞改写；字符串常量不受影响 |
| 畸形 encoded_value / map_list / type_list | 已修复 | value_arg 按类型限宽、分配前按剩余字节限界，畸形输入报错而非 panic |

### 8.2 APK / ZIP

| 项目 | 状态 | 说明 |
| :--- | :--- | :--- |
| split APK / `.apks` 捆绑包 | 明确不支持 | Manifest `split`/`configForSplit` 检出即拒绝并说明；无 Manifest 拒绝 |
| minSdk < 24 | 明确不支持 | 检出即拒绝（产物仅 v2/v3 签名） |
| 签名块未知 pair（渠道/source stamp/dependency info/v3.1） | 已修复 | 重签不保留，report warnings 明示 pair ID 与字节数，需事后重写 |
| apksigner 签名包 verify | 已修复 | signed_data 尾部空元素兼容；RSA-PKCS1 与 ECDSA P-256/SHA-256（`0x0201`）可验，RSA-PSS 等其余算法报 `UnsupportedSignatureAlgorithm` |
| ZIP64 | 明确不支持 | 哨兵值拒绝；未溢出的 ZIP64 extra 在重打包时剥离，避免陈旧 size/offset |
| 压缩方法 | 已覆盖 | STORED/DEFLATED；其他方法报错带条目名与 method id；不可压缩条目回退 STORED（DEX 除外） |
| data descriptor / zip comment | 已覆盖 | 以中央目录为准读取；comment 重打包丢弃 |
| v1 签名残留 | 已覆盖 | `MANIFEST.MF`/`*.SF`/`*.RSA`/`*.DSA`/`*.EC`/`SIG-*` 过滤，保留 `META-INF/services` 等 |
| native lib 16 KB 对齐 | 已覆盖 | 64 位 STORED `.so` 16 KB ZIP 对齐 + ELF PT_LOAD 审计；`extractNativeLibs=false` 且 `.so` 为 DEFLATED 时 report 告警 |
| useEmbeddedDex | 已修复 | 检出时 report 告警（stored DEX 为 4 字节对齐） |
| 大文件 / assets | 部分覆盖 | 全内存处理，数百 MB 包内存峰值约为包体数倍；未改动 DEFLATED 条目已原样复制压缩流不重压（见 §5） |

### 8.3 Keystore

| 项目 | 状态 | 说明 |
| :--- | :--- | :--- |
| JKS（真实 keytool） | 已修复 | 完整性摘要编码、EncryptedPrivateKeyInfo DER 包裹、中文 alias、库/私钥异口令均以真实 keytool 夹具回归 |
| PKCS#12（keytool 现代 / OpenSSL 现代与 legacy） | 已覆盖 | PBES2 与 legacy PBE、SHA-1/256/512 MAC；空口令两种编码（空字节与裸终止符）均可读；证书链按 issuer→subject 拼装，多 alias/受信证书不混入 |
| PEM PKCS#8 明文/加密、传统 RSA PRIVATE KEY | 已覆盖 | 真实 OpenSSL 产物验证；传统 PEM 加密与 DSA 等 label 明确报不支持；`EC PRIVATE KEY`（SEC1，限 P-256）已支持 |
| EC 密钥 | 已覆盖（限 P-256） | PKCS#8/SEC1 PEM、PKCS#12、JKS 均可载入，派生公钥与叶证书 SPKI 匹配校验；P-384 等其他曲线明确报不支持，P-256 + SHA-512 组合拒绝（仅 `0x0201` SHA-256） |
| 多 alias | 已覆盖 | 按 alias 选择；交互模式列出编号选择，唯一 alias 自动选 |

## 9. 覆盖率报告怎么读

`protect` 控制台的 coverage 行与 `report.json` 的 `coverage` 对象口径一致：

| 字段 | 含义 |
| :--- | :--- |
| `total_methods` | 全部 DEX 中定义的方法总数（direct + virtual） |
| `selected_methods` | 被生效规则（include/exclude/默认包规则）选中的方法数 |
| `protected_methods` | 实际虚拟化并写入载荷的方法数 |
| `framework_methods` | 框架桶：全部定义方法中属内置框架代码（运行时桥接、AndroidX、Compose、Flutter/插件胶水）的方法数，命中规则与否都计入；框架体积不进自有代码分母 |
| `own_methods` | 自有代码分母：`total - framework` |
| `own_virtualized_methods` / `own_virtualized_percent_of_own` | 自有方法中实际虚拟化数及占自有代码比例；评估保护面先看这个，不看整包占比 |
| `own_plaintext_methods` / `own_plaintext_percent_of_own` | 自有方法中仍留明文 DEX 的数及占比，即自有代码的残余暴露面 |
| `own_extracted_methods` | 自有未虚拟化方法中位于抽取加密 DEX 内的数；`framework + own_virtualized + own_extracted + own_plaintext = total` |
| `protected_percent_of_total` | `protected / total`：整包虚拟化占比，分母含框架体积，仅作参考 |
| `protected_percent_of_selected` | `protected / selected`：选中方法的成功率，低说明规则选到了大量不可虚拟化方法 |
| `extracted_methods` / `extracted_percent_of_total` | 未虚拟化但位于抽取加密 DEX 内的方法数及占比（`dexEncrypt` 关闭时为 0） |
| `plaintext_methods` / `plaintext_percent_of_total` | 未虚拟化且留在明文 DEX 条目中的方法数及占比；`protected + extracted + plaintext = total` |
| `per_dex[].extracted_dex` | 该 DEX 是否已被抽取移除（其未虚拟化方法计入 `extracted_methods` 而非明文） |
| `per_dex[].exempted_dex` / `dex_encrypt.exempted[]` | 该次级 DEX 是否因定义启动类（Application/AppComponentFactory 及其层级）被豁免抽取、保留明文，及豁免原因；其未虚拟化方法计入明文 |
| `skipped_methods` | 选中但被资格校验/lowering 跳过的方法数，仍为明文 DEX |
| `skip_reasons[]` | 按原因聚合的跳过计数与示例签名；`CONSTRUCTOR_OR_CLINIT` 与 `NATIVE_OR_ABSTRACT` 是结构性跳过，`UNSUPPORTED_OPCODE`（含 invoke-custom 等）是覆盖率损失的主要来源 |
| `not_selected_methods` | 未被规则选中的方法数（规则外或被 exclude） |
| `androidx_excluded_methods` | 命中规则（且未被用户 `exclude`）但被内置 AndroidX（`androidx.*`）排除的方法数（`not_selected_methods` 的子集） |
| `compose_excluded_methods` | 命中规则（且未被用户 `exclude`）但被内置 Compose 排除的业务 `@Composable` 方法数（`not_selected_methods` 的子集；`androidx.*` 包内计入上一项） |
| `flutter_excluded_methods` | 命中规则（且未被用户 `exclude`）但被内置 Flutter 排除（`io.flutter.*` 及 Flutter 插件入口接口实现类）的方法数（`not_selected_methods` 的子集） |
| `hotpath_excluded_methods` / `hotpath_examples` | 命中规则（且未被用户 `exclude`）但被内置 UI 热路径排除（ConstraintLayout solver 引用闭包、adapter 整类、View/Fragment/Activity 入口签名）的方法数（`not_selected_methods` 的子集）及至多 20 条样例签名 |
| `auto_excluded_methods` | `scope: core` 下被跨 DEX UI 继承树或生成代码自动排除的方法数（`not_selected_methods` 的子集） |
| `per_dex[]` | 按 DEX 条目拆分的同一组计数，定位某个 DEX 覆盖异常时看这个 |

`report.json` 的 `dex_encrypt` 对象口径如下（保留全部既有字段，向后兼容）：

| 字段 | 含义 |
| :--- | :--- |
| `enabled` | 是否启用 `dexEncrypt` |
| `entry_mode` | 生效的入口模式：`standalone-shell`、`provider`，未启用时为 `null` |
| `total_dex_count` | 输入 APK 中原始 `classes*.dex` 总数（含主 `classes.dex`） |
| `secondary_dex_count` | `extracted` 与 `exempted` 中非主 DEX（`dex != "classes.dex"`）的数量；例如 `standalone-shell` 处理 `["classes.dex", "classes2.dex"]` 时为 `1`（`total_dex_count` 为 `2`） |
| `extracted_dex_count` | `extracted[]` 条目数（`standalone-shell` 含主 `classes.dex`，`provider` 仅含次级 DEX） |
| `exempted_dex_count` | `exempted[]` 条目数 |
| `encryption_rate_percent` | `standalone-shell` 模式下为 `extracted_dex_count / total_dex_count * 100`（反映全部原始 DEX 的抽取加密比例）；`provider` 模式下为 `extracted_secondary / secondary_dex_count * 100`（反映次级 DEX 抽取比例，与 `dexEncrypt.minRatio` 语义一致，不混入主 `classes.dex`）；分母为 `0` 时固定为 `0.00` |

判断顺序：先看三桶——框架排除多少、自有虚拟化占自有代码多少、自有明文还剩多少（`own_plaintext_methods`）；整包占比被框架体积灌水，不作保护面判据。`dexEncrypt` 开启后自有明文应只剩主 DEX 与豁免 DEX 的未虚拟化部分；偏低时看
`selected_methods` 是否过小（规则太窄或 `auto_excluded_methods` 较多，可按需切 `--scope app`/`all`）还是 `skipped_methods` 过大（规则
选到了不可虚拟化代码），再按 `skip_reasons` 的 Top 原因决定收窄规则、
接受明文还是等待对应指令支持。`androidx_excluded_methods`、`compose_excluded_methods`、`flutter_excluded_methods`、`hotpath_excluded_methods` 与 `auto_excluded_methods` 单独列出是为了
区分「规则没选」与「内置排除」。

批量样本评估用 `scripts/sample-matrix.sh <样本目录> --keystore ...`：对
目录内每个 APK 逐个 protect + verify，输出每样本的虚拟化占比、跳过数、
AndroidX/Compose 排除数与 Top 跳过原因，并汇总总覆盖率与 `summary.json`；任一样本
失败时退出码非零。用法见脚本 `--help`。
