# android-shield

`android-shield` 是面向 Android 应用（`minSdk >= 24`）的独立安全加固工具套件，不依赖目标项目的 Gradle 构建体系，可直接对成品 APK 执行后处理加固。

项目采用「主机端全 Rust + 设备端运行时 C/C++（直连 NDK / OLLVM Clang）」混合架构，兼顾工具链分发效率与 Native 层二进制防护强度。

**主机端不用 Java**：DEX 解析与重写、VMP IR 降级、APK 对齐重打包、v2/v3 签名全部由纯 Rust 单二进制 `shield-cli` 完成，`protect` / `inspect` / `verify` 不依赖 JVM、JDK、Gradle 或 Android SDK，也不要求改目标工程的构建配置——给它成品 APK 和预构建的运行时产物即可加固。设备端只有极简 Java 桥接（预编译为 `vmp-bridge.dex`）与 C++ 运行时；仅从源码重编桥接 DEX 时才需要 JDK。

## 文档索引

- [系统总体架构](docs/architecture.md)：总体分层设计、Pass 流水线、`SHLD` TLV 载荷协议、双端协作方式与工程约束。
- [`shield-dex` 技术规格](docs/shield-dex.md)：纯 Rust DEX v35–v40 解析、ART 校验不变量、10 类索引重映射清单、VMP IR 抽取与 Stub 字节码生成规范。
- [`shield-apk` 技术规格](docs/shield-apk.md)：纯 Rust ZIP 4 B / 16 KB 对齐重打包、APK Signature Scheme v2/v3 二进制格式、密钥库加载与验证规范。
- [兼容性边界与适配说明](docs/compatibility.md)：Android 版本、ABI、语言框架特性、MultiDex、性能资源与商店合规边界及规则排查清单。
- [VMP 虚拟化完整性审计](docs/vmp-audit.md)：Dalvik 指令覆盖矩阵、语义边角、性能与风险分级。
- [规则系统](docs/rules.md)：当前 YAML 规则语法、求值优先级、内置排除层、mapping 原名还原、effective rules 与命中计数审计，及规划中的统一规则 IR / keep DSL 子集（标注已实现与规划中）。
- [架构决策记录（ADR）](docs/adr/README.md)：独立壳 DEX 加密、桌面端 GUI 与加固路线图范围的架构决策背景、结论及后续演变记录。

## 架构概览

| 组成部分 | 技术栈 | 核心职责 |
| :--- | :--- | :--- |
| 主机端工具链 | Rust（Cargo Workspace） | Pass 驱动加固 CLI、自研 DEX 引擎、纯 Rust APK 16 KB 对齐打包与 v2/v3 签名 |
| 协议契约 | 单源规范（`protocol/`） | 统一定义 `SHLD` 容器头、Section 类型、加密标识与规范 Opcode 编号 |
| 设备端运行时 | C/C++17（`-fno-rtti -fno-exceptions`） | Dex-VMP 标准 JNI 解释器、TLV 载荷解析、预留 OLLVM 混淆与 RASP 扩展能力 |
| Java 桥接层 | 精简 Java（预编译为 `vmp-bridge.dex`） | 加载 `libshield.so`、读取载荷并转发受保护方法调用 |

## 仓库目录规划

```text
android-shield/
├── docs/                  # 架构与模块技术规格文档
├── protocol/              # Rust 与 C/C++ 共享的单源二进制协议契约与测试向量
├── crates/
│   ├── shield-core/       # SHLD 容器、ChaCha20-Poly1305 (AEAD)、Opcode 置换与 VMP IR 模型
│   ├── shield-dex/        # 纯 Rust DEX 解析、指令解码、Stub 生成与重映射写回
│   ├── shield-apk/        # 纯 Rust ZIP 16 KB 对齐打包与 APK v2/v3 签名校验
│   ├── shield-optimize/   # 虚拟化前优化：类层次分析、无痕迹死 private 方法消除、未引用字符串清理
│   ├── shield-runner/     # CLI 与 GUI 共用的加固流水线执行层、配置解析与事件流契约
│   ├── shield-cli/        # 单二进制 CLI、Pass 调度、YAML 配置与映射报告输出
│   └── shield-gui/        # 原生桌面端 GUI（加固控制台、检查与审计、全局系统设置）
├── runtime-bridge/        # 极简 Java 桥接层（编译为 vmp-bridge.dex）
├── runtime-native/        # 模块化 C/C++17 Native 运行时（CMake + NDK / OLLVM Clang）
├── samples/               # 端到端验证用样本 APK
└── scripts/               # 协议代码生成、双 ABI 运行时编译与跨语言校验脚本
```

> 本地分阶段实施手册位于 `.local/` 目录（已在 `.gitignore` 中忽略，不随仓库提交）。

## 当前状态

主机端流水线已打通：单源协议与纯 Rust 协议生成工具、`SHLD` TLV 容器、ChaCha20-Poly1305（AEAD + AAD + Section Nonce）、Opcode 置换；DEX 解析、规则匹配与资格判定、CFG/类型推断、VMP IR 降级与 SHLD 发射、Stub 生成、索引重映射与 DEX 序列化；APK 工作区装载、确定性对齐重打包、PEM/JKS/PKCS#12 密钥库（含加密 PKCS#8）、v2/v3 签名与自检；`shield-cli protect` / `inspect` / `verify` 已串联并有构造夹具端到端测试。设备端运行时代码已就绪：C++17 VMP 解释器覆盖 Canonical ISA v1 全集并与主机参考执行器做同向量等价回归，根密钥载荷派生与 JNI 注册（`nativeInit` + 十个 `exec*` 入口）已接线，`VmpRuntime` Java 桥接源码与双 ABI / bridge DEX 构建脚本已入仓。`vmp-bridge.dex` 与双 ABI `libshield.so` 已可在开发机用 JDK + Android SDK/NDK 构建（产物不入仓，见下文构建步骤）。已验证：真实多 DEX 样本 APK 的 protect、安装与主流程运行，keytool 生成的真实 JKS/PKCS#12，`apksigner` 交叉校验。可选的 DEX 加密抽取层（`dexEncrypt`，默认关）已落地：双入口独立壳将全部 `classes*.dex` 以 LZ4 优先压缩加密进载荷，桥接 DEX 作为唯一 `classes.dex`，API 28+ 由 `StubAppComponentFactory`、API 24–27 由 `StubApplication` 解密装载（见 `docs/architecture.md` §3.6）。已接入（待真机验收）：纯 VMP 模式 `nativeInit` 已与独立壳 `nativeMountDex` 复用同一条 `apk_mmap` 主通道（通过 `/proc/self/maps` 定位 `base.apk`；仅在路径缺失、打开/mmap 失败或条目不存在时回退 `ClassLoader`，完整性/认证失败严格 fail-closed 不回退）。尚未完成：真机矩阵（多 Android 版本与 16 KB 页大小设备，含纯 VMP `nativeInit` 直读与抽取层的多版本实机验证）与真机等价 harness（主机侧对象语义等价回归已落地：参考执行器对象堆 + 真实工具夹具 + JVM 期望值），见 `docs/vmp-audit.md` 与 `docs/compatibility.md`。

## 本地构建检查

```bash
# 协议一致性校验与跨语言 Golden 验证（Rust -> C++）
./scripts/verify-cross-lang.sh

# 单独更新/校验单源协议产物
./scripts/gen-protocol.sh --check
```

```bash
# 双 ABI libshield.so（需 Android NDK，ANDROID_NDK_HOME 指向 NDK 根目录）
./scripts/build-native.sh

# vmp-bridge.dex（需 JDK 与 Android SDK，ANDROID_SDK_ROOT 指向 SDK 根目录）
./scripts/build-bridge-dex.sh
```

两个脚本均支持 `--check` 干跑校验（只校验工具链并打印将执行的命令）。产物分别输出到 `dist/native/<abi>/libshield.so` 与 `dist/bridge/vmp-bridge.dex`，经 `shield-cli protect --bridge-dex / --native-lib-dir` 注入。
运行时日志默认在编译期剥离（Release 不带日志字符串、不链接 liblog）；调试时对两个脚本均设置 SHIELD_DEBUG_LOGS=1 可开启 logcat 输出。
RASP 反调试/反注入自检默认开启（SHIELD_ANTI_DEBUG，Release 默认 ON）；本地联调时对 build-native.sh 设置 SHIELD_ANTI_DEBUG=0 可关闭。
VMP 热点方法 Top-20 采样默认关闭（SHIELD_PROFILE_HOT，Release 默认 OFF，关闭时零开销且不链接 liblog）；对 build-native.sh 设置 SHIELD_PROFILE_HOT=1 开启后，每约 5 秒向 logcat 标签 ShieldHotProf 打印按 inclusive 总耗时排序的 Top 20（方法索引与 vmp-mapping 对应；采样表容纳 65536 个不同方法，表满后新方法的样本被丢弃并在 dump 中打印 WARNING table_full 与累计丢弃数，出现该告警时排行可能漏掉热点方法）。
每次 `protect` 生成 per-APK 随机主密钥并以随机份额槽位回填各 ABI 的 `libshield.so`（全部 ABI 库均带槽位时启用，旧库回退内建根密钥）；可选私有发版因子 `SHIELD_PRIVATE_PEPPER` 须在 `build-native.sh` 与 `protect` 两处设置同一值，原始口令不入产物。

## 加固前后的产物变化

- 被选中的方法：类与方法签名保留在 DEX 中，方法体改写为调用
  `VmpRuntime.exec*` 的桩；真实逻辑降级为 VMP 字节码，加密存入
  `assets/shield.dat`（ChaCha20-Poly1305，`STORED` 不压缩）。
- 注入文件：`lib/<abi>/libshield.so`（VMP 解释器）与
  `vmp-bridge.dex`（仅启用 VMP 时追加为 `classes{N+1}.dex`，开启 `dexEncrypt` 时成为唯一 `classes.dex`，含 `VmpRuntime`）。
- 未选中的代码（UI、AndroidX、Compose、生成代码、三方库及被跳过的方法）
  保持明文 DEX；资源、assets 与原有 native 库等未改动条目原样
  复制压缩流，不重新压缩。
- 开启 `dexEncrypt`（配置 `dexEncrypt.enabled: true` 或 CLI
  `--dex-encrypt`）后，将含主 DEX
  在内的全部 `classes*.dex` 在虚拟化改写后以 LZ4 优先压缩并加密
  进载荷的 `0x0100` 段（无收益时原文，`flags=1` DEFLATE 仅作兼容）
  并从 APK 移除，桥接 DEX 成为唯一 `classes.dex`；Manifest 改写
  为 `StubAppComponentFactory`（API 28+）与 `StubApplication`
  （API 24–27）双入口壳。开启时必须同时提供 `--bridge-dex` 与
  `--native-lib-dir`（缺失或缺少壳类时直接报错）。
- 全部 DEX 重写索引后重新对齐打包，并用提供的 keystore 重新签名
  （v2/v3）。已含 `assets/shield.dat` 的 APK 会被拒绝作为输入，
  避免二次加固。

## 运行步骤

1. 构建运行时产物：`bash scripts/build-native.sh` 与
   `bash scripts/build-bridge-dex.sh`（native 变更后需重编；
   产物带 ABI 标记，过期产物会被 protect 拒绝）。
2. 对原始 APK 运行 protect（命令见下节），口令经环境变量传入。
3. 查看控制台打印的生效规则清单与 coverage 行，及 output 同目录
   的 `report.json`（覆盖率、跳过原因、体积构成）。
4. 覆盖安装产物并验证主流程；异常时按 `report.json` 的跳过原因
   与 `vmp-mapping.txt` 定位，必要时用 `--exclude` 收窄范围。

## 最简加固命令

配置文件可选。无 `--config` 时默认 `scope` 为 `core`：按 APK manifest
包名选中应用包，内置强制排除运行时包（`com.shield.rt.*`）、AndroidX
（`androidx.*`，显式 `include` 也不覆盖）、Jetpack Compose 与 Flutter
（`io.flutter.*` 及实现 `FlutterPlugin` / `ActivityAware` /
`MethodChannel$MethodCallHandler` / `PlatformViewFactory` 的插件与宿主
handler 类）与 UI 热路径（ConstraintLayout solver 引用闭包、adapter 整类、
View/Fragment/Activity 框架入口签名，所有 `scope` 下生效），并在 `core` 下自动通过**跨 MultiDex 类继承树**排除 UI 组件
（`Activity`、`Fragment`、`View`、`Dialog`、`Adapter`、`ViewHolder`、
`ViewBinding`、`Application` 及其内部类）及生成代码（`*.R`、`*.BR`、
`*.BuildConfig`、`*.databinding.*`、Dagger/Hilt/`*$serializer`）。
`--output` 默认同目录 `<输入>-protected.apk`，`report.json` 与
`vmp-mapping.txt` 默认落在 output 同目录：

```bash
cargo run --release -p shield-cli -- protect \
  --input app.apk \
  --bridge-dex dist/bridge/vmp-bridge.dex \
  --native-lib-dir dist/native \
  --keystore release.p12 \
  --ks-pass env:SHIELD_KS_PASS \
  --ks-key-alias release
```

可通过 `--scope <core|app|all>`、`--include <glob>`、`--exclude <glob>`
（可重复）调整范围：
- `--scope app`：本包全量（含 UI），仅保留运行时、AndroidX 与 Compose 强制排除；
- `--scope all`：无 `include`/`annotations` 时选整 APK（`*`），有规则时
  只按所写规则生效；
- 传 `--include` 且未传 `--scope` 时自动切为 `all`（只保护指定规则）；
  若要在 `core` 上追加其他业务包，显式传 `--scope core --include ...`；
- `--exclude` 始终为追加语义，不会清空配置文件里已有的排除规则。
`report.json` 的 `rules_source` 与 `scope` 记录生效来源与档位，完整
配置见 `docs/architecture.md` §5。

protect 控制台先打印生效的 include/exclude 清单与 `scope`，再打印一行
coverage 摘要先报三桶：框架排除数（全部内置框架方法）、自有虚拟化
数及占自有代码比例、自有明文数及占比（另报自有抽取数），再报整包
口径（总定义/选中/虚拟化/抽取/明文/跳过与各内置排除数、Top 跳过
原因）。整包占比分母含框架体积，只作参考；保护面看自有两桶。零命中规则与 manifest
包名漂移会输出告警。`report.json` 的 `coverage` 字段含按 DEX 分项
（含 `extracted_dex` 标记）与每类跳过原因的示例签名，`dex_encrypt`
字段记录抽取的 DEX、原始/压缩字节数与 Provider authority，
`sizes.extracted_payload_bytes` 给出载荷内抽取段字节数（已计入
`payload_bytes` 与总体积）；字段口径与判读顺序见
`docs/compatibility.md` §9。批量样本评估：
`scripts/sample-matrix.sh <样本目录> --keystore ... --ks-pass env:...`
逐个 protect + verify 并汇总覆盖率表与 `summary.json`。

## 配置文件

需要自定义保护范围时，生成精简配置模板按需调整即可：

```bash
# 在当前目录生成 shield-config.yaml（已存在时拒绝覆盖）；
# 加 --input app.apk 会自动写入 manifest 包名与 DEX 子包统计注释
cargo run --release -p shield-cli -- protect --init-config [--input app.apk]

# 编辑 shield-config.yaml：按需选择 scope（core | app | all）与 rules
cargo run --release -p shield-cli -- protect \
  --config shield-config.yaml --input app.apk ...
```

示例源文件为仓库根目录 `shield-config.example.yaml`（入仓）；
生成的 `shield-config.yaml` 已加入 `.gitignore`，不会污染工作区。
系统强制排除与 `core` 自动排除均已内置，配置文件只需写 `scope`
及业务关心的少量 `annotations`/`include`/`exclude`。

终端交互运行时，所有确认都在开跑前一次完成：缺失的必填项先逐项
提示输入（输入 APK、keystore、隐藏输入的库口令与私钥口令——私钥
口令提前询问，留空表示与库口令相同——以及从 keystore 列出的
alias 中选择），`dist/` 下预编译产物自动探测，签名材料先验证
解密，随后汇总成一张清单（输入/输出/配置/scope/规则数/签名/
bridge/native/report/mapping，覆盖已有文件与自动探测项均有标注）。
只有实际走过交互补齐时汇总后才确认一次；参数齐全的命令（自动
探测无歧义时亦然）打印汇总后直接执行，覆盖已有文件只在汇总中
标注、不单独拦截。确认后全程不再打断。因此只运行
`shield-cli protect` 也可完成加固。`--yes` 跳过该确认，
`--no-bridge-dex` /
`--no-native-lib-dir` 关闭预编译产物自动探测。非终端（CI/管道）
不提示，缺参直接报错；`--no-interactive` 可显式关闭提示。显式
参数始终优先，交互只补缺失项。

## 许可证

android-shield 采用 **MIT OR Apache-2.0** 双许可，你可以任选其一使用本项目：

- [MIT License](LICENSE-MIT)
- [Apache License 2.0](LICENSE-APACHE)

除非你另行明确声明，你有意提交并纳入本项目的任何贡献，均按上述双许可授权，不附加额外条款。
