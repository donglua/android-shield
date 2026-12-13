# android-shield

`android-shield` 是面向 Android 应用（`minSdk >= 24`）的独立安全加固工具套件，不依赖目标项目的 Gradle 构建体系，可直接对成品 APK 执行后处理加固。

项目采用「主机端全 Rust + 设备端运行时 C/C++（直连 NDK / OLLVM Clang）」混合架构，兼顾工具链分发效率与 Native 层二进制防护强度。

## 文档索引

- [系统总体架构](docs/architecture.md)：总体分层设计、Pass 流水线、`SHLD` TLV 载荷协议、双端协作方式与工程约束。
- [`shield-dex` 技术规格](docs/shield-dex.md)：纯 Rust DEX v35–v40 解析、ART 校验不变量、10 类索引重映射清单、VMP IR 抽取与 Stub 字节码生成规范。
- [`shield-apk` 技术规格](docs/shield-apk.md)：纯 Rust ZIP 4 B / 16 KB 对齐重打包、APK Signature Scheme v2/v3 二进制格式、密钥库加载与验证规范。
- [兼容性边界与适配说明](docs/compatibility.md)：Android 版本、ABI、语言框架特性、MultiDex、性能资源与商店合规边界及规则排查清单。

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
│   └── shield-cli/        # 单二进制 CLI、Pass 调度、YAML 配置与映射报告输出
├── runtime-bridge/        # 极简 Java 桥接层（编译为 vmp-bridge.dex）
├── runtime-native/        # 模块化 C/C++17 Native 运行时（CMake + NDK / OLLVM Clang）
├── samples/               # 端到端验证用样本 APK
└── scripts/               # 协议代码生成、双 ABI 运行时编译与跨语言校验脚本
```

> 本地分阶段实施手册位于 `.local/` 目录（已在 `.gitignore` 中忽略，不随仓库提交）。

## 当前状态

主机端流水线已打通：单源协议与纯 Rust 协议生成工具、`SHLD` TLV 容器、ChaCha20-Poly1305（AEAD + AAD + Section Nonce）、Opcode 置换；DEX 解析、规则匹配与资格判定、CFG/类型推断、VMP IR 降级与 SHLD 发射、Stub 生成、索引重映射与 DEX 序列化；APK 工作区装载、确定性对齐重打包、PEM/JKS/PKCS#12 密钥库（含加密 PKCS#8）、v2/v3 签名与自检；`shield-cli protect` / `inspect` / `verify` 已串联并有构造夹具端到端测试。设备端运行时代码已就绪：C++17 VMP 解释器覆盖 Canonical ISA v1 全集并与主机参考执行器做同向量等价回归，根密钥载荷派生与 JNI 注册（`nativeInit` + 十个 `exec*` 入口）已接线，`VmpRuntime` Java 桥接源码与双 ABI / bridge DEX 构建脚本已入仓。尚未完成：`vmp-bridge.dex` 与双 ABI `libshield.so` 预编译产物（需 JDK + Android SDK/NDK 环境构建，注入点已预留，未提供时报告会明确标注）、Native 直读 `base.apk` 的载荷主通道（当前走 `ClassLoader` 资源回退）。未验证：真实样本 APK/DEX、keytool 生成的真实 JKS/PKCS#12、`apksigner`/`zipalign` 交叉校验、真机/ART 安装与运行时执行。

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

## 最简加固命令

配置文件可选。无 `--config` 时规则默认取 APK manifest 的应用包名，
收窄到核心业务包（include `<包名>.*`，exclude 运行时包、Jetpack
Compose、UI 层与生成代码；三方库在自有包名下天然不入选），`--output`
默认同目录 `<输入>-protected.apk`，`report.json` 与 `vmp-mapping.txt`
默认落在 output 同目录：

```bash
cargo run --release -p shield-cli -- protect \
  --input app.apk \
  --bridge-dex dist/bridge/vmp-bridge.dex \
  --native-lib-dir dist/native \
  --keystore release.p12 \
  --ks-pass env:SHIELD_KS_PASS \
  --ks-key-alias release
```

`--include <glob>` / `--exclude <glob>`（可重复）与 `--mode` 可覆盖
配置文件对应字段；`report.json` 的 `rules_source` 记录生效规则来源
（`default` / `config` / `cli`）。完整配置见 `docs/architecture.md` §5。

## 配置文件

需要自定义保护范围时，生成带逐项注释的示例配置后改包名即可：

```bash
# 在当前目录生成 shield-config.yaml（已存在时拒绝覆盖）
cargo run --release -p shield-cli -- protect --init-config

# 编辑 shield-config.yaml：把 com.example.app 换成目标应用包名，
# 按需调整 include / exclude（建议先只选核心业务包）
cargo run --release -p shield-cli -- protect \
  --config shield-config.yaml --input app.apk ...
```

示例源文件为仓库根目录 `shield-config.example.yaml`（入仓）；
生成的 `shield-config.yaml` 已加入 `.gitignore`，不会污染工作区。
传入配置文件后规则按文件原文生效，不再叠加默认 UI 排除，
示例中已写明常用排除项。

终端交互运行时，缺失的必填项会逐项提示输入（输入 APK、keystore、
隐藏输入的库口令与私钥口令——私钥口令提前询问，留空表示与库口令
相同——以及从 keystore 列出的 alias 中选择），`dist/` 下已有
预编译产物时会提示确认使用；因此只运行 `shield-cli protect` 也可
完成加固。非终端（CI/管道）不提示，缺参直接报错；`--no-interactive`
可显式关闭提示。显式参数始终优先，交互只补缺失项。
