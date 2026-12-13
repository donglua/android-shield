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

主机端流水线已打通：单源协议与纯 Rust 协议生成工具、`SHLD` TLV 容器、ChaCha20-Poly1305（AEAD + AAD + Section Nonce）、Opcode 置换；DEX 解析、规则匹配与资格判定、CFG/类型推断、VMP IR 降级与 SHLD 发射、Stub 生成、索引重映射与 DEX 序列化；APK 工作区装载、确定性对齐重打包、PEM/JKS 密钥库、v2/v3 签名与自检；`shield-cli protect` / `inspect` / `verify` 已串联并有构造夹具端到端测试。尚未完成：`vmp-bridge.dex` 与双 ABI `libshield.so` 预编译（注入点已预留，未提供时报告会明确标注）、PKCS#12 密钥库、真实样本 APK 与 `apksigner` 交叉校验、真机安装验证。

## 本地构建检查

```bash
# 协议一致性校验与跨语言 Golden 验证（Rust -> C++）
./scripts/verify-cross-lang.sh

# 单独更新/校验单源协议产物
./scripts/gen-protocol.sh --check
```

Android `.so` 交叉编译与 `vmp-bridge.dex` 构建脚本将在后续接入 NDK 工具链时加入。
