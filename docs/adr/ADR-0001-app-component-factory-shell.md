# ADR-0001: AppComponentFactory 独立壳 DEX 加密架构

- 状态：Accepted（核心决策已落地，部分设计点已演变，见 Consequences）
- 来源：由 `docs/rfc-app-component-factory-shell.md` 迁移（2026-12-28）；RFC 原文保留在 git 历史中
- 适用范围：`dex_encrypt` 模块（API 28 及以上独立壳加载，`minSdk` 低于 28 的双轨降级策略）
- 关联文档：`docs/rules.md`、`docs/architecture.md` §3.6

## Status

Accepted。核心决策（独立壳 + 全量抽取 + 壳工厂委托）已实现并合入主线，`dexEncrypt` 默认关闭、显式开启。落地实现与 Decision 中若干设计点已有演变，逐项记于 Consequences 的「后续演变」；现行实现口径以 `docs/architecture.md` §3.6 为准。本文技术内容以原 RFC 为准，迁移只做结构重排与状态标注，不改技术结论。

## Context

### 1. 背景与目标

#### 1.1 问题

基于 `ContentProvider` 触发 DEX 解密的方案存在结构性缺陷：

1. 入口时机过晚：`AppComponentFactory`、`Application` 实例化、
   `attachBaseContext` 与高优先级 `ContentProvider` 均早于解密器执行。
2. 启动闭包全图扩散：ART 实例化 `Application` 前执行 `VerifyClass`，
   沿父类链、字段、方法签名、注解与字节码指令触达大量外部类型；
   框架类与业务类在次级 DEX 中混编时，整 DEX 豁免会迅速命中零加密兜底，
   实际加密率为 0%。
3. 拆 DEX 剥离不可行：精准拆分启动闭包到独立 Boot DEX 面临索引全量重排、
   方法数上限、反射盲区与跨 `ClassLoader` 包私有访问风险，投入产出比低。

#### 1.2 目标

- 100% 业务 DEX 加密：原包全部 `classes*.dex` 加密移出根目录，
  仅保留极简独立壳 `classes.dex`，消除启动闭包扫描与 DEX 位置限制。
- 零系统反射主路径：API 29 及以上使用公开
  `AppComponentFactory.instantiateClassLoader` 与 `InMemoryDexClassLoader`
  纯内存加载，不触碰 Hidden API，不落盘明文。
- 确定性低版本策略：`minSdk` 低于 28 时提供显式
  `fail` / `split_apk` / `auto_degrade` 构建期策略。
- 防假开启与可审计：改写参数、加密统计、降级原因与风险写入 `report.json`。

#### 1.3 非目标

- 一期不实现 API 21 到 27 的 `StubApplication` 运行时替换
  （预留 `dual_entry` 配置位供后续按需扩展）。
- 不替代 VMP 方法虚拟化；两者正交叠加。


## Decision

### 2. 总体架构与冷启动时序

#### 2.1 API 29 及以上（零反射主路径）

1. 系统从根目录极简 `classes.dex` 加载壳工厂 `StubAppComponentFactory`。
2. 系统回调 `instantiateClassLoader(cl, aInfo)`。
3. 壳工厂加载 Native 库，读取未压缩载荷区，校验完整性并解密，
   得到原始 DEX `ByteBuffer[]`。
4. 构造 `InMemoryDexClassLoader(buffers, cl)` 返回给系统，
   成为进程的业务 `ClassLoader`。
5. 从新 `ClassLoader` 懒加载原包 `AppComponentFactory`
   （如 `androidx.core.app.CoreComponentFactory`），透传全部组件回调。

#### 2.2 API 28（最小灰名单合并）

1. 系统实例化壳工厂后直接回调 `instantiateApplication(cl, className)`
   （API 28 无 `instantiateClassLoader`）。
2. 壳工厂首次进入时解密载荷，经临时 `InMemoryDexClassLoader`
   生成 `dexElements` 并合并进传入 `cl` 的 `pathList.dexElements`。
3. 懒加载原包工厂，委托完成 `Application` 与其余组件实例化。

一期单入口模式不改写 `application` 的 `android:name`；真实
`Application` 在业务 DEX 挂载后由系统直接创建。

### 3. 极简壳 `classes.dex` 约束

- 零第三方依赖：不引入 AndroidX、Kotlin Stdlib 等，仅依赖 `android.jar`。
- Java 8 字节码、DEX 035，单文件控制在 50 KB 以内、方法数低于 200。
- 包名默认 `com.shield.shell`，构建期可映射为混淆包名。

核心类职责：

- `ShellConfig`：打包期注入的 `static final` 常量（原 Application、
  原 Factory、载荷路径、标志位）；禁止明文暴露在 Manifest `meta-data`。
- `StubAppComponentFactory`：覆写并委托全部 6 个公开方法
  （`instantiateClassLoader`、`instantiateApplication`、
  `instantiateActivity`、`instantiateService`、`instantiateReceiver`、
  `instantiateProvider`）。原包工厂严禁在构造器中加载，
  必须在 DEX 挂载完成后双重检查锁懒加载；原包未声明工厂时回落 `super`。
  API 29 及以上原包工厂若覆写 `instantiateClassLoader`，
  透传已挂载业务 DEX 的加载器。
- `NativeBridge`：`System.loadLibrary` 与 JNI 解密接口，返回 `ByteBuffer[]`。
- `Api28DexInjector`：仅 API 28 调用，临时加载器产出 `Element[]` 后
  反射拼接 `pathList` / `dexElements`，不依赖私有 `makeInMemoryDexElements`。

### 4. `AndroidManifest.xml` 改写规则

对二进制 AXML 结构化修改，不依赖反编译回编。

提取 `manifest@package`、`uses-sdk@android:minSdkVersion`（未声明按 1
处理并告警）、`application@android:name`、
`application@android:appComponentFactory`。相对类名按 Android 规则
展开为全限定名（`.App` → `${pkg}.App`，`App` → `${pkg}.App`）。

| 属性 | Resource ID | 改写行为 | 约束 |
| --- | --- | --- | --- |
| `application@android:appComponentFactory` | `0x0101057a` | 覆写或插入壳工厂全限定名 | 属性数组按 Resource ID 升序，同步 StringPool 与 ResourceIdMap |
| `application@android:name` | `0x01010003` | 一期保持不变 | 避免三方 SDK 对 `className` 的异常判断 |
| `uses-sdk@android:minSdkVersion` | `0x0101020c` | 仅 `split_apk` 高版本产物抬升为 28 | 保留 target/compile SDK |
| `manifest@android:versionCode` | `0x0101021b` | 仅 `split_apk` 按策略生成 | 高版本包严格大于低版本包 |

打包期静态审计写入 `report.json`：

1. `isolatedProcess="true"` 的 service 且其类位于加密 DEX 时记录
   `isolated_process_warnings`；Native 仅读只读 APK，不访问私有目录。
2. ABI 交集原则：仅打包原包已支持 ABI 的壳 `.so`；校验 16KB 页对齐。
3. `extractNativeLibs` 保持原值；为 `false` 时壳 `.so` 以 `STORED`
   且 16KB 对齐写入。

### 5. 载荷封装格式

- 路径默认 `assets/shield_dex.bin`，可配置。
- 强制 `STORED` 且 4 字节（推荐 4096）对齐，零落盘，支持多进程与
  `isolatedProcess`。
- Native 定位载荷：只读 `mmap` APK（`aInfo.sourceDir`）后解析 ZIP
  中央目录（EOCD → Central Directory），按路径
  `assets/shield_dex.bin` 找到条目，校验其为 `STORED`（压缩方式 0、
  压缩与未压缩大小一致），再读 Local File Header（含 `zipalign`
  插入的 extra 对齐填充）算出数据区在 APK 内的精确偏移，直接对
  `mmap` 切片解密，不经 Zip 解压、不落临时文件。中央目录或偏移
  越界、条目非 `STORED` 时 Fail-Closed 中止启动。
- 原包全部 `classes*.dex` 移入载荷，根目录仅留壳 `classes.dex`。

布局（Little-Endian）：固定头 32 字节 + 索引表（每项 48 字节）+ 密文区。

File Header（32 字节）：

| 偏移 | 长度 | 字段 | 说明 |
| --- | --- | --- | --- |
| `0x00` | 4B | `magic` | `SHDX` |
| `0x04` | 2B | `version` | 当前为 1 |
| `0x06` | 2B | `flags` | Bit0 算法（0=AES-256-GCM，1=ChaCha20-Poly1305）；Bit1 密前 LZ4 |
| `0x08` | 2B | `dex_count` | 业务 DEX 总数，大于 0 |
| `0x0A` | 2B | `entry_size` | v1 固定 48 |
| `0x0C` | 4B | `header_crc32` | 覆盖 `0x00..0x0B` 与 `0x10..0x1F` |
| `0x10` | 16B | `build_salt` | 构建随机盐，参与密钥派生与 AEAD AAD |

DexEntry（48 字节，按原 DEX 顺序）：

| 偏移 | 长度 | 字段 | 说明 |
| --- | --- | --- | --- |
| `0x00` | 2B | `dex_index` | 0 对应原 `classes.dex` |
| `0x02` | 2B | `entry_flags` | Bit0 是否 LZ4 压缩 |
| `0x04` | 4B | `plain_size` | 明文字节数 |
| `0x08` | 4B | `cipher_size` | 密文字节数 |
| `0x0C` | 4B | `data_offset` | 相对载荷头偏移，16 字节对齐 |
| `0x10` | 12B | `nonce` | 每份 DEX 独立随机，严禁复用 |
| `0x1C` | 16B | `aead_tag` | AAD 绑定 magic/version/flags/salt/index/plain_size |
| `0x2C` | 4B | `reserved` | 置 0 |

内存解密规则：

1. Fail-Closed：逐项校验 magic、version、边界与 `aead_tag`，
   任一失败清空内存并中止启动，不把损坏数据交给加载器。
2. 明文放入 16 字节对齐匿名缓冲，`NewDirectByteBuffer` 返回，
   与进程同生命周期保活。
3. 写入壳 DEX、壳 `.so` 与载荷后统一 `zipalign -p 4` 再 V2/V3 签名。

### 6. 低版本策略 `legacy_sdk_policy`

```yaml
dex_encrypt:
  enabled: true
  payload_asset_path: "assets/shield_dex.bin"
  compress: "lz4"            # none | lz4
  legacy_sdk_policy: "fail"  # fail | split_apk | auto_degrade
  split_apk:
    high_api_min_sdk: 28
    version_code_multiplier: 10
    high_suffix: "-api28plus"
    legacy_suffix: "-legacy-vmp"
```

CLI 覆盖：`--dex-encrypt`。
（`--legacy-sdk-policy` 与 `--strict` 为 RFC 设计草案，当前 CLI 尚未实现。）

`minSdk` 低于 28 时：

| 策略 | 退出码 | 产物 | 加密状态 |
| --- | --- | --- | --- |
| `fail`（默认） | 非零 | 0 份 | — |
| `split_apk` | 0 | 高版本包（minSdk 28，versionCode `orig*10+2`）+ 尾量包（原 minSdk，`orig*10+1`） | 高版本全加密+VMP；尾量关闭 DEX 加密保留 VMP |
| `auto_degrade` | 0（`--strict` 非零） | 1 份原入口单包 | 关闭 DEX 加密，仅 VMP，强告警审计 |

输入 `minSdk` 已达 28 时直接单包全加密，`policy_triggered: false`。

`split_apk` 的 versionCode 生成须做溢出上限校验：Android
versionCode 上限为 2100000000，`orig * multiplier + 2`（默认
`orig * 10 + 2`）必须不超过该上限，即默认倍率下
`orig <= 209999999`；超限时构建期直接报错拒绝产出（不静默回绕、
不截断），并在错误与 `report.json` 中记录原 versionCode、倍率与
上限，提示改用更小倍率或先降低原包 versionCode。校验用 64 位
中间值计算，避免 32 位乘法先溢出再比较。

`report.json` 审计字段示例（占位数据）：

```json
{
  "dex_encrypt": {
    "requested": true,
    "input_min_sdk": 24,
    "legacy_sdk_policy": "split_apk",
    "policy_triggered": true,
    "original_application": "com.example.App",
    "original_app_component_factory": "androidx.core.app.CoreComponentFactory",
    "isolated_process_warnings": [],
    "artifacts": [
      {"role": "api28plus_full_encrypt", "path": "dist/app-api28plus.apk",
       "min_sdk": 28, "version_code": 1002, "dex_encrypt_active": true,
       "encrypted_dex_count": 3, "shell_dex_bytes": 24576,
       "payload_bytes": 1048576},
      {"role": "legacy_vmp_only", "path": "dist/app-legacy-vmp.apk",
       "min_sdk": 24, "version_code": 1001, "dex_encrypt_active": false,
       "degrade_reason": "input minSdk below 28; dex_encrypt disabled for legacy split artifact"}
    ]
  }
}
```


## Consequences

### 7. 验收矩阵

静态门禁：

| 编号 | 验证项 | 通过标准 |
| --- | --- | --- |
| ST-01 | 根目录 DEX 唯一性 | 仅唯一 `classes.dex` 且低于 50 KB |
| ST-02 | 载荷存储与对齐 | `Stored`，`zipalign -c -v 4` 返回 0 |
| ST-03 | Manifest 属性 | 工厂指向壳、`name` 未篡改、双包 minSdk/versionCode 正确 |
| ST-04 | 签名与 16KB 对齐 | V2/V3 通过，壳 `.so` Align `0x4000`，ABI 集合与原包一致 |
| ST-05 | 低版本策略 | 三策略退出码、产物数与审计字段准确 |

真机矩阵覆盖 API 27、28、29/30、34/35/36（含 16KB 页设备）：

| 编号 | 场景 | 通过标准 |
| --- | --- | --- |
| RT-01 | API 28 全新冷启动 | 进首页，无缺类/验证/Hidden API 致命异常 |
| RT-02 | API 29–36 冷启动 | 内存加载成功，无反射警告，无明文 DEX 落盘 |
| RT-03 | 原包工厂委托 | 四大组件正常，原工厂回调全部触发 |
| RT-04 | 多进程并发冷启动 20 次 | 各进程独立解密，无锁竞争/崩溃/ANR |
| RT-05 | isolatedProcess 与 WebView | 渲染正常，无 SELinux 致崩 |
| RT-06 | API 27 安装 | 高版本包被系统拒绝，尾量包正常冷启 |
| RT-07 | 载荷篡改 1 字节 | AEAD 验签失败干净中止 |
| RT-08 | 性能内存门禁 | 冷启动增量与 PSS 增量在门禁内，无双份拷贝泄漏 |

### 8. 实施阶段

1. Milestone 1：载荷格式、打包侧加密封装、Native 读取与 AEAD，
   单测含篡改 Fail-Closed。
2. Milestone 2：AXML 改写、极简壳 DEX、API 29+/28 双路径，
   跑通 RT-01 至 RT-05。
3. Milestone 3：`legacy_sdk_policy` 与审计字段，
   跑完 ST-01 至 ST-05、RT-06 至 RT-08。


### 后续演变（迁移时补记）

Decision 记录的是决策形成时的设计；落地实现已在以下各点演变，现行口径以 `docs/architecture.md` §3.6 为准：

- 载荷格式：抽取载荷未采用独立的 `assets/shield_dex.bin`（SHDX）格式，而是并入 `SHLD` 容器（`assets/shield.dat` 的 `0x0100` 段，每 DEX 一段），与 VMP 段共用容器、会话密钥与 AEAD；段内为 `dex_index | raw_size | compressed_size | crc32` 头加压缩流（raw LZ4 优先、无收益时原文，DEFLATE 仅作兼容保留）。
- 壳 DEX：未单独构建极简壳 DEX，而是复用桥接 DEX（`vmp-bridge.dex`，含 `StubAppComponentFactory` 与 `StubApplication`）作为唯一 `classes.dex`。
- 低版本策略：未采用构建期 `legacy_sdk_policy`（fail / split_apk / auto_degrade）分包策略，改为单包运行时双入口——API 28+ 由 `StubAppComponentFactory` 挂载并委托原工厂与 Application，API 24–27 由 `StubApplication` 降级挂载；§1.3 所列「一期不实现 StubApplication 运行时替换」已被实现取代。`--legacy-sdk-policy` 与 `--strict` 未实现。
- Manifest 改写：除 `appComponentFactory` 外，Application `name` 一并改写为壳入口，原工厂与原 Application 类名保存在 meta-data 中（与 §2「一期不改写 `android:name`」不同）。
- 加载路径：未采用「壳 ClassLoader 直接成为进程业务 ClassLoader」的零反射主路径；实现为 Native 解密后，Java 侧经 `InMemoryDexClassLoader`（API 26+）装载，再合并进应用 ClassLoader 的 `dexElements`，合并依赖 `BaseDexClassLoader.pathList` 反射（灰名单隐藏 API），未来版本收紧时显式抛错而非静默缺类；API 24/25 回退为明文 DEX 写入私有 code cache 后以 `DexClassLoader` 装载，明文在该版本段会落盘。
- 入口收敛：早期基于 `ContentProvider` 触发的解密入口已全量删除，独立壳为唯一入口。
- 验证状态：真机启动矩阵（§7 的 RT-01 至 RT-08）尚未完成，启用 `dexEncrypt` 前须在目标版本实测；静态门禁与构造夹具端到端测试已覆盖。
