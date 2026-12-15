# VMP 虚拟化完整性审计

基线：同步自当前主干（含 `f263fbe` 及后续运行时/解析器加固）。范围：Dalvik 指令覆盖、语义边角、性能、风险分级与商业可用差距。
结论先行：**指令面已基本完整（218/224，含 `monitor-*`），主流程与字符串/数组/同步语义基本成立；覆盖率主要受 `invoke-custom*` / `invoke-polymorphic*` 与构造器跳过影响，访问控制、异常栈帧与递归深度保护仍与 ART 存在差异，全局解析缓存（P0）已落地。当前形态适合「窄规则保护低频核心方法」，距「默认全包虚拟化商业交付」还差剩余语义加固 + 真机等价回归门禁。**

## 1. Dalvik 指令覆盖矩阵

已分配 opcode 共 224 个（`opcode.rs` 表格测试锁定）；白名单
`OpcodeInfo::is_supported` 排除 6 个（`0xfa..=0xff`），其余 218 个全部有 lowering
（`extractor::lower_one`）、emit（`shld_emit::encode_op`）与解释器实现
（`vmp_interpreter.cpp`）。Canonical ISA 共 81 个操作码，emit 与解释器均已覆盖全集。

| 指令组 | 数量 | lowering | emit | 解释器 | 预发射校验 | 等价回归 |
| :--- | ---: | :--- | :--- | :--- | :--- | :--- |
| nop / move* / move-result* / move-exception / return*（0x00–0x11） | 18 | ✅ | ✅ | ✅ | 寄存器界 | 标量部分 ✅ |
| const* / const-string(/jumbo) / const-class（0x12–0x1c） | 11 | ✅ | ✅ | ✅ | 部分（见 §2.9） | ✅（已驻留缓存 + 原始 MUTF-8 字节池） |
| monitor-enter/exit（0x1d–0x1e） | 2 | ✅ | ✅ | ✅ | 寄存器界 | ✅（四种同步形态） |
| check-cast / instance-of / array-length / new-* / filled-new-array* / fill-array-data / throw（0x1f–0x27） | 9 | ✅ | ✅ | ✅ | 部分 | ✅ |
| goto* / packed/sparse-switch（0x28–0x2c） | 5 | ✅ | ✅ | ✅ | 目标边界 | ✅ |
| cmp* / if* / if*z（0x2d–0x3d） | 17 | ✅ | ✅ | ✅ | 条件码/目标 | ✅（含对象身份比较） |
| aget*/aput*（0x44–0x51） | 14 | ✅ | ✅ | ✅ | 寄存器界 | ✅（全元素 kind、越界） |
| iget*/iput*/sget*/sput*（0x52–0x6d） | 28 | ✅ | ✅ | ✅ | 寄存器界 | ✅（实例/静态、float/double 位模式） |
| invoke 五种 + /range（0x6e–0x72、0x74–0x78） | 10 | ✅ | ✅ | ✅ | 参数槽数 | ✅（五种 + /range + 宽参数） |
| 一元/转换（0x7b–0x8f） | 21 | ✅ | ✅ | ✅ | 寄存器界 | ✅ |
| 二元（0x90–0xaf）+ /2addr（0xb0–0xcf） | 64 | ✅ | ✅ | ✅ | 寄存器界 | ✅ |
| lit16/lit8（0xd0–0xe2） | 19 | ✅ | ✅ | ✅ | 寄存器界 | ✅ |
| invoke-polymorphic*（0xfa–0xfb） | 2 | ❌ 整方法跳过 | — | — | — | ❌ |
| invoke-custom*（0xfc–0xfd） | 2 | ❌ 整方法跳过 | — | — | — | ❌ |
| const-method-handle/type（0xfe–0xff） | 2 | ❌ 整方法跳过 | — | — | — | ❌ |

方法级降级跳过（不虚拟化、保留明文并记入 report）：`<init>`/`<clinit>`、
native/abstract、寄存器 >240、含上述 6 个 opcode、invoke-super 目标为本 DEX
内接口、String 未初始化流不可配对、const/4 0 标量/引用二义、DEX 索引溢出、
不支持的 DEX 特性、预发射校验失败、Compose 内置排除。跳过是安全降级，不产生
错误代码；代价是覆盖率，且默认规则为窄化的核心业务包，跳过比例影响对应包的保护强度。

等价回归现状：Rust 参考执行器（`vmp_ref.rs` 的 `RefWorld`）已扩展为带对象
堆的执行器：实例/静态字段、数组（全元素 kind、filled-new-array、
fill-array-data、越界）、invoke 五种（含 /range 与宽参数、接口默认方法）、
同步块（四种形态）、字符串（const-string 驻留身份、拼接、length/equals/charAt/substring/indexOf）、异常
（多 catch、catch-all、嵌套 try/finally、throw、除零/NPE/ClassCast/AIOOBE/
NegativeArraySize/ArrayStore 路由）、宽类型与浮点位模式（NaN 载荷与 -0.0
经字段/数组往返、饱和转换、`INT_MIN/-1`、移位掩码）以及 UI 典型模式（接口回调分派、同步状态更新、switch 状态机故障路由、字符串身份键）均有等价回归。夹具为
真实工具产物：`vmp_fixture`（javac + dx）与 `vmp_fixture2`（javac
21.0.12.1 `--release 8` + D8 8.5.35 `--min-api 26`，源码与工具版本在夹具
旁注中）；期望值来自同一源码在 JVM 上的实跑结果，对比对象是 lowering+emit
后的字节码执行结果。边界：夹具类执行真实降级字节码（含参考执行器专用的
`<init>`/`<clinit>` 降级，生产资格判定仍跳过构造器）；JDK 侧仅模拟枚举的
一小部分（`Object`/`String`/`StringBuilder`/基本类型包装/`Class` 名称/
`Throwable` 消息与异常层次/`Array.newInstance`），其余 JDK 方法明确报
`UnsupportedMethod` 不做近似。C++ 侧仍为手写向量
+ mock JNI 单测。仓库内仍无真机 androidTest 等价 harness（samples 为占位）：
主机等价回归证明 lowering+emit 语义，设备解释器与 ART 的一致性仍靠真机
验证。Rust 测试 226 个（`cargo test --workspace` 全绿）。

## 2. 语义边角

### 2.1 异常

- try 表按源 DEX 顺序展平、首个匹配胜出，与 ART 按存储顺序搜索一致；多 catch、
  catch-all、嵌套 try 的顺序得以保留；多 catch、catch-all、嵌套
  try/finally（正常/捕获/return 路径）已有主机等价回归。
- 合成异常（除零、NPE、AIOOBE、NegativeArraySize 等）已对齐 ART 诊断消息形态
  （如除零 `/ by zero`、数组越界 `length=...; index=...`、负长度数值字符串）；
  `ClassCastException` 与 NPE 仍不带详细类型/接收者描述，且全部异常栈帧落在桥接层。
  强依赖异常消息细节或栈帧的代码行为仍有差异。
- catch 类型解析失败被吞掉并继续匹配后续 handler，最终重抛原异常；ART 在
  handler 类型解析失败时抛解析错误。差异仅在类缺失场景。
- 异常对象身份、cause 链、suppressed 均原样传递 ✅。`throw null` → NPE ✅。

### 2.2 同步

- 方法级 `ACC_SYNCHRONIZED` 若出现在 DEX 中会保留在 stub 上（stub 不改
  access flags），ART 持锁覆盖整个 VMP 执行；dx/D8 实际把 synchronized
  方法编译为 monitor-enter/exit 块并清除该标志，当前与显式 synchronized
  块统一走虚拟化。`wait/notify` 在虚拟化方法内可用。
- 块级 `monitor-enter/exit`：资格白名单、IR、lowering、emit、校验、参考执行器与
  C++ 解释器已全链路启用（判空抛 NPE、持锁栈、帧退出兜底释放），四种同步形态
  等价回归与 JVM 一致。
- 帧退出兜底 `MonitorExit` 会掩盖非结构化锁定的 `IllegalMonitorStateException`
  （合法字节码不产生此形态）。

### 2.3 宽类型与浮点位模式

- long/double 单槽存放、宽参数双槽布局、move-result-wide、filled-new-array
  宽元素步进均已处理 ✅。第二槽不写不读，合法字节码不单独访问高半槽。
- float/double 全程位模式传递（字段、数组、参数、返回值），NaN 符号、
  -0.0、饱和转换、`INT_MIN/-1`、移位掩码均按 Java 语义 ✅。
- 浮点算术 NaN 载荷可能被 C++ 运算规范化，与 ART 的原始位模式不保证一致；
  Java 规范允许此不确定性，仅 `floatToRawIntBits` 严格比对场景可见。
- boolean 读已按 `& 1u` 规范化（`AGET`、字段读、方法返回与 JNI 拆箱均已对齐），
  `if-eqz` 等条件分支直接按 32 位槽值判断（合法字节码均为 0/1）。

### 2.4 invoke 五种

- virtual/interface 走虚分派，direct/super 走 `CallNonvirtual`，static 走
  `CallStatic`；super 以方法引用 owner 类为非虚目标，接口默认方法
  `Interface.super.m()` 可达。但规则层仍跳过「super 目标为本 DEX 内接口」
  的方法，跨 DEX 目标却放行，策略不一致（覆盖率损失，非正确性问题）。
- super 引用指向祖先类而直接父类有重写时，`CallNonvirtual(祖先)` 选祖先
  实现，ART 的 invokespecial 语义选直接父类重写。主流编译器引用直接父类，
  混淆/手写字节码可能触发。
- **访问控制被 JNI 绕过**：`GetMethodID/GetFieldID` 不查访问修饰符。
  原字节码应抛 `IllegalAccessError` 的私有/包级成员跨类访问、final 字段
  在构造外写入，在 VMP 内静默成功。合法编译产物不依赖此差异，但这是与
  ART 不等价且安全相关的语义放宽。
- 接收者判空在方法解析之前：null 接收者 + 方法缺失时抛 NPE 而非
  `NoSuchMethodError`。字段同理（判空先于解析）。仅错误类型顺序差异。
- invoke-custom（Java lambda/method ref 在 minSdk≥26 产物中常见）、
  invoke-polymorphic（MethodHandle）、const-method-handle/type 整方法跳过。
  这是第二大覆盖率损失；record 的 `ObjectMethods` 引导、部分字符串拼接
  形态亦落入此类。

### 2.5 字段与数组

- 字段 kind 取自描述符而非 opcode，float/double 字段位模式正确 ✅；
  静态字段经 `GetStaticFieldID` 触发类初始化 ✅，实例字段不触发 ✅。
- 数组元素读写与填充已按类型区分：`aget*/aput*` 对 float/double 改用类型化
  region 函数；`fill-array-data` 走 `GetPrimitiveArrayCritical` 原始拷贝并校验
  `byte_len % width == 0` 与 32 位边界；CheckJNI 环境下不再因类型不匹配 abort。
- aput-object 的 `ArrayStoreException`、越界、负长度均正确路由 ✅；
  fill-array-data 超长在拷贝前按数组长度拦截并抛出带下标详情的 AIOOBE ✅。
- 多维数组、数组类 `const-class` / `new-array` 回退路径已改用
  `Class.forName(name, false, appLoader)`，native 线程也可正常解析应用类数组 ✅。

### 2.6 字符串

- **const-string 已驻留缓存**：`runtime::interned_string` 通过 `String.intern()`
  规范化并按池索引缓存 global ref（含载荷代际失效清理）。`==` 与字面量、
  `intern()` 结果及其他 const-string 身份比较与 ART 等价，且消除循环内重复分配。
- **孤代理字符串常量已按原始 MUTF-8 字节保留**：VMP 池直接传递原始 MUTF-8 字节，
  不再经 Rust `String` 改写为 U+FFFD，碰撞问题已消除。
- 嵌入 NUL（C0 80）、补充平面字符经 MUTF-8 往返 ✅。
- String 延迟构造（new-instance + 配对 `<init>` 别名回填）覆盖
  move-object 别名；未初始化 String 与 null 的 `if-eq` 比较按 null 处理
  （合法字节码极少产生）。非 String 类 `AllocObject` 后再 `<init>`：
  对象在构造完成前已存在，构造抛异常时半成品对象可被 handler 观察
  （校验器禁止合法代码这样用）；抽象类/接口 new-instance 抛
  `InstantiationException` 而非 ART 的 `InstantiationError`。

### 2.7 反射、注解、泛型、栈映射

- 类名、方法签名、修饰符、运行时注解、参数注解、泛型 `Signature` 注解
  均保留在 DEX，外部反射与注解框架无感知 ✅。
- stub 丢弃 debug_info：虚拟化方法的行号、局部变量名、参数名消失；
  栈帧多一层 `VmpRuntime.exec*` 且目标帧无行号。依赖固定栈深索引、
  caller-sensitive API（`MethodHandles.lookup`、日志框架取调用方类等）、
  崩溃栈还原的代码行为改变。兼容性文档已声明栈深一条，caller-sensitive
  未声明。
- 构造器/clinit 不虚拟化：字段初始化与类初始化逻辑保持明文，是保护面
  缺口而非语义问题。
- 全局单例运行时状态（单 program + 单应用类加载器）已改为原子 acquire/release
  发布，保留历史程序指针避免并发读悬空；`interned_string` 在锁外执行 JNI 调用。
  多 ClassLoader/插件化场景下第二个桥接类仍会覆盖全局入口与状态。

### 2.8 步数上限与递归

- 单次调用上限已提至 **10 亿步**（`kDefaultMaxSteps = 1_000_000_000`）：常规大循环
  不再误伤，极端死循环或超长算力循环仍受此护栏限制并抛 RuntimeException。嵌套虚拟化
  调用各自重置计数。
- 直调递归深度上限 128（`kMaxVmpCallDepth`）：超限在子帧入口抛
  `StackOverflowError`，可被帧内 handler 捕获后继续执行，native 栈
  不再无设防。经 JNI/stub 的递归仍每层叠加 Java stub 帧 + JNI +
  C++ Runner 帧，可达深度显著小于 ART，`StackOverflowError` 提前
  发生；帧寄存器与引用槽已改线程本地 arena 分配。

### 2.9 预发射校验器缺口

校验器覆盖寄存器界、分支/switch/try 目标边界、invoke 参数槽数、条件码、
可达性落穿。未覆盖：

- const-string/const-class/check-cast/instance-of/new-array 的索引存在性：
  推断与 lowering 不查，emit 时 `MissingSymbol` 使**整个 protect 失败**，
  而非跳过该方法。畸形 DEX 才触发，但商业工具应对单方法降级。
- move-result 与前置 invoke 的配对/kind、return kind 与方法返回描述符
  一致性、field kind 与描述符一致性、NewObject 类型与 `<init>` owner
  一致性。合法字节码均成立，属纵深防御缺口。
- 不可达块中的不支持 opcode 仍整方法跳过（规则层全扫描 + lowering 全块
  迭代），死代码拖累覆盖率。
- 池中 method/field 的 flags 按首次使用形态写入（同一 method_idx 以
  virtual/super/static/interface 多种形态引用时只记首次）。解释器当前
  不读这些 flags（按 opcode 分派），属潜伏陷阱：后续任何依赖 flags 的
  优化都会踩中。

## 3. 性能

按代码结构，解释器约为 ART JIT/AOT 的 1/20–1/100（兼容性
文档已声明）。全局解析缓存已落地（见下），其余热点如下：

| 热点 | 现状 | 影响 |
| :--- | :--- | :--- |
| 方法/字段解析 | 全局解析缓存 + 单次执行内池索引前置缓存（已落地 ✅）：稳态 invoke/field 零 `GetMethodID/GetFieldID/FindClass` | 已消除重复字符串查找；首次解析与槽位冲突时付全局缓存查找 |
| 入口装箱 | 三档去装箱桥接已落地 ✅（`exec0*`/`execFast*` 寄存器直传零分配，`execArr*` 宽签名数组档；native ABI `shield-native-abi-10`）；Tier 2 标量单次 `GetLongArrayRegion` 批量拷贝 | 入口固定开销已压至帧装配本身 |
| const-string | 已按池索引驻留缓存（首次调用经 `String.intern()`，后续命中 `NewLocalRef`），见 §2.6 | 已消除循环分配与 GC 压力 |
| 数组访问 | 单次 region/element JNI（已落地 ✅），越界由 JNI 异常暴露；`array-length` 本身仍 1 次 JNI | 已消除预检翻倍 |
| 帧与参数分配 | 线程本地 chunked arena 分配寄存器/引用槽（已落地 ✅），invoke 参数栈缓冲 | 帧装配零堆分配 |
| 引用管理 | move-object/store 频繁 `NewLocalRef/DeleteLocalRef`；直调参数借用传递零增删 | 引用密集代码额外 JNI 往返 |
| switch | 已排序 case 表二分查找（已落地 ✅） | O(log n) |
| 异常路由 | 线性扫 try 表 + 逐 handler 解析类 + `IsInstanceOf` | 异常作控制流的代码慢；正常路径无成本 |
| 分派与检查 | 加载期一次性验证后 computed-goto 免检分派（已落地 ✅）；未验证方法保留 checked 循环 | 热循环固定税已消除 |

优化清单（按收益/成本排序）：

1. **全局解析缓存**（P0，已落地 ✅）：`jclass` 以 global ref 缓存、
   `jmethodID`/`jfieldID` 按 owner/名/描述符 + 调用形态缓存，进程级复用；
   键含应用 ClassLoader 代际，loader 变更后旧条目不可达并被清扫，不钉住旧
   loader。`invoke-super` 键另含声明类，保留超类锚定与接口默认分派；
   可能随类加载状态变化的回退结果不缓存，解析失败不缓存（异常照常重抛）。
   条目不可变、侵入式引用计数：分片 LRU 淘汰（默认容量 8192 条）只摘链，
   global ref 在最后一个句柄释放后进入 retire 队列、由下一次带 JNIEnv 的
   缓存调用删除，JNI 解析一律在锁外执行。单次执行内另有按池索引直映射的
   前置缓存，循环迭代只付整数比较。`String.intern`、`Class.forName`、
   基本类型 `TYPE` 字段、数组类探针走同一缓存。属运行时内部优化，不改
   payload/桥接/opcode，native ABI 标记不升。
2. **const-string 驻留缓存**（P0，已落地 ✅）：按池索引缓存 global ref 并 intern，
   已修复 §2.6 身份语义与重复分配。
3. **入口去装箱**（已落地 ✅）：三档桥接 `exec0*`（无参）/
   `execFast*`（标量 ≤ 4 且引用 ≤ 2，寄存器直传）/`execArr*`
   （宽签名数组档），完整契约 13 方法 + 5 类型按签名逐方法选档
   只注入子集；标量经 `jlong` 通道规范化传递，Tier 2 标量单次
   `GetLongArrayRegion`。native ABI 标记 `shield-native-abi-10`。
4. **VMP→VMP 直达分派**（已落地 ✅）：可选 `SEC_VMP_DISPATCH`
   （0x0004）闭世界分派表，跨 MultiDex 发射；按 opcode 分派
   （严禁按池 flags），static/direct/super 精确目标、virtual/
   interface 条目 + 2 槽线程本地 PIC（回退亦缓存）、单态 final
   直达；未虚拟化重写缺席回退 JNI。静态直调 clinit 原子位图、
   synchronized 子帧持锁、跨帧异常不经 `Throw`、深度上限 128。
5. **帧/参数 arena 分配**（已落地 ✅）：线程本地 chunked arena
   分配寄存器与引用槽，检查点/恢复回收；jvalue 栈缓冲。
6. **数组单次 JNI**（已落地 ✅）：去掉预检 `GetArrayLength`。
7. **switch 二分 + 加载期验证免检执行**（已落地 ✅）：验证前移
   到 payload 加载，verified 方法走 computed-goto 分派。
8. 超指令融合（P3，未做）：标量循环再压常数因子。

基准（`runtime-native/tests/resolution_bench.cpp`，mock JNI，
Release，5 轮取中位数；mock 调用远便宜于 ART，墙钟为宿主机
参考值、不代表真机，JNI 调用计数为硬门禁，超限 bench 直接
失败退出。真机数字待补）：

| 场景 | 规模 | 中位墙钟 | 稳态 JNI 计数（5 轮合计） |
| :--- | :--- | :--- | :--- |
| A：方法内循环（invoke-virtual + iget + sget + invoke-static） | 50 万 iter | ~584 ns/iter | 解析调用全 0 |
| B-fast：`execFast` 入口（2 标量参 + 平凡方法体） | 20 万 call | ~403 ns/call | 解析/拆箱调用全 0，零 LocalRef |
| B-arr：`execArr` 入口（宽签名） | 20 万 call | ~1048 ns/call | `GetLongArrayRegion` 每 call 1 次，`GetArrayLength` 0 |
| 1A：verified switch 循环 | 50 万 iter | ~158 ns/iter | — |
| 1B：数组 + move-object 循环 | 1 万 iter | ~231 ns/iter | LocalRef 增删各 5（与 iter 数无关） |
| D1：直调循环（invoke-static + 单态 final invoke-virtual） | 20 万 iter | ~1368 ns/iter | FindClass/GetMethodID/GetStaticMethodID/GetObjectClass/IsSameObject/Call*MethodA/LocalRef 增删全 0 |
| D2：多态 PIC 入口（双接收者交替 invoke-virtual） | 20 万 call | ~1060 ns/call | 解析与 Call*MethodA 全 0；`GetObjectClass` 与 LocalRef 增删每 call 各 1 次 |

## 4. 风险分级

成本：S ≤1 人日，M 数人日，L 周级。

| 级别 | 项 | 触发条件 | 成本 |
| :--- | :--- | :--- | :--- |
| 已关闭 | const-string 不驻留，身份比较不等价（见 §2.6） | — | — |
| 已关闭 | 孤代理字符串常量改写为 U+FFFD 并碰撞（见 §2.6） | — | — |
| 已关闭 | monitor 块整方法跳过（见 §2.2） | — | — |
| 已关闭 | 数组 region 函数类型不匹配、数组类回退失败与填充边界（见 §2.5） | — | — |
| 会错 | JNI 绕过访问控制与 final 写保护 | 应抛 IllegalAccessError 的字节码 | M（解析期访问校验或声明边界） |
| 会崩 | 单次调用 10 亿步上限抛异常（已由 1 亿上调） | 超大循环虚拟化方法 | S（可配/分片计数） |
| 已关闭 | 直调递归深度上限 128 抛 StackOverflowError（见 §2.8） | — | — |
| 会错 | 栈帧差异与部分异常消息细节（除零/越界已对齐 ART） | 依赖异常消息细节/栈深/caller-sensitive | M（消息对齐 S；栈帧只能声明排除） |
| 会错 | super 祖先引用选错实现；抽象类实例化异常类型 | 非主流编译器字节码 | S |
| 会错 | 多 ClassLoader 全局状态覆盖（并发读取已原子同步） | 插件化/动态加载 | M |
| 覆盖 | invoke-custom/polymorphic、const-method-* 跳过 | Java lambda、MethodHandle、record | L（引导方法执行模型） |
| 覆盖 | 构造器/clinit 明文 | 全部类 | L（dex 抽取层，见 §5） |
| 覆盖 | 死代码不支持 opcode、super 接口规则不一致 | 含死代码/接口默认方法 | S |
| 会慢 | 解释器固定开销（§3；入口去装箱、直调分派、arena、免检分派已落地） | 默认全包规则下普遍 | M（超指令融合 P3） |
| 可接受 | NaN 载荷规范化、判空/解析顺序、catch 解析失败吞没、池 flags 潜伏错误、校验器纵深缺口 | 边角/畸形输入 | S 逐项 |
| 可接受 | emit 缺符号整包失败而非单方法降级 | 畸形 DEX | S |

## 5. 结论与路线

距商业可用还差什么：

1. **语义等价的最后一公里**：字符串驻留与原始字节池、monitor 启用、
   步数上限调整、数组 JNI 类型匹配、数组类 `Class.forName` 回退均已落地；
   剩余访问控制检查视业务场景排期补齐。
2. **性能**：全局解析缓存、字符串驻留缓存、三档去装箱入口、
   VMP→VMP 直调分派、帧 arena、数组单次 JNI、switch 二分与
   verified computed-goto 均已落地，稳态零重复解析、直调零 JNI
   （§3 基准门禁）；剩余性能项为超指令融合（P3）。商业定位仍应
   限定为窄规则核心方法保护，
   并在报告中给出跳过与覆盖明细（覆盖率报告已落地 ✅）。
3. **可回归的等价门禁**：主机侧等价回归已落地（参考执行器对象堆 + 真实
   工具夹具 + JVM 期望值，覆盖异常嵌套、invoke 五种、字段/数组全 kind、
   字符串与浮点位模式；同步块为跳过行为锁定、字符串身份为缺口锁定）。
   仍缺真机 androidTest 等价 harness（加固前后返回值、副作用、异常类型
   一致）与反射可见性回归；设备解释器与 ART 的一致性在真机门禁落地前
   仍是交付质量的主要不确定项。样本级覆盖率可用
   `scripts/sample-matrix.sh` 对样本目录批量 protect+verify 并汇总。
4. **覆盖面补齐**：invoke-custom 是 L 级（需在解释器内复刻引导方法与
   LambdaMetafactory 语义，或将 lambda 体单独虚拟化）；在此之前以
   report 明示跳过，规则引导用户排除或接受。

建议分层保护路线：

- **核心层 VMP**：签名、加解密、鉴权、风控等低频高价值方法。先完成
  §5.1/5.2 后即可商业交付；规则以注解/显式 include 为主，默认全包
  仅作评估模式。
- **中间层 dex 抽取**：构造器、clinit、含 invoke-custom/monitor 的方法
  以及热路径方法走方法体抽取（运行时回填），补齐 VMP 的覆盖缺口且
  保持 ART 原生执行速度。当前仓库尚无抽取实现，是下一阶段主要工作量。
- **排除层**：Compose（已内置排除 ✅）、UI 绘制/列表回调、音视频、
  强依赖栈帧/caller-sensitive 的代码保持明文，以 exclude 规则与
  内置识别双重保障。

一句话：**VMP 内核的指令完整性已达标，解析缓存、去装箱入口与直调分派
已落地，缺的是语义细节对齐、真机等价回归门禁与抽取层补位；按
上述顺序推进，核心层可先行交付，全包默认虚拟化应在真机等价
门禁落地后再对外承诺。**

## 6. 修订记录

- const-string 驻留缓存与原始 MUTF-8 字节池已落地（§2.6 两项关闭）：
  身份比较与孤代理常量与 ART 等价，等价回归期望值回到 JVM 结果。
  Native ABI 标记升至 `shield-native-abi-5`，旧预编译库被 protect 拒绝。
- monitor-enter/exit 已启用（§2.2 覆盖项关闭）：资格白名单、IR、
  lowering、emit、校验与参考执行器全链路，四种同步形态等价回归覆盖。
  指令覆盖升至 218/224，剩余跳过为 invoke-custom/polymorphic 与
  const-method-handle/type。
- 数组 JNI 类型匹配已修（§2.5）：float/double 用类型化 region，
  fill-array-data 走 primitive-array critical section；合成异常消息
  对齐 ART 形态（§2.1）；boolean 读规范化。
- 步数上限由 1 亿升至 10 亿（§2.8）：仍为防跑飞护栏，合法大循环
  不再误伤；递归深度与访问控制（§2.4）仍为未关闭项。
- UI 典型模式等价回归已补：接口回调分派、同步状态更新、switch
  状态机故障路由、字符串身份键，期望值来自 JVM 实跑。
- 全局解析缓存落地（§3 P0 关闭）：`jclass` global ref 与
  `jmethodID`/`jfieldID` 按调用形态 + ClassLoader 代际缓存，单次执行内
  池索引前置缓存，入口拆箱 ID 线程缓存，invoke 参数栈缓冲；失败不缓存、
  super 回退不缓存，淘汰走 retire 队列延迟删 global ref。不改 payload/
  桥接/opcode，native ABI 标记不变。mock 基准与解析调用计数见 §3，
  真机数字待补。
- 运行时与解析器加固：`load_via_app_loader` 改用 `Class.forName` 以支持原生线程
  解析应用类数组；`FILL_ARRAY` / `SWITCH` 增加 32 位溢出与长度整除校验；boolean
  返回值与拆箱统一 `& 1u` 规范化；`runtime_state` 改用原子发布且 `interned_string`
  在锁外执行 JNI 调用并随载荷代际清理缓存；Rust `extractor` 对截断的 switch /
  fill-array-data 载荷补充边界检查（不再 panic）。
- 性能三阶段落地：加载期验证 + computed-goto 免检分派、帧 arena、
  数组单次 JNI、switch 二分；三档去装箱桥接（`exec0*`/`execFast*`/
  `execArr*`，ABI 标记 `shield-native-abi-10`）；可选
  `SEC_VMP_DISPATCH`（0x0004）闭世界分派表与 VMP→VMP 直调
  （2 槽 PIC、clinit 位图、synchronized 子帧锁、跨帧异常、
  深度上限 128）。mock 基准与 JNI 计数门禁见 §3，真机数字待补。
