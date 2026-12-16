# 规则系统

本文档记录规则系统的当前实现与目标架构。两部分严格区分：标注「已实现」的内容可在代码与 `report.json` 中核对；标注「规划中」的内容是设计方向，尚无对应解析器或引擎，不得按已支持的语法使用。

| 能力 | 状态 |
| :--- | :--- |
| YAML `vmp.rules`（`annotations` / `include` / `exclude`）与 CLI `--include` / `--exclude` | 已实现 |
| `scope: core` / `app` / `all` 基线合成与 effective rules 报告 | 已实现 |
| 内置强制排除层（运行时、AndroidX、Compose、Flutter、UI 热路径）与 `core` 自动排除 | 已实现 |
| R8 `mapping.txt` 原名还原（`--r8-mapping`） | 已实现 |
| 跨 MultiDex 继承闭包、ConstraintLayout solver 有界引用闭包 | 已实现 |
| effective rules、逐条命中计数、排除计数与样例进 `report.json` | 已实现 |
| 统一规则 IR（动作 / 类与成员模式 / `extends` / `implements` / 注解 / 优先级 / 来源） | 规划中 |
| keep 风格 DSL 子集解析 | 规划中 |
| 内置规则包数据化（外部数据文件加载） | 规划中（当前为代码内常量表） |
| GUI 勾选、ProGuard keep 导入作为规则前端 | 规划中 |
| 有界调用图传播 | 规划中（当前不做，见 §6） |

## 1. 规则来源与 effective rules（已实现）

规则有三个来源，`report.json` 的 `rules_source` 记录生效来源：

- `default`：无配置文件，默认 `scope: core`，以 manifest 包名为基线。
- `config`：YAML 配置文件（`vmp.scope` 与 `vmp.rules`）。
- `cli`：命令行覆盖。`--include` 替换 `rules.include`，且未显式传 `--scope` 时自动切 `scope: all`；`--exclude` 永远追加到已有 `rules.exclude`，不清空配置文件的排除项；`--scope` 显式指定档位。

effective rules 是基线与用户规则的合成结果，求值前一次性确定：

- `core` / `app`：基线为一条合成 include 规则 `<manifest包名>.*`，其后接用户 `include`；`core` 另启用自动排除层（§3 第 7 层），`app` 不启用。
- `all`：`include` 与 `annotations` 均为空时基线为 `*`（整包）；有任一规则时只选规则本身，无基线。
- 配置文件省略 `scope` 时仅按文件内 `rules` 生效（等价 `all` 的规则部分）；规则全空则不选任何方法，避免空配置误触整包虚拟化。
- manifest 包名读不到且无用户规则时不选任何方法，并在 `report.json` 告警。

控制台打印生效的 `rules_source`、`scope`、include/exclude 清单与内置层说明；`report.json` 同步记录（§7）。

## 2. 当前语法：YAML 规则（已实现）

```yaml
vmp:
  scope: core # core | app | all
  rules:
    annotations:
      - com.example.app.VmpProtect
    include:
      - com.example.app.security.*
    exclude:
      - com.example.app.player.*
```

每条 include/exclude 规则形如 `类名通配[#方法名通配[(参数描述符)返回值描述符]]`：

| 写法 | 含义 |
| :--- | :--- |
| `com.example.app.*` | 包内全部类（含子包、内部类）的全部方法 |
| `com.example.app.security.*` | 只选 `security` 包（含子包） |
| `com.example.app.Signer` | 指定类的全部方法（无 `#` 后缀） |
| `com.example.app.Signer#sign` | 指定方法，任意参数（任意重载） |
| `com.example.app.Signer#sign([B)[B` | 指定参数与返回值描述符，逐字相等才命中 |
| `com.example.app.Signer#sign(*)` | 任意参数（与省略参数部分等价） |

匹配语义：

- 通配符 `*` 匹配任意长度字符（包括 `.` 与 `$`，故 `com.example.app.*` 覆盖子包与内部类；末尾 `.` 是字面量，`com.example.app*` 还会误伤 `com.example.application` 等同前缀包，不要这样写），`?` 匹配恰好一个字符，其余字符按字面匹配且大小写敏感。
- 类名写点分形式；斜杠形式与描述符形式（`Lcom/example/app/Signer;`）也可识别并归一化；内部类用 `$` 连接。
- 参数部分省略、写 `(*)` 或只写方法名表示任意参数；写了具体描述符必须与 DEX 参数列表逐字相等（Dalvik 描述符，不是 Java 类型名）；返回值描述符可省略，写了必须相等。
- `annotations` 是注解类型名列表（支持通配）：类级 `RuntimeVisibleAnnotations` 命中覆盖该类全部非合成方法，方法级命中覆盖该方法。build/system 可见性注解不参与选中。
- 混淆包以 DEX 中实际名称为准；传 `--r8-mapping` 后可用原始名书写，混淆名同时有效（§5）。

不支持的写法明确报错、不静默忽略：空规则、缺类名模式、`#` 后缺方法名模式、参数列表未闭合等在解析期以 `invalid rule "...": <原因>` 中止；YAML 未知键与重复键直接报错。当前语法没有 `extends` / `implements` 条件、没有访问修饰符条件、没有字段规则、没有逐条优先级数值——这些属于规划中的 IR（§8），写进 YAML 会按未知键或非法规则报错。

## 3. 求值优先级（已实现）

每个已定义方法按以下顺序判定，先命中先定性；计数口径见 §7：

1. **运行时桥接包** `com.shield.rt.*`：永远明文。
2. **用户 `exclude`**：永远优先于 `include` 与 `annotations`；被用户排除的方法不计入后续内置层的排除计数。
3. **AndroidX** `androidx.*` 全部包（含 Compose 包，含 mapping 还原的原名）：强制排除，显式 `include` 与注解打标均不覆盖，计入 `coverage.androidx_excluded_methods`。
4. **Jetpack Compose**：业务 `@Composable`（按 `Composer` 参数、`@Composable` 注解、`ComposableSingletons` 合成类识别）强制排除；含任一 composable 方法的类整类排除，含框架分发用的擦除签名桥接方法，计入 `coverage.compose_excluded_methods`（`androidx.*` 包内计入上一项，不重复计数）。
5. **Flutter**：`io.flutter.*` 全部包及任意包下实现 Flutter 插件入口接口（`FlutterPlugin`、`ActivityAware`、`MethodChannel$MethodCallHandler`、`PlatformViewFactory`，含经子接口/插件基类传递与 `$*` 内部类）的类强制排除，计入 `coverage.flutter_excluded_methods`。
6. **UI 热路径**：ConstraintLayout solver 引用闭包与 adapter/binding 类整类排除，`View` / `Fragment` / `Activity` 子类仅框架入口签名排除（§6）；强制排除，计入 `coverage.hotpath_excluded_methods` 并给出样例。
7. **`scope: core` 自动排除**：跨 MultiDex UI 继承树（`Activity` / `Fragment` / `View` / `Dialog` / `PopupWindow` / `Adapter` / `RecyclerView$*` / `PagerAdapter` / `ViewBinding` / `ViewDataBinding` / `Application` 及其 `$*` 内部类）与生成代码（`*.R` / `*.R$*` / `*.BR` / `*.BuildConfig` / `*.databinding.*`、Dagger/Hilt、`*$serializer`）；计入 `coverage.auto_excluded_methods`。仅此层可被 `annotations` 显式打标穿透。
8. **入选集合**：`(annotations ∪ include) \ exclude`，其中 `include` 含 §1 的 scope 基线。
9. **资格校验降级**：构造器、`<clinit>`、`native`、`abstract` 等保持明文并记入跳过原因（见 `docs/shield-dex.md` §4.3），不属于规则排除。

规则之间无先后顺序；同一层内多条命中只影响命中计数，不改变定性。

## 4. 内置规则种子（已实现为代码常量，数据化为规划中）

内置层的识别种子当前是代码内常量表，随版本发布、不可由用户配置增删：

- 包前缀：`com.shield.rt.`、`androidx.`、`androidx.compose.`、`io.flutter.`、`androidx.constraintlayout.`（solver 闭包种子）。
- 继承根类型表：UI 根、View 根（含框架 widget 类名）、adapter 根、Fragment 根、Activity 根、Flutter 插件接口。
- 框架入口签名表：View measure/layout/draw/scroll/触摸/attach、Fragment 与 Activity 生命周期、pager/recycler 特征签名组合。
- 生成代码模式：`R` / `BR` / `BuildConfig` / `databinding` 包 / Dagger/Hilt 后缀 / `*$serializer`。

规划中：把上述种子抽为版本化数据文件（内置规则包），与用户规则走同一 IR 求值，规则包版本与命中计数进 `report.json`；在迁移完成前，种子变更只能随代码版本发布。

## 5. mapping.txt 原名还原（已实现）

`--r8-mapping <txt>` 传入 R8/ProGuard 构建产出的 `mapping.txt`：

- 类名与方法名按原名书写规则均可命中；候选方法同时以 DEX 名与还原的原名参与匹配。原名候选要求参数描述符经还原后与 DEX 参数逐字相等，避免同名重载被 R8 改成同一混淆名时串扰。
- 内置层同样看原名：被改名逃出 `androidx.*` 前缀的 AndroidX 内部类（含 ConstraintLayout solver）按原名直接命中强制排除并计入 framework 桶，无需引用闭包种子。
- 继承闭包的每一步都结合原名：改名的中间类或接口仍可链到根类型。
- mapping 解析错误以行号明确报错，不部分生效。

成品包建议同时传入构建产出的 `mapping.txt`；无 mapping 时靠 §6 的引用闭包与签名识别，覆盖面以种子与特征签名为界。

## 6. 继承闭包与引用闭包边界（已实现）；调用图传播（规划中）

已实现的闭包有三类，边界均为显式上限：

- **继承闭包**：跨全部 `classes*.dex` 的 `superclass` / `interfaces` 传递闭包，结合 mapping 原名；`$*` 内部类按外层类归属。链在未定义类处终止——框架 widget 类名因此直接列为 View 根，自定义 View 继承 `TextView` / `ViewGroup` 等即可识别，不要求链到 `android.view.View` 本身。
- **solver 引用闭包**：以已定义的 `androidx.constraintlayout.*` 类为种子，沿字段类型、方法签名类型、父类/接口与代码中的类型/字段/方法引用传播；经 solver 接口/抽象基类分发的实现类与子类沿反向继承边一并纳入（正向引用图不命名具体实现类），继承边不消耗引用深度；只进已定义类，平台与已排除包止步，引用深度上限 8。库 widget 代码不引用应用业务类，reachable 集为库内部类；种子不存在（widget 类名亦被改名且未提供 mapping）时此路不生效。被 View 子类引用的业务类不因引用关系被排除——引用闭包只从框架库种子出发，不从业务类出发。
- **签名组合识别**：父类链被改名时，以特征签名组合识别 adapter/view/fragment 类（pager 至少两个特征签名、recycler 需 create+bind+count 齐备、view/fragment 至少两个框架入口签名）；单个同名同签名方法不足以定性，同名不同签名的业务重载不命中。

**有界调用图传播为规划中，当前不做。** 原因是混淆后自有包与库包同为短名，「到 App 自有包边界即停」在无 mapping 时没有可靠边界，传播易误排除业务代码、造成覆盖率塌陷与保护面空洞。落地前置条件（规划）：种子仅限已排除的框架热入口；传播目标须同时满足库式特征（短名、主要被框架调用、无业务包引用）；深度与扇出设硬上限；到自有包（mapping 还原后判定）即停；排除清单全量进 `report.json` 可审计并可逐条用用户 `include` 覆盖。在此之前，热路径覆盖以 mapping 还原、继承闭包、引用闭包与签名识别为界。

## 7. effective rules 与命中计数审计（已实现）

`report.json` 记录：

- `rules_source`、`scope`：规则来源与生效档位。
- `include_rules` / `exclude_rules` / `annotation_rules`：effective rules 全量清单（include 含 scope 基线合成规则，位于首位）。
- `rule_hits`：`{include, exclude, annotations}` 三组命中计数，与上述清单逐条平行。include/exclude 计数为候选方法命中数（同一方法可被多条规则命中、重复计数）；annotations 计数为被该注解规则认领的方法数。零命中规则另在 `warnings` 中逐条告警（基线规则零命中时给出包名排查提示）。
- `coverage`：各内置层排除计数（`androidx_` / `compose_` / `flutter_` / `hotpath_` / `auto_excluded_methods`，均为 `not_selected_methods` 子集）、`hotpath_examples` 至多 20 条排除样例签名、三桶口径（framework / 自有虚拟化 / 自有明文）与逐 DEX 分项，见 `docs/compatibility.md` §9。

控制台 coverage 行与 rules 行是上述字段的摘要；签名级明细只写 `report.json`。

## 8. 目标架构：统一规则 IR 与多前端（规划中）

规划中的规则系统以单一 IR 为唯一求值引擎，现有 YAML、GUI 勾选与 ProGuard keep 导入同为前端，编译到同一 IR，不并行维护多套引擎。迁移完成前，§2 的 YAML 是唯一用户语法。

### 8.1 IR 字段（规划）

每条规则至少包含：

- **动作**：`protect`（虚拟化）/ `keep-plain`（保持明文）/ 后续动作（如抽取）显式枚举，不以 include/exclude 的正负隐含。
- **类模式**：类名通配（点分、内部类 `$`），可选 `extends` / `implements` 条件（按继承闭包判定，含 mapping 原名）。
- **成员模式**：方法名通配 + 参数/返回值描述符，或整类；字段规则若引入须单独定义语义（虚拟化以方法为单位）。
- **注解条件**：类级/方法级注解类型通配。
- **优先级**：显式数值或层级，替代当前固定层序；内置层与用户规则同表排序，强制层以最高优先级表达且不可被用户规则覆盖的条目标记为锁定。
- **来源**：`builtin:<规则包>@<版本>` / `yaml` / `gui` / `keep-import` / `cli`，随 effective rules 进 `report.json`，逐条命中计数与来源一并审计。

### 8.2 keep 风格 DSL 子集（规划）

目标子集示意（当前解析器不存在，勿使用）：

```text
-keep class com.example.app.Signer {
    public java.lang.String sign(byte[]);
}
-keepclassmembers class * extends android.view.View {
    void onMeasure(int, int);
}
```

子集边界（规划）：仅 `-keep` / `-keepclassmembers`、类名通配、`extends` / `implements`、成员签名（Java 类型名，编译期转描述符）。keep 在 ProGuard 语义中是「不收缩、不混淆」，映射到本系统的动作（`keep-plain`）须在导入时显式声明，不默认等同。

不支持的语法必须明确报错并带行号，不静默忽略，包括但不限于：`-if` 条件规则、`-keepattributes` / `-dontwarn` / `-assumenosideeffects` 等非成员选择指令、访问修饰符组合超出子集、字段成员规格（在字段语义定义前）、`<fields>` / `<methods>` 通配（在等价展开定义前）。

### 8.3 迁移约束（规划）

- 单引擎：IR 落地时 YAML 前端编译到 IR，现有求值层序以优先级数值等价表达；等价性以现有规则测试集与 effective rules 报告对照锁定，不保留第二套求值路径。
- 内置种子数据化与 IR 同批迁移（§4），规则包版本进 `report.json`。
- GUI 只读写同一配置模型（勾选结果落为规则条目并标注来源），不引入 GUI 专属语义。
