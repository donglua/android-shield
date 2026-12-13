//! `shield-config.yaml` parsing (`docs/architecture.md` section 5).
//!
//! The configuration surface is small and fixed, so this is a
//! deliberate YAML subset parser rather than a general YAML engine:
//! nested mappings by indentation, `- item` string lists, plain or
//! quoted scalars, and `#` comments. Anchors, flow collections,
//! multi-line strings, and tabs are rejected explicitly. Unknown
//! keys are errors so a misspelled option cannot silently disable a
//! protection.

use std::fmt;

use shield_apk::AbiFilter;
use shield_dex::rules::{MethodPattern, RuleSet};

/// Runtime bridge package; never virtualized, whatever the rule
/// source, because stubs call into it.
pub const RUNTIME_PACKAGE: &str = "com.shield.rt";

/// Jetpack Compose packages; excluded by the default rules and
/// re-added after CLI exclude overrides, like the runtime
/// package. Business `@Composable` functions outside this
/// package are caught by the built-in Compose detection in
/// `shield_dex::rules` (Composer parameter / annotation /
/// synthetic class), whatever the rule source.
pub const COMPOSE_PACKAGE_PATTERN: &str = "androidx.compose.*";

/// Package segments treated as the UI layer by the default
/// rules. A class under `<package>.<segment>.*` or
/// `<package>.*.<segment>.*` for any of these segments is
/// excluded from virtualization: UI code is hot, synthetic-heavy
/// and the hardest to fault-locate when interpretation diverges,
/// while business logic carries the protection value.
pub const DEFAULT_UI_SEGMENTS: &[&str] = &[
    "ui",
    "compose",
    "activity",
    "activities",
    "fragment",
    "fragments",
    "view",
    "views",
    "widget",
    "widgets",
    "screen",
    "screens",
];

/// Default exclude patterns derived from the application
/// package: the runtime bridge, Jetpack Compose, the UI layer
/// (package segments above plus `*Activity` / `*Fragment` class
/// names anywhere under the package) and generated code
/// (DataBinding, `R`, `BR`, `BuildConfig`). Third-party code
/// needs no pattern: the default include covers only the
/// application package, so libraries under their own packages
/// are never selected. Libraries shaded or relocated under the
/// application package are indistinguishable from business code
/// and need an explicit `--exclude`.
pub fn default_exclude_patterns(package: &str) -> Vec<String> {
    let mut patterns = vec![
        format!("{RUNTIME_PACKAGE}.*"),
        COMPOSE_PACKAGE_PATTERN.to_string(),
    ];
    for segment in DEFAULT_UI_SEGMENTS {
        patterns.push(format!("{package}.{segment}.*"));
        patterns.push(format!("{package}.*.{segment}.*"));
    }
    for suffix in ["Activity", "Fragment"] {
        patterns.push(format!("{package}.*{suffix}"));
        patterns.push(format!("{package}.*{suffix}$*"));
    }
    patterns.push(format!("{package}.databinding.*"));
    patterns.push(format!("{package}.*.databinding.*"));
    patterns.push(format!("{package}.R"));
    patterns.push(format!("{package}.R$*"));
    patterns.push(format!("{package}.BR"));
    patterns.push(format!("{package}.BuildConfig"));
    patterns
}

/// Example configuration written by `protect --init-config`.
/// Kept byte-identical to `shield-config.example.yaml` in the
/// repository root; a unit test enforces the equality so the
/// shipped example can never drift from what the parser accepts.
pub const EXAMPLE_CONFIG: &str = r#"# android-shield 配置示例
#
# 生成可编辑副本：shield-cli protect --init-config
# 按 APK 生成（包名与子包结构自动填好）：
#   shield-cli protect --init-config --input app.apk
# （在当前目录生成 shield-config.yaml，已存在时拒绝覆盖）
# 使用：shield-cli protect --config shield-config.yaml --input app.apk ...
#
# 本文件是 YAML 子集：只支持缩进映射、`- item` 字符串列表、普通或
# 引号标量与 # 注释；不支持 tab、锚点、流式集合（[ ] / { }）和
# 多行字符串。未知键、重复键、拼错的键都会报错，不会静默忽略。
# 省略的字段取默认值：mode: fast、abiFilter: auto、
# vmp.enabled: true、vmp.skipUnsupported: true，规则列表默认为空。
#
# ============ 规则来源：默认 / 配置文件 / 命令行 ============
#
# 配置文件可选，三种来源互斥地决定 include/exclude 的起点：
#
# 1. 不传 --config、也不传 --include（默认规则）：按 APK manifest
#    包名生成，include 为 <包名>.*，exclude 为运行时包、Jetpack
#    Compose、UI 层与生成代码（即下方 exclude 清单换成实际包名）。
#    此时单独传 --exclude 只是在默认清单上继续追加收窄，
#    默认排除不会被替换掉。
# 2. 传 --config（本文件）：规则按文件原文生效，完全替换默认
#    规则，不叠加默认 UI/生成代码排除。下方 exclude 已按默认
#    清单写全，删掉哪一行，对应代码就可能被 include 选中。
#    空配置文件同样是配置来源：include 为空，不选任何方法。
# 3. 传 --include / --exclude（命令行）：逐字段替换。传了
#    --include 就替换 include 列表，传了 --exclude 就替换
#    exclude 列表，未传的字段保留配置文件（或默认）的值；
#    annotations 没有命令行对应项，始终保留配置文件的值。
#    无配置文件时传 --include，默认规则不再生成（UI 排除也不
#    叠加）；命令行覆盖后，运行时包 com.shield.rt.* 与
#    androidx.compose.* 两条排除会被自动补回。
#
# protect 控制台会先打印实际生效的 include/exclude 清单，
# report.json 的 rules_source 记录来源（default / config / cli），
# include_rules / exclude_rules 记录生效列表。改完规则先看这两处
# 确认，再看 coverage 的选中/虚拟化/跳过计数。
#
# ============ 选中公式与优先级 ============
#
#   选中 = (annotations 命中 ∪ include 命中) \ exclude 命中
#
# exclude 永远优先：只要命中任一 exclude 就不选，哪怕 include
# 写得更具体；规则之间没有先后顺序，也没有「更具体者胜」。
# annotations 与 include 是并集关系，任一命中即可入选，
# 但同样受 exclude 约束。
#
# 两类代码与规则无关、始终不虚拟化：
# - Jetpack Compose：androidx.compose.*、业务 @Composable
#   （按 Composer 参数、@Composable 注解、ComposableSingletons
#   合成类识别）命中规则也保持明文，计入 coverage 的
#   compose_excluded_methods。UI 层其余代码没有这种强制排除，
#   靠下方 exclude 清单；删掉对应行就会被选中。
# - 无字节码体或不可转发的方法：构造器 <init>、<clinit>、
#   native、abstract。它们即使被规则选中也会跳过并记入
#   report.json 的跳过原因，不计入虚拟化数。
#
# ============ 规则语法 ============
#
# 每条规则形如 类名通配[#方法名通配[(参数描述符)返回值描述符]]：
#
#   com.example.app.*                  包内全部类（含子包、内部类）
#                                      的全部方法
#   com.example.app.security.*         只选 security 包（含子包）
#   com.example.app.Signer             指定类的全部方法（无 # 后缀）
#   com.example.app.Signer#sign        指定方法，任意参数（任意重载）
#   com.example.app.Signer#sign(*)     同上，(*) 显式表示任意参数
#   com.example.app.Signer#sign()      只选无参的 sign()
#   com.example.app.Signer#sign([BLjava/lang/String;)[B
#                                      精确签名：参数与返回值都是
#                                      Dalvik 描述符，不是 Java 类型名
#   com.example.app.*Repository#save*  类名/方法名都可用通配
#
# 通配符：* 匹配任意长度字符（包括 . 和 $，所以 com.example.app.*
# 覆盖子包与内部类；注意末尾的 . 是字面量，com.example.app* 还会
# 误伤 com.example.application 这类同前缀包，不要这样写）；
# ? 匹配恰好一个字符。其余字符按字面匹配，大小写敏感。
# 类名写点分形式；斜杠形式 com/example/app/Signer 与描述符形式
# Lcom/example/app/Signer; 也可识别并归一化。内部类用 $ 连接，
# 如 com.example.app.Outer$Inner。
# 参数部分省略、写 (*) 或只写方法名都表示任意参数；写了具体
# 描述符则必须与 DEX 中的参数列表逐字相等，返回值描述符可省略，
# 写了也必须相等。混淆包的类名/方法名以 DEX 中实际名称为准；
# 传 --r8-mapping 后可用原始名书写，混淆名同时有效。
#
# 常见写法：
# - 只选核心包：include 只写 com.example.app.security.* 与
#   com.example.app.risk.*，验证通过后再逐步扩大。
# - 排除某个包：include 写 com.example.app.*，exclude 追加
#   com.example.app.legacy.*（exclude 优先，无需改 include）。
# - 只选某个类的方法：include 只写
#   com.example.app.security.Signer#sign(*) 一条。

# 配置格式版本，目前只支持 1；写其他值直接报错。
version: 1

# 保护模式，目前只支持 fast；其他值（如 hardened）直接报错，
# 不会降级执行。命令行 --mode 可覆盖本字段。
mode: fast

# ABI 注入策略，只影响 libshield.so 注入哪些 ABI，不删除 APK
# 原有原生库：APK 已含原生库时，向其已有的每个 ABI 注入，
# 本字段不生效；APK 无原生库时，auto 同时注入 arm64-v8a 与
# armeabi-v7a，arm64-only 只注入 arm64-v8a（省体积，但产物
# 不能在纯 32 位设备上运行）。
abiFilter: auto

vmp:
  # 是否启用方法虚拟化。false 时不选中、不虚拟化任何方法
  # （report.json 给出警告），但重打包、签名照常进行，
  # 显式传入的 bridge dex / native 库仍会注入。
  enabled: true

  rules:
    # 按注解选方法：写注解类型的全限定名，支持通配（如
    # com.example.app.*Protect）。只认运行时可见注解
    # （RuntimeVisibleAnnotations，R8 需保留注解类与
    # -keepattributes RuntimeVisibleAnnotations）：方法级注解
    # 选中该方法，类级注解选中该类全部非 synthetic 方法。
    # 与 include 取并集，仍受 exclude 约束。没有对应注解时
    # 删掉本节或留空列表；示例注解不存在时不产生任何选中。
    annotations:
      - com.example.app.VmpProtect

    # 入选范围。把 com.example.app 换成目标应用的包名。
    # 当前写法配合下方 exclude 等价于默认核心包规则；
    # 建议先收窄到核心业务包，验证通过后再逐步扩大。
    include:
      - com.example.app.*
      # 只保护指定包/方法的写法示例（改用时删掉上一行）：
      # - com.example.app.security.*
      # - com.example.app.risk.*
      # - com.example.app.security.Signer#sign(*)

    # 排除范围，优先于 include 与 annotations。以下为默认规则
    # 同款完整清单：运行时包、Compose、UI 层包名段（直接子包与
    # 任意嵌套层级各一条）、*Activity/*Fragment 类名（含内部类）
    # 与生成代码。配置文件不叠加默认排除，删行即放行对应代码。
    exclude:
      # 运行时桥接包：桩代码调用它，永远不能虚拟化。
      - com.shield.rt.*
      # Jetpack Compose 本体（业务 @Composable 另有内置识别）。
      - androidx.compose.*
      # UI 层包名段：<包名>.<段>.* 与 <包名>.*.<段>.*。
      - com.example.app.ui.*
      - com.example.app.*.ui.*
      - com.example.app.compose.*
      - com.example.app.*.compose.*
      - com.example.app.activity.*
      - com.example.app.*.activity.*
      - com.example.app.activities.*
      - com.example.app.*.activities.*
      - com.example.app.fragment.*
      - com.example.app.*.fragment.*
      - com.example.app.fragments.*
      - com.example.app.*.fragments.*
      - com.example.app.view.*
      - com.example.app.*.view.*
      - com.example.app.views.*
      - com.example.app.*.views.*
      - com.example.app.widget.*
      - com.example.app.*.widget.*
      - com.example.app.widgets.*
      - com.example.app.*.widgets.*
      - com.example.app.screen.*
      - com.example.app.*.screen.*
      - com.example.app.screens.*
      - com.example.app.*.screens.*
      # Activity/Fragment 类名（任意包层级，含内部类）。
      - com.example.app.*Activity
      - com.example.app.*Activity$*
      - com.example.app.*Fragment
      - com.example.app.*Fragment$*
      # 生成代码：DataBinding、R、BR、BuildConfig。
      - com.example.app.databinding.*
      - com.example.app.*.databinding.*
      - com.example.app.R
      - com.example.app.R$*
      - com.example.app.BR
      - com.example.app.BuildConfig
      # 按包/热点方法单独排除示例：
      # - com.example.app.legacy.*
      # - com.example.app.risk.HotLoop#fastCalc(*)

  # 选中方法无法虚拟化时的处理。true（默认）：跳过该方法，
  # 保留原字节码，原因写入 report.json。false：方法降级
  # （字节码翻译）阶段失败时整单报错退出，适合 CI 中要求
  # 选中即必须保护的场景；但构造器/clinit、native/abstract、
  # 寄存器超限、不支持指令等资格校验跳过与整 DEX 跳过
  # （索引溢出、不支持的 DEX 特性）在两种取值下都只跳过
  # 记录，不会让整单失败。
  skipUnsupported: true
"#;

/// Configuration text generated for one concrete APK by
/// `protect --init-config --input <apk>`: the example template
/// with the placeholder package replaced by the APK manifest
/// package, preceded by a comment block describing the package
/// structure found in the APK dex files. `subpackages` holds
/// `(first segment below the application package, class count)`
/// pairs, largest first; the empty segment counts classes
/// directly in the application package. The rules are exactly
/// the default core-package rules for `package`, written out so
/// they can be narrowed by editing instead of starting from the
/// placeholder example.
pub fn generated_config(package: &str, subpackages: &[(String, usize)]) -> String {
    let mut out = String::new();
    out.push_str("# android-shield 配置（按 APK 生成）\n");
    out.push_str("#\n");
    out.push_str(&format!("# 应用包名（manifest）：{package}\n"));
    if subpackages.is_empty() {
        out.push_str("# dex 中未发现该包名下的类，规则仍按默认核心包生成。\n");
    } else {
        out.push_str("# dex 中该包名下的子包结构（类数，UI 段已被下方 exclude 排除）：\n");
        for (segment, count) in subpackages {
            if segment.is_empty() {
                out.push_str(&format!("#   {package}（包根类）：{count}\n"));
            } else {
                let ui = if DEFAULT_UI_SEGMENTS.contains(&segment.as_str()) {
                    "（UI 层，已排除）"
                } else {
                    ""
                };
                out.push_str(&format!("#   {package}.{segment}.*：{count}{ui}\n"));
            }
        }
    }
    out.push_str("#\n");
    out.push_str("# 下方 include/exclude 即默认核心包规则写全：include 覆盖整个\n");
    out.push_str("# 应用包，exclude 排除运行时包、Compose、UI 层与生成代码。\n");
    out.push_str("# 建议先收窄到核心业务包（改 include），验证通过后再逐步扩大；\n");
    out.push_str("# 规则语义见下方注释与 shield-config.example.yaml。\n");
    out.push_str("#\n");
    out.push_str(&EXAMPLE_CONFIG.replace("com.example.app", package));
    out
}

/// Where the effective VMP rules came from, recorded in
/// `report.json` as `rules_source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulesSource {
    /// No config file and no CLI rules: derived from the APK
    /// manifest package name.
    Default,
    /// `shield-config.yaml` supplied via `--config`.
    Config,
    /// `--include` / `--exclude` command-line overrides.
    Cli,
}

impl RulesSource {
    pub fn as_str(self) -> &'static str {
        match self {
            RulesSource::Default => "default",
            RulesSource::Config => "config",
            RulesSource::Cli => "cli",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub line: usize,
    pub reason: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "config error: {}", self.reason)
        } else {
            write!(f, "config error at line {}: {}", self.line, self.reason)
        }
    }
}

impl std::error::Error for ConfigError {}

fn err(line: usize, reason: impl Into<String>) -> ConfigError {
    ConfigError {
        line,
        reason: reason.into(),
    }
}

/// Parsed protection configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// `fast` is the only implemented mode; `hardened` is rejected
    /// at parse time until its backend lands.
    pub mode: String,
    pub abi_filter: AbiFilter,
    pub vmp_enabled: bool,
    pub rules: RuleSet,
    pub rules_source: RulesSource,
    /// Skip unsupported methods with a report entry instead of
    /// failing the whole run.
    pub skip_unsupported: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            mode: "fast".to_string(),
            abi_filter: AbiFilter::Auto,
            vmp_enabled: true,
            rules: RuleSet::default(),
            rules_source: RulesSource::Default,
            skip_unsupported: true,
        }
    }
}

impl Config {
    /// Derive default rules from the application package name:
    /// include the application package (business logic; libraries
    /// under their own packages are never selected), exclude the
    /// runtime bridge, Jetpack Compose, the UI layer and
    /// generated code (see [`default_exclude_patterns`]). Only
    /// applies to the no-config default; a parsed config file
    /// keeps its rules unchanged (the built-in Compose detection
    /// still applies). Widen coverage with an explicit
    /// `--include`, which replaces the default include and drops
    /// the default excludes except the mandatory runtime and
    /// Compose ones.
    pub fn apply_default_rules(&mut self, package: &str) {
        if self.rules_source != RulesSource::Default {
            return;
        }
        self.rules = RuleSet {
            annotations: Vec::new(),
            include: vec![pattern(&format!("{package}.*"))],
            exclude: default_exclude_patterns(package)
                .iter()
                .map(|rule| pattern(rule))
                .collect(),
        };
    }

    /// Apply `--mode` / `--include` / `--exclude` overrides. CLI
    /// values win over the config file field by field: a non-empty
    /// `include` replaces the include list, likewise `exclude`;
    /// untouched fields keep their config (or default) values. The
    /// runtime package exclusion is always present afterwards.
    pub fn apply_cli_overrides(
        &mut self,
        mode: Option<&str>,
        include: &[String],
        exclude: &[String],
    ) -> Result<(), ConfigError> {
        if let Some(mode) = mode {
            if mode != "fast" {
                return Err(err(
                    0,
                    format!("mode {mode:?} is not implemented; only \"fast\" is available"),
                ));
            }
            self.mode = mode.to_string();
        }
        if include.is_empty() && exclude.is_empty() {
            return Ok(());
        }
        let parse_all = |rules: &[String]| -> Result<Vec<MethodPattern>, ConfigError> {
            rules
                .iter()
                .map(|rule| MethodPattern::parse(rule).map_err(|e| err(0, e.to_string())))
                .collect()
        };
        if !include.is_empty() {
            self.rules.include = parse_all(include)?;
        }
        if !exclude.is_empty() {
            // On the manifest-derived default, `--exclude` only
            // narrows further: replacing the list would silently
            // drop the UI/generated-code exclusions. Config-file
            // rules keep replace semantics.
            if self.rules_source == RulesSource::Default && include.is_empty() {
                self.rules.exclude.extend(parse_all(exclude)?);
            } else {
                self.rules.exclude = parse_all(exclude)?;
            }
        }
        for mandatory in [
            pattern(&format!("{RUNTIME_PACKAGE}.*")),
            pattern(COMPOSE_PACKAGE_PATTERN),
        ] {
            if !self.rules.exclude.contains(&mandatory) {
                self.rules.exclude.push(mandatory);
            }
        }
        self.rules_source = RulesSource::Cli;
        Ok(())
    }
}

fn pattern(rule: &str) -> MethodPattern {
    MethodPattern::parse(rule).expect("constructed rule is well-formed")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    Scalar(String),
    List(Vec<String>),
    Map(Vec<(String, Node, usize)>),
}

struct Line {
    number: usize,
    indent: usize,
    text: String,
}

fn lex(text: &str) -> Result<Vec<Line>, ConfigError> {
    let mut lines = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let number = index + 1;
        if raw.contains('\t') {
            return Err(err(number, "tabs are not supported; use spaces"));
        }
        let without_comment = strip_comment(raw);
        let trimmed = without_comment.trim_end();
        if trimmed.trim().is_empty() {
            continue;
        }
        let indent = trimmed.len() - trimmed.trim_start().len();
        lines.push(Line {
            number,
            indent,
            text: trimmed.trim_start().to_string(),
        });
    }
    Ok(lines)
}

/// Remove a trailing `#` comment that is outside quotes and either
/// starts the line or follows whitespace (so `Class#method` rule
/// strings survive).
fn strip_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut quote: Option<u8> = None;
    for (i, &b) in bytes.iter().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return &raw[..i];
            }
            None => {}
        }
    }
    raw
}

fn unquote(value: &str, line: usize) -> Result<String, ConfigError> {
    let value = value.trim();
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        return Ok(value[1..value.len() - 1].to_string());
    }
    if value.starts_with(['"', '\'', '[', '{', '&', '*', '|', '>', '!']) {
        return Err(err(
            line,
            "unsupported YAML construct; use plain or quoted scalars and block lists",
        ));
    }
    Ok(value.to_string())
}

/// Parse the block starting at `lines[pos]` whose entries sit at
/// `indent`. Returns the node and the first unconsumed line index.
fn parse_block(lines: &[Line], pos: usize, indent: usize) -> Result<(Node, usize), ConfigError> {
    let first = &lines[pos];
    if first.text == "-" || first.text.starts_with("- ") {
        let mut items = Vec::new();
        let mut pos = pos;
        while pos < lines.len() && lines[pos].indent == indent {
            let line = &lines[pos];
            let Some(item) = line.text.strip_prefix('-') else {
                break;
            };
            let item = item.trim();
            if item.is_empty() {
                return Err(err(line.number, "nested blocks in lists are not supported"));
            }
            items.push(unquote(item, line.number)?);
            pos += 1;
        }
        return Ok((Node::List(items), pos));
    }

    let mut entries: Vec<(String, Node, usize)> = Vec::new();
    let mut pos = pos;
    while pos < lines.len() && lines[pos].indent == indent {
        let line = &lines[pos];
        let Some((key, rest)) = line.text.split_once(':') else {
            return Err(err(line.number, "expected `key: value`"));
        };
        let key = key.trim().to_string();
        if key.is_empty() || key.contains(char::is_whitespace) {
            return Err(err(line.number, "invalid mapping key"));
        }
        if entries.iter().any(|(known, _, _)| *known == key) {
            return Err(err(line.number, format!("duplicate key `{key}`")));
        }
        let rest = rest.trim();
        pos += 1;
        let node = if !rest.is_empty() {
            Node::Scalar(unquote(rest, line.number)?)
        } else if pos < lines.len() && lines[pos].indent > indent {
            let child_indent = lines[pos].indent;
            let (node, next) = parse_block(lines, pos, child_indent)?;
            pos = next;
            node
        } else {
            // `key:` with no block: empty list (e.g. no rules yet).
            Node::List(Vec::new())
        };
        entries.push((key, node, line.number));
    }
    Ok((Node::Map(entries), pos))
}

fn as_map<'a>(
    node: &'a Node,
    line: usize,
    what: &str,
) -> Result<&'a [(String, Node, usize)], ConfigError> {
    match node {
        Node::Map(entries) => Ok(entries),
        _ => Err(err(line, format!("`{what}` must be a mapping"))),
    }
}

fn as_scalar<'a>(node: &'a Node, line: usize, what: &str) -> Result<&'a str, ConfigError> {
    match node {
        Node::Scalar(value) => Ok(value),
        _ => Err(err(line, format!("`{what}` must be a scalar"))),
    }
}

fn as_list<'a>(node: &'a Node, line: usize, what: &str) -> Result<&'a [String], ConfigError> {
    match node {
        Node::List(items) => Ok(items),
        Node::Scalar(value) => Err(err(
            line,
            format!("`{what}` must be a list, got scalar {value:?}"),
        )),
        Node::Map(_) => Err(err(line, format!("`{what}` must be a list"))),
    }
}

fn as_bool(node: &Node, line: usize, what: &str) -> Result<bool, ConfigError> {
    match as_scalar(node, line, what)? {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(err(
            line,
            format!("`{what}` must be true or false, got {other:?}"),
        )),
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let lines = lex(text)?;
        if lines.is_empty() {
            return Ok(Config {
                rules_source: RulesSource::Config,
                ..Config::default()
            });
        }
        if lines[0].indent != 0 {
            return Err(err(lines[0].number, "top-level keys must not be indented"));
        }
        let (root, consumed) = parse_block(&lines, 0, 0)?;
        if consumed != lines.len() {
            return Err(err(lines[consumed].number, "inconsistent indentation"));
        }

        let mut config = Config::default();
        let mut annotations: Vec<String> = Vec::new();
        let mut include: Vec<String> = Vec::new();
        let mut exclude: Vec<String> = Vec::new();

        for (key, node, line) in as_map(&root, 0, "config")? {
            match key.as_str() {
                "version" => {
                    let version = as_scalar(node, *line, "version")?;
                    if version != "1" {
                        return Err(err(
                            *line,
                            format!("unsupported config version {version:?}"),
                        ));
                    }
                }
                "mode" => {
                    let mode = as_scalar(node, *line, "mode")?;
                    if mode != "fast" {
                        return Err(err(
                            *line,
                            format!("mode {mode:?} is not implemented; only \"fast\" is available"),
                        ));
                    }
                    config.mode = mode.to_string();
                }
                "abiFilter" => {
                    let value = as_scalar(node, *line, "abiFilter")?;
                    config.abi_filter = AbiFilter::parse(value)
                        .map_err(|_| err(*line, "abiFilter must be auto or arm64-only"))?;
                }
                "vmp" => {
                    for (vmp_key, vmp_node, vmp_line) in as_map(node, *line, "vmp")? {
                        match vmp_key.as_str() {
                            "enabled" => {
                                config.vmp_enabled = as_bool(vmp_node, *vmp_line, "vmp.enabled")?;
                            }
                            "skipUnsupported" => {
                                config.skip_unsupported =
                                    as_bool(vmp_node, *vmp_line, "vmp.skipUnsupported")?;
                            }
                            "rules" => {
                                for (rule_key, rule_node, rule_line) in
                                    as_map(vmp_node, *vmp_line, "vmp.rules")?
                                {
                                    let target = match rule_key.as_str() {
                                        "annotations" => &mut annotations,
                                        "include" => &mut include,
                                        "exclude" => &mut exclude,
                                        other => {
                                            return Err(err(
                                                *rule_line,
                                                format!("unknown vmp.rules key `{other}`"),
                                            ))
                                        }
                                    };
                                    *target = as_list(rule_node, *rule_line, rule_key)?.to_vec();
                                }
                            }
                            other => {
                                return Err(err(*vmp_line, format!("unknown vmp key `{other}`")));
                            }
                        }
                    }
                }
                other => return Err(err(*line, format!("unknown config key `{other}`"))),
            }
        }

        fn refs(items: &[String]) -> Vec<&str> {
            items.iter().map(String::as_str).collect()
        }
        config.rules = RuleSet::parse(&refs(&annotations), &refs(&include), &refs(&exclude))
            .map_err(|e| err(0, e.to_string()))?;
        config.rules_source = RulesSource::Config;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
version: 1
mode: fast
abiFilter: auto # auto | arm64-only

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
"#;

    #[test]
    fn parses_documented_sample() {
        let config = Config::parse(SAMPLE).unwrap();
        assert_eq!(config.mode, "fast");
        assert_eq!(config.abi_filter, AbiFilter::Auto);
        assert!(config.vmp_enabled);
        assert!(config.skip_unsupported);
        assert_eq!(config.rules.annotations, vec!["com.example.VmpProtect"]);
        assert_eq!(config.rules.include.len(), 2);
        assert_eq!(config.rules.exclude.len(), 1);
        // The `#` inside a rule is not a comment.
        assert_eq!(config.rules.include[0].method_pattern, "sign");
    }

    #[test]
    fn example_config_matches_repo_file_and_parses() {
        let repo_file = include_str!("../../../shield-config.example.yaml");
        assert_eq!(EXAMPLE_CONFIG, repo_file);
        let config = Config::parse(EXAMPLE_CONFIG).unwrap();
        assert_eq!(config.mode, "fast");
        assert_eq!(config.abi_filter, AbiFilter::Auto);
        assert!(config.vmp_enabled);
        assert!(config.skip_unsupported);
        assert_eq!(config.rules_source, RulesSource::Config);
        assert_eq!(config.rules.annotations, vec!["com.example.app.VmpProtect"]);
        assert_eq!(config.rules.include.len(), 1);
        assert_eq!(config.rules.include[0].class_pattern, "com.example.app.*");
        // The example exclude list mirrors the default rules for
        // the placeholder package, as its comments claim.
        let example_excludes: Vec<&str> = config
            .rules
            .exclude
            .iter()
            .map(|rule| rule.class_pattern.as_str())
            .collect();
        assert_eq!(
            example_excludes,
            default_exclude_patterns("com.example.app")
        );
    }

    #[test]
    fn generated_config_uses_apk_package_and_structure() {
        let text = generated_config(
            "com.acme.shop",
            &[
                ("biz".to_string(), 120),
                ("ui".to_string(), 45),
                (String::new(), 3),
            ],
        );
        assert!(text.contains("# 应用包名（manifest）：com.acme.shop"));
        assert!(text.contains("#   com.acme.shop.biz.*：120"));
        assert!(text.contains("#   com.acme.shop.ui.*：45（UI 层，已排除）"));
        assert!(!text.contains("com.example.app"));
        let config = Config::parse(&text).unwrap();
        assert_eq!(config.rules.include.len(), 1);
        assert_eq!(config.rules.include[0].class_pattern, "com.acme.shop.*");
        let excludes: Vec<&str> = config
            .rules
            .exclude
            .iter()
            .map(|rule| rule.class_pattern.as_str())
            .collect();
        assert_eq!(excludes, default_exclude_patterns("com.acme.shop"));
    }

    #[test]
    fn defaults_and_empty_rules() {
        let config = Config::parse("version: 1\nvmp:\n  rules:\n    include:\n").unwrap();
        assert!(config.rules.include.is_empty());
        assert_eq!(config.rules_source, RulesSource::Config);
        // An explicitly supplied (even empty) config file is a
        // config source, not the manifest-derived default.
        assert_eq!(Config::parse("").unwrap().rules_source, RulesSource::Config);
        assert_eq!(Config::default().rules_source, RulesSource::Default);
    }

    #[test]
    fn default_rules_cover_application_package() {
        let mut config = Config::default();
        config.apply_default_rules("com.example.app");
        assert_eq!(config.rules_source, RulesSource::Default);
        assert_eq!(config.rules.include.len(), 1);
        assert_eq!(config.rules.include[0].class_pattern, "com.example.app.*");
        assert_eq!(
            config.rules.exclude.len(),
            default_exclude_patterns("com.example.app").len()
        );
        assert_eq!(config.rules.exclude[0].class_pattern, "com.shield.rt.*");
        assert_eq!(config.rules.exclude[1].class_pattern, "androidx.compose.*");
        assert!(config.rules.exclude[1].matches(
            "androidx.compose.runtime.Composer",
            "start",
            "()",
            "V"
        ));
        assert!(config.rules.exclude[0].matches("com.shield.rt.VmpRuntime", "exec", "()", "V"));

        // Business logic stays selected; the UI layer, generated
        // code and third-party packages do not.
        let selected = |class: &str| config.rules.is_selected(class, "run", "()", "V", false);
        assert!(selected("com.example.app.biz.Signer"));
        assert!(selected("com.example.app.data.repo.UserRepository"));
        assert!(selected("com.example.app.MainViewModel"));
        assert!(!selected("com.example.app.ui.Main"));
        assert!(!selected("com.example.app.feature.ui.HomeScreen"));
        assert!(!selected("com.example.app.ui.activity.WelcomeActivity"));
        assert!(!selected("com.example.app.widget.MarqueeTextView"));
        assert!(!selected("com.example.app.MainActivity"));
        assert!(!selected("com.example.app.MainActivity$1"));
        assert!(!selected("com.example.app.detail.DetailFragment"));
        assert!(!selected("com.example.app.databinding.ActivityMainBinding"));
        assert!(!selected("com.example.app.R"));
        assert!(!selected("com.example.app.R$string"));
        assert!(!selected("com.example.app.BR"));
        assert!(!selected("com.example.app.BuildConfig"));
        assert!(!selected("com.thirdparty.lib.Helper"));
        assert!(!selected("androidx.compose.runtime.Composer"));

        // A parsed config file is never rewritten by defaults.
        let mut parsed = Config::parse("vmp:\n  rules:\n    include:\n      - a.B#c\n").unwrap();
        parsed.apply_default_rules("com.example.app");
        assert_eq!(parsed.rules.include[0].class_pattern, "a.B");
        assert_eq!(parsed.rules_source, RulesSource::Config);
    }

    #[test]
    fn cli_overrides_win_over_config() {
        let mut config = Config::parse(SAMPLE).unwrap();
        config
            .apply_cli_overrides(Some("fast"), &["com.example.security.*#*".to_string()], &[])
            .unwrap();
        assert_eq!(config.rules_source, RulesSource::Cli);
        assert_eq!(config.rules.include.len(), 1);
        assert_eq!(
            config.rules.include[0].class_pattern,
            "com.example.security.*"
        );
        // Untouched exclude keeps the config value and gains the
        // runtime package and Compose exclusions.
        assert_eq!(config.rules.exclude.len(), 3);
        assert_eq!(config.rules.exclude[1].class_pattern, "com.shield.rt.*");
        assert_eq!(config.rules.exclude[2].class_pattern, "androidx.compose.*");

        // Exclude-only override on the default config narrows
        // further; the default UI/generated exclusions stay.
        let mut config = Config::default();
        config.apply_default_rules("com.example.app");
        let default_excludes = config.rules.exclude.len();
        config
            .apply_cli_overrides(None, &[], &["com.example.app.Hot#*".to_string()])
            .unwrap();
        assert_eq!(config.rules_source, RulesSource::Cli);
        assert_eq!(config.rules.include[0].class_pattern, "com.example.app.*");
        assert_eq!(config.rules.exclude.len(), default_excludes + 1);
        assert!(!config
            .rules
            .is_selected("com.example.app.ui.Main", "run", "()", "V", false));

        assert!(config
            .apply_cli_overrides(Some("hardened"), &[], &[])
            .is_err());
        assert!(config
            .apply_cli_overrides(None, &["#bad".to_string()], &[])
            .is_err());
    }

    #[test]
    fn rejects_unknown_keys_and_unimplemented_mode() {
        assert!(Config::parse("bogus: 1\n").is_err());
        assert!(Config::parse("mode: hardened\n").is_err());
        assert!(Config::parse("abiFilter: x86\n").is_err());
        assert!(Config::parse("vmp:\n  rules:\n    incldue:\n      - a.B#c\n").is_err());
        assert!(Config::parse("vmp:\n\tenabled: true\n").is_err());
    }
}
