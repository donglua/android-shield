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

pub use shield_apk::AbiFilter;
use shield_dex::rules::{MethodPattern, RuleSet};
pub use shield_optimize::OptimizeLevel;

/// Protection scope controlling the default baseline and built-in
/// `core` UI/generated-code auto-exclusions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// `<manifest_package>.*` ∪ `include` ∪ `annotations`, with
    /// cross-DEX UI inheritance and generated-code auto-exclusion.
    Core,
    /// `<manifest_package>.*` ∪ `include` ∪ `annotations`, without
    /// UI/generated auto-exclusion (mandatory runtime + AndroidX + Compose only).
    App,
    /// When both `include` and `annotations` are empty, selects
    /// `*` (whole APK); otherwise selects `include ∪ annotations`
    /// verbatim without UI/generated auto-exclusion.
    All,
}

impl Scope {
    pub fn parse(value: &str) -> Result<Self, ConfigError> {
        match value {
            "core" => Ok(Scope::Core),
            "app" => Ok(Scope::App),
            "all" => Ok(Scope::All),
            other => Err(err(
                0,
                format!("unknown scope {other:?}; expected core, app, or all"),
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Core => "core",
            Scope::App => "app",
            Scope::All => "all",
        }
    }
}

/// Example configuration written by `protect --init-config`.
/// Kept byte-identical to `shield-config.example.yaml` in the
/// repository root; a unit test enforces the equality so the
/// shipped example can never drift from what the parser accepts.
pub const EXAMPLE_CONFIG: &str = r#"# android-shield 配置示例
#
# 生成副本：shield-cli protect --init-config [--input app.apk]
# 使用方式：shield-cli protect --config shield-config.yaml --input app.apk ...
#
# YAML 子集约定：仅支持缩进映射、`- item` 列表与 `#` 注释（不支持 tab/流式集合）；
# 未知键与重复键直接报错。
#
# 保护范围（vmp.scope）：
#   core — 默认：保护 manifest 应用包（及下方 include/annotations），
#          自动排除运行时、AndroidX、Compose、Flutter、UI 热路径、UI 组件（跨 DEX 继承树）与生成代码
#          （R/BR/BuildConfig/DataBinding/Dagger/Hilt/*$serializer）
#   app  — 本包全量：保护应用包全部代码（含 UI），仅强制排除运行时、AndroidX、Compose、Flutter 与 UI 热路径
#   all  — 全量 / 自定义：include 与 annotations 均为空时选中整 APK（*）；
#          填写了 include 或 annotations 时仅保护所写规则
#
# 优先级：系统强制排除（com.shield.rt.* + androidx.* + Compose + Flutter + UI 热路径）> exclude（CLI --exclude 追加）
#         > core 自动排除（annotations 打标可绕过）> scope 基线 ∪ include ∪ annotations
# 规则语法：类名通配[#方法名通配[(参数描述符)返回值描述符]]，见 docs/architecture.md §5

version: 1
abiFilter: auto # auto | arm64-only
# 优化（虚拟化前，默认 off）：成品 APK 缺少 -keep 规则，删除
# 方法为显式开启。strict 仅删除在 DEX、manifest 与原生 .so 中
# 均无任何引用痕迹的 private 方法（类名点分/描述符/JNI 斜杠
# 形式、方法名、JNI 签名与符号均未出现，且无 const-class、
# native/反射调用点与注解）；conservative 只做 DEX 内守卫。
# 删除清单与保留原因见 report.json 的 optimize 段，开启后应
# 核对该段并实机验证。
optimize: off # off | strict | conservative

vmp:
  enabled: true
  scope: core # core | app | all；省略时仅按下方 rules 生效（全空则不选）
  rules:
    # 注解选中（RuntimeVisibleAnnotations），在 core 下可穿透自动 UI 排除
    annotations:
      # - com.example.app.VmpProtect
    # 追加/指定包含规则；若只保护少数核心包，建议配合 scope: all 使用
    include:
      # - com.example.app.security.*
      # - com.example.app.risk.*
    # 排除规则（永远优先，CLI --exclude 会在此基础上继续追加）
    exclude:
      # - com.example.app.player.*
  skipUnsupported: true

# DEX 加密抽取（默认关）：使用双入口独立壳，将含主
# DEX 在内的全部 classes*.dex 压缩加密进 assets/shield.dat 并从 APK 移除，
# 桥接 DEX 作为唯一 classes.dex，启动时由 StubAppComponentFactory（API 28+）
# 或 StubApplication（API 24-27）解密装载。开启时必须同时提供 --bridge-dex
# 与 --native-lib-dir。见 docs/architecture.md §3.6。
dexEncrypt:
  enabled: false
"#;

/// Configuration text generated for one concrete APK by
/// `protect --init-config --input <apk>`: the example template
/// with the placeholder package replaced by the APK manifest
/// package, preceded by a comment block describing the package
/// structure found in the APK dex files.
pub fn generated_config(package: &str, subpackages: &[(String, usize)]) -> String {
    let mut out = String::new();
    out.push_str("# android-shield 配置（按 APK 生成）\n");
    out.push_str("#\n");
    out.push_str(&format!("# 应用包名（manifest）：{package}\n"));
    if subpackages.is_empty() {
        out.push_str("# dex 中未发现该包名下的类，默认 scope: core 仍按 manifest 包名生效。\n");
    } else {
        out.push_str(
            "# dex 中该包名下的子包结构（类数；core 模式会自动排除 UI 继承树与生成代码）：\n",
        );
        for (segment, count) in subpackages {
            if segment.is_empty() {
                out.push_str(&format!("#   {package}（包根类）：{count}\n"));
            } else {
                out.push_str(&format!("#   {package}.{segment}.*：{count}\n"));
            }
        }
    }
    out.push_str("#\n");
    out.push_str("# 若只保护少数核心包，可将 scope 改为 all 并在 include 中列出目标包。\n");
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

/// Effective rule configuration resolved against the APK manifest
/// package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveRules {
    pub scope: Option<Scope>,
    pub use_core_auto_exclude: bool,
    pub rules: RuleSet,
    /// Number of leading `rules.include` entries synthesized from
    /// `scope` (`0` or `1`), excluded from user zero-hit warnings.
    pub baseline_include_len: usize,
    pub missing_manifest_package: bool,
}

/// Parsed protection configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub abi_filter: AbiFilter,
    pub vmp_enabled: bool,
    pub scope: Option<Scope>,
    pub rules: RuleSet,
    pub rules_source: RulesSource,
    /// Skip unsupported methods with a report entry instead of
    /// failing the whole run.
    pub skip_unsupported: bool,
    /// Skip trivial/synthetic methods (`ACC_SYNTHETIC`, `ACC_BRIDGE`,
    /// empty/const returns, simple getters/setters, 1-call delegators)
    /// to avoid unnecessary JNI round-trips (default `true`).
    pub skip_trivial: bool,
    /// Skip high-frequency Android UI rendering, layout, touch, scrolling,
    /// adapter, animation, and GL frame callbacks (default `true`).
    pub skip_hot_ui: bool,
    /// Skip `androidx.*` and common open-source third-party library classes
    /// by default (even under `scope: all`) unless explicitly opted in
    /// via `vmp.rules.include` or `vmp.rules.annotations` (default `true`).
    pub skip_third_party: bool,
    /// Pre-virtualization optimization level (default `Off`).
    pub optimize: OptimizeLevel,
    /// Extract all DEX files (`classes*.dex`, including the
    /// primary) into encrypted SHLD sections and remove them
    /// from the APK; the bridge DEX becomes the only
    /// `classes.dex` (dual-entry standalone shell). Default off.
    pub dex_encrypt_enabled: bool,
    /// Process names or `:suffix` entries that skip `shield.dat` DEX
    /// mounting at startup (in addition to isolated processes).
    pub dex_skip_processes: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            abi_filter: AbiFilter::Auto,
            vmp_enabled: true,
            scope: Some(Scope::Core),
            rules: RuleSet::default(),
            rules_source: RulesSource::Default,
            skip_unsupported: true,
            skip_trivial: true,
            skip_hot_ui: true,
            skip_third_party: true,
            optimize: OptimizeLevel::Off,
            dex_encrypt_enabled: false,
            dex_skip_processes: Vec::new(),
        }
    }
}

impl Config {
    /// Apply `--scope` / `--include` / `--exclude`
    /// overrides.
    ///
    /// - `--include` replaces `rules.include`, and without an
    ///   explicit `--scope` switches `scope` to `all` (selecting
    ///   only those patterns, bypassing `core` baseline and auto
    ///   UI/generated exclusions).
    /// - `--exclude` always appends to `rules.exclude`.
    pub fn apply_cli_overrides(
        &mut self,
        scope: Option<Scope>,
        include: &[String],
        exclude: &[String],
    ) -> Result<(), ConfigError> {
        if scope.is_none() && include.is_empty() && exclude.is_empty() {
            return Ok(());
        }
        if let Some(scope) = scope {
            self.scope = Some(scope);
        } else if !include.is_empty() {
            self.scope = Some(Scope::All);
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
            self.rules.exclude.extend(parse_all(exclude)?);
        }
        self.rules_source = RulesSource::Cli;
        Ok(())
    }

    /// Resolve effective include rules and `core` auto-exclusion
    /// flag using the APK manifest package name.
    pub fn resolve_effective_rules(&self, manifest_package: Option<&str>) -> EffectiveRules {
        let mut rules = self.rules.clone();
        let mut baseline_include_len = 0;
        let mut missing_manifest_package = false;
        let mut use_core_auto_exclude = false;

        match self.scope {
            Some(Scope::Core) | Some(Scope::App) => {
                use_core_auto_exclude = self.scope == Some(Scope::Core);
                if let Some(pkg) = manifest_package.filter(|p| !p.trim().is_empty()) {
                    if let Ok(base) = MethodPattern::parse(&format!("{pkg}.*")) {
                        if !rules.include.contains(&base) {
                            rules.include.insert(0, base);
                            baseline_include_len = 1;
                        }
                    } else {
                        missing_manifest_package = true;
                    }
                } else {
                    missing_manifest_package = true;
                }
            }
            Some(Scope::All) if rules.include.is_empty() && rules.annotations.is_empty() => {
                rules.include.push(pattern("*"));
                baseline_include_len = 1;
            }
            Some(Scope::All) | None => {}
        }

        EffectiveRules {
            scope: self.scope,
            use_core_auto_exclude,
            rules,
            baseline_include_len,
            missing_manifest_package,
        }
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
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(b'"') => {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    quote = None;
                }
            }
            Some(b'\'') => {
                if b == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    quote = None;
                }
            }
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return &raw[..i];
            }
            None => {}
        }
        i += 1;
    }
    raw
}

fn unquote(value: &str, line: usize) -> Result<String, ConfigError> {
    let value = value.trim();
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        let inner = &value[1..value.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        return Err(err(
                            line,
                            format!(
                                "unsupported escape sequence `\\{other}` in double-quoted string"
                            ),
                        ));
                    }
                    None => {
                        return Err(err(line, "unterminated escape in double-quoted string"));
                    }
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    if value.len() >= 2 && value.starts_with('\'') && value.ends_with('\'') {
        let inner = &value[1..value.len() - 1];
        return Ok(inner.replace("''", "'"));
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
                scope: None,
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

        let mut config = Config {
            scope: None,
            rules_source: RulesSource::Config,
            ..Config::default()
        };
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
                "optimize" => {
                    let value = as_scalar(node, *line, "optimize")?;
                    config.optimize = OptimizeLevel::parse(value).map_err(|e| err(*line, e))?;
                }
                "abiFilter" => {
                    let value = as_scalar(node, *line, "abiFilter")?;
                    config.abi_filter = AbiFilter::parse(value)
                        .map_err(|_| err(*line, "abiFilter must be auto or arm64-only"))?;
                }
                "dexEncrypt" => {
                    for (dex_key, dex_node, dex_line) in as_map(node, *line, "dexEncrypt")? {
                        match dex_key.as_str() {
                            "enabled" => {
                                config.dex_encrypt_enabled =
                                    as_bool(dex_node, *dex_line, "dexEncrypt.enabled")?;
                            }
                            "skipProcesses" => {
                                let entries =
                                    as_list(dex_node, *dex_line, "dexEncrypt.skipProcesses")?;
                                let mut parsed = Vec::with_capacity(entries.len());
                                for entry in entries {
                                    let trimmed = entry.trim();
                                    if trimmed.is_empty() || trimmed.contains(',') {
                                        return Err(err(
                                            *dex_line,
                                            format!(
                                                "`dexEncrypt.skipProcesses` entries must be non-empty and not contain `,`, got {entry:?}"
                                            ),
                                        ));
                                    }
                                    parsed.push(trimmed.to_string());
                                }
                                config.dex_skip_processes = parsed;
                            }
                            other => {
                                return Err(err(
                                    *dex_line,
                                    format!("unknown dexEncrypt key `{other}`"),
                                ));
                            }
                        }
                    }
                }
                "vmp" => {
                    for (vmp_key, vmp_node, vmp_line) in as_map(node, *line, "vmp")? {
                        match vmp_key.as_str() {
                            "enabled" => {
                                config.vmp_enabled = as_bool(vmp_node, *vmp_line, "vmp.enabled")?;
                            }
                            "scope" => {
                                let value = as_scalar(vmp_node, *vmp_line, "vmp.scope")?;
                                config.scope = Some(
                                    Scope::parse(value).map_err(|e| err(*vmp_line, e.reason))?,
                                );
                            }
                            "skipUnsupported" => {
                                config.skip_unsupported =
                                    as_bool(vmp_node, *vmp_line, "vmp.skipUnsupported")?;
                            }
                            "skipTrivial" => {
                                config.skip_trivial =
                                    as_bool(vmp_node, *vmp_line, "vmp.skipTrivial")?;
                            }
                            "skipHotUi" => {
                                config.skip_hot_ui = as_bool(vmp_node, *vmp_line, "vmp.skipHotUi")?;
                            }
                            "skipThirdParty" => {
                                config.skip_third_party =
                                    as_bool(vmp_node, *vmp_line, "vmp.skipThirdParty")?;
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

    /// Serialize this configuration to the canonical YAML subset accepted
    /// by [`Config::parse`].
    pub fn to_yaml(&self) -> String {
        let mut out = String::from("# android-shield configuration\nversion: 1\n");
        let abi = match self.abi_filter {
            AbiFilter::Auto => "auto",
            AbiFilter::Arm64Only => "arm64-only",
        };
        let opt = match self.optimize {
            OptimizeLevel::Off => "off",
            OptimizeLevel::Conservative => "conservative",
            OptimizeLevel::Strict => "strict",
        };
        out.push_str(&format!("abiFilter: {abi}\n"));
        out.push_str(&format!("optimize: {opt}\n\n"));
        out.push_str("vmp:\n");
        out.push_str(&format!("  enabled: {}\n", self.vmp_enabled));
        if let Some(scope) = self.scope {
            out.push_str(&format!("  scope: {}\n", scope.as_str()));
        }
        let has_rules = !self.rules.annotations.is_empty()
            || !self.rules.include.is_empty()
            || !self.rules.exclude.is_empty();
        if has_rules {
            out.push_str("  rules:\n");
            if !self.rules.annotations.is_empty() {
                out.push_str("    annotations:\n");
                for item in &self.rules.annotations {
                    out.push_str(&format!("      - {}\n", yaml_scalar(item)));
                }
            }
            if !self.rules.include.is_empty() {
                out.push_str("    include:\n");
                for pat in &self.rules.include {
                    out.push_str(&format!(
                        "      - {}\n",
                        yaml_scalar(&format_method_pattern(pat))
                    ));
                }
            }
            if !self.rules.exclude.is_empty() {
                out.push_str("    exclude:\n");
                for pat in &self.rules.exclude {
                    out.push_str(&format!(
                        "      - {}\n",
                        yaml_scalar(&format_method_pattern(pat))
                    ));
                }
            }
        }
        out.push_str(&format!("  skipUnsupported: {}\n", self.skip_unsupported));
        out.push_str(&format!("  skipTrivial: {}\n", self.skip_trivial));
        out.push_str(&format!("  skipHotUi: {}\n", self.skip_hot_ui));
        out.push_str(&format!("  skipThirdParty: {}\n\n", self.skip_third_party));
        out.push_str("dexEncrypt:\n");
        out.push_str(&format!("  enabled: {}\n", self.dex_encrypt_enabled));
        if !self.dex_skip_processes.is_empty() {
            out.push_str("  skipProcesses:\n");
            for proc_name in &self.dex_skip_processes {
                out.push_str(&format!("    - {}\n", yaml_scalar(proc_name)));
            }
        }
        out
    }
}

/// Format a [`MethodPattern`] back to canonical rule syntax accepted by
/// [`MethodPattern::parse`].
pub fn format_method_pattern(pat: &MethodPattern) -> String {
    if pat.method_pattern == "*" && pat.params.is_none() && pat.return_type.is_none() {
        return pat.class_pattern.clone();
    }
    let mut out = format!("{}#{}", pat.class_pattern, pat.method_pattern);
    if let Some(params) = &pat.params {
        out.push_str(params);
    } else if pat.return_type.is_some() {
        out.push_str("(*)");
    }
    if let Some(ret) = &pat.return_type {
        out.push_str(ret);
    }
    out
}

fn yaml_scalar(value: &str) -> String {
    let needs_quotes = value.is_empty()
        || value.starts_with(':')
        || value.starts_with('#')
        || value.starts_with('*')
        || value.starts_with('"')
        || value.starts_with('\'')
        || value.contains(": ")
        || value.contains('#')
        || value.contains('"')
        || value.contains('\'')
        || value.chars().any(|c| c.is_whitespace());
    if !needs_quotes {
        return value.to_string();
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
version: 1
abiFilter: auto # auto | arm64-only
optimize: conservative # strict | conservative | off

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
        assert_eq!(config.abi_filter, AbiFilter::Auto);
        assert!(config.vmp_enabled);
        assert!(config.skip_unsupported);
        assert_eq!(config.optimize, OptimizeLevel::Conservative);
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
        assert_eq!(config.abi_filter, AbiFilter::Auto);
        assert!(config.vmp_enabled);
        assert!(config.skip_unsupported);
        assert_eq!(config.scope, Some(Scope::Core));
        assert_eq!(config.optimize, OptimizeLevel::Off);
        assert!(!config.dex_encrypt_enabled);
        assert_eq!(config.rules_source, RulesSource::Config);
        assert!(config.rules.annotations.is_empty());
        assert!(config.rules.include.is_empty());
        assert!(config.rules.exclude.is_empty());
        let eff = config.resolve_effective_rules(Some("com.example.app"));
        assert!(eff.use_core_auto_exclude);
        assert_eq!(eff.rules.include.len(), 1);
        assert_eq!(eff.rules.include[0].class_pattern, "com.example.app.*");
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
        assert!(text.contains("#   com.acme.shop.ui.*：45"));
        assert!(!text.contains("com.example.app"));
        let config = Config::parse(&text).unwrap();
        assert_eq!(config.scope, Some(Scope::Core));
        let eff = config.resolve_effective_rules(Some("com.acme.shop"));
        assert!(eff.use_core_auto_exclude);
        assert_eq!(eff.rules.include[0].class_pattern, "com.acme.shop.*");
    }

    #[test]
    fn defaults_and_empty_rules() {
        let config = Config::parse("version: 1\nvmp:\n  rules:\n    include:\n").unwrap();
        assert!(config.rules.include.is_empty());
        assert_eq!(config.scope, None);
        assert_eq!(config.rules_source, RulesSource::Config);
        assert!(config
            .resolve_effective_rules(Some("com.example"))
            .rules
            .include
            .is_empty());

        // An explicitly supplied empty config file stays empty (never expands to `*`).
        let empty = Config::parse("").unwrap();
        assert_eq!(empty.rules_source, RulesSource::Config);
        assert_eq!(empty.scope, None);
        assert!(empty
            .resolve_effective_rules(Some("com.example"))
            .rules
            .include
            .is_empty());

        let def = Config::default();
        assert_eq!(def.rules_source, RulesSource::Default);
        assert_eq!(def.scope, Some(Scope::Core));
        assert_eq!(def.optimize, OptimizeLevel::Off);
    }

    #[test]
    fn scope_resolution_truth_table() {
        // 1. Default (core) -> <pkg>.*, auto-exclude on
        let def = Config::default();
        let eff = def.resolve_effective_rules(Some("com.example.app"));
        assert_eq!(eff.scope, Some(Scope::Core));
        assert!(eff.use_core_auto_exclude);
        assert_eq!(eff.baseline_include_len, 1);
        assert_eq!(eff.rules.include[0].class_pattern, "com.example.app.*");

        // 2. CLI --include without --scope (even over config with core) -> switches to `all`
        let mut cfg = Config::parse("version: 1\nvmp:\n  scope: core\n").unwrap();
        cfg.apply_cli_overrides(None, &["com.example.sec.*".to_string()], &[])
            .unwrap();
        assert_eq!(cfg.scope, Some(Scope::All));
        assert_eq!(cfg.rules_source, RulesSource::Cli);
        let eff = cfg.resolve_effective_rules(Some("com.example.app"));
        assert!(!eff.use_core_auto_exclude);
        assert_eq!(eff.baseline_include_len, 0);
        assert_eq!(eff.rules.include.len(), 1);
        assert_eq!(eff.rules.include[0].class_pattern, "com.example.sec.*");

        // 3. CLI --scope core --include A -> <pkg>.* ∪ A, auto-exclude on
        let mut cfg = Config::default();
        cfg.apply_cli_overrides(Some(Scope::Core), &["com.example.extra.*".to_string()], &[])
            .unwrap();
        let eff = cfg.resolve_effective_rules(Some("com.example.app"));
        assert!(eff.use_core_auto_exclude);
        assert_eq!(eff.baseline_include_len, 1);
        assert_eq!(eff.rules.include.len(), 2);
        assert_eq!(eff.rules.include[0].class_pattern, "com.example.app.*");
        assert_eq!(eff.rules.include[1].class_pattern, "com.example.extra.*");

        // 4. --scope app -> <pkg>.*, auto-exclude off
        let mut cfg = Config::default();
        cfg.apply_cli_overrides(Some(Scope::App), &[], &[]).unwrap();
        let eff = cfg.resolve_effective_rules(Some("com.example.app"));
        assert_eq!(eff.scope, Some(Scope::App));
        assert!(!eff.use_core_auto_exclude);
        assert_eq!(eff.rules.include[0].class_pattern, "com.example.app.*");

        // 5. --scope all with empty rules -> `*`
        let mut cfg = Config::default();
        cfg.apply_cli_overrides(Some(Scope::All), &[], &[]).unwrap();
        let eff = cfg.resolve_effective_rules(Some("com.example.app"));
        assert_eq!(eff.scope, Some(Scope::All));
        assert!(!eff.use_core_auto_exclude);
        assert_eq!(eff.baseline_include_len, 1);
        assert_eq!(eff.rules.include[0].class_pattern, "*");

        // 6. YAML scope: all with annotations only -> no `*`
        let cfg = Config::parse(
            "version: 1\nvmp:\n  scope: all\n  rules:\n    annotations:\n      - com.example.Vmp\n",
        )
        .unwrap();
        let eff = cfg.resolve_effective_rules(Some("com.example.app"));
        assert!(eff.rules.include.is_empty());
        assert_eq!(eff.rules.annotations, vec!["com.example.Vmp"]);

        // 7. Missing manifest package in core/app flags warning
        let eff = Config::default().resolve_effective_rules(None);
        assert!(eff.missing_manifest_package);
        assert!(eff.rules.include.is_empty());
    }

    #[test]
    fn cli_exclude_always_appends_over_config() {
        let mut config = Config::parse(SAMPLE).unwrap();
        config
            .apply_cli_overrides(None, &[], &["com.example.Hot#*".to_string()])
            .unwrap();
        assert_eq!(config.rules_source, RulesSource::Cli);
        assert_eq!(config.rules.exclude.len(), 2);
        assert_eq!(
            config.rules.exclude[0].class_pattern,
            "com.example.risk.HotLoop"
        );
        assert_eq!(config.rules.exclude[1].class_pattern, "com.example.Hot");

        assert!(config
            .apply_cli_overrides(None, &["#bad".to_string()], &[])
            .is_err());
        assert_eq!(Scope::Core.as_str(), "core");
        assert_eq!(Scope::App.as_str(), "app");
        assert_eq!(Scope::All.as_str(), "all");
        assert!(Scope::parse("custom").is_err());
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(Config::parse("bogus: 1\n").is_err());
        assert!(Config::parse("mode: fast\n").is_err());
        assert!(Config::parse("abiFilter: x86\n").is_err());
        assert!(Config::parse("vmp:\n  scope: bogus\n").is_err());
        assert!(Config::parse("vmp:\n  rules:\n    incldue:\n      - a.B#c\n").is_err());
        assert!(Config::parse("vmp:\n\tenabled: true\n").is_err());
    }

    #[test]
    fn rejects_duplicate_keys_and_unsupported_yaml_constructs() {
        // Duplicate keys at the top level and nested.
        assert!(Config::parse("version: 1\nversion: 1\n").is_err());
        assert!(Config::parse("vmp:\n  enabled: true\n  enabled: false\n").is_err());
        assert!(Config::parse(
            "vmp:\n  rules:\n    include:\n      - a.B\n    include:\n      - a.C\n"
        )
        .is_err());
        // Flow collections, anchors, aliases, block scalars, tags.
        assert!(Config::parse("vmp:\n  rules:\n    include: [a.B]\n").is_err());
        assert!(Config::parse("mode: &anchor fast\n").is_err());
        assert!(Config::parse("mode: *anchor\n").is_err());
        assert!(Config::parse("mode: |\n  fast\n").is_err());
        assert!(Config::parse("mode: !!str fast\n").is_err());
        // An unquoted `*` list item is a YAML alias, not a rule;
        // the quoted form is the whole-APK pattern.
        assert!(Config::parse("vmp:\n  rules:\n    include:\n      - *\n").is_err());
        let config = Config::parse("vmp:\n  rules:\n    include:\n      - \"*\"\n").unwrap();
        assert_eq!(config.rules.include[0].class_pattern, "*");
        // Unterminated quote.
        assert!(Config::parse("mode: \"fast\n").is_err());
    }

    #[test]
    fn rejects_bad_scalar_values() {
        // Version must be exactly 1.
        for text in [
            "version: 2\n",
            "version: 1.0\n",
            "version: one\n",
            "version:\n",
        ] {
            assert!(Config::parse(text).is_err(), "{text:?}");
        }
        // Case-sensitive enum and boolean spellings.
        assert!(Config::parse("mode: FAST\n").is_err());
        assert!(Config::parse("abiFilter: ARM64-ONLY\n").is_err());
        assert!(Config::parse("vmp:\n  scope: Core\n").is_err());
        for value in ["yes", "True", "1", "on", ""] {
            assert!(
                Config::parse(&format!("vmp:\n  enabled: {value}\n")).is_err(),
                "enabled: {value:?}"
            );
            assert!(
                Config::parse(&format!("vmp:\n  skipUnsupported: {value}\n")).is_err(),
                "skipUnsupported: {value:?}"
            );
        }
        // The accepted spellings still parse.
        let config = Config::parse(
            "version: 1\nabiFilter: arm64-only\nvmp:\n  enabled: false\n  scope: app\n  skipUnsupported: false\n",
        )
        .unwrap();
        assert_eq!(config.abi_filter, AbiFilter::Arm64Only);
        assert!(!config.vmp_enabled);
        assert_eq!(config.scope, Some(Scope::App));
        assert!(!config.skip_unsupported);
    }

    #[test]
    fn rejects_structure_mismatches() {
        // Indented top level.
        assert!(Config::parse("  version: 1\n").is_err());
        // Line without a mapping colon, and a key with whitespace.
        assert!(Config::parse("version 1\n").is_err());
        assert!(Config::parse("my key: 1\n").is_err());
        assert!(Config::parse(": 1\n").is_err());
        // Scalar where a list belongs and vice versa.
        assert!(Config::parse("vmp:\n  rules:\n    include: a.B\n").is_err());
        assert!(Config::parse("vmp: true\n").is_err());
        assert!(Config::parse("vmp:\n  rules: true\n").is_err());
        assert!(Config::parse("version:\n  - 1\n").is_err());
        // Empty list item (nested block in a list).
        assert!(Config::parse("vmp:\n  rules:\n    include:\n      -\n").is_err());
        // Inconsistent indentation: dedent to a level no block owns.
        assert!(Config::parse("vmp:\n    enabled: true\n  scope: core\n").is_err());
        // Unknown keys at every nesting level.
        assert!(Config::parse("vmp:\n  bogus: true\n").is_err());
    }

    #[test]
    fn quoted_scalars_comments_and_crlf() {
        // Quoted scalars, a `#` inside a quoted rule, and a trailing
        // comment after a rule containing `#method`.
        let config = Config::parse(
            "version: \"1\"\nabiFilter: 'auto'\nvmp:\n  scope: \"core\"\n  rules:\n    include:\n      - 'com.example.A#run(*)'\n      - com.example.B#run(*) # trailing comment\n",
        )
        .unwrap();
        assert_eq!(config.scope, Some(Scope::Core));
        assert_eq!(config.rules.include.len(), 2);
        assert_eq!(config.rules.include[0].method_pattern, "run");
        assert_eq!(config.rules.include[1].class_pattern, "com.example.B");
        // CRLF line endings parse identically.
        let crlf = SAMPLE.replace('\n', "\r\n");
        let config = Config::parse(&crlf).unwrap();
        assert_eq!(config.rules.include.len(), 2);
        // Comment-only and whitespace-only files are empty configs.
        for text in [
            "# just a comment\n",
            "   \n\n",
            "#c\n  # indented comment\n",
        ] {
            let config = Config::parse(text).unwrap();
            assert_eq!(config.scope, None, "{text:?}");
            assert_eq!(config.rules_source, RulesSource::Config);
        }
    }

    #[test]
    fn dex_encrypt_config_parsing() {
        // Default off, in both the built-in default and a config
        // that never mentions the block.
        assert!(!Config::default().dex_encrypt_enabled);
        assert!(!Config::parse("version: 1\n").unwrap().dex_encrypt_enabled);
        let config = Config::parse("version: 1\ndexEncrypt:\n  enabled: true\n").unwrap();
        assert!(config.dex_encrypt_enabled);
        let config = Config::parse("dexEncrypt:\n  enabled: false\n").unwrap();
        assert!(!config.dex_encrypt_enabled);
        // Unknown keys and non-boolean values are errors, never
        // silently ignored (a typo must not disable extraction).
        assert!(Config::parse("dexEncrypt:\n  enable: true\n").is_err());
        assert!(Config::parse("dexEncrypt:\n  enabled: yes\n").is_err());
        assert!(Config::parse("dexEncrypt: true\n").is_err());
        assert!(Config::parse("dexEncrypt:\n  enabled: true\n  enabled: false\n").is_err());
        assert!(Config::default().skip_trivial);
        let no_trivial_cfg = Config::parse("vmp:\n  skipTrivial: false\n").unwrap();
        assert!(!no_trivial_cfg.skip_trivial);
        assert!(Config::default().skip_hot_ui);
        let no_hot_ui_cfg = Config::parse("vmp:\n  skipHotUi: false\n").unwrap();
        assert!(!no_hot_ui_cfg.skip_hot_ui);
        assert!(Config::default().skip_third_party);
        let no_third_party_cfg = Config::parse("vmp:\n  skipThirdParty: false\n").unwrap();
        assert!(!no_third_party_cfg.skip_third_party);
        assert!(Config::parse("dexEncrypt:\n  enabled: true\n  entryMode: provider\n").is_err());
        assert!(Config::parse("dexEncrypt:\n  enabled: true\n  minRatio: 0.5\n").is_err());
        let skip_cfg = Config::parse(
            "dexEncrypt:\n  enabled: true\n  skipProcesses:\n    - :push\n    - :webview\n",
        )
        .unwrap();
        assert_eq!(skip_cfg.dex_skip_processes, vec![":push", ":webview"]);
        assert!(
            Config::parse("dexEncrypt:\n  enabled: true\n  skipProcesses:\n    - a,b\n").is_err()
        );
    }

    #[test]
    fn to_yaml_round_trip_default_and_full() {
        let default_cfg = Config::default();
        let parsed_default = Config::parse(&default_cfg.to_yaml()).unwrap();
        assert_eq!(parsed_default.abi_filter, default_cfg.abi_filter);
        assert_eq!(parsed_default.optimize, default_cfg.optimize);
        assert_eq!(parsed_default.vmp_enabled, default_cfg.vmp_enabled);
        assert_eq!(parsed_default.scope, default_cfg.scope);
        assert_eq!(parsed_default.rules, default_cfg.rules);
        assert_eq!(parsed_default.skip_unsupported, default_cfg.skip_unsupported);
        assert_eq!(parsed_default.skip_trivial, default_cfg.skip_trivial);
        assert_eq!(parsed_default.skip_hot_ui, default_cfg.skip_hot_ui);
        assert_eq!(parsed_default.skip_third_party, default_cfg.skip_third_party);
        assert_eq!(
            parsed_default.dex_encrypt_enabled,
            default_cfg.dex_encrypt_enabled
        );
        assert_eq!(
            parsed_default.dex_skip_processes,
            default_cfg.dex_skip_processes
        );

        let custom = Config {
            abi_filter: AbiFilter::Arm64Only,
            vmp_enabled: true,
            scope: Some(Scope::All),
            rules: RuleSet {
                annotations: vec!["com.example.KeepVmp".into()],
                include: vec![
                    MethodPattern::parse("com.example.core.*").unwrap(),
                    MethodPattern::parse("com.example.Auth#check(Ljava/lang/String;)Z").unwrap(),
                    MethodPattern::parse("com.example.Auth#ping(*)V").unwrap(),
                ],
                exclude: vec![MethodPattern::parse("com.example.core.ui.*").unwrap()],
            },
            rules_source: RulesSource::Config,
            skip_unsupported: false,
            skip_trivial: false,
            skip_hot_ui: false,
            skip_third_party: false,
            optimize: OptimizeLevel::Strict,
            dex_encrypt_enabled: true,
            dex_skip_processes: vec![":push".into(), "com.example.app:remote".into()],
        };
        let yaml = custom.to_yaml();
        let parsed = Config::parse(&yaml).unwrap();
        assert_eq!(parsed, custom);

        let no_scope = Config {
            scope: None,
            optimize: OptimizeLevel::Conservative,
            ..Config::default()
        };
        let parsed_no_scope = Config::parse(&no_scope.to_yaml()).unwrap();
        assert_eq!(parsed_no_scope.scope, None);
        assert_eq!(parsed_no_scope.optimize, OptimizeLevel::Conservative);
    }

    #[test]
    fn yaml_scalar_and_unquote_round_trip_escapes() {
        let cases = [
            "a \"quoted\" # value",
            "path\\with\\slash",
            "prefix: value # comment",
            "it's ok",
        ];
        for raw in cases {
            let escaped = yaml_scalar(raw);
            let stripped = strip_comment(&escaped);
            assert_eq!(unquote(stripped, 1).unwrap(), raw, "failed for {raw:?}");
        }
        assert_eq!(
            unquote(strip_comment("'it''s # ok' # trailing"), 1).unwrap(),
            "it's # ok"
        );
        let cfg = Config {
            dex_skip_processes: cases.iter().map(|s| (*s).to_string()).collect(),
            ..Config::default()
        };
        let parsed = Config::parse(&cfg.to_yaml()).unwrap();
        assert_eq!(parsed.dex_skip_processes, cfg.dex_skip_processes);
    }
}
