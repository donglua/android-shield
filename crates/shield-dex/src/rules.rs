//! Pass 1 method eligibility checks (`docs/shield-dex.md` §4.3).
//!
//! This module implements the checks decidable from a single method
//! alone: constructor/clinit, native/abstract (or missing `code_item`),
//! the VMP register limit, and the phase-1 opcode whitelist. The
//! remaining [`SkipReason`] variants need wider context — the target
//! class of an `invoke-super`, CFG pairing for `String` construction
//! and `const/4 0` typing, whole-DEX index capacity, and container
//! features — and are produced by later Pass 1 stages; the enum is
//! complete now so `report.json` reasons stay stable.
//!
//! Rule matching (§4.1) lives here too: include/exclude wildcard
//! patterns, runtime-annotation selection, R8 mapping reverse lookup,
//! and the 64K index-capacity precheck.

use crate::model::{AnnotationSet, CodeItem, DexFile};
use crate::opcode;

/// `ACC_NATIVE` method access flag.
pub const ACC_NATIVE: u32 = 0x0100;
/// `ACC_ABSTRACT` method access flag.
pub const ACC_ABSTRACT: u32 = 0x0400;

/// Maximum `registers_size` the VMP can address: register operands are
/// `u8` and the stub reserves 6 low work slots, so
/// `6 + ins_size <= 246` and `registers_size <= 240` (§4.3).
pub const MAX_REGISTERS: u16 = 240;

/// Why a rule-matched method is skipped instead of virtualized.
/// Variant names match the `skip_reason` strings in `report.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SkipReason {
    ConstructorOrClinit,
    NativeOrAbstract,
    RegisterLimitExceeded,
    UnsupportedOpcode,
    InvokeSuperInterfaceDefault,
    StringInitUnpairable,
    AmbiguousZeroType,
    DexIndexOverflow,
    UnsupportedDexFeature,
    /// Lowered IR failed the pre-emission wire validation
    /// (register/target/argument-count bounds); the method is
    /// left unvirtualized rather than shipping bytecode the
    /// interpreter would fault on.
    ValidationFailed,
}

impl SkipReason {
    /// Stable `report.json` spelling (§4.3).
    pub fn as_str(self) -> &'static str {
        match self {
            SkipReason::ConstructorOrClinit => "CONSTRUCTOR_OR_CLINIT",
            SkipReason::NativeOrAbstract => "NATIVE_OR_ABSTRACT",
            SkipReason::RegisterLimitExceeded => "REGISTER_LIMIT_EXCEEDED",
            SkipReason::UnsupportedOpcode => "UNSUPPORTED_OPCODE",
            SkipReason::InvokeSuperInterfaceDefault => "INVOKE_SUPER_INTERFACE_DEFAULT",
            SkipReason::StringInitUnpairable => "STRING_INIT_UNPAIRABLE",
            SkipReason::AmbiguousZeroType => "AMBIGUOUS_ZERO_TYPE",
            SkipReason::DexIndexOverflow => "DEX_INDEX_OVERFLOW",
            SkipReason::UnsupportedDexFeature => "UNSUPPORTED_DEX_FEATURE",
            SkipReason::ValidationFailed => "VALIDATION_FAILED",
        }
    }
}

/// Check one rule-matched method against the single-method eligibility
/// rules, in §4.3 table order. `Ok(())` means eligible as far as these
/// checks can tell; wider-context checks may still skip it later.
///
/// A malformed instruction stream (unknown opcode, bad payload,
/// truncation) reports [`SkipReason::UnsupportedOpcode`]: bytes that
/// cannot be scanned cannot be virtualized, and §4.3 defines no
/// separate malformed-stream reason.
pub fn check_eligibility(
    method_name: &str,
    access_flags: u32,
    code: Option<&CodeItem>,
) -> Result<(), SkipReason> {
    if method_name == "<init>" || method_name == "<clinit>" {
        return Err(SkipReason::ConstructorOrClinit);
    }
    if access_flags & (ACC_NATIVE | ACC_ABSTRACT) != 0 {
        return Err(SkipReason::NativeOrAbstract);
    }
    let code = code.ok_or(SkipReason::NativeOrAbstract)?;
    if code.registers_size > MAX_REGISTERS {
        return Err(SkipReason::RegisterLimitExceeded);
    }
    let insns = opcode::scan(&code.insns).map_err(|_| SkipReason::UnsupportedOpcode)?;
    for insn in insns {
        if insn.payload.is_some() {
            continue;
        }
        match opcode::opcode_info(insn.opcode) {
            Some(info) if info.is_supported() => {}
            _ => return Err(SkipReason::UnsupportedOpcode),
        }
    }
    Ok(())
}

/// `ACC_SYNTHETIC` access flag; class-level annotation rules do not
/// cover synthetic methods (§4.1).
pub const ACC_SYNTHETIC: u32 = 0x1000;
/// `ACC_INTERFACE` class access flag.
pub const ACC_INTERFACE: u32 = 0x0200;

/// Normalize a class name to dotted form: accepts `com.example.Foo`,
/// `com/example/Foo`, and the descriptor form `Lcom/example/Foo;`.
/// Array descriptors keep their `[` prefixes. Primitive descriptors
/// (`I`, `Z`, ...) are returned unchanged.
pub fn normalize_class_name(name: &str) -> String {
    let name = name.trim();
    if let Some(inner) = name.strip_prefix('L').and_then(|n| n.strip_suffix(';')) {
        if !inner.is_empty() && !inner.contains(['.', ';', '[']) {
            return inner.replace('/', ".");
        }
    }
    name.replace('/', ".")
}

/// Glob match where `*` matches any (possibly empty) character
/// sequence — including `.`, so `com.example.risk.*` covers nested
/// packages — and `?` matches exactly one character. All other
/// characters match literally. Matching is over Unicode scalar
/// values, not bytes.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    // Classic two-pointer glob with backtracking on the last `*`.
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star, mut retry) = (usize::MAX, 0usize);
    while t < txt.len() {
        if p < pat.len() && (pat[p] == '?' || pat[p] == txt[t]) {
            p += 1;
            t += 1;
        } else if p < pat.len() && pat[p] == '*' {
            star = p;
            retry = t;
            p += 1;
        } else if star != usize::MAX {
            p = star + 1;
            retry += 1;
            t = retry;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == '*' {
        p += 1;
    }
    p == pat.len()
}

/// One include/exclude rule: `class#method(params)` (§4.1, config
/// example in `docs/architecture.md` §5).
///
/// - The class part is a [`glob_match`] pattern over the dotted class
///   name; descriptor form (`Lcom/example/Foo;`) is normalized.
/// - The method part is a glob over the method name; `#*` matches
///   every method. A rule without `#` matches every method of the
///   class.
/// - The parameter part is optional: absent, `*`, or `(*)` matches
///   any parameter list; otherwise it is the exact Dalvik parameter
///   descriptor list, e.g. `(ILjava/lang/String;)` or `()` for no
///   parameters. A trailing return descriptor (`(II)Z`) is accepted
///   and checked as well.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodPattern {
    pub class_pattern: String,
    pub method_pattern: String,
    /// `None` = any parameters; `Some("(II)")` = exact parameter
    /// descriptors (parentheses included).
    pub params: Option<String>,
    /// Exact return type descriptor when the rule spelled one out.
    pub return_type: Option<String>,
}

/// Why a rule string could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternError {
    pub rule: String,
    pub reason: &'static str,
}

impl std::fmt::Display for PatternError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid rule {:?}: {}", self.rule, self.reason)
    }
}

impl std::error::Error for PatternError {}

impl MethodPattern {
    pub fn parse(rule: &str) -> Result<Self, PatternError> {
        let err = |reason| PatternError {
            rule: rule.to_string(),
            reason,
        };
        let rule = rule.trim();
        if rule.is_empty() {
            return Err(err("empty rule"));
        }
        let (class_part, method_part) = match rule.split_once('#') {
            Some((c, m)) => (c, Some(m)),
            None => (rule, None),
        };
        if class_part.is_empty() {
            return Err(err("missing class pattern"));
        }
        let class_pattern = normalize_class_name(class_part);
        let (method_pattern, params, return_type) = match method_part {
            None => ("*".to_string(), None, None),
            Some(m) => {
                if m.is_empty() {
                    return Err(err("missing method pattern after '#'"));
                }
                match m.find('(') {
                    None => (m.to_string(), None, None),
                    Some(open) => {
                        let name = &m[..open];
                        if name.is_empty() {
                            return Err(err("missing method pattern before '('"));
                        }
                        let close = m[open..]
                            .find(')')
                            .map(|i| open + i)
                            .ok_or_else(|| err("unclosed '(' in parameter list"))?;
                        let inner = &m[open + 1..close];
                        let params = if inner == "*" {
                            None
                        } else {
                            Some(format!("({inner})"))
                        };
                        let rest = &m[close + 1..];
                        let return_type = if rest.is_empty() {
                            None
                        } else {
                            Some(rest.to_string())
                        };
                        (name.to_string(), params, return_type)
                    }
                }
            }
        };
        Ok(Self {
            class_pattern,
            method_pattern,
            params,
            return_type,
        })
    }

    /// Does this rule match a candidate method? `class_name` may be
    /// dotted or descriptor form; `params` is the Dalvik parameter
    /// descriptor list with parentheses, e.g. `(II)`; `return_type`
    /// is a single descriptor, e.g. `Z`.
    pub fn matches(
        &self,
        class_name: &str,
        method_name: &str,
        params: &str,
        return_type: &str,
    ) -> bool {
        glob_match(&self.class_pattern, &normalize_class_name(class_name))
            && glob_match(&self.method_pattern, method_name)
            && self.params.as_deref().is_none_or(|p| p == params)
            && self.return_type.as_deref().is_none_or(|r| r == return_type)
    }
}

/// The `vmp.rules` configuration (§4.1): annotation type names plus
/// include/exclude method patterns. Set evaluation is
/// `(annotations ∪ include) \ exclude`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSet {
    /// Annotation type names, dotted or descriptor form; glob
    /// patterns are allowed.
    pub annotations: Vec<String>,
    pub include: Vec<MethodPattern>,
    pub exclude: Vec<MethodPattern>,
}

impl RuleSet {
    /// Parse rule strings as written in the YAML config. The first
    /// malformed rule aborts with its [`PatternError`].
    pub fn parse(
        annotations: &[&str],
        include: &[&str],
        exclude: &[&str],
    ) -> Result<Self, PatternError> {
        Ok(Self {
            annotations: annotations
                .iter()
                .map(|a| normalize_class_name(a))
                .collect(),
            include: include
                .iter()
                .map(|r| MethodPattern::parse(r))
                .collect::<Result<_, _>>()?,
            exclude: exclude
                .iter()
                .map(|r| MethodPattern::parse(r))
                .collect::<Result<_, _>>()?,
        })
    }

    /// Does an annotation type (dotted or descriptor form) match the
    /// configured annotation rules?
    pub fn annotation_matches(&self, annotation_type: &str) -> bool {
        let name = normalize_class_name(annotation_type);
        self.annotations.iter().any(|a| glob_match(a, &name))
    }

    pub fn include_matches(
        &self,
        class_name: &str,
        method_name: &str,
        params: &str,
        return_type: &str,
    ) -> bool {
        self.include
            .iter()
            .any(|p| p.matches(class_name, method_name, params, return_type))
    }

    pub fn exclude_matches(
        &self,
        class_name: &str,
        method_name: &str,
        params: &str,
        return_type: &str,
    ) -> bool {
        self.exclude
            .iter()
            .any(|p| p.matches(class_name, method_name, params, return_type))
    }

    /// Set evaluation `(annotations ∪ include) \ exclude` for one
    /// candidate method; `annotation_hit` says whether annotation
    /// selection already claimed this method.
    pub fn is_selected(
        &self,
        class_name: &str,
        method_name: &str,
        params: &str,
        return_type: &str,
        annotation_hit: bool,
    ) -> bool {
        (annotation_hit || self.include_matches(class_name, method_name, params, return_type))
            && !self.exclude_matches(class_name, method_name, params, return_type)
    }
}

/// Convert a Java source type name as written in R8 `mapping.txt`
/// (`int`, `byte[]`, `java.lang.String`, `com.example.Outer.Inner`)
/// to its Dalvik descriptor (`I`, `[B`, `Ljava/lang/String;`,
/// `Lcom/example/Outer$Inner;` is *not* guessed: inner-class `$`
/// cannot be recovered from the dotted form, so dots become `/`
/// verbatim — mapping files produced by R8 already use `$` for
/// inner classes in the class-name position).
pub fn java_type_to_descriptor(name: &str) -> String {
    let mut rest = name.trim();
    let mut dims = 0usize;
    while let Some(stripped) = rest.strip_suffix("[]") {
        dims += 1;
        rest = stripped;
    }
    let base = match rest {
        "void" => "V".to_string(),
        "boolean" => "Z".to_string(),
        "byte" => "B".to_string(),
        "char" => "C".to_string(),
        "short" => "S".to_string(),
        "int" => "I".to_string(),
        "long" => "J".to_string(),
        "float" => "F".to_string(),
        "double" => "D".to_string(),
        other => format!("L{};", other.replace('.', "/")),
    };
    format!("{}{}", "[".repeat(dims), base)
}

/// One method entry from R8 `mapping.txt`, keyed by original names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct R8Method {
    pub original_class: String,
    pub original_name: String,
    /// Dalvik parameter descriptor list with parentheses, converted
    /// from the Java parameter list in the mapping file.
    pub original_params: String,
    pub original_return: String,
    pub obfuscated_name: String,
}

/// Parsed R8 / ProGuard `mapping.txt` (§4.1): original names on the
/// left of `->`, obfuscated names on the right. Rules written with
/// original names are matched against candidates translated back
/// through this table; rules written with obfuscated names match
/// the DEX names directly.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct R8Mapping {
    /// Original dotted class name -> obfuscated dotted class name.
    class_to_obfuscated: std::collections::HashMap<String, String>,
    /// Obfuscated dotted class name -> original dotted class name.
    class_to_original: std::collections::HashMap<String, String>,
    methods: Vec<R8Method>,
    /// (obfuscated class, obfuscated method name) -> indices into
    /// `methods`. Several originals can share one obfuscated name
    /// (overloads renamed alike), hence a list.
    method_reverse: std::collections::HashMap<(String, String), Vec<usize>>,
}

/// Why a `mapping.txt` line could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingError {
    /// 1-based line number.
    pub line: usize,
    pub text: String,
    pub reason: &'static str,
}

impl std::fmt::Display for MappingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "invalid mapping line {}: {:?}: {}",
            self.line, self.text, self.reason
        )
    }
}

impl std::error::Error for MappingError {}

impl R8Mapping {
    /// Parse `mapping.txt` contents. Blank lines and `#` comments
    /// are skipped. Class lines are `orig -> obf:`; member lines
    /// are indented `return name(params) -> obf` for methods and
    /// `type name -> obf` for fields (fields are validated but not
    /// retained — rule matching only needs classes and methods).
    /// Optional line-number ranges (`1:2:void foo():3 -> a`) are
    /// accepted and discarded.
    pub fn parse(text: &str) -> Result<Self, MappingError> {
        let mut mapping = Self::default();
        let mut current: Option<(String, String)> = None;
        for (i, raw) in text.lines().enumerate() {
            let line_no = i + 1;
            let err = |reason| MappingError {
                line: line_no,
                text: raw.to_string(),
                reason,
            };
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indented = raw.starts_with([' ', '\t']);
            if !indented {
                // Class line: `orig -> obf:`
                let body = trimmed
                    .strip_suffix(':')
                    .ok_or_else(|| err("class line must end with ':'"))?;
                let (orig, obf) = body
                    .split_once(" -> ")
                    .ok_or_else(|| err("class line must contain ' -> '"))?;
                if orig.trim().is_empty() || obf.trim().is_empty() {
                    return Err(err("empty class name"));
                }
                let orig = orig.trim().to_string();
                let obf = obf.trim().to_string();
                mapping
                    .class_to_obfuscated
                    .insert(orig.clone(), obf.clone());
                mapping.class_to_original.insert(obf.clone(), orig.clone());
                current = Some((orig, obf));
                continue;
            }
            // Member line inside a class block.
            let (orig_class, obf_class) = current
                .clone()
                .ok_or_else(|| err("member line before any class line"))?;
            let (lhs, obf_name) = trimmed
                .split_once(" -> ")
                .ok_or_else(|| err("member line must contain ' -> '"))?;
            let obf_name = obf_name.trim();
            if obf_name.is_empty() || obf_name.contains(char::is_whitespace) {
                return Err(err("invalid obfuscated member name"));
            }
            // Strip leading line range `1:2:` / `1:` when present.
            let lhs = strip_line_range(lhs.trim());
            if let Some(open) = lhs.find('(') {
                // Method: `return name(params)` possibly with a
                // trailing `:line` or `:start:end` after `)`.
                let close = lhs[open..]
                    .find(')')
                    .map(|j| open + j)
                    .ok_or_else(|| err("unclosed '(' in method signature"))?;
                let head = lhs[..open].trim();
                let (return_type, name) = head
                    .rsplit_once(char::is_whitespace)
                    .ok_or_else(|| err("method line must be 'return name(params)'"))?;
                let name = name.trim();
                if name.is_empty() {
                    return Err(err("empty method name"));
                }
                let params_java = &lhs[open + 1..close];
                let mut params = String::from("(");
                if !params_java.trim().is_empty() {
                    for param in params_java.split(',') {
                        let param = param.trim();
                        if param.is_empty() {
                            return Err(err("empty parameter type"));
                        }
                        params.push_str(&java_type_to_descriptor(param));
                    }
                }
                params.push(')');
                let idx = mapping.methods.len();
                mapping.methods.push(R8Method {
                    original_class: orig_class,
                    original_name: name.to_string(),
                    original_params: params,
                    original_return: java_type_to_descriptor(return_type.trim()),
                    obfuscated_name: obf_name.to_string(),
                });
                mapping
                    .method_reverse
                    .entry((obf_class, obf_name.to_string()))
                    .or_default()
                    .push(idx);
            } else {
                // Field: `type name`; validate shape only.
                let mut parts = lhs.rsplitn(2, char::is_whitespace);
                let name = parts.next().unwrap_or("");
                let ty = parts.next().unwrap_or("");
                if name.is_empty() || ty.trim().is_empty() {
                    return Err(err("field line must be 'type name'"));
                }
            }
        }
        Ok(mapping)
    }

    pub fn obfuscated_class(&self, original: &str) -> Option<&str> {
        self.class_to_obfuscated
            .get(&normalize_class_name(original))
            .map(String::as_str)
    }

    pub fn original_class(&self, obfuscated: &str) -> Option<&str> {
        self.class_to_original
            .get(&normalize_class_name(obfuscated))
            .map(String::as_str)
    }

    /// Original method entries that were renamed to
    /// `obfuscated_name` inside `obfuscated_class`. Empty when the
    /// class or name is unknown (unrenamed or not in the mapping).
    pub fn original_methods(
        &self,
        obfuscated_class: &str,
        obfuscated_name: &str,
    ) -> Vec<&R8Method> {
        self.method_reverse
            .get(&(
                normalize_class_name(obfuscated_class),
                obfuscated_name.to_string(),
            ))
            .map(|idxs| idxs.iter().map(|&i| &self.methods[i]).collect())
            .unwrap_or_default()
    }

    pub fn class_count(&self) -> usize {
        self.class_to_obfuscated.len()
    }

    pub fn method_count(&self) -> usize {
        self.methods.len()
    }
}

/// Strip a leading R8 line-number range (`1:2:` or `1:`) from a
/// member signature. A colon only counts as a line range when what
/// precedes it is all digits and colons.
fn strip_line_range(lhs: &str) -> &str {
    let mut rest = lhs;
    loop {
        let Some(colon) = rest.find(':') else {
            return rest;
        };
        let head = &rest[..colon];
        if !head.is_empty() && head.bytes().all(|b| b.is_ascii_digit()) {
            rest = &rest[colon + 1..];
        } else {
            return rest;
        }
    }
}

/// `VISIBILITY_RUNTIME` annotation visibility; only runtime-visible
/// annotations participate in rule matching (§4.1).
pub const VISIBILITY_RUNTIME: u8 = 1;

fn set_matching_annotation_rules(
    dex: &DexFile,
    set: &AnnotationSet,
    rules: &RuleSet,
) -> Vec<usize> {
    let mut matched = Vec::new();
    for (idx, pattern) in rules.annotations.iter().enumerate() {
        let hit = set.entries.iter().any(|item| {
            item.visibility == VISIBILITY_RUNTIME
                && dex
                    .type_descriptor(item.annotation.type_idx)
                    .is_some_and(|desc| glob_match(pattern, &normalize_class_name(desc)))
        });
        if hit {
            matched.push(idx);
        }
    }
    matched
}

/// Method indices claimed by annotation rules in one DEX (§4.1),
/// along with per-rule hit counts: a matching class-level
/// `RuntimeVisibleAnnotations` entry covers every non-synthetic
/// method of the class; a matching method-level entry covers that
/// method. Build/system visibility is ignored.
pub fn annotation_method_hits_with_counts(
    dex: &DexFile,
    rules: &RuleSet,
) -> (std::collections::BTreeSet<u32>, Vec<usize>) {
    let mut hits = std::collections::BTreeSet::new();
    let mut rule_hits = vec![0usize; rules.annotations.len()];
    if rules.annotations.is_empty() {
        return (hits, rule_hits);
    }
    for (i, directory) in dex.annotations.iter().enumerate() {
        let Some(directory) = directory else {
            continue;
        };
        let class_matched = directory
            .class_annotations
            .as_ref()
            .map(|set| set_matching_annotation_rules(dex, set, rules))
            .unwrap_or_default();
        if !class_matched.is_empty() {
            if let Some(Some(data)) = dex.class_data.get(i) {
                let mut non_synthetic_count = 0usize;
                for method in data.direct_methods.iter().chain(&data.virtual_methods) {
                    if method.access_flags & ACC_SYNTHETIC == 0 {
                        hits.insert(method.method_idx);
                        non_synthetic_count += 1;
                    }
                }
                if non_synthetic_count > 0 {
                    for idx in &class_matched {
                        rule_hits[*idx] += non_synthetic_count;
                    }
                }
            }
        }
        for (method_idx, set) in &directory.method_annotations {
            let matched = set_matching_annotation_rules(dex, set, rules);
            if !matched.is_empty() {
                hits.insert(*method_idx);
                for idx in matched {
                    rule_hits[idx] += 1;
                }
            }
        }
    }
    (hits, rule_hits)
}

/// Method indices claimed by annotation rules in one DEX (§4.1):
/// a matching class-level `RuntimeVisibleAnnotations` entry covers
/// every non-synthetic method of the class; a matching method-level
/// entry covers that method. Build/system visibility is ignored.
pub fn annotation_method_hits(dex: &DexFile, rules: &RuleSet) -> std::collections::BTreeSet<u32> {
    annotation_method_hits_with_counts(dex, rules).0
}

/// Built-in runtime bridge package prefix; never virtualized because
/// generated method stubs forward into `com.shield.rt.VmpRuntime`.
pub const RUNTIME_PACKAGE_PREFIX: &str = "com.shield.rt.";

/// Returns `true` for the runtime bridge package (`com.shield.rt.*`).
pub fn is_runtime_class_name(class_name: &str) -> bool {
    let name = normalize_class_name(class_name);
    name == "com.shield.rt" || name.starts_with(RUNTIME_PACKAGE_PREFIX)
}

/// Framework and Jetpack UI root classes/interfaces used by
/// [`AutoExcludeIndex`] to identify UI components via DEX
/// inheritance across MultiDex files.
pub const UI_ROOT_TYPES: &[&str] = &[
    "android.app.Activity",
    "android.app.Fragment",
    "androidx.fragment.app.Fragment",
    "android.support.v4.app.Fragment",
    "android.view.View",
    "android.app.Dialog",
    "android.widget.PopupWindow",
    "android.widget.Adapter",
    "androidx.recyclerview.widget.RecyclerView$Adapter",
    "androidx.recyclerview.widget.RecyclerView$ViewHolder",
    "androidx.recyclerview.widget.RecyclerView$ItemDecoration",
    "androidx.recyclerview.widget.RecyclerView$LayoutManager",
    "androidx.viewpager.widget.PagerAdapter",
    "androidx.viewbinding.ViewBinding",
    "androidx.databinding.ViewDataBinding",
    "android.app.Application",
];

/// Generated resource, binding, DI glue (Dagger/Hilt), and
/// serialization boilerplate that `scope: core` automatically keeps
/// plain across all subpackages.
pub fn is_generated_class_name(class_name: &str) -> bool {
    let name = normalize_class_name(class_name);
    if name.starts_with("databinding.") || name.contains(".databinding.") {
        return true;
    }
    let simple = name.rsplit('.').next().unwrap_or(&name);
    if simple == "R" || simple.starts_with("R$") || simple == "BR" || simple == "BuildConfig" {
        return true;
    }
    if simple.ends_with("$serializer") {
        return true;
    }
    simple.split('$').any(|part| {
        part.starts_with("Dagger")
            || part.starts_with("Hilt_")
            || part.ends_with("_Factory")
            || part.ends_with("_MembersInjector")
            || part.contains("_HiltModules")
    })
}

/// Parent map (superclass + direct interfaces) for every defined
/// class across `dexes`, keyed by dotted class name.
fn class_parents(dexes: &[&DexFile]) -> std::collections::HashMap<String, Vec<String>> {
    let mut parents: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for dex in dexes {
        for class_def in &dex.class_defs {
            let Some(desc) = dex.type_descriptor(class_def.class_idx) else {
                continue;
            };
            let cls = normalize_class_name(desc);
            let entry = parents.entry(cls).or_default();
            if class_def.superclass_idx != crate::header::NO_INDEX {
                if let Some(sup) = dex.type_descriptor(class_def.superclass_idx) {
                    entry.push(normalize_class_name(sup));
                }
            }
            for &iface_idx in &class_def.interfaces {
                if let Some(iface) = dex.type_descriptor(u32::from(iface_idx)) {
                    entry.push(normalize_class_name(iface));
                }
            }
        }
    }
    parents
}

/// Classes whose inheritance chain (superclass or interfaces,
/// transitively, across MultiDex files) reaches one of `roots`.
/// R8 original names are honoured for every step, so a renamed
/// class or interface still matches its root. Cycles terminate.
fn inheritance_closure(
    dexes: &[&DexFile],
    roots: &[&str],
    r8: Option<&R8Mapping>,
) -> std::collections::HashSet<String> {
    use std::collections::{HashMap, HashSet};
    let parents = class_parents(dexes);
    fn reaches(
        cls: &str,
        parents: &HashMap<String, Vec<String>>,
        roots: &[&str],
        r8: Option<&R8Mapping>,
        memo: &mut HashMap<String, bool>,
        visiting: &mut HashSet<String>,
    ) -> bool {
        if let Some(&hit) = memo.get(cls) {
            return hit;
        }
        if roots.contains(&cls)
            || r8
                .and_then(|m| m.original_class(cls))
                .is_some_and(|orig| roots.contains(&orig))
        {
            memo.insert(cls.to_string(), true);
            return true;
        }
        if !visiting.insert(cls.to_string()) {
            return false;
        }
        let hit = parents.get(cls).is_some_and(|list| {
            list.iter()
                .any(|p| reaches(p, parents, roots, r8, memo, visiting))
        });
        visiting.remove(cls);
        memo.insert(cls.to_string(), hit);
        hit
    }
    let mut memo: HashMap<String, bool> = HashMap::new();
    let mut visiting: HashSet<String> = HashSet::new();
    parents
        .keys()
        .filter(|cls| reaches(cls, &parents, roots, r8, &mut memo, &mut visiting))
        .cloned()
        .collect()
}

/// True if `name` or any enclosing `$`-outer class is in `set`.
fn in_closure(set: &std::collections::HashSet<String>, name: &str) -> bool {
    let name = normalize_class_name(name);
    let mut cur = name.as_str();
    loop {
        if set.contains(cur) {
            return true;
        }
        let Some((outer, _)) = cur.rsplit_once('$') else {
            return false;
        };
        cur = outer;
    }
}

/// Cross-MultiDex UI inheritance closure for `scope: core`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutoExcludeIndex {
    ui_classes: std::collections::HashSet<String>,
}

impl AutoExcludeIndex {
    /// Build the UI class closure across all DEX files of an APK.
    pub fn build(dexes: &[&DexFile], r8: Option<&R8Mapping>) -> Self {
        Self {
            ui_classes: inheritance_closure(dexes, UI_ROOT_TYPES, r8),
        }
    }

    /// True if `dex_class_name` or any enclosing `$`-outer class
    /// inherits from a UI root type.
    pub fn is_ui_class(&self, dex_class_name: &str) -> bool {
        in_closure(&self.ui_classes, dex_class_name)
    }

    /// True if `scope: core` automatically excludes this class (UI
    /// inheritance closure or generated code).
    pub fn is_excluded(&self, dex_class_name: &str, original_class_name: Option<&str>) -> bool {
        self.is_ui_class(dex_class_name)
            || is_generated_class_name(dex_class_name)
            || original_class_name.is_some_and(is_generated_class_name)
    }
}

/// AndroidX package prefix. AndroidX library code is a built-in
/// exclusion at the same level as Compose: framework-adjacent
/// library internals (lifecycle, fragment, appcompat, core, and
/// the Compose packages under it) stay plain DEX and are never
/// virtualized, regardless of scope or explicit include rules.
pub const ANDROIDX_PACKAGE_PREFIX: &str = "androidx.";

/// Does a dotted class name belong to an AndroidX library package
/// (`androidx.*`)? Accepts descriptors and dotted names.
pub fn is_androidx_class_name(class_name: &str) -> bool {
    normalize_class_name(class_name).starts_with(ANDROIDX_PACKAGE_PREFIX)
}

/// Jetpack Compose runtime package prefix. Compose UI code is a
/// built-in exclusion (compatibility matrix §3): restartable
/// composables, slot-table state reads/writes, and the dense
/// synthetic lambda surface are not virtualized.
pub const COMPOSE_PACKAGE_PREFIX: &str = "androidx.compose.";

/// Descriptor of the `Composer` parameter the Compose compiler
/// appends to every composable function (with `$changed` /
/// `$default` masks). Its presence in a parameter list identifies
/// a business `@Composable` even after R8 renaming, because the
/// parameter type is part of the method descriptor.
pub const COMPOSER_DESCRIPTOR: &str = "Landroidx/compose/runtime/Composer;";

/// Descriptor of the `@Composable` annotation. Its retention is
/// BINARY, so in DEX it appears with build visibility when it
/// survives at all; the `Composer` parameter is the reliable
/// marker and this is a secondary one.
pub const COMPOSABLE_ANNOTATION: &str = "androidx.compose.runtime.Composable";

/// Does a dotted class name belong to Compose itself or to a
/// Compose synthetic class? Covers the `androidx.compose.*`
/// packages and the compiler-generated `ComposableSingletons`
/// holders (e.g. `com.example.ui.ComposableSingletons$HomeKt`,
/// `com.example.ui.HomeKt$ComposableSingletons$lambda$1`).
/// Ordinary Kotlin lambda classes (`HomeKt$Home$1`) carry no
/// Compose marker in their name; their composable bodies are
/// caught by the `Composer` parameter instead.
pub fn is_compose_class_name(class_name: &str) -> bool {
    let name = normalize_class_name(class_name);
    name.starts_with(COMPOSE_PACKAGE_PREFIX)
        || name
            .split('$')
            .any(|part| part == "ComposableSingletons" || part.ends_with(".ComposableSingletons"))
}

/// Method indices carrying a `@Composable` method annotation of
/// any visibility (BINARY retention is build visibility in DEX).
fn composable_annotation_hits(dex: &DexFile) -> std::collections::BTreeSet<u32> {
    let mut hits = std::collections::BTreeSet::new();
    for directory in dex.annotations.iter().flatten() {
        for (method_idx, set) in &directory.method_annotations {
            let hit = set.entries.iter().any(|item| {
                dex.type_descriptor(item.annotation.type_idx)
                    .is_some_and(|desc| normalize_class_name(desc) == COMPOSABLE_ANNOTATION)
            });
            if hit {
                hits.insert(*method_idx);
            }
        }
    }
    hits
}

/// Is this defined method Compose UI code that must stay plain
/// DEX? True for `androidx.compose.*` and `ComposableSingletons`
/// classes, methods with a `Composer` parameter (business
/// `@Composable` functions and their restart lambdas), and
/// methods annotated `@Composable`.
pub fn is_compose_method(class_name: &str, params: &str, composable_annotated: bool) -> bool {
    is_compose_class_name(class_name)
        || params.contains(COMPOSER_DESCRIPTOR)
        || composable_annotated
}

/// Flutter embedding package prefix. Flutter framework code is a
/// built-in exclusion at the same level as AndroidX and Compose:
/// the embedding, plugin-common channel codecs, platform-view and
/// texture plumbing run on per-frame / per-message hot paths and
/// bridge into native code, so they stay plain DEX and are never
/// virtualized, regardless of scope or explicit include rules.
pub const FLUTTER_PACKAGE_PREFIX: &str = "io.flutter.";

/// Does a dotted class name belong to the Flutter framework
/// (`io.flutter.*`, including `io.flutter.plugins.*` registrants
/// and first-party plugins)? Accepts descriptors and dotted names.
/// The prefix boundary keeps lookalikes such as
/// `io.flutterexample.*` and `com.example.io.flutter.*` out.
pub fn is_flutter_class_name(class_name: &str) -> bool {
    normalize_class_name(class_name).starts_with(FLUTTER_PACKAGE_PREFIX)
}

/// Flutter plugin entry-point interfaces. A class implementing one
/// of these — directly, through a sub-interface, or by extending a
/// plugin base class — is engine glue invoked by the framework
/// (plugin registration, activity attach/detach, method-channel
/// dispatch, platform-view creation), wherever its own package
/// lives: third-party plugins and host-app channel handlers are
/// not under `io.flutter.*`, so the package prefix alone cannot
/// identify them.
pub const FLUTTER_PLUGIN_INTERFACES: &[&str] = &[
    "io.flutter.embedding.engine.plugins.FlutterPlugin",
    "io.flutter.embedding.engine.plugins.activity.ActivityAware",
    "io.flutter.plugin.common.MethodChannel$MethodCallHandler",
    "io.flutter.plugin.platform.PlatformViewFactory",
];

/// Cross-MultiDex closure of classes implementing a Flutter
/// plugin entry-point interface ([`FLUTTER_PLUGIN_INTERFACES`]).
/// Built unconditionally (not only for `scope: core`): the
/// exclusion is built-in like AndroidX/Compose.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlutterExcludeIndex {
    plugin_classes: std::collections::HashSet<String>,
}

impl FlutterExcludeIndex {
    /// Build the plugin class closure across all DEX files of an APK.
    pub fn build(dexes: &[&DexFile], r8: Option<&R8Mapping>) -> Self {
        Self {
            plugin_classes: inheritance_closure(dexes, FLUTTER_PLUGIN_INTERFACES, r8),
        }
    }

    /// True if `dex_class_name` or any enclosing `$`-outer class
    /// implements a Flutter plugin entry-point interface. The
    /// outer check covers anonymous/inner channel handlers
    /// declared inside a plugin class.
    pub fn is_plugin_class(&self, dex_class_name: &str) -> bool {
        in_closure(&self.plugin_classes, dex_class_name)
    }
}

/// Is this class Flutter code that must stay plain DEX? True for
/// `io.flutter.*` framework classes and for plugin/handler classes
/// identified by [`FlutterExcludeIndex`], by DEX or R8 original name.
pub fn is_flutter_excluded(
    class_name: &str,
    original_class_name: Option<&str>,
    index: &FlutterExcludeIndex,
) -> bool {
    is_flutter_class_name(class_name)
        || original_class_name.is_some_and(is_flutter_class_name)
        || index.is_plugin_class(class_name)
        || original_class_name.is_some_and(|orig| index.is_plugin_class(orig))
}

/// Result of Pass 1 rule matching with exclusion accounting and
/// per-rule hit counts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectionOutcome {
    pub selected: Vec<SelectedMethod>,
    /// Methods that matched rules (and were not excluded by user
    /// rules) but were kept plain by the built-in AndroidX
    /// exclusion (`androidx.*`, including the Compose packages).
    pub androidx_excluded: usize,
    /// Methods that matched rules (and were not excluded by user
    /// rules) but were kept plain by the built-in Compose
    /// exclusion. AndroidX-package methods are counted in
    /// `androidx_excluded` instead, so this covers business
    /// `@Composable` code outside `androidx.*`.
    pub compose_excluded: usize,
    /// Methods that matched rules (and were not excluded by user
    /// rules) but were kept plain by the built-in Flutter
    /// exclusion (`io.flutter.*` plus classes implementing a
    /// Flutter plugin entry-point interface).
    pub flutter_excluded: usize,
    /// Methods kept plain by `scope: core` UI-inheritance and
    /// generated-code auto-exclusion.
    pub auto_excluded: usize,
    /// All defined methods classified as built-in framework code
    /// (runtime bridge, AndroidX, Compose, Flutter/plugin glue),
    /// whether or not any rule matched them. This is the
    /// framework bucket of coverage accounting: it is excluded
    /// from the own-code denominator so framework volume cannot
    /// inflate or deflate the own-code virtualization share.
    pub framework_methods: usize,
    /// Hit count per `rules.include` entry (candidate methods matched).
    pub include_hits: Vec<usize>,
    /// Hit count per `rules.exclude` entry (candidate methods matched).
    pub exclude_hits: Vec<usize>,
    /// Hit count per `rules.annotations` entry.
    pub annotation_rule_hits: Vec<usize>,
}

/// One method selected by Pass 1 rule matching, before eligibility
/// checks. Names are the DEX (possibly obfuscated) names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedMethod {
    /// Index into `DexFile::class_defs` / `class_data`.
    pub class_def_index: usize,
    pub method_idx: u32,
    pub access_flags: u32,
    /// `true` for `direct_methods`, `false` for `virtual_methods`.
    pub is_direct: bool,
    pub class_name: String,
    pub method_name: String,
    /// Dalvik parameter descriptor list with parentheses.
    pub params: String,
    pub return_type: String,
    /// Selected through an annotation rule (possibly in addition to
    /// an include rule).
    pub via_annotation: bool,
}

/// Translate class descriptors inside a parameter descriptor list
/// through a name mapping, e.g. `(La/b/c;)` -> `(Lcom/example/Foo;)`
/// when `a.b.c` maps back to `com.example.Foo`. Unmapped classes
/// pass through unchanged.
fn translate_params(params: &str, map: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(params.len());
    let mut rest = params;
    while let Some(start) = rest.find('L') {
        let Some(end) = rest[start..].find(';') else {
            break;
        };
        let descriptor = &rest[start..=start + end];
        out.push_str(&rest[..start]);
        match map(&normalize_class_name(descriptor)) {
            Some(mapped) => {
                out.push('L');
                out.push_str(&mapped.replace('.', "/"));
                out.push(';');
            }
            None => out.push_str(descriptor),
        }
        rest = &rest[start + end + 1..];
    }
    out.push_str(rest);
    out
}

/// Pass 1 rule matching over one DEX (§4.1): evaluate
/// `(annotations ∪ include) \ exclude` for every defined method.
///
/// When `r8` is given, include/exclude patterns are tried against
/// both the DEX names and the original names recovered through the
/// mapping, so rules may be written with either (§4.1: original
/// names take priority, obfuscated names remain accepted). An
/// original-name candidate only counts when its parameter list,
/// translated back, equals the DEX method's parameters, so overloads
/// renamed to the same obfuscated name do not cross-match.
///
/// Methods whose `method_id` or proto references cannot be resolved
/// are skipped: the parser already bounds-checks indices, so this
/// only guards hand-built models.
pub fn select_methods(
    dex: &DexFile,
    rules: &RuleSet,
    r8: Option<&R8Mapping>,
) -> Vec<SelectedMethod> {
    select_methods_with_stats(dex, rules, r8).selected
}

/// [`select_methods`] plus built-in Compose exclusion accounting
/// and per-rule hit counts.
pub fn select_methods_with_stats(
    dex: &DexFile,
    rules: &RuleSet,
    r8: Option<&R8Mapping>,
) -> SelectionOutcome {
    select_methods_with_options(dex, rules, r8, None, None)
}

/// Full Pass 1 selection with optional `scope: core` automatic UI
/// and generated-code exclusions.
///
/// Precedence:
/// 1. Built-in runtime exclusion (`com.shield.rt.*`) — always plain.
/// 2. User `exclude` rules — always excluded.
/// 3. Built-in AndroidX exclusion (`androidx.*`) — always plain
///    (`androidx_excluded`), explicit include does not override.
/// 4. Built-in Compose exclusion — always plain (`compose_excluded`).
/// 5. Built-in Flutter exclusion (`io.flutter.*` and Flutter
///    plugin-interface implementers) — always plain
///    (`flutter_excluded`), explicit include does not override.
/// 6. Optional `auto_exclude` (`scope: core`) — skipped unless the
///    method was explicitly marked by an annotation rule (`via_annotation`).
/// 7. `(annotations ∪ include)` selection.
pub fn select_methods_with_options(
    dex: &DexFile,
    rules: &RuleSet,
    r8: Option<&R8Mapping>,
    auto_exclude: Option<&AutoExcludeIndex>,
    flutter_exclude: Option<&FlutterExcludeIndex>,
) -> SelectionOutcome {
    // Without a cross-MultiDex index (single-DEX callers, tests),
    // build one from this DEX alone: direct interface
    // implementers are still identified, only a plugin base class
    // defined in another DEX would be missed.
    let owned_flutter;
    let flutter_exclude = match flutter_exclude {
        Some(index) => index,
        None => {
            owned_flutter = FlutterExcludeIndex::build(&[dex], r8);
            &owned_flutter
        }
    };
    let (annotation_hits, annotation_rule_hits) = annotation_method_hits_with_counts(dex, rules);
    let composable_hits = composable_annotation_hits(dex);
    let mut selected = Vec::new();
    let mut androidx_excluded = 0usize;
    let mut compose_excluded = 0usize;
    let mut flutter_excluded = 0usize;
    let mut auto_excluded = 0usize;
    let mut framework_methods = 0usize;
    let mut include_hits = vec![0usize; rules.include.len()];
    let mut exclude_hits = vec![0usize; rules.exclude.len()];
    for (class_def_index, class_def) in dex.class_defs.iter().enumerate() {
        let Some(Some(data)) = dex.class_data.get(class_def_index) else {
            continue;
        };
        let Some(class_descriptor) = dex.type_descriptor(class_def.class_idx) else {
            continue;
        };
        let class_name = normalize_class_name(class_descriptor);
        let original_class = r8
            .and_then(|m| m.original_class(&class_name))
            .map(str::to_string);
        let runtime_class = is_runtime_class_name(&class_name)
            || original_class.as_deref().is_some_and(is_runtime_class_name);
        for (is_direct, method) in data
            .direct_methods
            .iter()
            .map(|m| (true, m))
            .chain(data.virtual_methods.iter().map(|m| (false, m)))
        {
            let Some(method_id) = dex.methods.get(method.method_idx as usize) else {
                continue;
            };
            let Some(method_name) = dex.string(method_id.name_idx) else {
                continue;
            };
            let Some(proto) = dex.protos.get(method_id.proto_idx as usize) else {
                continue;
            };
            let Some(return_type) = dex.type_descriptor(proto.return_type_idx) else {
                continue;
            };
            let mut params = String::from("(");
            let mut params_ok = true;
            for &param_idx in &proto.parameters {
                match dex.type_descriptor(param_idx as u32) {
                    Some(desc) => params.push_str(desc),
                    None => {
                        params_ok = false;
                        break;
                    }
                }
            }
            if !params_ok {
                continue;
            }
            params.push(')');

            // Framework bucket: every defined method of built-in
            // framework code, matched by rules or not.
            let framework = runtime_class
                || is_androidx_class_name(&class_name)
                || original_class
                    .as_deref()
                    .is_some_and(is_androidx_class_name)
                || is_compose_method(
                    &class_name,
                    &params,
                    composable_hits.contains(&method.method_idx),
                )
                || original_class.as_deref().is_some_and(is_compose_class_name)
                || is_flutter_excluded(&class_name, original_class.as_deref(), flutter_exclude);
            if framework {
                framework_methods += 1;
            }
            if runtime_class {
                continue;
            }

            // Candidate name tuples: DEX names first, then original
            // names recovered through the R8 mapping.
            let mut candidates: Vec<(String, String, String, String)> = vec![(
                class_name.clone(),
                method_name.to_string(),
                params.clone(),
                return_type.to_string(),
            )];
            if let (Some(mapping), Some(orig_class)) = (r8, &original_class) {
                let dex_params_as_original = translate_params(&params, &|obf| {
                    mapping.original_class(obf).map(str::to_string)
                });
                let dex_return_as_original = translate_params(return_type, &|obf| {
                    mapping.original_class(obf).map(str::to_string)
                });
                for orig in mapping.original_methods(&class_name, method_name) {
                    if orig.original_params == dex_params_as_original {
                        candidates.push((
                            orig_class.clone(),
                            orig.original_name.clone(),
                            orig.original_params.clone(),
                            orig.original_return.clone(),
                        ));
                    }
                }
                // Class renamed but method not (or not in mapping):
                // still allow original class name with DEX method name.
                if candidates.len() == 1 {
                    candidates.push((
                        orig_class.clone(),
                        method_name.to_string(),
                        dex_params_as_original,
                        dex_return_as_original,
                    ));
                }
            }

            let mut any_include = false;
            for (idx, pattern) in rules.include.iter().enumerate() {
                if candidates
                    .iter()
                    .any(|(c, m, p, r)| pattern.matches(c, m, p, r))
                {
                    include_hits[idx] += 1;
                    any_include = true;
                }
            }
            let mut excluded = false;
            for (idx, pattern) in rules.exclude.iter().enumerate() {
                if candidates
                    .iter()
                    .any(|(c, m, p, r)| pattern.matches(c, m, p, r))
                {
                    exclude_hits[idx] += 1;
                    excluded = true;
                }
            }

            let via_annotation = annotation_hits.contains(&method.method_idx);
            let included = via_annotation || any_include;
            if !included || excluded {
                continue;
            }
            let androidx = is_androidx_class_name(&class_name)
                || original_class
                    .as_deref()
                    .is_some_and(is_androidx_class_name);
            if androidx {
                androidx_excluded += 1;
                continue;
            }
            let compose = is_compose_method(
                &class_name,
                &params,
                composable_hits.contains(&method.method_idx),
            ) || original_class.as_deref().is_some_and(is_compose_class_name);
            if compose {
                compose_excluded += 1;
                continue;
            }
            if is_flutter_excluded(&class_name, original_class.as_deref(), flutter_exclude) {
                flutter_excluded += 1;
                continue;
            }
            if !via_annotation
                && auto_exclude
                    .is_some_and(|idx| idx.is_excluded(&class_name, original_class.as_deref()))
            {
                auto_excluded += 1;
                continue;
            }
            selected.push(SelectedMethod {
                class_def_index,
                method_idx: method.method_idx,
                access_flags: method.access_flags,
                is_direct,
                class_name: class_name.clone(),
                method_name: method_name.to_string(),
                params,
                return_type: return_type.to_string(),
                via_annotation,
            });
        }
    }
    SelectionOutcome {
        selected,
        androidx_excluded,
        compose_excluded,
        flutter_excluded,
        auto_excluded,
        framework_methods,
        include_hits,
        exclude_hits,
        annotation_rule_hits,
    }
}

/// Index-table capacity limit (§2): `type_ids`, `proto_ids`,
/// `field_ids`, and `method_ids` must each stay at or below 65535
/// entries so every index fits the 16-bit instruction operands.
pub const MAX_INDEX_TABLE: usize = 65_535;

/// How many new entries Pass 2 stub injection would add to each ID
/// table of one DEX.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IndexAdditions {
    pub strings: usize,
    pub types: usize,
    pub protos: usize,
    pub fields: usize,
    pub methods: usize,
}

/// Current ID-table sizes plus projected additions, for
/// `report.json` slot-delta reporting (§8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexCapacity {
    pub strings: usize,
    pub types: usize,
    pub protos: usize,
    pub fields: usize,
    pub methods: usize,
    pub additions: IndexAdditions,
}

impl IndexCapacity {
    pub fn of(dex: &DexFile, additions: IndexAdditions) -> Self {
        Self {
            strings: dex.strings.len(),
            types: dex.types.len(),
            protos: dex.protos.len(),
            fields: dex.fields.len(),
            methods: dex.methods.len(),
            additions,
        }
    }

    /// §4.3 `DEX_INDEX_OVERFLOW`: any of type/proto/field/method
    /// tables exceeding [`MAX_INDEX_TABLE`] after additions.
    /// `string_ids` has no table limit; its constraint is the
    /// `21c` `const-string` operand, checked separately by
    /// [`check_const_string_remap`].
    pub fn check(&self) -> Result<(), SkipReason> {
        if self.overflow_detail().is_some() {
            Err(SkipReason::DexIndexOverflow)
        } else {
            Ok(())
        }
    }

    /// Human-readable per-table overflow counts for `report.json`
    /// warnings, or `None` when every table fits.
    pub fn overflow_detail(&self) -> Option<String> {
        let parts: Vec<String> = [
            ("type_ids", self.types, self.additions.types),
            ("proto_ids", self.protos, self.additions.protos),
            ("field_ids", self.fields, self.additions.fields),
            ("method_ids", self.methods, self.additions.methods),
        ]
        .into_iter()
        .filter(|(_, current, added)| current + added > MAX_INDEX_TABLE)
        .map(|(table, current, added)| {
            format!("{table} has {current} entries, stub injection adds {added}, limit is {MAX_INDEX_TABLE}")
        })
        .collect();
        if parts.is_empty() {
            None
        } else {
            Some(parts.join("; "))
        }
    }
}

/// Estimate the ID-table additions stub injection needs in this DEX
/// (§3, §6): the `VmpRuntime` bridge class and its ten `exec*`
/// entry points, `Object`/`Object[]`, and the eight boxing
/// `valueOf` methods. References the DEX already carries are not
/// counted, so the estimate is exact for the fixed bridge contract
/// (randomized bridge class names in hardened mode change the
/// strings, not the counts).
pub fn estimate_stub_additions(dex: &DexFile) -> IndexAdditions {
    estimate_stub_additions_for(
        dex,
        &[
            "V",
            "Z",
            "B",
            "C",
            "S",
            "I",
            "J",
            "F",
            "D",
            "Ljava/lang/Object;",
        ],
        &["Z", "B", "C", "S", "I", "J", "F", "D"],
    )
}

/// Like [`estimate_stub_additions`], but only for the bridge entry
/// points the selected methods' stubs reference: `exec*` variants
/// for `return_descriptors` and boxing `valueOf` for primitive
/// `parameter_descriptors`. Must stay in lockstep with
/// `remap::bridge_symbol_additions_for`.
pub fn estimate_stub_additions_for(
    dex: &DexFile,
    return_descriptors: &[&str],
    parameter_descriptors: &[&str],
) -> IndexAdditions {
    const BRIDGE: &str = "Lcom/shield/rt/VmpRuntime;";
    let exec_returns = [
        "V",
        "Z",
        "B",
        "C",
        "S",
        "I",
        "J",
        "F",
        "D",
        "Ljava/lang/Object;",
    ];
    let exec_names = [
        "execVoid",
        "execBoolean",
        "execByte",
        "execChar",
        "execShort",
        "execInt",
        "execLong",
        "execFloat",
        "execDouble",
        "execObject",
    ];
    let boxing: [(&str, &str); 8] = [
        ("Ljava/lang/Boolean;", "Z"),
        ("Ljava/lang/Byte;", "B"),
        ("Ljava/lang/Character;", "C"),
        ("Ljava/lang/Short;", "S"),
        ("Ljava/lang/Integer;", "I"),
        ("Ljava/lang/Long;", "J"),
        ("Ljava/lang/Float;", "F"),
        ("Ljava/lang/Double;", "D"),
    ];

    let existing_strings: std::collections::HashSet<&str> =
        dex.strings.iter().map(|s| s.value.as_str()).collect();
    let existing_types: std::collections::HashSet<&str> = dex
        .types
        .iter()
        .filter_map(|t| dex.string(t.descriptor_idx))
        .collect();
    // Existing protos as (return descriptor, parameter descriptors).
    let existing_protos: std::collections::HashSet<(String, Vec<String>)> = dex
        .protos
        .iter()
        .filter_map(|proto| {
            let ret = dex.type_descriptor(proto.return_type_idx)?.to_string();
            let mut params = Vec::new();
            for &idx in &proto.parameters {
                params.push(dex.type_descriptor(idx as u32)?.to_string());
            }
            Some((ret, params))
        })
        .collect();
    // Existing methods as (class descriptor, name, return, params).
    let existing_methods: std::collections::HashSet<(String, String, String, Vec<String>)> = dex
        .methods
        .iter()
        .filter_map(|method| {
            let class = dex.type_descriptor(method.class_idx as u32)?.to_string();
            let name = dex.string(method.name_idx)?.to_string();
            let proto = dex.protos.get(method.proto_idx as usize)?;
            let ret = dex.type_descriptor(proto.return_type_idx)?.to_string();
            let mut params = Vec::new();
            for &idx in &proto.parameters {
                params.push(dex.type_descriptor(idx as u32)?.to_string());
            }
            Some((class, name, ret, params))
        })
        .collect();

    let mut needed_strings: std::collections::HashSet<String> = Default::default();
    let mut needed_types: std::collections::HashSet<String> = Default::default();
    let mut needed_protos: std::collections::HashSet<(String, Vec<String>)> = Default::default();
    let mut needed_methods: std::collections::HashSet<(String, String, String, Vec<String>)> =
        Default::default();

    let require_type = |descriptor: &str,
                        strings: &mut std::collections::HashSet<String>,
                        types: &mut std::collections::HashSet<String>| {
        types.insert(descriptor.to_string());
        strings.insert(descriptor.to_string());
    };
    let exec_params = vec![
        "I".to_string(),
        "Ljava/lang/Object;".to_string(),
        "[Ljava/lang/Object;".to_string(),
    ];
    for (name, ret) in exec_names.iter().zip(exec_returns) {
        let needed = if ret == "Ljava/lang/Object;" {
            return_descriptors
                .iter()
                .any(|d| d.starts_with('L') || d.starts_with('['))
        } else {
            return_descriptors.contains(&ret)
        };
        if !needed {
            continue;
        }
        require_type(BRIDGE, &mut needed_strings, &mut needed_types);
        require_type(ret, &mut needed_strings, &mut needed_types);
        for param in &exec_params {
            require_type(param, &mut needed_strings, &mut needed_types);
        }
        needed_strings.insert(name.to_string());
        needed_protos.insert((ret.to_string(), exec_params.clone()));
        needed_methods.insert((
            BRIDGE.to_string(),
            name.to_string(),
            ret.to_string(),
            exec_params.clone(),
        ));
    }
    for (class, prim) in boxing {
        if !parameter_descriptors.contains(&prim) {
            continue;
        }
        require_type(class, &mut needed_strings, &mut needed_types);
        require_type(prim, &mut needed_strings, &mut needed_types);
        needed_strings.insert("valueOf".to_string());
        needed_protos.insert((class.to_string(), vec![prim.to_string()]));
        needed_methods.insert((
            class.to_string(),
            "valueOf".to_string(),
            class.to_string(),
            vec![prim.to_string()],
        ));
    }
    // Shorty strings for the new protos: first char of return and
    // parameter descriptors (`L` for references, `[` becomes `L`).
    let shorty = |descriptor: &str| match descriptor.chars().next() {
        Some('L') | Some('[') => 'L',
        Some(c) => c,
        None => 'V',
    };
    for (ret, params) in &needed_protos {
        let mut s = String::new();
        s.push(shorty(ret));
        for param in params {
            s.push(shorty(param));
        }
        needed_strings.insert(s);
    }

    IndexAdditions {
        strings: needed_strings
            .iter()
            .filter(|s| !existing_strings.contains(s.as_str()))
            .count(),
        types: needed_types
            .iter()
            .filter(|t| !existing_types.contains(t.as_str()))
            .count(),
        protos: needed_protos
            .iter()
            .filter(|p| !existing_protos.contains(*p))
            .count(),
        fields: 0,
        methods: needed_methods
            .iter()
            .filter(|m| !existing_methods.contains(*m))
            .count(),
    }
}

/// §2/§4.3 `21c` constraint: after `string_ids` reordering, no
/// existing `const-string` (format `21c`, opcode `0x1a`) operand in
/// any method may reach 65536, because the operand field is 16 bits.
/// `string_remap[old_idx] = new_idx` must cover every string index
/// the DEX references; a short remap table is treated as overflow
/// rather than guessed.
pub fn check_const_string_remap(dex: &DexFile, string_remap: &[u32]) -> Result<(), SkipReason> {
    check_const_string_remap_excluding(dex, string_remap, &std::collections::BTreeSet::new())
}

/// Like [`check_const_string_remap`], but methods in `discard`
/// (`(class_def_index, method_idx)` pairs) are not scanned: their
/// code is about to be replaced wholesale (stub replacement), so
/// their operands never reach the written DEX.
pub fn check_const_string_remap_excluding(
    dex: &DexFile,
    string_remap: &[u32],
    discard: &std::collections::BTreeSet<(usize, u32)>,
) -> Result<(), SkipReason> {
    for (class_def_index, data) in dex.class_data.iter().enumerate() {
        let Some(data) = data else { continue };
        for method in data.direct_methods.iter().chain(&data.virtual_methods) {
            if discard.contains(&(class_def_index, method.method_idx)) {
                continue;
            }
            let Some(code) = &method.code else {
                continue;
            };
            let insns = opcode::scan(&code.insns).map_err(|_| SkipReason::UnsupportedOpcode)?;
            for insn in insns {
                if insn.opcode != 0x1a || insn.payload.is_some() {
                    continue;
                }
                let operands = opcode::index_operands(&code.insns, insn.pc)
                    .map_err(|_| SkipReason::UnsupportedOpcode)?;
                for (kind, idx) in operands {
                    if kind == opcode::IndexKind::String {
                        match string_remap.get(idx as usize) {
                            Some(&new_idx) if new_idx < 65_536 => {}
                            _ => return Err(SkipReason::DexIndexOverflow),
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// §4.3 `INVOKE_SUPER_INTERFACE_DEFAULT`: the method contains an
/// `invoke-super` / `invoke-super/range` whose target declaring
/// class is defined in this DEX as an interface. Targets defined
/// outside this DEX cannot be classified here and pass; the
/// extractor re-checks with the full class hierarchy.
pub fn check_invoke_super_interface(dex: &DexFile, code: &CodeItem) -> Result<(), SkipReason> {
    let insns = opcode::scan(&code.insns).map_err(|_| SkipReason::UnsupportedOpcode)?;
    for insn in insns {
        if insn.payload.is_some() || !matches!(insn.opcode, 0x6f | 0x75) {
            continue;
        }
        let operands = opcode::index_operands(&code.insns, insn.pc)
            .map_err(|_| SkipReason::UnsupportedOpcode)?;
        for (kind, idx) in operands {
            if kind != opcode::IndexKind::Method {
                continue;
            }
            let Some(method_id) = dex.methods.get(idx as usize) else {
                continue;
            };
            let is_interface = dex.class_defs.iter().any(|def| {
                def.class_idx == method_id.class_idx as u32 && def.access_flags & ACC_INTERFACE != 0
            });
            if is_interface {
                return Err(SkipReason::InvokeSuperInterfaceDefault);
            }
        }
    }
    Ok(())
}

/// §4.3 `UNSUPPORTED_DEX_FEATURE`: the DEX is skipped whole when a
/// rewrite would silently lose or corrupt data:
/// - a `hiddenapi_class_data_item` (`0xF000`) section, whose flags
///   are bound to `class_data_item` member order;
/// - any map section type the model does not represent, which a
///   rewrite would drop;
/// - an unpaired surrogate in an identifier string (type
///   descriptor, member name, shorty), whose decoded identity key
///   would collide or be rewritten. String constants are exempt:
///   they round-trip by raw bytes.
///
/// (v41 multi-container files are already rejected by the parser.)
pub fn check_dex_features(dex: &DexFile) -> Result<(), SkipReason> {
    if dex
        .map_list
        .iter()
        .any(|item| !crate::header::map_type::is_known(item.type_code))
    {
        return Err(SkipReason::UnsupportedDexFeature);
    }
    let identifier = |idx: u32| {
        dex.strings
            .get(idx as usize)
            .is_some_and(|s| crate::mutf8::has_unpaired_surrogate(&s.mutf8))
    };
    if dex.types.iter().any(|t| identifier(t.descriptor_idx))
        || dex.fields.iter().any(|f| identifier(f.name_idx))
        || dex.methods.iter().any(|m| identifier(m.name_idx))
        || dex.protos.iter().any(|p| identifier(p.shorty_idx))
    {
        return Err(SkipReason::UnsupportedDexFeature);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(registers_size: u16, insns: Vec<u16>) -> CodeItem {
        CodeItem {
            registers_size,
            ins_size: 1,
            outs_size: 0,
            debug_info_off: 0,
            debug_info: None,
            insns,
            tries: Vec::new(),
            handlers: Vec::new(),
        }
    }

    #[test]
    fn eligible_method_passes() {
        // const/4 v0, 0; return-void
        let c = code(2, vec![0x0012, 0x000e]);
        assert_eq!(check_eligibility("run", 0x0001, Some(&c)), Ok(()));
    }

    #[test]
    fn constructor_and_clinit_skip_first() {
        let c = code(2, vec![0x000e]);
        for name in ["<init>", "<clinit>"] {
            assert_eq!(
                check_eligibility(name, ACC_NATIVE, Some(&c)),
                Err(SkipReason::ConstructorOrClinit),
                "{name}"
            );
        }
    }

    #[test]
    fn native_abstract_and_missing_code_skip() {
        let c = code(2, vec![0x000e]);
        assert_eq!(
            check_eligibility("run", ACC_NATIVE, Some(&c)),
            Err(SkipReason::NativeOrAbstract)
        );
        assert_eq!(
            check_eligibility("run", ACC_ABSTRACT, Some(&c)),
            Err(SkipReason::NativeOrAbstract)
        );
        assert_eq!(
            check_eligibility("run", 0, None),
            Err(SkipReason::NativeOrAbstract)
        );
    }

    #[test]
    fn register_limit_boundary() {
        let ok = code(MAX_REGISTERS, vec![0x000e]);
        assert_eq!(check_eligibility("run", 0, Some(&ok)), Ok(()));
        let over = code(MAX_REGISTERS + 1, vec![0x000e]);
        assert_eq!(
            check_eligibility("run", 0, Some(&over)),
            Err(SkipReason::RegisterLimitExceeded)
        );
    }

    #[test]
    fn unsupported_opcodes_skip() {
        // invoke-custom, const-method-type. (monitor-enter/exit
        // are supported and stay eligible.)
        for insns in [vec![0x00fc, 0, 0, 0x000e], vec![0x00ff, 0, 0x000e]] {
            let c = code(2, insns);
            assert_eq!(
                check_eligibility("run", 0, Some(&c)),
                Err(SkipReason::UnsupportedOpcode)
            );
        }
        // Unknown opcode byte: unscannable stream, same reason.
        let c = code(2, vec![0x003e]);
        assert_eq!(
            check_eligibility("run", 0, Some(&c)),
            Err(SkipReason::UnsupportedOpcode)
        );
    }

    #[test]
    fn payload_contents_do_not_trigger_unsupported() {
        // packed-switch payload whose data contains monitor-enter and
        // invoke-custom byte patterns; payload is skipped whole.
        let c = code(2, vec![0x0100, 1, 0, 0, 0x001d, 0x00fc, 0x000e]);
        assert_eq!(check_eligibility("run", 0, Some(&c)), Ok(()));
    }

    #[test]
    fn skip_reason_report_spellings() {
        assert_eq!(
            SkipReason::ConstructorOrClinit.as_str(),
            "CONSTRUCTOR_OR_CLINIT"
        );
        assert_eq!(SkipReason::NativeOrAbstract.as_str(), "NATIVE_OR_ABSTRACT");
        assert_eq!(
            SkipReason::RegisterLimitExceeded.as_str(),
            "REGISTER_LIMIT_EXCEEDED"
        );
        assert_eq!(SkipReason::UnsupportedOpcode.as_str(), "UNSUPPORTED_OPCODE");
        assert_eq!(
            SkipReason::InvokeSuperInterfaceDefault.as_str(),
            "INVOKE_SUPER_INTERFACE_DEFAULT"
        );
        assert_eq!(
            SkipReason::StringInitUnpairable.as_str(),
            "STRING_INIT_UNPAIRABLE"
        );
        assert_eq!(
            SkipReason::AmbiguousZeroType.as_str(),
            "AMBIGUOUS_ZERO_TYPE"
        );
        assert_eq!(SkipReason::DexIndexOverflow.as_str(), "DEX_INDEX_OVERFLOW");
        assert_eq!(
            SkipReason::UnsupportedDexFeature.as_str(),
            "UNSUPPORTED_DEX_FEATURE"
        );
    }
    #[test]
    fn glob_matching_boundaries() {
        assert!(glob_match("*", ""));
        assert!(glob_match("*", "com.example.Foo"));
        assert!(glob_match("com.example.risk.*", "com.example.risk.Engine"));
        // `*` crosses package separators.
        assert!(glob_match(
            "com.example.risk.*",
            "com.example.risk.sub.Engine"
        ));
        assert!(glob_match(
            "com.example.*.Signer",
            "com.example.security.Signer"
        ));
        assert!(!glob_match("com.example.*.Signer", "com.example.SignerX"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(!glob_match("a?c", "abbc"));
        assert!(glob_match("sign", "sign"));
        assert!(!glob_match("sign", "sign2"));
        assert!(glob_match("*sign*", "resign2"));
        assert!(!glob_match("", "x"));
        assert!(glob_match("", ""));
        // Unicode scalar matching, not bytes.
        assert!(glob_match("?", "é"));
    }

    #[test]
    fn method_pattern_forms() {
        let any = MethodPattern::parse("com.example.security.Signer#sign(*)").unwrap();
        assert!(any.matches("com.example.security.Signer", "sign", "([B)", "[B"));
        assert!(any.matches("Lcom/example/security/Signer;", "sign", "()", "V"));
        assert!(!any.matches("com.example.security.Signer", "verify", "()", "V"));

        let exact = MethodPattern::parse("com.example.Foo#bar(II)Z").unwrap();
        assert!(exact.matches("com.example.Foo", "bar", "(II)", "Z"));
        assert!(!exact.matches("com.example.Foo", "bar", "(I)", "Z"));
        assert!(!exact.matches("com.example.Foo", "bar", "(II)", "V"));

        let no_params = MethodPattern::parse("com.example.Foo#bar()").unwrap();
        assert!(no_params.matches("com.example.Foo", "bar", "()", "V"));
        assert!(!no_params.matches("com.example.Foo", "bar", "(I)", "V"));

        // No `#`: every method of the class.
        let whole_class = MethodPattern::parse("com.example.risk.*").unwrap();
        assert!(whole_class.matches("com.example.risk.Engine", "eval", "(II)", "Z"));

        // Descriptor class form normalizes to dotted.
        let desc = MethodPattern::parse("Lcom/example/Foo;#bar").unwrap();
        assert!(desc.matches("com.example.Foo", "bar", "()", "V"));
    }

    #[test]
    fn method_pattern_rejects_malformed() {
        for rule in [
            "",
            "  ",
            "#sign",
            "com.example.Foo#",
            "com.example.Foo#(II)",
        ] {
            assert!(MethodPattern::parse(rule).is_err(), "{rule:?}");
        }
        assert!(MethodPattern::parse("com.example.Foo#bar(II").is_err());
    }

    #[test]
    fn rule_set_evaluation() {
        let rules = RuleSet::parse(
            &["com.example.VmpProtect"],
            &["com.example.risk.*#*"],
            &["com.example.risk.HotLoop#fastCalc(*)"],
        )
        .unwrap();
        // Include hit.
        assert!(rules.is_selected("com.example.risk.Engine", "eval", "(II)", "Z", false));
        // Exclude wins over include.
        assert!(!rules.is_selected("com.example.risk.HotLoop", "fastCalc", "()", "V", false));
        // Annotation hit selects even without include...
        assert!(rules.is_selected("com.other.Foo", "bar", "()", "V", true));
        // ...but exclude still wins over annotation.
        assert!(!rules.is_selected("com.example.risk.HotLoop", "fastCalc", "()", "V", true));
        // Neither: not selected.
        assert!(!rules.is_selected("com.other.Foo", "bar", "()", "V", false));
        assert!(rules.annotation_matches("Lcom/example/VmpProtect;"));
        assert!(!rules.annotation_matches("com.example.Other"));
    }
    const MAPPING: &str = "\
# compiler: R8
com.example.security.Signer -> a.b.c:
    byte[] sign(byte[],int) -> a
    void verify() -> b
    int count -> d
com.example.risk.Engine -> a.b.d:
    1:2:boolean eval(int,int):3 -> e
    java.lang.String name() -> f
com.example.Unrenamed -> com.example.Unrenamed:
";

    #[test]
    fn r8_mapping_parse_and_reverse_lookup() {
        let m = R8Mapping::parse(MAPPING).unwrap();
        assert_eq!(m.class_count(), 3);
        assert_eq!(m.method_count(), 4);
        assert_eq!(
            m.obfuscated_class("com.example.security.Signer"),
            Some("a.b.c")
        );
        assert_eq!(
            m.obfuscated_class("Lcom/example/security/Signer;"),
            Some("a.b.c")
        );
        assert_eq!(m.original_class("a.b.d"), Some("com.example.risk.Engine"));
        assert_eq!(m.original_class("com.unknown.Foo"), None);

        let sign = m.original_methods("a.b.c", "a");
        assert_eq!(sign.len(), 1);
        assert_eq!(sign[0].original_name, "sign");
        assert_eq!(sign[0].original_params, "([BI)");
        assert_eq!(sign[0].original_return, "[B");

        // Line ranges stripped, params converted.
        let eval = m.original_methods("a.b.d", "e");
        assert_eq!(eval[0].original_params, "(II)");
        assert_eq!(eval[0].original_return, "Z");
        let name = m.original_methods("a.b.d", "f");
        assert_eq!(name[0].original_return, "Ljava/lang/String;");

        assert!(m.original_methods("a.b.c", "zzz").is_empty());
        assert!(m.original_methods("x.y.Z", "a").is_empty());
    }

    #[test]
    fn r8_mapping_overloads_share_obfuscated_name() {
        let m = R8Mapping::parse(
            "com.example.Foo -> a:\n    void bar(int) -> b\n    void bar(java.lang.String) -> b\n",
        )
        .unwrap();
        let bars = m.original_methods("a", "b");
        assert_eq!(bars.len(), 2);
        assert_eq!(bars[0].original_params, "(I)");
        assert_eq!(bars[1].original_params, "(Ljava/lang/String;)");
    }

    #[test]
    fn r8_mapping_rejects_malformed() {
        for text in [
            "com.example.Foo -> a\n",                      // missing ':'
            "com.example.Foo a:\n",                        // missing arrow
            "    void bar() -> b\n",                       // member first
            "com.example.Foo -> a:\n    void bar( -> b\n", // unclosed
            "com.example.Foo -> a:\n    bar() -> b\n",     // no return type
            "com.example.Foo -> a:\n    void bar() b\n",   // missing arrow
            "com.example.Foo -> a:\n    void bar(int,,int) -> b\n",
            "com.example.Foo -> a:\n    lonelyfield -> b\n",
        ] {
            assert!(R8Mapping::parse(text).is_err(), "{text:?}");
        }
        // Error carries the 1-based line number.
        let e =
            R8Mapping::parse("com.example.Foo -> a:\n    void bar() -> b\nbad line\n").unwrap_err();
        assert_eq!(e.line, 3);
    }

    #[test]
    fn java_type_descriptors() {
        assert_eq!(java_type_to_descriptor("void"), "V");
        assert_eq!(java_type_to_descriptor("int[][]"), "[[I");
        assert_eq!(
            java_type_to_descriptor("java.lang.String[]"),
            "[Ljava/lang/String;"
        );
        assert_eq!(java_type_to_descriptor("boolean"), "Z");
    }
    use crate::header::DexHeader;
    use crate::model::{
        AnnotationItem, AnnotationsDirectory, ClassData, ClassDef, EncodedAnnotation,
        EncodedMethod, MethodId, ProtoId, StringId, TypeId,
    };

    fn header() -> DexHeader {
        DexHeader {
            version: 39,
            checksum: 0,
            signature: [0; 20],
            file_size: 0,
            header_size: 0x70,
            endian_tag: 0x1234_5678,
            link_size: 0,
            link_off: 0,
            map_off: 0,
            string_ids_size: 0,
            string_ids_off: 0,
            type_ids_size: 0,
            type_ids_off: 0,
            proto_ids_size: 0,
            proto_ids_off: 0,
            field_ids_size: 0,
            field_ids_off: 0,
            method_ids_size: 0,
            method_ids_off: 0,
            class_defs_size: 0,
            class_defs_off: 0,
            data_size: 0,
            data_off: 0,
        }
    }

    /// Two classes: `a.b.c` (obfuscated Signer) with methods
    /// `a([BI)[B`, `b()V`, synthetic `c()V`; `com.example.Plain`
    /// with `run()V`. Class `a.b.c` carries a runtime-visible
    /// `@Lcom/example/VmpProtect;`; `run` carries a build-visibility
    /// one (must be ignored).
    fn fixture_dex() -> DexFile {
        let strings: Vec<StringId> = [
            "La/b/c;",                  // 0
            "Lcom/example/VmpProtect;", // 1
            "Lcom/example/Plain;",      // 2
            "[B",                       // 3
            "V",                        // 4
            "I",                        // 5
            "a",                        // 6
            "b",                        // 7
            "c",                        // 8
            "run",                      // 9
        ]
        .iter()
        .map(|value| StringId {
            data_offset: 0,
            utf16_size: value.len() as u32,
            mutf8: value.as_bytes().to_vec(),
            value: value.to_string(),
        })
        .collect();
        let types = vec![
            TypeId { descriptor_idx: 0 },
            TypeId { descriptor_idx: 1 },
            TypeId { descriptor_idx: 2 },
            TypeId { descriptor_idx: 3 },
            TypeId { descriptor_idx: 4 },
            TypeId { descriptor_idx: 5 },
        ];
        let protos = vec![
            ProtoId {
                shorty_idx: 0,
                return_type_idx: 3,
                parameters_off: 0,
                parameters: vec![3, 5],
            },
            ProtoId {
                shorty_idx: 0,
                return_type_idx: 4,
                parameters_off: 0,
                parameters: vec![],
            },
        ];
        let methods = vec![
            MethodId {
                class_idx: 0,
                proto_idx: 0,
                name_idx: 6,
            },
            MethodId {
                class_idx: 0,
                proto_idx: 1,
                name_idx: 7,
            },
            MethodId {
                class_idx: 0,
                proto_idx: 1,
                name_idx: 8,
            },
            MethodId {
                class_idx: 2,
                proto_idx: 1,
                name_idx: 9,
            },
        ];
        let class_def = |class_idx| ClassDef {
            class_idx,
            access_flags: 0x1,
            superclass_idx: crate::header::NO_INDEX,
            interfaces_off: 0,
            interfaces: vec![],
            source_file_idx: crate::header::NO_INDEX,
            annotations_off: 0,
            class_data_off: 0,
            static_values_off: 0,
            static_values: None,
        };
        let encoded = |method_idx, access_flags| EncodedMethod {
            method_idx,
            access_flags,
            code_off: 0,
            code: None,
        };
        let class_data = vec![
            Some(ClassData {
                static_fields: vec![],
                instance_fields: vec![],
                direct_methods: vec![],
                virtual_methods: vec![
                    encoded(0, 0x1),
                    encoded(1, 0x1),
                    encoded(2, 0x1 | ACC_SYNTHETIC),
                ],
            }),
            Some(ClassData {
                static_fields: vec![],
                instance_fields: vec![],
                direct_methods: vec![],
                virtual_methods: vec![encoded(3, 0x1)],
            }),
        ];
        let annotation_set = |visibility| AnnotationSet {
            entries: vec![AnnotationItem {
                visibility,
                annotation: EncodedAnnotation {
                    type_idx: 1,
                    elements: vec![],
                },
            }],
        };
        let annotations = vec![
            Some(AnnotationsDirectory {
                class_annotations: Some(annotation_set(VISIBILITY_RUNTIME)),
                field_annotations: vec![],
                method_annotations: vec![],
                parameter_annotations: vec![],
            }),
            Some(AnnotationsDirectory {
                class_annotations: None,
                field_annotations: vec![],
                // Build visibility: must not select.
                method_annotations: vec![(3, annotation_set(0))],
                parameter_annotations: vec![],
            }),
        ];
        DexFile::new(
            header(),
            vec![],
            strings,
            types,
            protos,
            vec![],
            methods,
            vec![class_def(0), class_def(2)],
            class_data,
            annotations,
            vec![],
            vec![],
            vec![],
        )
    }

    #[test]
    fn annotation_selection_covers_non_synthetic_only() {
        let dex = fixture_dex();
        let rules = RuleSet::parse(&["com.example.VmpProtect"], &[], &[]).unwrap();
        let hits = annotation_method_hits(&dex, &rules);
        // Class-level hit covers a/b, not synthetic c; build-visibility
        // method annotation on run (3) is ignored.
        assert_eq!(hits, [0, 1].into_iter().collect());
        let selected = select_methods(&dex, &rules, None);
        let names: Vec<&str> = selected.iter().map(|m| m.method_name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        assert!(selected.iter().all(|m| m.via_annotation));
    }

    #[test]
    fn select_by_obfuscated_and_original_names() {
        let dex = fixture_dex();
        let mapping = R8Mapping::parse(MAPPING).unwrap();

        // Rule written with original names matches through mapping.
        let rules = RuleSet::parse(&[], &["com.example.security.Signer#sign(*)"], &[]).unwrap();
        let selected = select_methods(&dex, &rules, Some(&mapping));
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].method_idx, 0);
        assert_eq!(selected[0].params, "([BI)");

        // Without the mapping the original name does not match.
        assert!(select_methods(&dex, &rules, None).is_empty());

        // Rule written with obfuscated names matches directly.
        let rules = RuleSet::parse(&[], &["a.b.c#a(*)"], &[]).unwrap();
        assert_eq!(select_methods(&dex, &rules, Some(&mapping)).len(), 1);

        // Exclude by original name beats annotation selection.
        let rules = RuleSet::parse(
            &["com.example.VmpProtect"],
            &[],
            &["com.example.security.Signer#verify(*)"],
        )
        .unwrap();
        let selected = select_methods(&dex, &rules, Some(&mapping));
        let names: Vec<&str> = selected.iter().map(|m| m.method_name.as_str()).collect();
        assert_eq!(names, ["a"]);
    }

    #[test]
    fn select_exact_params_distinguish_overloads() {
        let dex = fixture_dex();
        let mapping = R8Mapping::parse(MAPPING).unwrap();
        // sign with wrong params must not match the ([BI) method.
        let rules = RuleSet::parse(&[], &["com.example.security.Signer#sign(I)"], &[]).unwrap();
        assert!(select_methods(&dex, &rules, Some(&mapping)).is_empty());
        let rules = RuleSet::parse(&[], &["com.example.security.Signer#sign([BI)[B"], &[]).unwrap();
        assert_eq!(select_methods(&dex, &rules, Some(&mapping)).len(), 1);
    }
    #[test]
    fn compose_class_and_method_detection() {
        assert!(is_compose_class_name("androidx.compose.runtime.Composer"));
        assert!(is_compose_class_name(
            "Landroidx/compose/material3/ButtonKt;"
        ));
        assert!(is_compose_class_name(
            "com.example.ui.ComposableSingletons$HomeKt"
        ));
        assert!(is_compose_class_name(
            "com.example.ui.HomeKt$ComposableSingletons$lambda$1"
        ));
        assert!(!is_compose_class_name("com.example.ui.HomeKt"));
        assert!(!is_compose_class_name("com.example.ui.HomeKt$Home$1"));
        assert!(!is_compose_class_name(
            "androidx.activity.ComponentActivity"
        ));

        // Business @Composable: Composer parameter marker.
        assert!(is_compose_method(
            "com.example.ui.HomeKt",
            "(Landroidx/compose/runtime/Composer;I)V",
            false
        ));
        // @Composable annotation marker (any visibility).
        assert!(is_compose_method("com.example.ui.HomeKt", "()V", true));
        assert!(!is_compose_method("com.example.ui.HomeKt", "(I)V", false));
    }

    #[test]
    fn compose_methods_excluded_from_selection() {
        // Rename fixture class a.b.c to a ComposableSingletons
        // holder: include matches, built-in exclusion wins.
        let mut dex = fixture_dex();
        dex.strings[0].value = "Lcom/example/ui/ComposableSingletons$HomeKt;".to_string();
        let rules = RuleSet::parse(&[], &["com.example.ui.*"], &[]).unwrap();
        let outcome = select_methods_with_stats(&dex, &rules, None);
        assert!(outcome.selected.is_empty());
        assert_eq!(outcome.compose_excluded, 3);

        // Composer parameter: point proto 0's second parameter at
        // a Composer type descriptor.
        let mut dex = fixture_dex();
        dex.strings[5].value = "Landroidx/compose/runtime/Composer;".to_string();
        let rules = RuleSet::parse(&[], &["a.b.c#a(*)"], &[]).unwrap();
        let outcome = select_methods_with_stats(&dex, &rules, None);
        assert!(outcome.selected.is_empty());
        assert_eq!(outcome.compose_excluded, 1);
    }

    #[test]
    fn index_capacity_boundary() {
        let at_limit = IndexCapacity {
            strings: 200_000, // string table itself has no 64K limit
            types: MAX_INDEX_TABLE - 1,
            protos: 0,
            fields: 0,
            methods: MAX_INDEX_TABLE,
            additions: IndexAdditions {
                types: 1,
                ..Default::default()
            },
        };
        assert_eq!(at_limit.check(), Ok(()));
        let over = IndexCapacity {
            additions: IndexAdditions {
                types: 2,
                ..Default::default()
            },
            ..at_limit
        };
        assert_eq!(over.check(), Err(SkipReason::DexIndexOverflow));
        for field in ["protos", "fields", "methods"] {
            let mut cap = IndexCapacity {
                strings: 0,
                types: 0,
                protos: 0,
                fields: 0,
                methods: 0,
                additions: IndexAdditions {
                    strings: 1_000_000,
                    ..Default::default()
                },
            };
            match field {
                "protos" => cap.protos = MAX_INDEX_TABLE + 1,
                "fields" => cap.fields = MAX_INDEX_TABLE + 1,
                _ => cap.methods = MAX_INDEX_TABLE + 1,
            }
            assert_eq!(cap.check(), Err(SkipReason::DexIndexOverflow), "{field}");
        }
    }

    #[test]
    fn stub_additions_estimate_counts_only_missing() {
        let dex = fixture_dex();
        let additions = estimate_stub_additions(&dex);
        // 10 exec + 8 valueOf methods, none present in the fixture.
        assert_eq!(additions.methods, 18);
        assert_eq!(additions.fields, 0);
        // Types: bridge, Object, Object[], 8 boxing classes, and the
        // primitives V Z B C S I J F D (20 distinct). The fixture
        // already carries V and I.
        assert_eq!(additions.types, 20 - 2);
        // Protos: 10 exec shapes + 8 valueOf shapes, all distinct.
        assert_eq!(additions.protos, 18);
        assert!(additions.strings > additions.types);
    }

    #[test]
    fn const_string_remap_boundary() {
        let mut dex = fixture_dex();
        // Give method 0 a code_item: const-string v0, string@9; return-void.
        let code_item = CodeItem {
            registers_size: 1,
            ins_size: 0,
            outs_size: 0,
            debug_info_off: 0,
            debug_info: None,
            insns: vec![0x001a, 9, 0x000e],
            tries: vec![],
            handlers: vec![],
        };
        dex.class_data[0].as_mut().unwrap().virtual_methods[0].code = Some(code_item);
        let identity: Vec<u32> = (0..10).collect();
        assert_eq!(check_const_string_remap(&dex, &identity), Ok(()));
        let mut shifted = identity.clone();
        shifted[9] = 65_535;
        assert_eq!(check_const_string_remap(&dex, &shifted), Ok(()));
        shifted[9] = 65_536;
        assert_eq!(
            check_const_string_remap(&dex, &shifted),
            Err(SkipReason::DexIndexOverflow)
        );
        // Short remap table: overflow, not a guess.
        assert_eq!(
            check_const_string_remap(&dex, &identity[..5]),
            Err(SkipReason::DexIndexOverflow)
        );
    }

    #[test]
    fn invoke_super_interface_default_and_hiddenapi() {
        let mut dex = fixture_dex();
        // invoke-super {v0}, method@0 ; return-void
        let super_code = code(1, vec![0x106f, 0, 0, 0x000e]);
        assert_eq!(check_invoke_super_interface(&dex, &super_code), Ok(()));
        dex.class_defs[0].access_flags |= ACC_INTERFACE;
        assert_eq!(
            check_invoke_super_interface(&dex, &super_code),
            Err(SkipReason::InvokeSuperInterfaceDefault)
        );
        // invoke-virtual to the same interface is fine.
        let virtual_code = code(1, vec![0x106e, 0, 0, 0x000e]);
        assert_eq!(check_invoke_super_interface(&dex, &virtual_code), Ok(()));
        // invoke-super/range (0x75) is the range form, same rule.
        let super_range_code = code(1, vec![0x0175, 0, 0, 0x000e]);
        assert_eq!(
            check_invoke_super_interface(&dex, &super_range_code),
            Err(SkipReason::InvokeSuperInterfaceDefault)
        );

        assert_eq!(check_dex_features(&dex), Ok(()));
        dex.map_list.push(crate::header::MapItem {
            type_code: crate::header::map_type::HIDDENAPI_CLASS_DATA_ITEM,
            size: 1,
            offset: 0,
        });
        assert_eq!(
            check_dex_features(&dex),
            Err(SkipReason::UnsupportedDexFeature)
        );
    }

    #[test]
    fn runtime_package_is_always_excluded() {
        let mut dex = fixture_dex();
        dex.strings[0].value = "Lcom/shield/rt/VmpRuntime;".to_string();
        let rules = RuleSet::parse(&[], &["*"], &[]).unwrap();
        let outcome = select_methods_with_options(&dex, &rules, None, None, None);
        assert_eq!(outcome.selected.len(), 1);
        assert_eq!(outcome.selected[0].class_name, "com.example.Plain");
        assert_eq!(outcome.compose_excluded, 0);
        assert_eq!(outcome.auto_excluded, 0);
    }

    #[test]
    fn generated_class_detection_matches_boilerplate_and_spares_business() {
        for name in [
            "com.acme.R",
            "com.acme.R$id",
            "com.acme.sub.BR",
            "com.acme.sub.BuildConfig",
            "com.acme.databinding.ActivityMainBinding",
            "com.acme.DaggerAppComponent",
            "com.acme.DaggerAppComponent$Builder",
            "com.acme.Hilt_MainActivity",
            "com.acme.Hilt_MainActivity$1",
            "com.acme.Repo_Factory",
            "com.acme.Repo_Factory$InstanceHolder",
            "com.acme.MainActivity_MembersInjector",
            "com.acme.NetModule_HiltModules$BindsModule",
            "com.acme.Order$serializer",
        ] {
            assert!(is_generated_class_name(name), "expected generated: {name}");
        }
        for name in [
            "com.acme.Factory",
            "com.acme.OrderRepository",
            "com.acme.ScreenViewModel",
            "com.acme.RHelper",
            "com.acme.MyDaggerHelper",
        ] {
            assert!(!is_generated_class_name(name), "unexpected hit: {name}");
        }
    }

    #[test]
    fn auto_exclude_index_resolves_cross_dex_ui_inheritance_cycles_and_annotation_override() {
        // dex1: BaseActivity extends android.app.Activity, CycleA <-> CycleB
        let mut dex1 = fixture_dex();
        dex1.strings[0].value = "Lcom/acme/BaseActivity;".to_string();
        dex1.strings[1].value = "Landroid/app/Activity;".to_string();
        dex1.strings[2].value = "Lcom/acme/CycleA;".to_string();
        dex1.strings[3].value = "Lcom/acme/CycleB;".to_string();
        dex1.class_defs[0].superclass_idx = 1; // BaseActivity -> android.app.Activity
        dex1.class_defs[1].superclass_idx = 3; // CycleA -> CycleB
        dex1.class_defs.push(ClassDef {
            class_idx: 3,
            access_flags: 0x1,
            superclass_idx: 2, // CycleB -> CycleA
            interfaces_off: 0,
            interfaces: vec![],
            source_file_idx: crate::header::NO_INDEX,
            annotations_off: 0,
            class_data_off: 0,
            static_values_off: 0,
            static_values: None,
        });
        dex1.class_data.push(None);
        dex1.annotations.push(None);

        // dex2: PayActivity extends BaseActivity, PayActivity$1 extends Object,
        //       PayViewModel extends ViewModel (no UI parent), plus runtime annotation on PayActivity.
        let mut dex2 = fixture_dex();
        dex2.strings[0].value = "Lcom/acme/PayActivity;".to_string();
        dex2.strings[1].value = "Lcom/example/VmpProtect;".to_string();
        dex2.strings[2].value = "Lcom/acme/PayViewModel;".to_string();
        dex2.strings[3].value = "Lcom/acme/BaseActivity;".to_string();
        dex2.strings[4].value = "Lcom/acme/PayActivity$1;".to_string();
        dex2.strings[5].value = "Landroidx/lifecycle/ViewModel;".to_string();
        dex2.types.push(TypeId { descriptor_idx: 4 }); // type 6: PayActivity$1
        dex2.types.push(TypeId { descriptor_idx: 5 }); // type 7: ViewModel
        dex2.methods.push(MethodId {
            class_idx: 6,
            proto_idx: 1,
            name_idx: 9,
        }); // method 4: PayActivity$1#run
        dex2.class_defs[0].superclass_idx = 3; // PayActivity -> BaseActivity (in dex1)
        dex2.class_defs[1].superclass_idx = 7; // PayViewModel -> ViewModel
        dex2.class_defs.push(ClassDef {
            class_idx: 6, // PayActivity$1 -> Object (superclass NO_INDEX)
            access_flags: 0x1,
            superclass_idx: crate::header::NO_INDEX,
            interfaces_off: 0,
            interfaces: vec![],
            source_file_idx: crate::header::NO_INDEX,
            annotations_off: 0,
            class_data_off: 0,
            static_values_off: 0,
            static_values: None,
        });
        dex2.class_data.push(Some(ClassData {
            static_fields: vec![],
            instance_fields: vec![],
            direct_methods: vec![],
            virtual_methods: vec![EncodedMethod {
                method_idx: 4,
                access_flags: 0x1,
                code_off: 0,
                code: None,
            }],
        }));
        dex2.annotations.push(None);

        let index = AutoExcludeIndex::build(&[&dex1, &dex2], None);
        assert!(index.is_excluded("com.acme.PayActivity", None));
        assert!(index.is_excluded("com.acme.PayActivity$1", None));
        assert!(!index.is_excluded("com.acme.CycleA", None));
        assert!(!index.is_excluded("com.acme.PayViewModel", None));

        // Include com.acme.* without annotations: PayActivity (3 methods) + PayActivity$1 (1)
        // are auto-excluded; PayViewModel (1 method) survives.
        let rules_no_ann = RuleSet::parse(&[], &["com.acme.*"], &[]).unwrap();
        let out = select_methods_with_options(&dex2, &rules_no_ann, None, Some(&index), None);
        assert_eq!(out.auto_excluded, 4);
        assert_eq!(out.selected.len(), 1);
        assert_eq!(out.selected[0].class_name, "com.acme.PayViewModel");

        // @VmpProtect on PayActivity bypasses core auto-exclude, unless user exclude blocks it.
        let rules_with_ann =
            RuleSet::parse(&["com.example.VmpProtect"], &["com.acme.*"], &[]).unwrap();
        let out = select_methods_with_options(&dex2, &rules_with_ann, None, Some(&index), None);
        assert_eq!(out.auto_excluded, 2); // PayActivity#c (synthetic) + PayActivity$1#run
        assert_eq!(out.selected.len(), 3); // PayActivity#a, PayActivity#b, PayViewModel#run
        assert_eq!(out.annotation_rule_hits, vec![2]);

        let rules_user_excl = RuleSet::parse(
            &["com.example.VmpProtect"],
            &["com.acme.*"],
            &["com.acme.PayActivity#a(*)"],
        )
        .unwrap();
        let out = select_methods_with_options(&dex2, &rules_user_excl, None, Some(&index), None);
        assert_eq!(out.selected.len(), 2);
        assert_eq!(out.exclude_hits, vec![1]);
    }

    #[test]
    fn compose_count_ignores_user_excluded_and_rule_hits_track_zeroes() {
        let mut dex = fixture_dex();
        dex.strings[0].value = "Lcom/example/ui/ComposableSingletons$HomeKt;".to_string();
        let rules = RuleSet::parse(
            &["com.example.MissingAnnotation"],
            &["com.example.ui.*", "com.example.NeverMatched.*"],
            &["com.example.ui.ComposableSingletons$HomeKt#a(*)"],
        )
        .unwrap();
        let out = select_methods_with_options(&dex, &rules, None, None, None);
        // Method `a` was matched by user exclude, so only `b` + `c` count as compose_excluded.
        assert_eq!(out.compose_excluded, 2);
        assert_eq!(out.include_hits, vec![3, 0]);
        assert_eq!(out.exclude_hits, vec![1]);
        assert_eq!(out.annotation_rule_hits, vec![0]);
    }

    #[test]
    fn androidx_methods_excluded_even_with_explicit_include() {
        assert!(is_androidx_class_name("androidx.core.app.ActivityCompat"));
        assert!(is_androidx_class_name(
            "Landroidx/fragment/app/FragmentActivity;"
        ));
        assert!(is_androidx_class_name("androidx.compose.runtime.Composer"));
        assert!(!is_androidx_class_name("com.example.androidx.Helper"));
        assert!(!is_androidx_class_name("androidxexample.Helper"));

        // Explicit include of the AndroidX package does not override
        // the built-in exclusion; methods count as androidx_excluded,
        // not compose_excluded, even for Compose packages.
        let mut dex = fixture_dex();
        dex.strings[0].value = "Landroidx/core/app/ActivityCompat;".to_string();
        let rules = RuleSet::parse(&[], &["androidx.*"], &[]).unwrap();
        let outcome = select_methods_with_stats(&dex, &rules, None);
        assert!(outcome.selected.is_empty());
        assert_eq!(outcome.androidx_excluded, 3);
        assert_eq!(outcome.compose_excluded, 0);

        let mut dex = fixture_dex();
        dex.strings[0].value = "Landroidx/compose/material3/ButtonKt;".to_string();
        let rules = RuleSet::parse(&[], &["androidx.compose.*"], &[]).unwrap();
        let outcome = select_methods_with_stats(&dex, &rules, None);
        assert!(outcome.selected.is_empty());
        assert_eq!(outcome.androidx_excluded, 3);
        assert_eq!(outcome.compose_excluded, 0);

        // User exclude takes counting precedence, as with Compose.
        let rules = RuleSet::parse(
            &[],
            &["androidx.*"],
            &["androidx.core.app.ActivityCompat#a(*)"],
        )
        .unwrap();
        let mut dex = fixture_dex();
        dex.strings[0].value = "Landroidx/core/app/ActivityCompat;".to_string();
        let outcome = select_methods_with_stats(&dex, &rules, None);
        assert!(outcome.selected.is_empty());
        assert_eq!(outcome.androidx_excluded, 2);
        // Framework bucket counts every defined framework method,
        // including ones no rule matched or the user excluded.
        assert_eq!(outcome.framework_methods, 3);
        let rules = RuleSet::parse(&[], &["com.example.*"], &[]).unwrap();
        let outcome = select_methods_with_stats(&dex, &rules, None);
        assert_eq!(outcome.androidx_excluded, 0);
        assert_eq!(outcome.framework_methods, 3);
    }

    /// Append a type descriptor to a fixture DEX, returning its
    /// type index (for superclass/interface wiring).
    fn add_type(dex: &mut DexFile, descriptor: &str) -> u16 {
        dex.strings.push(StringId {
            data_offset: 0,
            utf16_size: descriptor.len() as u32,
            mutf8: descriptor.as_bytes().to_vec(),
            value: descriptor.to_string(),
        });
        dex.types.push(TypeId {
            descriptor_idx: (dex.strings.len() - 1) as u32,
        });
        (dex.types.len() - 1) as u16
    }

    #[test]
    fn flutter_package_excluded_from_selection() {
        assert!(is_flutter_class_name(
            "io.flutter.embedding.engine.FlutterEngine"
        ));
        assert!(is_flutter_class_name(
            "Lio/flutter/plugin/common/MethodChannel;"
        ));
        assert!(is_flutter_class_name(
            "io.flutter.plugins.GeneratedPluginRegistrant"
        ));
        assert!(!is_flutter_class_name("io.flutterexample.Helper"));
        assert!(!is_flutter_class_name("com.example.io.flutter.Helper"));

        // Explicit include of the Flutter package does not override
        // the built-in exclusion.
        let mut dex = fixture_dex();
        dex.strings[0].value = "Lio/flutter/embedding/engine/FlutterEngine;".to_string();
        let rules = RuleSet::parse(&[], &["io.flutter.*"], &[]).unwrap();
        let outcome = select_methods_with_stats(&dex, &rules, None);
        assert!(outcome.selected.is_empty());
        assert_eq!(outcome.flutter_excluded, 3);

        // User exclude takes counting precedence, as with AndroidX.
        let rules = RuleSet::parse(
            &[],
            &["io.flutter.*"],
            &["io.flutter.embedding.engine.FlutterEngine#a(*)"],
        )
        .unwrap();
        let outcome = select_methods_with_stats(&dex, &rules, None);
        assert!(outcome.selected.is_empty());
        assert_eq!(outcome.flutter_excluded, 2);
    }

    #[test]
    fn flutter_plugin_interfaces_excluded_from_selection() {
        // Every plugin entry-point interface identifies its
        // implementers, whatever package they live in (third-party
        // plugins, host channel handlers).
        for iface in FLUTTER_PLUGIN_INTERFACES {
            let mut dex = fixture_dex();
            let descriptor = format!("L{};", iface.replace('.', "/"));
            let iface_idx = add_type(&mut dex, &descriptor);
            dex.class_defs[0].interfaces = vec![iface_idx];
            let rules = RuleSet::parse(&[], &["a.b.c"], &[]).unwrap();
            let outcome = select_methods_with_stats(&dex, &rules, None);
            assert!(outcome.selected.is_empty(), "{iface}");
            assert_eq!(outcome.flutter_excluded, 3, "{iface}");
        }

        // Indirect: subclass of a plugin base class, and an inner
        // handler class nested in it, are excluded too.
        let mut dex = fixture_dex();
        let iface_idx = add_type(
            &mut dex,
            "Lio/flutter/embedding/engine/plugins/FlutterPlugin;",
        );
        dex.class_defs[0].interfaces = vec![iface_idx];
        dex.class_defs[1].superclass_idx = 0; // Plain extends a.b.c
        let rules = RuleSet::parse(&[], &["com.example.*"], &[]).unwrap();
        let outcome = select_methods_with_stats(&dex, &rules, None);
        assert!(outcome.selected.is_empty());
        assert_eq!(outcome.flutter_excluded, 1);

        let mut dex = fixture_dex();
        let iface_idx = add_type(
            &mut dex,
            "Lio/flutter/plugin/common/MethodChannel$MethodCallHandler;",
        );
        dex.class_defs[0].interfaces = vec![iface_idx];
        dex.strings[2].value = "La/b/c$1;".to_string();
        let rules = RuleSet::parse(&[], &["a.b.c$1"], &[]).unwrap();
        let outcome = select_methods_with_stats(&dex, &rules, None);
        assert!(outcome.selected.is_empty());
        assert_eq!(outcome.flutter_excluded, 1);

        // A plain class implementing an unrelated interface stays
        // selectable.
        let mut dex = fixture_dex();
        let iface_idx = add_type(&mut dex, "Lcom/example/Callback;");
        dex.class_defs[0].interfaces = vec![iface_idx];
        let rules = RuleSet::parse(&[], &["a.b.c"], &[]).unwrap();
        let outcome = select_methods_with_stats(&dex, &rules, None);
        assert_eq!(outcome.selected.len(), 3);
        assert_eq!(outcome.flutter_excluded, 0);
    }

    #[test]
    fn flutter_plugin_closure_crosses_dex_and_r8_names() {
        // Plugin base class in one DEX, subclass in another: the
        // cross-MultiDex index still identifies the subclass.
        let mut dex1 = fixture_dex();
        let iface_idx = add_type(
            &mut dex1,
            "Lio/flutter/embedding/engine/plugins/activity/ActivityAware;",
        );
        dex1.class_defs[0].interfaces = vec![iface_idx];
        let mut dex2 = fixture_dex();
        let base_idx = add_type(&mut dex2, "La/b/c;");
        dex2.class_defs[1].superclass_idx = u32::from(base_idx);
        let index = FlutterExcludeIndex::build(&[&dex1, &dex2], None);
        assert!(index.is_plugin_class("com.example.Plain"));
        let rules = RuleSet::parse(&[], &["com.example.*"], &[]).unwrap();
        let outcome = select_methods_with_options(&dex2, &rules, None, None, Some(&index));
        assert!(outcome.selected.is_empty());
        assert_eq!(outcome.flutter_excluded, 1);

        // R8-renamed framework class and plugin interface are
        // recognised through their original names.
        let mapping = R8Mapping::parse(
            "io.flutter.embedding.engine.FlutterEngine -> a.b.c:\n\
             io.flutter.embedding.engine.plugins.FlutterPlugin -> x.y.z:\n",
        )
        .unwrap();
        let dex = fixture_dex();
        let rules = RuleSet::parse(&[], &["a.b.c"], &[]).unwrap();
        let outcome = select_methods_with_stats(&dex, &rules, Some(&mapping));
        assert!(outcome.selected.is_empty());
        assert_eq!(outcome.flutter_excluded, 3);

        let mut dex = fixture_dex();
        let iface_idx = add_type(&mut dex, "Lx/y/z;");
        dex.class_defs[0].interfaces = vec![iface_idx];
        let rules = RuleSet::parse(&[], &["a.b.c"], &[]).unwrap();
        let outcome = select_methods_with_stats(&dex, &rules, Some(&mapping));
        assert!(outcome.selected.is_empty());
        assert_eq!(outcome.flutter_excluded, 3);
    }
}
