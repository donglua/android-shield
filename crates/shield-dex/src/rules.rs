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

use crate::model::CodeItem;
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
        // monitor-enter, invoke-custom, const-method-type.
        for insns in [
            vec![0x001d, 0x000e],
            vec![0x00fc, 0, 0, 0x000e],
            vec![0x00ff, 0, 0x000e],
        ] {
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
}
