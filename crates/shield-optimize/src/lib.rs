//! Conservative pre-virtualization DEX optimization.
//!
//! The only transform is dead private-method elimination plus
//! unreferenced-string accounting. A method is removable only when
//! every conservative guard passes:
//!
//! - it is `private`, concrete, non-synthetic, non-bridge, and not
//!   a constructor, class initializer, or serialization callback;
//! - no invoke operand, method handle, call site, or encoded
//!   annotation value in any DEX references it (references from
//!   other removable methods do not keep a dead cluster alive);
//! - its name never appears as a string constant anywhere, and its
//!   class name never appears as a string constant (dotted,
//!   descriptor, or JNI slash form) either, nor is its class
//!   referenced by `const-class`, so name/class-literal reflection
//!   and JNI `FindClass` cannot reach it;
//! - its class (and any ancestor) declares no native method (JNI
//!   `GetMethodID` by name), invokes no APK-defined native method
//!   (which may resolve peer classes via JNI), and contains no
//!   reflection-API call site;
//! - it carries no annotation.
//!
//! `Strict` (the `protect` default) adds the strictest available
//! inference on top of every guard above:
//!
//! - the binary manifest must be scannable, and neither the class
//!   (dotted, descriptor, JNI slash, or relative `.Name` form) nor
//!   the method name may appear in its string pool, so declared
//!   components and `android:onClick`-style callbacks cannot
//!   reach it;
//! - neither the class (all forms above), the method name, the JNI
//!   signature, nor the mangled `Java_...` symbol may appear as a
//!   C string in any pre-existing native library, so hardcoded JNI
//!   `FindClass` / `GetMethodID` lookups cannot reach it;
//! - the class carries no annotation and is not an enum, the JNI
//!   signature never appears as a string constant, and dynamic
//!   class-loader call sites count as reflection.
//!
//! Names constructed at runtime (string concatenation, decryption,
//! external configuration) leave no static trace in any tier; that
//! residual is why `off` remains available.

//! Anything unscannable keeps the method. The pass never removes
//! classes, fields, or non-private methods, so the public and
//! package surface of the APK is unchanged.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use shield_dex::model::{DexFile, EncodedValue};
use shield_dex::opcode::{self, IndexKind};

const ACC_PRIVATE: u32 = 0x0002;
const ACC_BRIDGE: u32 = 0x0040;
const ACC_NATIVE: u32 = 0x0100;
const ACC_INTERFACE: u32 = 0x0200;
const ACC_ABSTRACT: u32 = 0x0400;
const ACC_SYNTHETIC: u32 = 0x1000;
const ACC_ANNOTATION: u32 = 0x2000;
const NO_INDEX: u32 = 0xffff_ffff;

/// Serialization callbacks the runtime invokes by name and
/// signature; never removable even when unreferenced in DEX.
const SERIALIZATION_CALLBACKS: &[&str] = &[
    "readObject",
    "readObjectNoData",
    "writeObject",
    "readResolve",
    "writeReplace",
];

/// Optimization level. `Off` is the default in `protect`: post-build
/// APKs lack ProGuard `-keep` rules, so removal is opt-in. `Strict`
/// removes only methods with no reference trace in DEX, manifest, or
/// native libraries; `Conservative` keeps the DEX-only guards without
/// the manifest / native-library trace scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OptimizeLevel {
    #[default]
    Off,
    Conservative,
    Strict,
}

impl OptimizeLevel {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "off" => Ok(OptimizeLevel::Off),
            "conservative" => Ok(OptimizeLevel::Conservative),
            "strict" => Ok(OptimizeLevel::Strict),
            other => Err(format!(
                "unknown optimize level {other:?}; expected strict, conservative or off"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            OptimizeLevel::Off => "off",
            OptimizeLevel::Conservative => "conservative",
            OptimizeLevel::Strict => "strict",
        }
    }
}

/// External evidence for [`analyze_with`]: the manifest string pool
/// and pre-existing native library contents. `Strict` requires the
/// manifest pool (`None` keeps every private method) and scans the
/// native blobs for class/method traces; `Conservative` ignores both.
#[derive(Debug, Default)]
pub struct AnalyzeContext<'a> {
    pub level: OptimizeLevel,
    pub manifest_strings: Option<&'a [String]>,
    pub native_blobs: &'a [&'a [u8]],
}

/// One dead private method approved for removal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removal {
    pub dex_index: usize,
    pub class_def_index: usize,
    pub method_idx: u32,
    /// Dotted class name.
    pub class_name: String,
    pub method_name: String,
    /// Parameter descriptors, e.g. `(ILjava/lang/String;)`.
    pub params: String,
    pub return_type: String,
    /// Approximate `code_item` size removed, in bytes.
    pub code_bytes: usize,
}

/// Optimization plan for one DEX.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DexOptimizePlan {
    pub removals: Vec<Removal>,
    /// String indices referenced by nothing once `removals` are
    /// applied; safe to drop from the string table on rewrite.
    pub unreferenced_strings: Vec<u32>,
    /// Bytes those string data items occupy (MUTF-8 + prefix + NUL).
    pub unreferenced_string_bytes: usize,
}

/// Cross-DEX optimization plan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OptimizePlan {
    pub per_dex: Vec<DexOptimizePlan>,
    /// Classes in the cross-DEX hierarchy index.
    pub hierarchy_classes: usize,
    /// String values present in more than one DEX. DEX string
    /// tables are already deduplicated within a file, so this is
    /// accounting only; cross-DEX merging is not attempted.
    pub duplicate_string_values: usize,
    /// Private methods kept, by guard reason.
    pub kept_reasons: BTreeMap<&'static str, usize>,
}

impl OptimizePlan {
    pub fn removed_methods(&self) -> usize {
        self.per_dex.iter().map(|d| d.removals.len()).sum()
    }
    pub fn removed_code_bytes(&self) -> usize {
        self.per_dex
            .iter()
            .flat_map(|d| &d.removals)
            .map(|r| r.code_bytes)
            .sum()
    }
    pub fn dropped_strings(&self) -> usize {
        self.per_dex
            .iter()
            .map(|d| d.unreferenced_strings.len())
            .sum()
    }
    pub fn dropped_string_bytes(&self) -> usize {
        self.per_dex
            .iter()
            .map(|d| d.unreferenced_string_bytes)
            .sum()
    }
}

/// Cross-DEX class hierarchy: descriptor to superclass and
/// interface descriptors. External supertypes are leaves.
#[derive(Debug, Default)]
pub struct ClassHierarchy {
    parents: HashMap<String, Vec<String>>,
}

impl ClassHierarchy {
    pub fn build(dexes: &[DexFile]) -> Self {
        let mut parents: HashMap<String, Vec<String>> = HashMap::new();
        for dex in dexes {
            for def in &dex.class_defs {
                let Some(desc) = dex.type_descriptor(def.class_idx) else {
                    continue;
                };
                let mut edges = Vec::new();
                if def.superclass_idx != NO_INDEX {
                    if let Some(super_desc) = dex.type_descriptor(def.superclass_idx) {
                        edges.push(super_desc.to_string());
                    }
                }
                for &iface in &def.interfaces {
                    if let Some(iface_desc) = dex.type_descriptor(u32::from(iface)) {
                        edges.push(iface_desc.to_string());
                    }
                }
                parents.entry(desc.to_string()).or_insert(edges);
            }
        }
        ClassHierarchy { parents }
    }

    pub fn class_count(&self) -> usize {
        self.parents.len()
    }

    /// All transitive supertypes of `descriptor`, depth-capped so
    /// cyclic or pathological hierarchies terminate.
    pub fn ancestors(&self, descriptor: &str) -> HashSet<String> {
        let mut seen = HashSet::new();
        let mut stack: Vec<String> = self.parents.get(descriptor).cloned().unwrap_or_default();
        let mut depth = 0usize;
        while let Some(current) = stack.pop() {
            depth += 1;
            if depth > 4096 {
                break;
            }
            if seen.insert(current.clone()) {
                if let Some(next) = self.parents.get(&current) {
                    stack.extend(next.iter().cloned());
                }
            }
        }
        seen
    }

    /// Same class, or one is a supertype of the other.
    pub fn related(&self, a: &str, b: &str) -> bool {
        a == b || self.ancestors(a).contains(b) || self.ancestors(b).contains(a)
    }
}

fn proto_params(dex: &DexFile, proto_idx: u16) -> Option<(String, String)> {
    let proto = dex.protos.get(proto_idx as usize)?;
    let mut params = String::from("(");
    for &param in &proto.parameters {
        params.push_str(dex.type_descriptor(u32::from(param))?);
    }
    params.push(')');
    let return_type = dex.type_descriptor(proto.return_type_idx)?.to_string();
    Some((params, return_type))
}

fn slash_name(descriptor: &str) -> &str {
    descriptor
        .strip_prefix('L')
        .and_then(|d| d.strip_suffix(';'))
        .unwrap_or(descriptor)
}

fn dotted(descriptor: &str) -> String {
    slash_name(descriptor).replace('/', ".")
}

/// Identity of a defined method: (dex, class_def, method_idx).
type MethodKey = (usize, usize, u32);
/// Reference identity: (owner descriptor, name, params, return).
type RefKey = (String, String, String, String);

struct Candidate {
    key: MethodKey,
    removal: Removal,
    owner_descriptor: String,
}

fn encoded_method_refs(
    dex: &DexFile,
    value: &EncodedValue,
    out: &mut Vec<RefKey>,
    strings: &mut Vec<String>,
) {
    match value {
        EncodedValue::Method(idx) => {
            if let Some(key) = method_ref_key(dex, *idx) {
                out.push(key);
            }
        }
        EncodedValue::String(idx) => {
            if let Some(value) = dex.string(*idx) {
                strings.push(value.to_string());
            }
        }
        EncodedValue::Array(items) => {
            for item in items {
                encoded_method_refs(dex, item, out, strings);
            }
        }
        EncodedValue::Annotation(annotation) => {
            for (_, element) in &annotation.elements {
                encoded_method_refs(dex, element, out, strings);
            }
        }
        _ => {}
    }
}

fn method_ref_key(dex: &DexFile, method_idx: u32) -> Option<RefKey> {
    let method = dex.methods.get(method_idx as usize)?;
    let owner = dex
        .type_descriptor(u32::from(method.class_idx))?
        .to_string();
    let name = dex.string(method.name_idx)?.to_string();
    let (params, return_type) = proto_params(dex, method.proto_idx)?;
    Some((owner, name, params, return_type))
}

fn is_reflection_owner(descriptor: &str, strict: bool) -> bool {
    descriptor == "Ljava/lang/Class;"
        || descriptor.starts_with("Ljava/lang/reflect/")
        || descriptor.starts_with("Ljava/lang/invoke/")
        || (strict
            && matches!(
                descriptor,
                "Ldalvik/system/DexClassLoader;"
                    | "Ldalvik/system/PathClassLoader;"
                    | "Ldalvik/system/InMemoryDexClassLoader;"
                    | "Ldalvik/system/BaseDexClassLoader;"
            ))
}

/// JNI mangled symbol prefix for a class/method pair, e.g.
/// `Java_com_example_A_dead`. `_` escapes to `_1`, `$` to `_00024`;
/// other non-ASCII characters escape to `_0xxxx` per JNI rules.
fn jni_symbol(class_descriptor: &str, method_name: &str) -> String {
    fn mangle(text: &str, out: &mut String) {
        for ch in text.chars() {
            match ch {
                '/' => out.push('_'),
                '_' => out.push_str("_1"),
                ';' => out.push_str("_2"),
                '[' => out.push_str("_3"),
                '$' => out.push_str("_00024"),
                c if c.is_ascii_alphanumeric() => out.push(c),
                c => out.push_str(&format!("_0{:04x}", c as u32)),
            }
        }
    }
    let mut symbol = String::from("Java_");
    mangle(slash_name(class_descriptor), &mut symbol);
    symbol.push('_');
    mangle(method_name, &mut symbol);
    symbol
}

/// Trace needles for one candidate: every static form under which
/// manifest or native code could name the class or method.
fn trace_needles(candidate: &Candidate) -> Vec<String> {
    let class = &candidate.owner_descriptor;
    let simple = slash_name(class).rsplit('/').next().unwrap_or_default();
    vec![
        dotted(class),
        class.clone(),
        slash_name(class).to_string(),
        format!(".{simple}"),
        candidate.removal.method_name.clone(),
        format!(
            "{}{}",
            candidate.removal.params, candidate.removal.return_type
        ),
        jni_symbol(class, &candidate.removal.method_name),
    ]
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Which needles appear as C strings (printable-ASCII runs) in any
/// native blob. Non-ASCII needles fall back to a byte substring
/// search, since JNI names are UTF-8 C strings.
fn native_trace_hits(blobs: &[&[u8]], needles: &HashSet<String>) -> HashSet<String> {
    let mut hits: HashSet<String> = HashSet::new();
    for blob in blobs {
        let mut start: Option<usize> = None;
        for (index, &byte) in blob.iter().enumerate().chain([(blob.len(), &0u8)]) {
            if (0x20..=0x7e).contains(&byte) {
                start.get_or_insert(index);
            } else if let Some(begin) = start.take() {
                if let Ok(run) = std::str::from_utf8(&blob[begin..index]) {
                    if needles.contains(run) {
                        hits.insert(run.to_string());
                    }
                }
            }
        }
        for needle in needles {
            if !needle.is_ascii() && contains_bytes(blob, needle.as_bytes()) {
                hits.insert(needle.clone());
            }
        }
    }
    hits
}

/// Analyze all DEX files with the conservative (DEX-only) guards.
pub fn analyze(dexes: &[DexFile]) -> OptimizePlan {
    analyze_with(
        dexes,
        &AnalyzeContext {
            level: OptimizeLevel::Conservative,
            ..AnalyzeContext::default()
        },
    )
}

/// Analyze all DEX files and produce the plan for `context.level`.
/// `Off` is not handled here; callers skip the pass entirely.
pub fn analyze_with(dexes: &[DexFile], context: &AnalyzeContext) -> OptimizePlan {
    let strict = context.level == OptimizeLevel::Strict;
    let hierarchy = ClassHierarchy::build(dexes);
    let mut kept: BTreeMap<&'static str, usize> = BTreeMap::new();
    let bump = |kept: &mut BTreeMap<&'static str, usize>, reason: &'static str| {
        *kept.entry(reason).or_default() += 1;
    };

    // APK-defined native methods and their declaring classes: used to
    // keep private methods on classes (or subclasses) that declare
    // native methods or invoke APK-defined native methods (whose C/C++
    // code may look up methods on any class via JNI).
    let mut native_classes: HashSet<String> = HashSet::new();
    let mut native_methods_by_sig: HashMap<(String, String, String), Vec<String>> = HashMap::new();
    for dex in dexes {
        for (class_def_index, data) in dex.class_data.iter().enumerate() {
            let Some(data) = data else { continue };
            let Some(class_descriptor) = dex
                .class_defs
                .get(class_def_index)
                .and_then(|def| dex.type_descriptor(def.class_idx))
            else {
                continue;
            };
            for method in data.direct_methods.iter().chain(&data.virtual_methods) {
                if method.access_flags & ACC_NATIVE == 0 {
                    continue;
                }
                native_classes.insert(class_descriptor.to_string());
                if let Some((owner, name, params, ret)) = method_ref_key(dex, method.method_idx) {
                    native_methods_by_sig
                        .entry((name, params, ret))
                        .or_default()
                        .push(owner);
                }
            }
        }
    }

    // String constants anywhere: name-based reflection / JNI traces.
    let mut const_strings: HashSet<String> = HashSet::new();
    // Types referenced by `const-class`: reflection / JNI class tokens.
    let mut class_literal_types: HashSet<String> = HashSet::new();
    // References: ref key -> referrer defined methods (empty set
    // entry with external flag handled separately).
    let mut referrers: HashMap<RefKey, HashSet<MethodKey>> = HashMap::new();
    let mut external_refs: HashSet<RefKey> = HashSet::new();
    // Classes containing reflection-API call sites, by descriptor.
    let mut reflection_classes: HashSet<String> = HashSet::new();
    // Classes that invoke an APK-defined native method, by descriptor.
    let mut native_caller_classes: HashSet<String> = HashSet::new();
    let mut unscannable = false;

    for (dex_index, dex) in dexes.iter().enumerate() {
        for handle in &dex.method_handles {
            if (4..=8).contains(&handle.handle_type) {
                if let Some(key) = method_ref_key(dex, u32::from(handle.field_or_method_idx)) {
                    external_refs.insert(key);
                }
            }
        }
        for call_site in &dex.call_sites {
            for value in call_site {
                let mut refs = Vec::new();
                let mut strings = Vec::new();
                encoded_method_refs(dex, value, &mut refs, &mut strings);
                external_refs.extend(refs);
                const_strings.extend(strings);
            }
        }
        for def in &dex.class_defs {
            if let Some(values) = &def.static_values {
                for value in values {
                    let mut refs = Vec::new();
                    let mut strings = Vec::new();
                    encoded_method_refs(dex, value, &mut refs, &mut strings);
                    external_refs.extend(refs);
                    const_strings.extend(strings);
                }
            }
        }
        for directory in dex.annotations.iter().flatten() {
            let mut sets: Vec<&shield_dex::model::AnnotationSet> = Vec::new();
            if let Some(set) = &directory.class_annotations {
                sets.push(set);
            }
            sets.extend(directory.field_annotations.iter().map(|(_, s)| s));
            sets.extend(directory.method_annotations.iter().map(|(_, s)| s));
            for (_, param_sets) in &directory.parameter_annotations {
                sets.extend(param_sets.iter().flatten());
            }
            for set in sets {
                for item in &set.entries {
                    for (_, value) in &item.annotation.elements {
                        let mut refs = Vec::new();
                        let mut strings = Vec::new();
                        encoded_method_refs(dex, value, &mut refs, &mut strings);
                        external_refs.extend(refs);
                        const_strings.extend(strings);
                    }
                }
            }
        }

        for (class_def_index, data) in dex.class_data.iter().enumerate() {
            let Some(data) = data else { continue };
            let class_descriptor = dex
                .class_defs
                .get(class_def_index)
                .and_then(|def| dex.type_descriptor(def.class_idx))
                .unwrap_or_default()
                .to_string();
            for method in data.direct_methods.iter().chain(&data.virtual_methods) {
                let Some(code) = &method.code else { continue };
                let referrer: MethodKey = (dex_index, class_def_index, method.method_idx);
                let Ok(insns) = opcode::scan(&code.insns) else {
                    unscannable = true;
                    continue;
                };
                for insn in insns {
                    if insn.payload.is_some() {
                        continue;
                    }
                    let Ok(operands) = opcode::index_operands(&code.insns, insn.pc) else {
                        unscannable = true;
                        continue;
                    };
                    for (kind, idx) in operands {
                        match kind {
                            IndexKind::Method => {
                                if let Some(key) = method_ref_key(dex, idx) {
                                    if is_reflection_owner(&key.0, strict) {
                                        reflection_classes.insert(class_descriptor.clone());
                                    }
                                    if native_methods_by_sig
                                        .get(&(key.1.clone(), key.2.clone(), key.3.clone()))
                                        .is_some_and(|owners| {
                                            owners
                                                .iter()
                                                .any(|nat_owner| hierarchy.related(nat_owner, &key.0))
                                        })
                                    {
                                        native_caller_classes.insert(class_descriptor.clone());
                                    }
                                    referrers.entry(key).or_default().insert(referrer);
                                }
                            }
                            IndexKind::String => {
                                if let Some(value) = dex.string(idx) {
                                    const_strings.insert(value.to_string());
                                }
                            }
                            IndexKind::Type if insn.opcode == 0x1c => {
                                if let Some(desc) = dex.type_descriptor(idx) {
                                    class_literal_types.insert(desc.to_string());
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    // Candidate selection with guards.
    let mut candidates: Vec<Candidate> = Vec::new();
    for (dex_index, dex) in dexes.iter().enumerate() {
        for (class_def_index, data) in dex.class_data.iter().enumerate() {
            let Some(data) = data else { continue };
            let Some(def) = dex.class_defs.get(class_def_index) else {
                continue;
            };
            let Some(class_descriptor) = dex.type_descriptor(def.class_idx) else {
                continue;
            };
            let has_private = data
                .direct_methods
                .iter()
                .chain(&data.virtual_methods)
                .any(|m| m.access_flags & ACC_PRIVATE != 0);
            if !has_private {
                continue;
            }
            let ancestors = hierarchy.ancestors(class_descriptor);
            let class_has_native = data
                .direct_methods
                .iter()
                .chain(&data.virtual_methods)
                .any(|m| m.access_flags & ACC_NATIVE != 0)
                || ancestors.iter().any(|a| native_classes.contains(a));
            let class_calls_native = native_caller_classes.contains(class_descriptor)
                || ancestors.iter().any(|a| native_caller_classes.contains(a));
            let annotated_methods: HashSet<u32> = dex
                .annotations
                .get(class_def_index)
                .and_then(|d| d.as_ref())
                .map(|d| {
                    d.method_annotations
                        .iter()
                        .map(|(idx, _)| *idx)
                        .chain(d.parameter_annotations.iter().map(|(idx, _)| *idx))
                        .collect()
                })
                .unwrap_or_default();
            let class_annotated = dex
                .annotations
                .get(class_def_index)
                .and_then(|d| d.as_ref())
                .is_some_and(|d| {
                    d.class_annotations
                        .as_ref()
                        .is_some_and(|set| !set.entries.is_empty())
                });

            for method in data.direct_methods.iter().chain(&data.virtual_methods) {
                if method.access_flags & ACC_PRIVATE == 0 {
                    continue;
                }
                let Some(code) = &method.code else {
                    bump(&mut kept, "no_code");
                    continue;
                };
                let Some((_, name, params, return_type)) = method_ref_key(dex, method.method_idx)
                else {
                    bump(&mut kept, "unresolved");
                    continue;
                };
                let guard: Option<&'static str> = if unscannable {
                    Some("unscannable_code")
                } else if method.access_flags & (ACC_NATIVE | ACC_ABSTRACT) != 0 {
                    Some("native_or_abstract")
                } else if method.access_flags & (ACC_SYNTHETIC | ACC_BRIDGE) != 0 {
                    Some("synthetic_or_bridge")
                } else if name == "<init>" || name == "<clinit>" {
                    Some("constructor_or_clinit")
                } else if SERIALIZATION_CALLBACKS.contains(&name.as_str()) {
                    Some("serialization_callback")
                } else if def.access_flags & (ACC_INTERFACE | ACC_ANNOTATION) != 0 {
                    Some("interface_or_annotation_class")
                } else if class_has_native {
                    Some("native_class")
                } else if class_calls_native {
                    Some("calls_native_method")
                } else if reflection_classes.contains(class_descriptor) {
                    Some("reflection_call_site")
                } else if class_literal_types.contains(class_descriptor) {
                    Some("class_literal_referenced")
                } else if annotated_methods.contains(&method.method_idx) {
                    Some("annotated")
                } else if const_strings.contains(&name) {
                    Some("name_string_constant")
                } else if const_strings.contains(&dotted(class_descriptor))
                    || const_strings.contains(class_descriptor)
                    || const_strings.contains(slash_name(class_descriptor))
                {
                    Some("class_name_string_constant")
                } else if strict && context.manifest_strings.is_none() {
                    Some("manifest_unscannable")
                } else if strict && class_annotated {
                    Some("annotated_class")
                } else if strict && def.access_flags & 0x4000 != 0 {
                    Some("enum_class")
                } else if strict
                    && const_strings.contains(&format!("{params}{return_type}"))
                {
                    Some("signature_string_constant")
                } else {
                    None
                };
                if let Some(reason) = guard {
                    bump(&mut kept, reason);
                    continue;
                }
                candidates.push(Candidate {
                    key: (dex_index, class_def_index, method.method_idx),
                    owner_descriptor: class_descriptor.to_string(),
                    removal: Removal {
                        dex_index,
                        class_def_index,
                        method_idx: method.method_idx,
                        class_name: dotted(class_descriptor),
                        method_name: name,
                        params,
                        return_type,
                        code_bytes: 16 + code.insns.len() * 2,
                    },
                });
            }
        }
    }

    // Strict trace pruning: manifest / native-library name traces
    // keep the method, and kept methods' references stay live for
    // the fixpoint below.
    let mut trace_kept: HashSet<MethodKey> = HashSet::new();
    if strict && !candidates.is_empty() {
        let manifest: HashSet<&str> = context
            .manifest_strings
            .unwrap_or_default()
            .iter()
            .map(String::as_str)
            .collect();
        let needles: HashSet<String> = candidates.iter().flat_map(trace_needles).collect();
        let native_hits = native_trace_hits(context.native_blobs, &needles);
        for candidate in &candidates {
            let needles = trace_needles(candidate);
            // Manifest names classes and callbacks, not JNI
            // signatures or symbols: check the first five needles.
            if needles[..5].iter().any(|n| manifest.contains(n.as_str())) {
                trace_kept.insert(candidate.key);
                bump(&mut kept, "manifest_trace");
            } else if needles.iter().any(|n| native_hits.contains(n)) {
                trace_kept.insert(candidate.key);
                bump(&mut kept, "native_trace");
            }
        }
    }

    // Reference pruning fixpoint: a candidate stays only if some
    // referrer outside the surviving candidate set references it
    // (owner must be hierarchy-related), or an external reference
    // (handle / call site / encoded value) names it.
    let candidate_keys: HashSet<MethodKey> = candidates
        .iter()
        .map(|c| c.key)
        .filter(|key| !trace_kept.contains(key))
        .collect();
    let mut alive: HashSet<MethodKey> = candidate_keys.clone();
    loop {
        let mut pruned = Vec::new();
        for candidate in &candidates {
            if !alive.contains(&candidate.key) {
                continue;
            }
            let ref_key: RefKey = (
                candidate.owner_descriptor.clone(),
                candidate.removal.method_name.clone(),
                candidate.removal.params.clone(),
                candidate.removal.return_type.clone(),
            );
            let externally_referenced = external_refs.iter().any(|key| {
                key.1 == ref_key.1
                    && key.2 == ref_key.2
                    && key.3 == ref_key.3
                    && hierarchy.related(&key.0, &ref_key.0)
            });
            let referenced = externally_referenced
                || referrers.iter().any(|(key, refs)| {
                    key.1 == ref_key.1
                        && key.2 == ref_key.2
                        && key.3 == ref_key.3
                        && hierarchy.related(&key.0, &ref_key.0)
                        && refs.iter().any(|referrer| !alive.contains(referrer))
                });
            if referenced {
                pruned.push(candidate.key);
            }
        }
        if pruned.is_empty() {
            break;
        }
        for key in pruned {
            alive.remove(&key);
            bump(&mut kept, "referenced");
        }
    }

    let mut per_dex: Vec<DexOptimizePlan> =
        dexes.iter().map(|_| DexOptimizePlan::default()).collect();
    for candidate in candidates {
        if alive.contains(&candidate.key) {
            per_dex[candidate.removal.dex_index]
                .removals
                .push(candidate.removal);
        }
    }
    for (dex_index, dex) in dexes.iter().enumerate() {
        let removed: HashSet<u32> = per_dex[dex_index]
            .removals
            .iter()
            .map(|r| r.method_idx)
            .collect();
        let (strings, bytes) = unreferenced_strings(dex, &removed);
        per_dex[dex_index].unreferenced_strings = strings;
        per_dex[dex_index].unreferenced_string_bytes = bytes;
    }

    // Cross-DEX duplicate string values (accounting only).
    let mut value_dexes: HashMap<&str, HashSet<usize>> = HashMap::new();
    for (dex_index, dex) in dexes.iter().enumerate() {
        for string in &dex.strings {
            value_dexes
                .entry(string.value.as_str())
                .or_default()
                .insert(dex_index);
        }
    }
    let duplicate_string_values = value_dexes.values().filter(|s| s.len() > 1).count();

    OptimizePlan {
        per_dex,
        hierarchy_classes: hierarchy.class_count(),
        duplicate_string_values,
        kept_reasons: kept,
    }
}

/// String indices referenced by nothing in `dex` once the code
/// (including debug info) of `method_indices` is gone, while the
/// methods themselves, their annotations, and every ID table stay.
/// This is the set stub replacement makes reclaimable: a
/// virtualized method's const-strings live on in the payload, so
/// entries no retained structure names can leave the string
/// table. Unscannable retained code yields an empty set.
pub fn strings_unreferenced_without_code(
    dex: &DexFile,
    method_indices: &HashSet<u32>,
) -> Vec<u32> {
    unreferenced_strings(dex, method_indices).0
}

/// Strings referenced by nothing in `dex` once `removed_methods`
/// (method indices) are gone.
fn unreferenced_strings(dex: &DexFile, removed_methods: &HashSet<u32>) -> (Vec<u32>, usize) {
    let mut referenced: HashSet<u32> = HashSet::new();
    for ty in &dex.types {
        referenced.insert(ty.descriptor_idx);
    }
    for proto in &dex.protos {
        referenced.insert(proto.shorty_idx);
    }
    for field in &dex.fields {
        referenced.insert(field.name_idx);
    }
    for method in &dex.methods {
        referenced.insert(method.name_idx);
    }
    fn encoded_strings(dex: &DexFile, value: &EncodedValue, out: &mut HashSet<u32>) {
        match value {
            EncodedValue::String(idx) => {
                out.insert(*idx);
            }
            EncodedValue::Array(items) => {
                for item in items {
                    encoded_strings(dex, item, out);
                }
            }
            EncodedValue::Annotation(annotation) => {
                if let Some(ty) = dex.types.get(annotation.type_idx as usize) {
                    out.insert(ty.descriptor_idx);
                }
                for (name_idx, element) in &annotation.elements {
                    out.insert(*name_idx);
                    encoded_strings(dex, element, out);
                }
            }
            _ => {}
        }
    }
    for def in &dex.class_defs {
        if def.source_file_idx != NO_INDEX {
            referenced.insert(def.source_file_idx);
        }
        if let Some(values) = &def.static_values {
            for value in values {
                encoded_strings(dex, value, &mut referenced);
            }
        }
    }
    for call_site in &dex.call_sites {
        for value in call_site {
            encoded_strings(dex, value, &mut referenced);
        }
    }
    for directory in dex.annotations.iter().flatten() {
        let mut sets: Vec<&shield_dex::model::AnnotationSet> = Vec::new();
        if let Some(set) = &directory.class_annotations {
            sets.push(set);
        }
        sets.extend(directory.field_annotations.iter().map(|(_, s)| s));
        sets.extend(directory.method_annotations.iter().map(|(_, s)| s));
        for (_, param_sets) in &directory.parameter_annotations {
            sets.extend(param_sets.iter().flatten());
        }
        for set in sets {
            for item in &set.entries {
                if let Some(ty) = dex.types.get(item.annotation.type_idx as usize) {
                    referenced.insert(ty.descriptor_idx);
                }
                for (name_idx, value) in &item.annotation.elements {
                    referenced.insert(*name_idx);
                    encoded_strings(dex, value, &mut referenced);
                }
            }
        }
    }
    for data in dex.class_data.iter().flatten() {
        for method in data.direct_methods.iter().chain(&data.virtual_methods) {
            if removed_methods.contains(&method.method_idx) {
                continue;
            }
            let Some(code) = &method.code else { continue };
            if let Some(debug) = &code.debug_info {
                for name in debug.parameter_names.iter().flatten() {
                    referenced.insert(*name);
                }
                for op in &debug.opcodes {
                    use shield_dex::model::DebugOpcode;
                    match op {
                        DebugOpcode::StartLocal {
                            name_idx, type_idx, ..
                        } => {
                            if let Some(idx) = name_idx {
                                referenced.insert(*idx);
                            }
                            if let Some(idx) = type_idx {
                                if let Some(ty) = dex.types.get(*idx as usize) {
                                    referenced.insert(ty.descriptor_idx);
                                }
                            }
                        }
                        DebugOpcode::StartLocalExtended {
                            name_idx,
                            type_idx,
                            sig_idx,
                            ..
                        } => {
                            if let Some(idx) = name_idx {
                                referenced.insert(*idx);
                            }
                            if let Some(idx) = sig_idx {
                                referenced.insert(*idx);
                            }
                            if let Some(idx) = type_idx {
                                if let Some(ty) = dex.types.get(*idx as usize) {
                                    referenced.insert(ty.descriptor_idx);
                                }
                            }
                        }
                        DebugOpcode::SetFile(Some(idx)) => {
                            referenced.insert(*idx);
                        }
                        _ => {}
                    }
                }
            }
            let Ok(insns) = opcode::scan(&code.insns) else {
                // Unscannable code may reference anything: keep all.
                return (Vec::new(), 0);
            };
            for insn in insns {
                if insn.payload.is_some() {
                    continue;
                }
                let Ok(operands) = opcode::index_operands(&code.insns, insn.pc) else {
                    return (Vec::new(), 0);
                };
                for (kind, idx) in operands {
                    if kind == IndexKind::String {
                        referenced.insert(idx);
                    }
                }
            }
        }
    }
    let mut strings = Vec::new();
    let mut bytes = 0usize;
    for (idx, string) in dex.strings.iter().enumerate() {
        if !referenced.contains(&(idx as u32)) {
            strings.push(idx as u32);
            // uleb128 utf16_size prefix (<=5) + MUTF-8 + NUL; use
            // a conservative 2-byte prefix estimate.
            bytes += 2 + string.mutf8.len() + 1;
        }
    }
    (strings, bytes)
}

/// Apply removals to a DEX model: drop the encoded methods and
/// any annotation entries naming them. Returns how many encoded
/// methods were actually removed.
pub fn apply_removals(dex: &mut DexFile, removals: &[Removal]) -> usize {
    let mut removed = 0usize;
    let mut by_class: BTreeMap<usize, BTreeSet<u32>> = BTreeMap::new();
    for removal in removals {
        by_class
            .entry(removal.class_def_index)
            .or_default()
            .insert(removal.method_idx);
    }
    for (class_def_index, method_indices) in by_class {
        if let Some(Some(data)) = dex.class_data.get_mut(class_def_index) {
            let before = data.direct_methods.len() + data.virtual_methods.len();
            data.direct_methods
                .retain(|m| !method_indices.contains(&m.method_idx));
            data.virtual_methods
                .retain(|m| !method_indices.contains(&m.method_idx));
            removed += before - (data.direct_methods.len() + data.virtual_methods.len());
        }
        if let Some(Some(directory)) = dex.annotations.get_mut(class_def_index) {
            directory
                .method_annotations
                .retain(|(idx, _)| !method_indices.contains(idx));
            directory
                .parameter_annotations
                .retain(|(idx, _)| !method_indices.contains(idx));
        }
    }
    removed
}

#[cfg(test)]
mod tests;
