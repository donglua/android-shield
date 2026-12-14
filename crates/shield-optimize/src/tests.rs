use super::*;
use shield_dex::header::{DexHeader, ENDIAN_TAG, HEADER_SIZE, NO_INDEX};
use shield_dex::model::{
    ClassData, ClassDef, CodeItem, EncodedMethod, MethodId, ProtoId, StringId, TypeId,
};
use shield_dex::mutf8::encode_mutf8;

const ACC_PUBLIC: u32 = 0x0001;
const ACC_STATIC: u32 = 0x0008;

/// Minimal DEX builder: one class `Lcom/example/A;` (superclass
/// Object) with void no-arg methods; code supplied per method.
fn header() -> DexHeader {
    DexHeader {
        version: 35,
        checksum: 0,
        signature: [0; 20],
        file_size: 0,
        header_size: HEADER_SIZE as u32,
        endian_tag: ENDIAN_TAG,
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

/// Instruction templates use sentinel operands resolved at build:
/// `0xF000 | method_position` for invoke-static method index,
/// `0xE000 | string_position` into `extra_strings`, and
/// `0xD000 | type_position` into `extra_types` (const-class).
fn build_class(
    class_desc: &str,
    methods: &[(&str, u32, Vec<u16>)],
    extra_strings: &[&str],
    extra_methods: &[(&str, &str)],
    extra_types: &[&str],
    native_method: bool,
) -> DexFile {
    let mut string_set: BTreeSet<String> = [
        class_desc,
        "Ljava/lang/Object;",
        "V",
        "reflectiveName",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for (name, _, _) in methods {
        string_set.insert(name.to_string());
    }
    for extra in extra_strings {
        string_set.insert(extra.to_string());
    }
    for (owner, name) in extra_methods {
        string_set.insert((*owner).to_string());
        string_set.insert((*name).to_string());
    }
    for ty in extra_types {
        string_set.insert((*ty).to_string());
    }
    if native_method {
        string_set.insert("nativeCall".to_string());
    }
    let strings: Vec<StringId> = string_set
        .iter()
        .map(|value| StringId {
            data_offset: 0,
            utf16_size: value.encode_utf16().count() as u32,
            mutf8: encode_mutf8(value),
            value: value.clone(),
        })
        .collect();
    let string_idx = |value: &str| {
        strings
            .iter()
            .position(|s| s.value == value)
            .expect("string present") as u32
    };
    // Types sorted by descriptor string index.
    let mut desc_set: BTreeSet<&str> = [class_desc, "Ljava/lang/Object;", "V"].into_iter().collect();
    for (owner, _) in extra_methods {
        desc_set.insert(*owner);
    }
    for ty in extra_types {
        desc_set.insert(*ty);
    }
    let mut descriptors: Vec<&str> = desc_set.into_iter().collect();
    descriptors.sort_by_key(|d| string_idx(d));
    let types: Vec<TypeId> = descriptors
        .iter()
        .map(|d| TypeId {
            descriptor_idx: string_idx(d),
        })
        .collect();
    let type_idx = |desc: &str| descriptors.iter().position(|d| *d == desc).unwrap() as u16;
    let protos = vec![ProtoId {
        shorty_idx: string_idx("V"),
        return_type_idx: u32::from(type_idx("V")),
        parameters_off: 0,
        parameters: Vec::new(),
    }];
    // Method table sorted by (class, name, proto).
    let mut defined: Vec<(String, u32, Vec<u16>)> = methods
        .iter()
        .map(|(name, flags, insns)| (name.to_string(), *flags, insns.clone()))
        .collect();
    if native_method {
        defined.push((
            "nativeCall".to_string(),
            ACC_PUBLIC | ACC_NATIVE,
            Vec::new(),
        ));
    }
    let mut method_entries: Vec<(String, String)> = defined
        .iter()
        .map(|(name, _, _)| (class_desc.to_string(), name.clone()))
        .chain(
            extra_methods
                .iter()
                .map(|(owner, name)| ((*owner).to_string(), (*name).to_string())),
        )
        .collect();
    method_entries.sort_by_key(|(owner, name)| (type_idx(owner), string_idx(name)));
    method_entries.dedup();
    let method_idx_of = |owner: &str, name: &str| {
        method_entries
            .iter()
            .position(|(o, n)| o == owner && n == name)
            .unwrap() as u32
    };
    let method_ids: Vec<MethodId> = method_entries
        .iter()
        .map(|(owner, name)| MethodId {
            class_idx: type_idx(owner),
            proto_idx: 0,
            name_idx: string_idx(name),
        })
        .collect();

    let resolve = |insns: &[u16]| -> Vec<u16> {
        insns
            .iter()
            .map(|unit| {
                if *unit >= 0xF000 {
                    let pos = usize::from(unit - 0xF000);
                    let name = &defined[pos].0;
                    method_idx_of(class_desc, name) as u16
                } else if *unit >= 0xE000 {
                    let pos = usize::from(unit - 0xE000);
                    string_idx(extra_strings[pos]) as u16
                } else if *unit >= 0xD000 {
                    let pos = usize::from(unit - 0xD000);
                    if let Some((owner, name)) = extra_methods.get(pos) {
                        method_idx_of(owner, name) as u16
                    } else {
                        type_idx(extra_types[pos - extra_methods.len()])
                    }
                } else {
                    *unit
                }
            })
            .collect()
    };

    let mut direct: Vec<EncodedMethod> = defined
        .iter()
        .map(|(name, flags, insns)| EncodedMethod {
            method_idx: method_idx_of(class_desc, name),
            access_flags: *flags,
            code_off: if insns.is_empty() { 0 } else { 1 },
            code: if insns.is_empty() {
                None
            } else {
                Some(CodeItem {
                    registers_size: 1,
                    ins_size: 0,
                    outs_size: 1,
                    debug_info_off: 0,
                    debug_info: None,
                    insns: resolve(insns),
                    tries: Vec::new(),
                    handlers: Vec::new(),
                })
            },
        })
        .collect();
    direct.sort_by_key(|m| m.method_idx);

    DexFile::new(
        header(),
        Vec::new(),
        strings,
        types,
        protos,
        Vec::new(),
        method_ids,
        vec![ClassDef {
            class_idx: u32::from(type_idx(class_desc)),
            access_flags: ACC_PUBLIC,
            superclass_idx: u32::from(type_idx("Ljava/lang/Object;")),
            interfaces_off: 0,
            interfaces: Vec::new(),
            source_file_idx: NO_INDEX,
            annotations_off: 0,
            class_data_off: 1,
            static_values_off: 0,
            static_values: None,
        }],
        vec![Some(ClassData {
            static_fields: Vec::new(),
            instance_fields: Vec::new(),
            direct_methods: direct,
            virtual_methods: Vec::new(),
        })],
        vec![None],
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}

fn build(
    methods: &[(&str, u32, Vec<u16>)],
    extra_strings: &[&str],
    native_method: bool,
) -> DexFile {
    build_class(
        "Lcom/example/A;",
        methods,
        extra_strings,
        &[],
        &[],
        native_method,
    )
}

fn ret() -> Vec<u16> {
    vec![0x000e] // return-void
}

/// invoke-static {v0}, method at template position `pos`; return-void.
/// Format 35c: [op|count<<8? actually A|op, method_idx, regs]
fn invoke(pos: u16) -> Vec<u16> {
    vec![0x1071, 0xF000 | pos, 0x0000, 0x000e]
}

/// const-string v0, extra_strings[pos]; return-void. Format 21c.
fn const_string(pos: u16) -> Vec<u16> {
    vec![0x001a, 0xE000 | pos, 0x000e]
}

#[test]
fn removes_only_unreferenced_private_methods() {
    // positions: 0 entry(public, invokes helper), 1 helper(private,
    // referenced), 2 dead(private), 3 deadClusterA(private, invokes
    // deadClusterB), 4 deadClusterB(private), 5 reflectiveName
    // (private, name appears as const-string in entry2), 6 entry2
    let dex = build(
        &[
            ("entry", ACC_PUBLIC | ACC_STATIC, invoke(1)),
            ("helper", ACC_PRIVATE | ACC_STATIC, ret()),
            ("dead", ACC_PRIVATE | ACC_STATIC, ret()),
            ("deadClusterA", ACC_PRIVATE | ACC_STATIC, invoke(4)),
            ("deadClusterB", ACC_PRIVATE | ACC_STATIC, ret()),
            ("reflectiveName", ACC_PRIVATE | ACC_STATIC, ret()),
            ("entry2", ACC_PUBLIC | ACC_STATIC, const_string(0)),
        ],
        &["reflectiveName"],
        false,
    );
    let plan = analyze(std::slice::from_ref(&dex));
    let removed: Vec<&str> = plan.per_dex[0]
        .removals
        .iter()
        .map(|r| r.method_name.as_str())
        .collect();
    assert_eq!(removed, vec!["dead", "deadClusterA", "deadClusterB"]);
    assert_eq!(plan.kept_reasons.get("referenced"), Some(&1));
    assert_eq!(plan.kept_reasons.get("name_string_constant"), Some(&1));

    let mut optimized = dex.clone();
    let count = apply_removals(&mut optimized, &plan.per_dex[0].removals);
    assert_eq!(count, 3);
    let remaining: Vec<u32> = optimized.class_data[0]
        .as_ref()
        .unwrap()
        .direct_methods
        .iter()
        .map(|m| m.method_idx)
        .collect();
    assert_eq!(remaining.len(), 4);
}

#[test]
fn native_class_keeps_private_methods() {
    let dex = build(&[("dead", ACC_PRIVATE | ACC_STATIC, ret())], &[], true);
    let plan = analyze(std::slice::from_ref(&dex));
    assert!(plan.per_dex[0].removals.is_empty());
    assert_eq!(plan.kept_reasons.get("native_class"), Some(&1));
}

#[test]
fn serialization_and_synthetic_kept() {
    let dex = build(
        &[
            ("readObject", ACC_PRIVATE, ret()),
            (
                "access$000",
                ACC_PRIVATE | ACC_STATIC | ACC_SYNTHETIC,
                ret(),
            ),
            ("<init>", ACC_PRIVATE, ret()),
        ],
        &[],
        false,
    );
    let plan = analyze(std::slice::from_ref(&dex));
    assert!(plan.per_dex[0].removals.is_empty());
}

#[test]
fn unreferenced_strings_accounted() {
    // "orphan" extra string referenced by nothing; dead method's
    // const-string becomes unreferenced after removal.
    let dex = build(
        &[
            ("entry", ACC_PUBLIC | ACC_STATIC, ret()),
            ("dead", ACC_PRIVATE | ACC_STATIC, const_string(1)),
        ],
        &["orphan", "onlyInDead"],
        false,
    );
    let plan = analyze(std::slice::from_ref(&dex));
    assert_eq!(plan.removed_methods(), 1);
    let dropped: Vec<&str> = plan.per_dex[0]
        .unreferenced_strings
        .iter()
        .map(|idx| dex.string(*idx).unwrap())
        .collect();
    assert!(dropped.contains(&"orphan"), "{dropped:?}");
    assert!(dropped.contains(&"onlyInDead"), "{dropped:?}");
    assert!(!dropped.contains(&"entry"), "{dropped:?}");
}

fn decode_b64(text: &str) -> Vec<u8> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u32;
    for byte in text.bytes() {
        if byte == b'=' {
            break;
        }
        let Some(v) = value(byte) else { continue };
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// Equivalence regression on the real-tool fixture DEX: removals
/// are private-only, and the optimized DEX writes and reparses
/// with exactly the removed methods missing.
#[test]
fn fixture_dex_roundtrip_after_optimization() {
    let bytes = decode_b64(include_str!(
        "../../shield-dex/src/test_fixtures/vmp_fixture.b64.txt"
    ));
    let dex = DexFile::parse(&bytes).expect("fixture parses");
    let plan = analyze(std::slice::from_ref(&dex));
    for removal in &plan.per_dex[0].removals {
        let flags = dex.class_data[removal.class_def_index]
            .as_ref()
            .unwrap()
            .direct_methods
            .iter()
            .chain(
                &dex.class_data[removal.class_def_index]
                    .as_ref()
                    .unwrap()
                    .virtual_methods,
            )
            .find(|m| m.method_idx == removal.method_idx)
            .map(|m| m.access_flags)
            .unwrap();
        assert_ne!(flags & ACC_PRIVATE, 0, "removal must be private");
    }
    let before: usize = dex
        .class_data
        .iter()
        .flatten()
        .map(|d| d.direct_methods.len() + d.virtual_methods.len())
        .sum();
    let mut optimized = dex.clone();
    apply_removals(&mut optimized, &plan.per_dex[0].removals);
    let drop: BTreeSet<u32> = plan.per_dex[0]
        .unreferenced_strings
        .iter()
        .copied()
        .collect();
    let remapped = shield_dex::remap::remap_dex_dropping_strings(
        &optimized,
        &shield_dex::remap::SymbolAdditions::default(),
        &drop,
    )
    .expect("remap with dropped strings");
    let written = shield_dex::writer::write_dex(&remapped.dex).expect("write optimized");
    let reparsed = DexFile::parse(&written).expect("reparse optimized");
    let after: usize = reparsed
        .class_data
        .iter()
        .flatten()
        .map(|d| d.direct_methods.len() + d.virtual_methods.len())
        .sum();
    assert_eq!(before - after, plan.removed_methods());
    assert!(reparsed.strings.len() <= dex.strings.len());
}

const ACC_PROTECTED: u32 = 0x0004;

#[test]
fn non_private_dead_methods_are_never_removed() {
    // Public, protected, and package-private methods form the
    // reachable surface (other packages, subclasses, reflection);
    // only private methods are candidates.
    let dex = build(
        &[
            ("deadPublic", ACC_PUBLIC | ACC_STATIC, ret()),
            ("deadProtected", ACC_PROTECTED | ACC_STATIC, ret()),
            ("deadPackage", ACC_STATIC, ret()),
            ("deadPrivate", ACC_PRIVATE | ACC_STATIC, ret()),
        ],
        &[],
        false,
    );
    let plan = analyze(std::slice::from_ref(&dex));
    let removed: Vec<&str> = plan.per_dex[0]
        .removals
        .iter()
        .map(|r| r.method_name.as_str())
        .collect();
    assert_eq!(removed, vec!["deadPrivate"]);
}

#[test]
fn cross_dex_reference_keeps_private_method() {
    // Reachability is cross-DEX: an invoke in a second DEX whose
    // method reference names the same owner/name/signature keeps
    // the private method in the first DEX alive.
    let owner = build(&[("helper", ACC_PRIVATE | ACC_STATIC, ret())], &[], false);
    let alone = analyze(std::slice::from_ref(&owner));
    assert_eq!(alone.removed_methods(), 1, "unreferenced alone");
    let caller = build(
        &[
            ("entry", ACC_PUBLIC | ACC_STATIC, invoke(1)),
            ("helper", ACC_PUBLIC | ACC_STATIC, ret()),
        ],
        &[],
        false,
    );
    let plan = analyze(&[owner, caller]);
    assert_eq!(plan.per_dex.len(), 2);
    assert!(
        plan.per_dex[0].removals.is_empty(),
        "cross-dex invoke must keep helper: {:?}",
        plan.per_dex[0].removals
    );
}

#[test]
fn self_recursive_dead_private_method_is_removed() {
    // A private method that only calls itself is a dead cluster of
    // one; self-reference must not keep it alive.
    let dex = build(
        &[("loopDead", ACC_PRIVATE | ACC_STATIC, invoke(0))],
        &[],
        false,
    );
    let plan = analyze(std::slice::from_ref(&dex));
    assert_eq!(plan.removed_methods(), 1);
    assert_eq!(plan.per_dex[0].removals[0].method_name, "loopDead");
}

#[test]
fn optimize_level_parsing_is_strict() {
    assert_eq!(OptimizeLevel::parse("off").unwrap(), OptimizeLevel::Off);
    assert_eq!(
        OptimizeLevel::parse("conservative").unwrap(),
        OptimizeLevel::Conservative
    );
    assert_eq!(
        OptimizeLevel::parse("strict").unwrap(),
        OptimizeLevel::Strict
    );
    assert_eq!(OptimizeLevel::default(), OptimizeLevel::Off);
    for bad in ["", "aggressive", "CONSERVATIVE", "on", " conservative"] {
        assert!(OptimizeLevel::parse(bad).is_err(), "{bad:?} must reject");
    }
}

#[test]
fn cross_class_native_call_keeps_private_methods() {
    let native_dex = build_class(
        "Lcom/netease/Utils;",
        &[("rL", ACC_PUBLIC | ACC_STATIC | ACC_NATIVE, Vec::new())],
        &[],
        &[],
        &[],
        false,
    );
    let caller_dex = build_class(
        "Lcom/bun/ProviderConfig;",
        &[
            (
                "LoadSetting",
                ACC_PUBLIC | ACC_STATIC,
                vec![0x0071, 0xD000, 0x0000, 0x000e],
            ),
            ("PraseVivo", ACC_PRIVATE | ACC_STATIC, ret()),
        ],
        &[],
        &[("Lcom/netease/Utils;", "rL")],
        &[],
        false,
    );
    let plan = analyze(&[native_dex, caller_dex]);
    assert!(plan.per_dex[1].removals.is_empty());
    assert_eq!(plan.kept_reasons.get("calls_native_method"), Some(&1));
}

#[test]
fn slash_class_name_string_keeps_private_methods() {
    let dex = build(
        &[
            ("entry", ACC_PUBLIC | ACC_STATIC, const_string(0)),
            ("jniTarget", ACC_PRIVATE | ACC_STATIC, ret()),
        ],
        &["com/example/A"],
        false,
    );
    let plan = analyze(std::slice::from_ref(&dex));
    assert!(plan.per_dex[0].removals.is_empty());
    assert_eq!(
        plan.kept_reasons.get("class_name_string_constant"),
        Some(&1)
    );
}

#[test]
fn const_class_reference_keeps_private_methods() {
    let dex = build_class(
        "Lcom/example/A;",
        &[
            ("entry", ACC_PUBLIC | ACC_STATIC, vec![0x001c, 0xD000, 0x000e]),
            ("reflective", ACC_PRIVATE | ACC_STATIC, ret()),
        ],
        &[],
        &[],
        &["Lcom/example/A;"],
        false,
    );
    let plan = analyze(std::slice::from_ref(&dex));
    assert!(plan.per_dex[0].removals.is_empty());
    assert_eq!(plan.kept_reasons.get("class_literal_referenced"), Some(&1));
}

#[test]
fn empty_dex_set_yields_empty_plan() {
    let plan = analyze(&[]);
    assert_eq!(plan.removed_methods(), 0);
    assert!(plan.per_dex.is_empty());
}

fn strict_context<'a>(
    manifest: Option<&'a [String]>,
    native_blobs: &'a [&'a [u8]],
) -> AnalyzeContext<'a> {
    AnalyzeContext {
        level: OptimizeLevel::Strict,
        manifest_strings: manifest,
        native_blobs,
    }
}

#[test]
fn strict_removes_only_without_any_trace() {
    let dex = build(
        &[
            ("entry", ACC_PUBLIC | ACC_STATIC, ret()),
            ("dead", ACC_PRIVATE | ACC_STATIC, ret()),
        ],
        &[],
        false,
    );
    let manifest = vec!["com.example".to_string(), "activity".to_string()];
    let blob: &[u8] = b"\x00unrelated\x00Java_com_example_Other_run\x00";
    let plan = analyze_with(
        std::slice::from_ref(&dex),
        &strict_context(Some(&manifest), &[blob]),
    );
    assert_eq!(plan.removed_methods(), 1);
    assert_eq!(plan.per_dex[0].removals[0].method_name, "dead");
}

#[test]
fn strict_manifest_trace_keeps() {
    let dex = build(&[("dead", ACC_PRIVATE | ACC_STATIC, ret())], &[], false);
    for trace in [".A", "com.example.A", "dead"] {
        let manifest = vec![trace.to_string()];
        let plan = analyze_with(
            std::slice::from_ref(&dex),
            &strict_context(Some(&manifest), &[]),
        );
        assert!(plan.per_dex[0].removals.is_empty(), "trace {trace}");
        assert_eq!(plan.kept_reasons.get("manifest_trace"), Some(&1));
    }
}

#[test]
fn strict_unscannable_manifest_keeps_all() {
    let dex = build(&[("dead", ACC_PRIVATE | ACC_STATIC, ret())], &[], false);
    let plan = analyze_with(std::slice::from_ref(&dex), &strict_context(None, &[]));
    assert!(plan.per_dex[0].removals.is_empty());
    assert_eq!(plan.kept_reasons.get("manifest_unscannable"), Some(&1));
}

#[test]
fn strict_native_trace_keeps() {
    let dex = build(&[("dead", ACC_PRIVATE | ACC_STATIC, ret())], &[], false);
    for blob in [
        &b"\x00com/example/A\x00"[..],
        &b"\x00dead\x00"[..],
        &b"\x00()V\x00"[..],
        &b"\x00Java_com_example_A_dead\x00"[..],
    ] {
        let manifest: Vec<String> = Vec::new();
        let plan = analyze_with(
            std::slice::from_ref(&dex),
            &strict_context(Some(&manifest), &[blob]),
        );
        assert!(plan.per_dex[0].removals.is_empty(), "blob {blob:?}");
        assert_eq!(plan.kept_reasons.get("native_trace"), Some(&1));
    }
    // A longer C string merely containing the name is not a JNI
    // lookup trace for it.
    let manifest: Vec<String> = Vec::new();
    let blob: &[u8] = b"\x00deadline\x00";
    let plan = analyze_with(
        std::slice::from_ref(&dex),
        &strict_context(Some(&manifest), &[blob]),
    );
    assert_eq!(plan.removed_methods(), 1);
}

#[test]
fn strict_signature_string_keeps_but_conservative_removes() {
    let dex = build(
        &[
            ("entry", ACC_PUBLIC | ACC_STATIC, const_string(0)),
            ("dead", ACC_PRIVATE | ACC_STATIC, ret()),
        ],
        &["()V"],
        false,
    );
    let manifest: Vec<String> = Vec::new();
    let strict = analyze_with(
        std::slice::from_ref(&dex),
        &strict_context(Some(&manifest), &[]),
    );
    assert!(strict.per_dex[0].removals.is_empty());
    assert_eq!(
        strict.kept_reasons.get("signature_string_constant"),
        Some(&1)
    );
    let conservative = analyze(std::slice::from_ref(&dex));
    assert_eq!(conservative.removed_methods(), 1);
}
