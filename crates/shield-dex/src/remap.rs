//! Unified DEX index remapping (`docs/shield-dex.md` §3).
//!
//! Injecting bridge symbols can reorder every ID table. This module
//! rebuilds the string/type/proto/field/method tables in their required
//! sort order and rewrites all ten index-bearing structure classes:
//! ID tables, `class_defs`, `class_data_item`, code operands and catch
//! handlers, debug info, annotations and encoded values, call sites,
//! and method handles. A `hiddenapi_class_data_item` section is
//! rejected rather than reordered, matching the phase-1 policy in §2.
//!
//! The returned [`DexFile`] is a model for [`crate::writer`]: table
//! sizes are current, while file offsets, the map list, and the retained
//! original bytes are cleared because layout is recomputed on write.

use std::collections::{BTreeSet, HashMap};
use std::fmt;

use crate::header::{map_type, NO_INDEX};
use crate::model::{
    AnnotationSet, ClassData, CodeItem, DebugInfo, DebugOpcode, DexFile, EncodedAnnotation,
    EncodedValue, FieldId, MethodId, ProtoId, StringId, TypeId,
};
use crate::mutf8::{cmp_mutf8_utf16, encode_mutf8};
use crate::opcode::{self, IndexKind};
use crate::rules::{self, SkipReason};
use crate::stub::BridgeSymbols;

/// A proto to add, identified by descriptors. Dependent strings and
/// types are added automatically; the shorty is derived.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtoSpec {
    pub return_descriptor: String,
    pub parameter_descriptors: Vec<String>,
}

/// A field to add, identified by descriptors and name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FieldSpec {
    pub class_descriptor: String,
    pub type_descriptor: String,
    pub name: String,
}

/// A method to add, identified by descriptors and name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MethodSpec {
    pub class_descriptor: String,
    pub name: String,
    pub proto: ProtoSpec,
}

/// Symbols to inject before remapping. Entries already present are
/// deduplicated; dependent strings/types/protos are implied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SymbolAdditions {
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub protos: Vec<ProtoSpec>,
    pub fields: Vec<FieldSpec>,
    pub methods: Vec<MethodSpec>,
}

/// Old-index to new-index maps for the five ID tables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemapTable {
    pub strings: Vec<u32>,
    pub types: Vec<u32>,
    pub protos: Vec<u32>,
    pub fields: Vec<u32>,
    pub methods: Vec<u32>,
}

/// Result of [`remap_dex`]: the remapped model plus its index maps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemapOutcome {
    pub dex: DexFile,
    pub table: RemapTable,
}

/// Why remapping failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemapError {
    /// A table would exceed the 64K capacity rule, or a `21c`
    /// `const-string` operand would reach 65536 after reordering.
    /// Carries the offending table and counts so callers can report
    /// exactly which table overflowed and by how much.
    DexIndexOverflow {
        table: &'static str,
        current: usize,
        added: usize,
        limit: usize,
    },
    /// The DEX carries a section phase 1 does not reorder
    /// (`hiddenapi_class_data_item` or a link section).
    UnsupportedDexFeature,
    /// An existing index operand is outside its table.
    IndexOutOfBounds { table: &'static str, index: u32 },
    /// An instruction stream cannot be scanned for operands.
    BadCode { pc: usize },
}

impl fmt::Display for RemapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DexIndexOverflow {
                table,
                current,
                added,
                limit,
            } => write!(
                f,
                "DEX index capacity exceeded after remapping: {table} has {current} entries,                  stub injection adds {added}, limit is {limit}"
            ),
            Self::UnsupportedDexFeature => {
                write!(f, "DEX feature is not supported by remapping")
            }
            Self::IndexOutOfBounds { table, index } => {
                write!(f, "DEX index {index} out of bounds for {table}")
            }
            Self::BadCode { pc } => write!(f, "unscannable instruction stream at pc {pc}"),
        }
    }
}

impl std::error::Error for RemapError {}

impl From<SkipReason> for RemapError {
    fn from(reason: SkipReason) -> Self {
        match reason {
            SkipReason::DexIndexOverflow => Self::DexIndexOverflow {
                table: "index_ids",
                current: 0,
                added: 0,
                limit: rules::MAX_INDEX_TABLE,
            },
            SkipReason::UnsupportedDexFeature => Self::UnsupportedDexFeature,
            _ => Self::BadCode { pc: 0 },
        }
    }
}

fn shorty(return_descriptor: &str, parameters: &[String]) -> String {
    let first = |descriptor: &str| match descriptor.chars().next() {
        Some('L') | Some('[') => 'L',
        Some(c) => c,
        None => 'V',
    };
    let mut out = String::with_capacity(parameters.len() + 1);
    out.push(first(return_descriptor));
    out.extend(parameters.iter().map(|p| first(p)));
    out
}

/// Symbol additions for the §6.1 bridge contract: the ten `exec*`
/// entry points on `bridge_descriptor`, `Object[]`, and the eight
/// boxing `valueOf` methods.
pub fn bridge_symbol_additions(bridge_descriptor: &str) -> SymbolAdditions {
    bridge_symbol_additions_for(
        bridge_descriptor,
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

/// Symbol additions for only the bridge entry points a DEX's stubs
/// actually reference: `exec*` variants for `return_descriptors`
/// (reference returns collapse to `execObject`) and boxing
/// `valueOf` methods for the primitive `parameter_descriptors`.
/// Injecting the full contract into a DEX near the 64K table limit
/// can overflow `method_ids`/`proto_ids`/`type_ids` for symbols no
/// stub uses; existing references are deduplicated by
/// [`remap_dex`] either way.
pub fn bridge_symbol_additions_for(
    bridge_descriptor: &str,
    return_descriptors: &[&str],
    parameter_descriptors: &[&str],
) -> SymbolAdditions {
    let exec = [
        ("execVoid", "V"),
        ("execBoolean", "Z"),
        ("execByte", "B"),
        ("execChar", "C"),
        ("execShort", "S"),
        ("execInt", "I"),
        ("execLong", "J"),
        ("execFloat", "F"),
        ("execDouble", "D"),
        ("execObject", "Ljava/lang/Object;"),
    ];
    let boxing = [
        ("Ljava/lang/Boolean;", "Z"),
        ("Ljava/lang/Byte;", "B"),
        ("Ljava/lang/Character;", "C"),
        ("Ljava/lang/Short;", "S"),
        ("Ljava/lang/Integer;", "I"),
        ("Ljava/lang/Long;", "J"),
        ("Ljava/lang/Float;", "F"),
        ("Ljava/lang/Double;", "D"),
    ];
    let exec_params = vec![
        "I".to_string(),
        "Ljava/lang/Object;".to_string(),
        "[Ljava/lang/Object;".to_string(),
    ];
    let mut additions = SymbolAdditions {
        types: vec!["[Ljava/lang/Object;".to_string()],
        ..Default::default()
    };
    for (name, ret) in exec {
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
        additions.methods.push(MethodSpec {
            class_descriptor: bridge_descriptor.to_string(),
            name: name.to_string(),
            proto: ProtoSpec {
                return_descriptor: ret.to_string(),
                parameter_descriptors: exec_params.clone(),
            },
        });
    }
    for (class, prim) in boxing {
        if !parameter_descriptors.contains(&prim) {
            continue;
        }
        additions.methods.push(MethodSpec {
            class_descriptor: class.to_string(),
            name: "valueOf".to_string(),
            proto: ProtoSpec {
                return_descriptor: class.to_string(),
                parameter_descriptors: vec![prim.to_string()],
            },
        });
    }
    additions
}

/// Resolve the stub bridge indices in a remapped DEX. Returns `None`
/// when any contract symbol is absent.
pub fn bridge_symbols(dex: &DexFile, bridge_descriptor: &str) -> Option<BridgeSymbols> {
    bridge_symbols_for(
        dex,
        bridge_descriptor,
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

/// Like [`bridge_symbols`], but only the entry points selected by
/// `return_descriptors` / `parameter_descriptors` (same selection
/// as [`bridge_symbol_additions_for`]) must be present; unselected
/// slots are left as 0 and must not be referenced by generated
/// stubs, which only use the selected entry points.
pub fn bridge_symbols_for(
    dex: &DexFile,
    bridge_descriptor: &str,
    return_descriptors: &[&str],
    parameter_descriptors: &[&str],
) -> Option<BridgeSymbols> {
    let type_index = |descriptor: &str| {
        dex.types
            .iter()
            .position(|t| dex.string(t.descriptor_idx) == Some(descriptor))
            .map(|i| i as u32)
    };
    let method_index = |class: &str, name: &str, ret: &str, params: &[&str]| {
        dex.methods
            .iter()
            .position(|method| {
                if dex.type_descriptor(method.class_idx as u32) != Some(class)
                    || dex.string(method.name_idx) != Some(name)
                {
                    return false;
                }
                let Some(proto) = dex.protos.get(method.proto_idx as usize) else {
                    return false;
                };
                dex.type_descriptor(proto.return_type_idx) == Some(ret)
                    && proto.parameters.len() == params.len()
                    && proto
                        .parameters
                        .iter()
                        .zip(params)
                        .all(|(&idx, want)| dex.type_descriptor(idx as u32) == Some(*want))
            })
            .map(|i| i as u32)
    };
    let exec_params = ["I", "Ljava/lang/Object;", "[Ljava/lang/Object;"];
    let exec = [
        ("execVoid", "V"),
        ("execBoolean", "Z"),
        ("execByte", "B"),
        ("execChar", "C"),
        ("execShort", "S"),
        ("execInt", "I"),
        ("execLong", "J"),
        ("execFloat", "F"),
        ("execDouble", "D"),
        ("execObject", "Ljava/lang/Object;"),
    ];
    let boxing = [
        ("Ljava/lang/Boolean;", "Z"),
        ("Ljava/lang/Byte;", "B"),
        ("Ljava/lang/Character;", "C"),
        ("Ljava/lang/Short;", "S"),
        ("Ljava/lang/Integer;", "I"),
        ("Ljava/lang/Long;", "J"),
        ("Ljava/lang/Float;", "F"),
        ("Ljava/lang/Double;", "D"),
    ];
    let mut exec_methods = [0u32; 10];
    for (slot, (name, ret)) in exec_methods.iter_mut().zip(exec) {
        let needed = if ret == "Ljava/lang/Object;" {
            return_descriptors
                .iter()
                .any(|d| d.starts_with('L') || d.starts_with('['))
        } else {
            return_descriptors.contains(&ret)
        };
        if needed {
            *slot = method_index(bridge_descriptor, name, ret, &exec_params)?;
        }
    }
    let mut boxing_methods = [0u32; 8];
    for (slot, (class, prim)) in boxing_methods.iter_mut().zip(boxing) {
        if parameter_descriptors.contains(&prim) {
            *slot = method_index(class, "valueOf", class, &[prim])?;
        }
    }
    Some(BridgeSymbols {
        object_array_type: type_index("[Ljava/lang/Object;")?,
        exec_methods,
        boxing_methods,
    })
}

struct Tables {
    strings: Vec<StringId>,
    types: Vec<TypeId>,
    protos: Vec<ProtoId>,
    fields: Vec<FieldId>,
    methods: Vec<MethodId>,
    table: RemapTable,
}

fn build_tables(
    dex: &DexFile,
    additions: &SymbolAdditions,
    drop_strings: &BTreeSet<u32>,
) -> Result<Tables, RemapError> {
    // Collect descriptor-level identities for every table.
    // Only strings introduced by additions and symbol specs are collected
    // by value here; existing DEX strings are carried over by their raw
    // MUTF-8 bytes below, because the decoded value is lossy for unpaired
    // surrogates and must not merge or rewrite distinct raw strings.
    let mut string_values: BTreeSet<String> = additions.strings.iter().cloned().collect();

    let mut type_descriptors: BTreeSet<String> = dex
        .types
        .iter()
        .filter_map(|t| dex.string(t.descriptor_idx).map(str::to_string))
        .collect();
    let existing_types = type_descriptors.len();
    type_descriptors.extend(additions.types.iter().cloned());

    let mut proto_specs: BTreeSet<ProtoSpec> = dex
        .protos
        .iter()
        .filter_map(|proto| {
            Some(ProtoSpec {
                return_descriptor: dex.type_descriptor(proto.return_type_idx)?.to_string(),
                parameter_descriptors: proto
                    .parameters
                    .iter()
                    .map(|&idx| dex.type_descriptor(idx as u32).map(str::to_string))
                    .collect::<Option<Vec<_>>>()?,
            })
        })
        .collect();
    let existing_protos = proto_specs.len();
    proto_specs.extend(additions.protos.iter().cloned());

    let mut field_specs: BTreeSet<FieldSpec> = dex
        .fields
        .iter()
        .filter_map(|field| {
            Some(FieldSpec {
                class_descriptor: dex.type_descriptor(field.class_idx as u32)?.to_string(),
                type_descriptor: dex.type_descriptor(field.type_idx as u32)?.to_string(),
                name: dex.string(field.name_idx)?.to_string(),
            })
        })
        .collect();
    let existing_fields = field_specs.len();
    field_specs.extend(additions.fields.iter().cloned());

    let mut method_specs: BTreeSet<MethodSpec> = dex
        .methods
        .iter()
        .filter_map(|method| {
            let proto = dex.protos.get(method.proto_idx as usize)?;
            Some(MethodSpec {
                class_descriptor: dex.type_descriptor(method.class_idx as u32)?.to_string(),
                name: dex.string(method.name_idx)?.to_string(),
                proto: ProtoSpec {
                    return_descriptor: dex.type_descriptor(proto.return_type_idx)?.to_string(),
                    parameter_descriptors: proto
                        .parameters
                        .iter()
                        .map(|&idx| dex.type_descriptor(idx as u32).map(str::to_string))
                        .collect::<Option<Vec<_>>>()?,
                },
            })
        })
        .collect();
    let existing_methods = method_specs.len();
    method_specs.extend(additions.methods.iter().cloned());

    // Dependencies imply strings/types/protos.
    for spec in &method_specs {
        proto_specs.insert(spec.proto.clone());
        type_descriptors.insert(spec.class_descriptor.clone());
        string_values.insert(spec.name.clone());
    }
    for spec in &field_specs {
        type_descriptors.insert(spec.class_descriptor.clone());
        type_descriptors.insert(spec.type_descriptor.clone());
        string_values.insert(spec.name.clone());
    }
    for spec in &proto_specs {
        type_descriptors.insert(spec.return_descriptor.clone());
        type_descriptors.extend(spec.parameter_descriptors.iter().cloned());
        string_values.insert(shorty(&spec.return_descriptor, &spec.parameter_descriptors));
    }
    string_values.extend(type_descriptors.iter().cloned());

    for (table, current, total, existing) in [
        (
            "type_ids",
            dex.types.len(),
            type_descriptors.len(),
            existing_types,
        ),
        (
            "proto_ids",
            dex.protos.len(),
            proto_specs.len(),
            existing_protos,
        ),
        (
            "field_ids",
            dex.fields.len(),
            field_specs.len(),
            existing_fields,
        ),
        (
            "method_ids",
            dex.methods.len(),
            method_specs.len(),
            existing_methods,
        ),
    ] {
        if total > rules::MAX_INDEX_TABLE {
            return Err(RemapError::DexIndexOverflow {
                table,
                current,
                added: total - existing,
                limit: rules::MAX_INDEX_TABLE,
            });
        }
    }

    // Strings sort by UTF-16 code-unit order of their MUTF-8 form.
    // Identity is the raw MUTF-8 bytes: existing strings keep theirs
    // verbatim (including any unpaired surrogates, whose decoded value
    // is lossy), and value-introduced strings enter by their encoding.
    let mut entries: HashMap<Vec<u8>, StringId> = HashMap::new();
    for (index, string) in dex.strings.iter().enumerate() {
        if drop_strings.contains(&(index as u32)) {
            continue;
        }
        entries
            .entry(string.mutf8.clone())
            .or_insert_with(|| StringId {
                data_offset: 0,
                utf16_size: string.utf16_size,
                mutf8: string.mutf8.clone(),
                value: string.value.clone(),
            });
    }
    for value in &string_values {
        let mutf8 = encode_mutf8(value);
        entries.entry(mutf8.clone()).or_insert_with(|| StringId {
            data_offset: 0,
            utf16_size: value.encode_utf16().count() as u32,
            mutf8,
            value: value.clone(),
        });
    }
    let mut strings: Vec<StringId> = entries.into_values().collect();
    strings
        .sort_by(|a, b| cmp_mutf8_utf16(&a.mutf8, &b.mutf8).unwrap_or(std::cmp::Ordering::Equal));
    let index_by_mutf8: HashMap<&[u8], u32> = strings
        .iter()
        .enumerate()
        .map(|(i, string)| (string.mutf8.as_slice(), i as u32))
        .collect();
    // Value lookups (descriptors, names, shorties) resolve through the
    // canonical encoding of the value.
    let string_index: HashMap<String, u32> = string_values
        .iter()
        .map(|value| {
            (
                value.clone(),
                index_by_mutf8[encode_mutf8(value).as_slice()],
            )
        })
        .collect();
    // Dropped strings map to u32::MAX; any surviving reference to
    // one fails in map_index instead of silently corrupting.
    let string_remap: Vec<u32> = dex
        .strings
        .iter()
        .map(|s| {
            index_by_mutf8
                .get(s.mutf8.as_slice())
                .copied()
                .unwrap_or(u32::MAX)
        })
        .collect();

    // Types sort by descriptor string index.
    let mut sorted_types: Vec<String> = type_descriptors.into_iter().collect();
    sorted_types.sort_by_key(|descriptor| string_index[descriptor.as_str()]);
    let type_index: HashMap<&str, u32> = sorted_types
        .iter()
        .enumerate()
        .map(|(i, descriptor)| (descriptor.as_str(), i as u32))
        .collect();
    let types: Vec<TypeId> = sorted_types
        .iter()
        .map(|descriptor| TypeId {
            descriptor_idx: string_index[descriptor.as_str()],
        })
        .collect();
    let type_remap: Vec<u32> = dex
        .types
        .iter()
        .map(|t| {
            let descriptor = dex.string(t.descriptor_idx).unwrap_or_default();
            type_index[descriptor]
        })
        .collect();

    // Protos sort by (return type, parameter type list).
    let proto_key = |spec: &ProtoSpec| {
        (
            type_index[spec.return_descriptor.as_str()],
            spec.parameter_descriptors
                .iter()
                .map(|d| type_index[d.as_str()] as u16)
                .collect::<Vec<_>>(),
        )
    };
    let mut sorted_protos: Vec<ProtoSpec> = proto_specs.into_iter().collect();
    sorted_protos.sort_by_key(&proto_key);
    let proto_index: HashMap<&ProtoSpec, u32> = sorted_protos
        .iter()
        .enumerate()
        .map(|(i, spec)| (spec, i as u32))
        .collect();
    let protos: Vec<ProtoId> = sorted_protos
        .iter()
        .map(|spec| ProtoId {
            shorty_idx: string_index
                [shorty(&spec.return_descriptor, &spec.parameter_descriptors).as_str()],
            return_type_idx: type_index[spec.return_descriptor.as_str()],
            parameters_off: 0,
            parameters: spec
                .parameter_descriptors
                .iter()
                .map(|d| type_index[d.as_str()] as u16)
                .collect(),
        })
        .collect();
    let proto_remap: Vec<u32> = dex
        .protos
        .iter()
        .map(|proto| {
            let spec = ProtoSpec {
                return_descriptor: dex
                    .type_descriptor(proto.return_type_idx)
                    .unwrap_or_default()
                    .to_string(),
                parameter_descriptors: proto
                    .parameters
                    .iter()
                    .map(|&idx| {
                        dex.type_descriptor(idx as u32)
                            .unwrap_or_default()
                            .to_string()
                    })
                    .collect(),
            };
            proto_index[&spec]
        })
        .collect();

    // Fields sort by (class, name, type); methods by (class, name, proto).
    let mut sorted_fields: Vec<FieldSpec> = field_specs.into_iter().collect();
    sorted_fields.sort_by_key(|spec| {
        (
            type_index[spec.class_descriptor.as_str()],
            string_index[spec.name.as_str()],
            type_index[spec.type_descriptor.as_str()],
        )
    });
    let field_index: HashMap<&FieldSpec, u32> = sorted_fields
        .iter()
        .enumerate()
        .map(|(i, spec)| (spec, i as u32))
        .collect();
    let fields: Vec<FieldId> = sorted_fields
        .iter()
        .map(|spec| FieldId {
            class_idx: type_index[spec.class_descriptor.as_str()] as u16,
            type_idx: type_index[spec.type_descriptor.as_str()] as u16,
            name_idx: string_index[spec.name.as_str()],
        })
        .collect();
    let field_remap: Vec<u32> = dex
        .fields
        .iter()
        .map(|field| {
            let spec = FieldSpec {
                class_descriptor: dex
                    .type_descriptor(field.class_idx as u32)
                    .unwrap_or_default()
                    .to_string(),
                type_descriptor: dex
                    .type_descriptor(field.type_idx as u32)
                    .unwrap_or_default()
                    .to_string(),
                name: dex.string(field.name_idx).unwrap_or_default().to_string(),
            };
            field_index[&spec]
        })
        .collect();

    let mut sorted_methods: Vec<MethodSpec> = method_specs.into_iter().collect();
    sorted_methods.sort_by_key(|spec| {
        (
            type_index[spec.class_descriptor.as_str()],
            string_index[spec.name.as_str()],
            proto_index[&spec.proto],
        )
    });
    let method_index: HashMap<&MethodSpec, u32> = sorted_methods
        .iter()
        .enumerate()
        .map(|(i, spec)| (spec, i as u32))
        .collect();
    let methods: Vec<MethodId> = sorted_methods
        .iter()
        .map(|spec| MethodId {
            class_idx: type_index[spec.class_descriptor.as_str()] as u16,
            proto_idx: proto_index[&spec.proto] as u16,
            name_idx: string_index[spec.name.as_str()],
        })
        .collect();
    let method_remap: Vec<u32> = dex
        .methods
        .iter()
        .map(|method| {
            let proto = &dex.protos[method.proto_idx as usize];
            let spec = MethodSpec {
                class_descriptor: dex
                    .type_descriptor(method.class_idx as u32)
                    .unwrap_or_default()
                    .to_string(),
                name: dex.string(method.name_idx).unwrap_or_default().to_string(),
                proto: ProtoSpec {
                    return_descriptor: dex
                        .type_descriptor(proto.return_type_idx)
                        .unwrap_or_default()
                        .to_string(),
                    parameter_descriptors: proto
                        .parameters
                        .iter()
                        .map(|&idx| {
                            dex.type_descriptor(idx as u32)
                                .unwrap_or_default()
                                .to_string()
                        })
                        .collect(),
                },
            };
            method_index[&spec]
        })
        .collect();

    Ok(Tables {
        strings,
        types,
        protos,
        fields,
        methods,
        table: RemapTable {
            strings: string_remap,
            types: type_remap,
            protos: proto_remap,
            fields: field_remap,
            methods: method_remap,
        },
    })
}

fn map_index(map: &[u32], table: &'static str, index: u32) -> Result<u32, RemapError> {
    match map.get(index as usize).copied() {
        Some(mapped) if mapped != u32::MAX => Ok(mapped),
        _ => Err(RemapError::IndexOutOfBounds { table, index }),
    }
}

fn remap_encoded_value(
    value: &mut EncodedValue,
    table: &RemapTable,
    call_sites: usize,
    method_handles: usize,
) -> Result<(), RemapError> {
    match value {
        EncodedValue::MethodType(idx) => *idx = map_index(&table.protos, "proto_ids", *idx)?,
        EncodedValue::String(idx) => *idx = map_index(&table.strings, "string_ids", *idx)?,
        EncodedValue::Type(idx) => *idx = map_index(&table.types, "type_ids", *idx)?,
        EncodedValue::Field(idx) | EncodedValue::Enum(idx) => {
            *idx = map_index(&table.fields, "field_ids", *idx)?
        }
        EncodedValue::Method(idx) => *idx = map_index(&table.methods, "method_ids", *idx)?,
        EncodedValue::MethodHandle(idx) => {
            if *idx as usize >= method_handles {
                return Err(RemapError::IndexOutOfBounds {
                    table: "method_handles",
                    index: *idx,
                });
            }
        }
        EncodedValue::Array(values) => {
            for value in values {
                remap_encoded_value(value, table, call_sites, method_handles)?;
            }
        }
        EncodedValue::Annotation(annotation) => {
            remap_annotation(annotation, table, call_sites, method_handles)?
        }
        _ => {}
    }
    let _ = call_sites;
    Ok(())
}

fn remap_annotation(
    annotation: &mut EncodedAnnotation,
    table: &RemapTable,
    call_sites: usize,
    method_handles: usize,
) -> Result<(), RemapError> {
    annotation.type_idx = map_index(&table.types, "type_ids", annotation.type_idx)?;
    for (name_idx, value) in &mut annotation.elements {
        *name_idx = map_index(&table.strings, "string_ids", *name_idx)?;
        remap_encoded_value(value, table, call_sites, method_handles)?;
    }
    annotation.elements.sort_by_key(|(name_idx, _)| *name_idx);
    Ok(())
}

fn remap_annotation_set(
    set: &mut AnnotationSet,
    table: &RemapTable,
    call_sites: usize,
    method_handles: usize,
) -> Result<(), RemapError> {
    for entry in &mut set.entries {
        remap_annotation(&mut entry.annotation, table, call_sites, method_handles)?;
    }
    set.entries.sort_by_key(|entry| entry.annotation.type_idx);
    Ok(())
}

fn remap_debug(debug: &mut DebugInfo, table: &RemapTable) -> Result<(), RemapError> {
    for idx in debug.parameter_names.iter_mut().flatten() {
        *idx = map_index(&table.strings, "string_ids", *idx)?;
    }
    for opcode in &mut debug.opcodes {
        match opcode {
            DebugOpcode::StartLocal {
                name_idx, type_idx, ..
            } => {
                if let Some(idx) = name_idx {
                    *idx = map_index(&table.strings, "string_ids", *idx)?;
                }
                if let Some(idx) = type_idx {
                    *idx = map_index(&table.types, "type_ids", *idx)?;
                }
            }
            DebugOpcode::StartLocalExtended {
                name_idx,
                type_idx,
                sig_idx,
                ..
            } => {
                if let Some(idx) = name_idx {
                    *idx = map_index(&table.strings, "string_ids", *idx)?;
                }
                if let Some(idx) = type_idx {
                    *idx = map_index(&table.types, "type_ids", *idx)?;
                }
                if let Some(idx) = sig_idx {
                    *idx = map_index(&table.strings, "string_ids", *idx)?;
                }
            }
            DebugOpcode::SetFile(Some(idx)) => {
                *idx = map_index(&table.strings, "string_ids", *idx)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn remap_code(
    code: &mut CodeItem,
    table: &RemapTable,
    call_sites: usize,
    method_handles: usize,
) -> Result<(), RemapError> {
    let scanned = opcode::scan(&code.insns).map_err(|err| match err {
        opcode::OpcodeError::UnknownOpcode { pc, .. }
        | opcode::OpcodeError::Truncated { pc }
        | opcode::OpcodeError::BadPayloadIdent { pc, .. } => RemapError::BadCode { pc },
    })?;
    for insn in scanned {
        if insn.payload.is_some() {
            continue;
        }
        let operands = opcode::index_operands(&code.insns, insn.pc)
            .map_err(|_| RemapError::BadCode { pc: insn.pc })?;
        for (position, (kind, old)) in operands.into_iter().enumerate() {
            let new = match kind {
                IndexKind::String => map_index(&table.strings, "string_ids", old)?,
                IndexKind::Type => map_index(&table.types, "type_ids", old)?,
                IndexKind::Field => map_index(&table.fields, "field_ids", old)?,
                IndexKind::Method => map_index(&table.methods, "method_ids", old)?,
                IndexKind::Proto => map_index(&table.protos, "proto_ids", old)?,
                IndexKind::CallSite => {
                    if old as usize >= call_sites {
                        return Err(RemapError::IndexOutOfBounds {
                            table: "call_site_ids",
                            index: old,
                        });
                    }
                    old
                }
                IndexKind::MethodHandle => {
                    if old as usize >= method_handles {
                        return Err(RemapError::IndexOutOfBounds {
                            table: "method_handles",
                            index: old,
                        });
                    }
                    old
                }
            };
            let info = opcode::opcode_info(insn.opcode).expect("scanned opcode");
            if position == 0 && info.format == opcode::Format::F31c {
                code.insns[insn.pc + 1] = (new & 0xffff) as u16;
                code.insns[insn.pc + 2] = (new >> 16) as u16;
            } else {
                let operand = u16::try_from(new).map_err(|_| RemapError::DexIndexOverflow {
                    table: match kind {
                        IndexKind::String => "string_ids",
                        IndexKind::Type => "type_ids",
                        IndexKind::Field => "field_ids",
                        IndexKind::Method => "method_ids",
                        IndexKind::Proto => "proto_ids",
                        IndexKind::CallSite => "call_site_ids",
                        IndexKind::MethodHandle => "method_handles",
                    },
                    current: new as usize,
                    added: 0,
                    limit: rules::MAX_INDEX_TABLE,
                })?;
                if position == 0 {
                    code.insns[insn.pc + 1] = operand;
                } else {
                    code.insns[insn.pc + 3] = operand;
                }
            }
        }
    }
    for handler in &mut code.handlers {
        for (type_idx, _) in &mut handler.pairs {
            *type_idx = map_index(&table.types, "type_ids", *type_idx)?;
        }
    }
    if let Some(debug) = &mut code.debug_info {
        remap_debug(debug, table)?;
    }
    Ok(())
}

fn remap_class_data(
    class_def_index: usize,
    data: &mut ClassData,
    table: &RemapTable,
    call_sites: usize,
    method_handles: usize,
    discard_code: &BTreeSet<(usize, u32)>,
) -> Result<(), RemapError> {
    for field in data
        .static_fields
        .iter_mut()
        .chain(data.instance_fields.iter_mut())
    {
        field.field_idx = map_index(&table.fields, "field_ids", field.field_idx)?;
    }
    data.static_fields.sort_by_key(|f| f.field_idx);
    data.instance_fields.sort_by_key(|f| f.field_idx);
    for method in data
        .direct_methods
        .iter_mut()
        .chain(data.virtual_methods.iter_mut())
    {
        let discarded = discard_code.contains(&(class_def_index, method.method_idx));
        method.method_idx = map_index(&table.methods, "method_ids", method.method_idx)?;
        if !discarded {
            if let Some(code) = &mut method.code {
                remap_code(code, table, call_sites, method_handles)?;
            }
        }
    }
    data.direct_methods.sort_by_key(|m| m.method_idx);
    data.virtual_methods.sort_by_key(|m| m.method_idx);
    Ok(())
}

/// Inject `additions`, rebuild the ID tables in required sort order,
/// and rewrite every index-bearing structure (§3).
///
/// Capacity is checked against the 64K rule and the `21c`
/// `const-string` constraint before any structure is rewritten; on
/// failure the input model is untouched (it is borrowed immutably).
pub fn remap_dex(dex: &DexFile, additions: &SymbolAdditions) -> Result<RemapOutcome, RemapError> {
    remap_dex_dropping_strings(dex, additions, &BTreeSet::new())
}

/// Like [`remap_dex`], but string-table entries in `drop_strings`
/// are omitted from the rebuilt table. Callers must prove those
/// strings are unreferenced (see `shield-optimize`); a surviving
/// reference fails with [`RemapError::IndexOutOfBounds`] instead
/// of producing a corrupt DEX. A dropped string whose value is
/// also implied by a symbol dependency is retained.
pub fn remap_dex_dropping_strings(
    dex: &DexFile,
    additions: &SymbolAdditions,
    drop_strings: &BTreeSet<u32>,
) -> Result<RemapOutcome, RemapError> {
    remap_dex_impl(dex, additions, drop_strings, &BTreeSet::new())
}

/// Like [`remap_dex_dropping_strings`], but the code of methods in
/// `discard_code` (`(class_def_index, method_idx)` pairs) is left
/// unrewritten and excluded from the `21c` const-string check:
/// the caller replaces that code wholesale before writing (stub
/// replacement after virtualization), so strings referenced only
/// by discarded code may be dropped even though the stale
/// operands still name them. Writing the outcome without
/// replacing every discarded method's code would corrupt the DEX.
pub fn remap_dex_reclaiming_strings(
    dex: &DexFile,
    additions: &SymbolAdditions,
    drop_strings: &BTreeSet<u32>,
    discard_code: &BTreeSet<(usize, u32)>,
) -> Result<RemapOutcome, RemapError> {
    remap_dex_impl(dex, additions, drop_strings, discard_code)
}

fn remap_dex_impl(
    dex: &DexFile,
    additions: &SymbolAdditions,
    drop_strings: &BTreeSet<u32>,
    discard_code: &BTreeSet<(usize, u32)>,
) -> Result<RemapOutcome, RemapError> {
    if dex.header.link_size != 0
        || dex
            .map_list
            .iter()
            .any(|item| !map_type::is_known(item.type_code))
    {
        return Err(RemapError::UnsupportedDexFeature);
    }
    let tables = build_tables(dex, additions, drop_strings)?;
    rules::check_const_string_remap_excluding(dex, &tables.table.strings, discard_code).map_err(
        |_| RemapError::DexIndexOverflow {
            table: "string_ids (const-string 21c)",
            current: dex.strings.len(),
            added: tables.strings.len().saturating_sub(dex.strings.len()),
            limit: 65_536,
        },
    )?;
    let table = tables.table;
    let call_sites_len = dex.call_sites.len();
    let method_handles_len = dex.method_handles.len();

    let mut out = dex.clone();
    out.strings = tables.strings;
    out.types = tables.types;
    out.protos = tables.protos;
    out.fields = tables.fields;
    out.methods = tables.methods;

    for def in &mut out.class_defs {
        def.class_idx = map_index(&table.types, "type_ids", def.class_idx)?;
        if def.superclass_idx != NO_INDEX {
            def.superclass_idx = map_index(&table.types, "type_ids", def.superclass_idx)?;
        }
        for interface in &mut def.interfaces {
            *interface = map_index(&table.types, "type_ids", u32::from(*interface))? as u16;
        }
        if def.source_file_idx != NO_INDEX {
            def.source_file_idx = map_index(&table.strings, "string_ids", def.source_file_idx)?;
        }
        if let Some(values) = &mut def.static_values {
            for value in values {
                remap_encoded_value(value, &table, call_sites_len, method_handles_len)?;
            }
        }
    }
    for (class_def_index, data) in out.class_data.iter_mut().enumerate() {
        if let Some(data) = data {
            remap_class_data(
                class_def_index,
                data,
                &table,
                call_sites_len,
                method_handles_len,
                discard_code,
            )?;
        }
    }
    for directory in out.annotations.iter_mut().flatten() {
        if let Some(set) = &mut directory.class_annotations {
            remap_annotation_set(set, &table, call_sites_len, method_handles_len)?;
        }
        for (field_idx, set) in &mut directory.field_annotations {
            *field_idx = map_index(&table.fields, "field_ids", *field_idx)?;
            remap_annotation_set(set, &table, call_sites_len, method_handles_len)?;
        }
        directory.field_annotations.sort_by_key(|(idx, _)| *idx);
        for (method_idx, set) in &mut directory.method_annotations {
            *method_idx = map_index(&table.methods, "method_ids", *method_idx)?;
            remap_annotation_set(set, &table, call_sites_len, method_handles_len)?;
        }
        directory.method_annotations.sort_by_key(|(idx, _)| *idx);
        for (method_idx, sets) in &mut directory.parameter_annotations {
            *method_idx = map_index(&table.methods, "method_ids", *method_idx)?;
            for set in sets.iter_mut().flatten() {
                remap_annotation_set(set, &table, call_sites_len, method_handles_len)?;
            }
        }
        directory.parameter_annotations.sort_by_key(|(idx, _)| *idx);
    }
    for call_site in &mut out.call_sites {
        for value in call_site {
            remap_encoded_value(value, &table, call_sites_len, method_handles_len)?;
        }
    }
    for handle in &mut out.method_handles {
        let mapped = match handle.handle_type {
            0..=3 => map_index(
                &table.fields,
                "field_ids",
                u32::from(handle.field_or_method_idx),
            )?,
            4..=8 => map_index(
                &table.methods,
                "method_ids",
                u32::from(handle.field_or_method_idx),
            )?,
            _ => return Err(RemapError::UnsupportedDexFeature),
        };
        handle.field_or_method_idx = mapped as u16;
    }

    // Layout is recomputed by the writer; clear stale file state.
    out.header.string_ids_size = out.strings.len() as u32;
    out.header.type_ids_size = out.types.len() as u32;
    out.header.proto_ids_size = out.protos.len() as u32;
    out.header.field_ids_size = out.fields.len() as u32;
    out.header.method_ids_size = out.methods.len() as u32;
    out.header.class_defs_size = out.class_defs.len() as u32;
    out.header.file_size = 0;
    out.header.map_off = 0;
    out.header.data_size = 0;
    out.header.data_off = 0;
    out.map_list.clear();
    let out = DexFile::new(
        out.header,
        Vec::new(),
        out.strings,
        out.types,
        out.protos,
        out.fields,
        out.methods,
        out.class_defs,
        out.class_data,
        out.annotations,
        out.call_sites,
        out.method_handles,
        Vec::new(),
    );
    Ok(RemapOutcome { dex: out, table })
}

#[cfg(test)]
pub(crate) use tests::fixture as tests_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::{DexHeader, ENDIAN_TAG, HEADER_SIZE};
    use crate::model::{
        AnnotationItem, AnnotationsDirectory, CatchHandler, ClassDef, EncodedField, EncodedMethod,
        MethodHandle, TryItem,
    };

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

    fn string_id(value: &str) -> StringId {
        StringId {
            data_offset: 0,
            utf16_size: value.encode_utf16().count() as u32,
            mutf8: encode_mutf8(value),
            value: value.to_string(),
        }
    }

    /// One class with a field, a method whose code references a string,
    /// type, field, and method, plus annotation/static/call-site/handle
    /// index carriers.
    pub(crate) fn fixture() -> DexFile {
        // Sorted strings.
        let strings: Vec<StringId> = [
            "I",
            "Lcom/example/A;",
            "Lcom/example/Anno;",
            "V",
            "hello",
            "run",
            "value",
        ]
        .iter()
        .map(|s| string_id(s))
        .collect();
        let types = vec![
            TypeId { descriptor_idx: 0 }, // I
            TypeId { descriptor_idx: 1 }, // A
            TypeId { descriptor_idx: 2 }, // Anno
        ];
        let protos = vec![ProtoId {
            shorty_idx: 3,
            return_type_idx: 0,
            parameters_off: 0,
            parameters: vec![],
        }];
        let fields = vec![FieldId {
            class_idx: 1,
            type_idx: 0,
            name_idx: 6,
        }];
        let methods = vec![MethodId {
            class_idx: 1,
            proto_idx: 0,
            name_idx: 5,
        }];
        let code = CodeItem {
            registers_size: 2,
            ins_size: 1,
            outs_size: 1,
            debug_info_off: 1,
            debug_info: Some(DebugInfo {
                line_start: 1,
                parameter_names: vec![Some(4)],
                opcodes: vec![
                    DebugOpcode::StartLocal {
                        register: 0,
                        name_idx: Some(6),
                        type_idx: Some(0),
                    },
                    DebugOpcode::EndSequence,
                ],
            }),
            insns: vec![
                0x001a, 4, // const-string v0, "hello"
                0x001c, 1, // const-class v0, A
                0x0062, 0, // sget v0, field 0
                0x1071, 0, 0x0000, // invoke-static {v0}, method 0
                0x000f, // return v0
            ],
            tries: vec![TryItem {
                start_addr: 0,
                insn_count: 2,
                handler_off: 1,
            }],
            handlers: vec![CatchHandler {
                offset: 1,
                pairs: vec![(1, 4)],
                catch_all_addr: None,
            }],
        };
        let class_data = vec![Some(ClassData {
            static_fields: vec![EncodedField {
                field_idx: 0,
                access_flags: 0x19,
            }],
            instance_fields: vec![],
            direct_methods: vec![],
            virtual_methods: vec![EncodedMethod {
                method_idx: 0,
                access_flags: 0x1,
                code_off: 1,
                code: Some(code),
            }],
        })];
        let annotations = vec![Some(AnnotationsDirectory {
            class_annotations: Some(AnnotationSet {
                entries: vec![AnnotationItem {
                    visibility: 1,
                    annotation: EncodedAnnotation {
                        type_idx: 2,
                        elements: vec![(6, EncodedValue::String(4))],
                    },
                }],
            }),
            field_annotations: vec![],
            method_annotations: vec![],
            parameter_annotations: vec![],
        })];
        let class_defs = vec![ClassDef {
            class_idx: 1,
            access_flags: 0x1,
            superclass_idx: NO_INDEX,
            interfaces_off: 0,
            interfaces: vec![],
            source_file_idx: NO_INDEX,
            annotations_off: 1,
            class_data_off: 1,
            static_values_off: 1,
            static_values: Some(vec![EncodedValue::Method(0), EncodedValue::Type(1)]),
        }];
        DexFile::new(
            header(),
            vec![],
            strings,
            types,
            protos,
            fields,
            methods,
            class_defs,
            class_data,
            annotations,
            vec![vec![EncodedValue::Field(0), EncodedValue::MethodHandle(0)]],
            vec![MethodHandle {
                handle_type: 4,
                field_or_method_idx: 0,
            }],
            vec![],
        )
    }

    #[test]
    fn bridge_injection_reorders_and_rewrites_every_structure() {
        let dex = fixture();
        let outcome =
            remap_dex(&dex, &bridge_symbol_additions("Lcom/shield/rt/VmpRuntime;")).unwrap();
        let out = &outcome.dex;
        // Tables stay in required sort order.
        for pair in out.strings.windows(2) {
            assert_eq!(
                cmp_mutf8_utf16(&pair[0].mutf8, &pair[1].mutf8).unwrap(),
                std::cmp::Ordering::Less
            );
        }
        for pair in out.types.windows(2) {
            assert!(pair[0].descriptor_idx < pair[1].descriptor_idx);
        }
        for pair in out.methods.windows(2) {
            assert!(
                (pair[0].class_idx, pair[0].name_idx, pair[0].proto_idx)
                    < (pair[1].class_idx, pair[1].name_idx, pair[1].proto_idx)
            );
        }
        // Bridge symbols resolve for stub generation.
        let symbols = bridge_symbols(out, "Lcom/shield/rt/VmpRuntime;").unwrap();
        assert_eq!(
            out.type_descriptor(symbols.object_array_type),
            Some("[Ljava/lang/Object;")
        );
        // Code operands point at the same logical symbols.
        let code = out.class_data[0].as_ref().unwrap().virtual_methods[0]
            .code
            .as_ref()
            .unwrap();
        assert_eq!(out.string(code.insns[1] as u32), Some("hello"));
        assert_eq!(
            out.type_descriptor(code.insns[3] as u32),
            Some("Lcom/example/A;")
        );
        let field = &out.fields[code.insns[5] as usize];
        assert_eq!(out.string(field.name_idx), Some("value"));
        let method = &out.methods[code.insns[7] as usize];
        assert_eq!(out.string(method.name_idx), Some("run"));
        // Handler, debug, annotation, static, call-site, handle carriers.
        assert_eq!(
            out.type_descriptor(code.handlers[0].pairs[0].0),
            Some("Lcom/example/A;")
        );
        let debug = code.debug_info.as_ref().unwrap();
        assert_eq!(out.string(debug.parameter_names[0].unwrap()), Some("hello"));
        let annotation = &out.annotations[0]
            .as_ref()
            .unwrap()
            .class_annotations
            .as_ref()
            .unwrap()
            .entries[0]
            .annotation;
        assert_eq!(
            out.type_descriptor(annotation.type_idx),
            Some("Lcom/example/Anno;")
        );
        assert!(
            matches!(annotation.elements[0].1, EncodedValue::String(idx) if out.string(idx) == Some("hello"))
        );
        assert!(
            matches!(out.class_defs[0].static_values.as_ref().unwrap()[1], EncodedValue::Type(idx) if out.type_descriptor(idx) == Some("Lcom/example/A;"))
        );
        assert_eq!(out.method_handles[0].field_or_method_idx, code.insns[7]);
        // Input model is untouched.
        assert_eq!(dex.methods.len(), 1);
        assert!(out.bytes().is_empty());
    }

    #[test]
    fn duplicate_additions_deduplicate_and_capacity_is_checked() {
        let dex = fixture();
        let additions = SymbolAdditions {
            strings: vec!["hello".into(), "hello".into()],
            types: vec!["I".into()],
            ..Default::default()
        };
        let outcome = remap_dex(&dex, &additions).unwrap();
        assert_eq!(outcome.dex.strings.len(), dex.strings.len());
        assert_eq!(outcome.dex.types.len(), dex.types.len());

        // 65536 distinct new types exceed the table capacity rule.
        let additions = SymbolAdditions {
            types: (0..65_536).map(|i| format!("Lcom/example/T{i};")).collect(),
            ..Default::default()
        };
        assert!(matches!(
            remap_dex(&dex, &additions).unwrap_err(),
            RemapError::DexIndexOverflow {
                table: "type_ids",
                added,
                ..
            } if added > 65_000
        ));
    }

    #[test]
    fn unpaired_surrogate_strings_keep_raw_bytes_and_stay_distinct() {
        // A lone high surrogate, a lone low surrogate, and a genuine
        // U+FFFD all decode to the same lossy value; remapping must keep
        // all three raw forms instead of merging them by value.
        let mut dex = fixture();
        let raw = |mutf8: Vec<u8>| StringId {
            data_offset: 0,
            utf16_size: 1,
            mutf8,
            value: "\u{fffd}".to_string(),
        };
        dex.strings.push(raw(vec![0xed, 0xa0, 0xbd])); // D83D
        dex.strings.push(raw(vec![0xed, 0xb8, 0x80])); // DE00
        dex.strings.push(string_id("\u{fffd}"));
        let outcome = remap_dex(&dex, &SymbolAdditions::default()).unwrap();
        let out = &outcome.dex;
        assert_eq!(out.strings.len(), dex.strings.len());
        for expected in [
            vec![0xed, 0xa0, 0xbd],
            vec![0xed, 0xb8, 0x80],
            encode_mutf8("\u{fffd}"),
        ] {
            let found: Vec<&StringId> =
                out.strings.iter().filter(|s| s.mutf8 == expected).collect();
            assert_eq!(found.len(), 1, "raw form {expected:02x?} kept once");
            assert_eq!(found[0].utf16_size, 1);
        }
        // Sort order still holds across the surrogate range.
        for pair in out.strings.windows(2) {
            assert_eq!(
                cmp_mutf8_utf16(&pair[0].mutf8, &pair[1].mutf8).unwrap(),
                std::cmp::Ordering::Less
            );
        }
    }

    #[test]
    fn dropping_referenced_string_fails_and_unreferenced_drops() {
        let mut dex = fixture();
        // Append an unreferenced string (sort order is rebuilt).
        dex.strings.push(string_id("orphan"));
        let orphan_idx = (dex.strings.len() - 1) as u32;
        let outcome = remap_dex_dropping_strings(
            &dex,
            &SymbolAdditions::default(),
            &BTreeSet::from([orphan_idx]),
        )
        .unwrap();
        assert_eq!(outcome.dex.strings.len(), dex.strings.len() - 1);
        assert!(outcome.dex.strings.iter().all(|s| s.value != "orphan"));
        // "hello" is referenced by code; dropping it must fail.
        let hello_idx = dex.strings.iter().position(|s| s.value == "hello").unwrap() as u32;
        assert!(remap_dex_dropping_strings(
            &dex,
            &SymbolAdditions::default(),
            &BTreeSet::from([hello_idx]),
        )
        .is_err());
    }

    #[test]
    fn reclaiming_discarded_code_strings_recovers_const_string_overflow() {
        // String table over 64K entries; retained code const-strings
        // index 65535 and discarded (to-be-stubbed) code references
        // 200 early entries. Bridge injection alone pushes the
        // retained operand past the 21c limit.
        let mut values: Vec<String> = [
            "<init>",
            "I",
            "Lcom/example/A;",
            "Ljava/lang/Object;",
            "V",
            "run",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        values.extend((0..65_540).map(|i| format!("s{i:06}")));
        let strings: Vec<StringId> = values.iter().map(|v| string_id(v)).collect();
        let target_value = values[65_535].clone();
        let mut run_insns: Vec<u16> = Vec::new();
        for i in 0..200u16 {
            run_insns.extend_from_slice(&[0x001a, 6 + i]);
        }
        run_insns.extend_from_slice(&[0x1012, 0x000f]);
        let code = |insns| CodeItem {
            registers_size: 1,
            ins_size: 0,
            outs_size: 0,
            debug_info_off: 0,
            debug_info: None,
            insns,
            tries: vec![],
            handlers: vec![],
        };
        let dex = DexFile::new(
            header(),
            vec![],
            strings,
            vec![
                TypeId { descriptor_idx: 1 },
                TypeId { descriptor_idx: 2 },
                TypeId { descriptor_idx: 3 },
                TypeId { descriptor_idx: 4 },
            ],
            vec![
                ProtoId {
                    shorty_idx: 1,
                    return_type_idx: 0,
                    parameters_off: 0,
                    parameters: vec![],
                },
                ProtoId {
                    shorty_idx: 4,
                    return_type_idx: 3,
                    parameters_off: 0,
                    parameters: vec![],
                },
            ],
            vec![],
            vec![
                MethodId {
                    class_idx: 1,
                    proto_idx: 1,
                    name_idx: 0,
                },
                MethodId {
                    class_idx: 1,
                    proto_idx: 0,
                    name_idx: 5,
                },
            ],
            vec![ClassDef {
                class_idx: 1,
                access_flags: 0x1,
                superclass_idx: 2,
                interfaces_off: 0,
                interfaces: vec![],
                source_file_idx: NO_INDEX,
                annotations_off: 0,
                class_data_off: 1,
                static_values_off: 0,
                static_values: None,
            }],
            vec![Some(ClassData {
                static_fields: vec![],
                instance_fields: vec![],
                direct_methods: vec![
                    EncodedMethod {
                        method_idx: 0,
                        access_flags: 0x1_0001,
                        code_off: 1,
                        code: Some(code(vec![0x001a, 65_535, 0x000e])),
                    },
                    EncodedMethod {
                        method_idx: 1,
                        access_flags: 0x9,
                        code_off: 1,
                        code: Some(code(run_insns)),
                    },
                ],
                virtual_methods: vec![],
            })],
            vec![None],
            vec![],
            vec![],
            vec![],
        );
        let additions = bridge_symbol_additions_for("Lcom/shield/rt/VmpRuntime;", &["I"], &[]);
        assert!(matches!(
            remap_dex(&dex, &additions).unwrap_err(),
            RemapError::DexIndexOverflow {
                table: "string_ids (const-string 21c)",
                ..
            }
        ));
        let drop: BTreeSet<u32> = (6..206).collect();
        // Dropping without discarding the referencing code fails.
        assert!(remap_dex_dropping_strings(&dex, &additions, &drop).is_err());
        let outcome =
            remap_dex_reclaiming_strings(&dex, &additions, &drop, &BTreeSet::from([(0, 1)]))
                .unwrap();
        let retained = &outcome.dex.class_data[0].as_ref().unwrap().direct_methods[0]
            .code
            .as_ref()
            .unwrap()
            .insns;
        assert!((retained[1] as usize) < 65_536);
        assert_eq!(
            outcome.dex.string(retained[1] as u32),
            Some(target_value.as_str())
        );
        assert!(outcome.dex.strings.len() < dex.strings.len());
    }

    #[test]
    fn selective_bridge_additions_only_inject_needed_entry_points() {
        let dex = fixture();
        // int return + int parameter: execInt and Integer.valueOf only.
        let additions = bridge_symbol_additions_for("Lcom/shield/rt/VmpRuntime;", &["I"], &["I"]);
        assert_eq!(additions.methods.len(), 2);
        let outcome = remap_dex(&dex, &additions).unwrap();
        let symbols =
            bridge_symbols_for(&outcome.dex, "Lcom/shield/rt/VmpRuntime;", &["I"], &["I"]).unwrap();
        assert_eq!(
            outcome
                .dex
                .string(outcome.dex.methods[symbols.exec_methods[5] as usize].name_idx),
            Some("execInt")
        );
        // Full contract would add all 18 bridge/boxing methods.
        assert_eq!(
            bridge_symbol_additions("Lcom/shield/rt/VmpRuntime;")
                .methods
                .len(),
            18
        );
    }

    #[test]
    fn hiddenapi_section_is_rejected() {
        let mut dex = fixture();
        dex.map_list.push(crate::header::MapItem {
            type_code: map_type::HIDDENAPI_CLASS_DATA_ITEM,
            size: 1,
            offset: 0,
        });
        assert_eq!(
            remap_dex(&dex, &SymbolAdditions::default()).unwrap_err(),
            RemapError::UnsupportedDexFeature
        );
    }
}
