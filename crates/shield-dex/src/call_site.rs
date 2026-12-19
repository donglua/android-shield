//! Read-only classifier for DEX `invoke-custom` (`0xfc` / `0xfd`) call sites.
//!
//! This module implements Phase 1 of `docs/invoke-custom-plan.md`: it inspects
//! already-parsed `call_site_ids` and `method_handles` tables to distinguish
//! standard JVM/ART bootstrap methods without changing existing VMP skip
//! behavior or adding runtime opcodes.

use crate::model::{CodeItem, DexFile, EncodedValue};
use crate::opcode::{self, IndexKind};

/// High-level category of a DEX `call_site_id_item` bootstrap method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallSiteKind {
    /// `java.lang.invoke.StringConcatFactory` (`makeConcat` / `makeConcatWithConstants`).
    StringConcat,
    /// `java.lang.invoke.LambdaMetafactory` (`metafactory` / `altMetafactory`).
    Lambda,
    /// `java.lang.runtime.ObjectMethods.bootstrap` (Java `record` helpers).
    ObjectMethods,
    /// Any other valid method-invoking bootstrap handle.
    Other,
}

impl CallSiteKind {
    /// Stable diagnostic identifier for reporting and logging.
    pub fn as_str(self) -> &'static str {
        match self {
            CallSiteKind::StringConcat => "STRING_CONCAT",
            CallSiteKind::Lambda => "LAMBDA",
            CallSiteKind::ObjectMethods => "OBJECT_METHODS",
            CallSiteKind::Other => "OTHER",
        }
    }
}

/// Classify the bootstrap method of `dex.call_sites[call_site_idx]`.
///
/// Returns `None` when the call site index is out of bounds, the encoded array
/// does not start with a `MethodHandle`, the handle is not a method-invoking
/// handle (`handle_type` `4..=8`), or referenced ID table entries are missing.
pub fn classify_call_site(dex: &DexFile, call_site_idx: u32) -> Option<CallSiteKind> {
    let entries = dex.call_sites.get(call_site_idx as usize)?;
    let EncodedValue::MethodHandle(mh_idx) = entries.first()? else {
        return None;
    };
    let handle = dex.method_handles.get(*mh_idx as usize)?;
    if !(4..=8).contains(&handle.handle_type) {
        return None;
    }
    let method = dex
        .methods
        .get(u32::from(handle.field_or_method_idx) as usize)?;
    let class_desc = dex.type_descriptor(u32::from(method.class_idx))?;
    let method_name = dex.string(method.name_idx)?;

    let kind = match (class_desc, method_name) {
        ("Ljava/lang/invoke/StringConcatFactory;", "makeConcat" | "makeConcatWithConstants") => {
            CallSiteKind::StringConcat
        }
        ("Ljava/lang/invoke/LambdaMetafactory;", "metafactory" | "altMetafactory") => {
            CallSiteKind::Lambda
        }
        ("Ljava/lang/runtime/ObjectMethods;", "bootstrap") => CallSiteKind::ObjectMethods,
        _ => CallSiteKind::Other,
    };
    Some(kind)
}

/// Collect classified `CallSiteKind` entries for every `invoke-custom` (`0xfc`)
/// and `invoke-custom/range` (`0xfd`) instruction in `code`.
///
/// Malformed instruction streams return an empty vector rather than panicking,
/// matching the safe-skip posture of eligibility checks.
pub fn method_call_site_kinds(dex: &DexFile, code: &CodeItem) -> Vec<CallSiteKind> {
    let Ok(insns) = opcode::scan(&code.insns) else {
        return Vec::new();
    };
    let mut kinds = Vec::new();
    for insn in insns {
        if insn.payload.is_some() || !matches!(insn.opcode, 0xfc | 0xfd) {
            continue;
        }
        let Ok(ops) = opcode::index_operands(&code.insns, insn.pc) else {
            continue;
        };
        for (index_kind, idx) in ops {
            if index_kind == IndexKind::CallSite {
                if let Some(kind) = classify_call_site(dex, idx) {
                    kinds.push(kind);
                }
            }
        }
    }
    kinds
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::DexHeader;
    use crate::model::{MethodHandle, MethodId, StringId, TypeId};

    fn dummy_header() -> DexHeader {
        DexHeader {
            version: 38,
            checksum: 0,
            signature: [0; 20],
            file_size: 0,
            header_size: 112,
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

    fn string_id(value: &str) -> StringId {
        StringId {
            data_offset: 0,
            utf16_size: value.len() as u32,
            mutf8: value.as_bytes().to_vec(),
            value: value.to_string(),
        }
    }

    fn build_dex(class_desc: &str, method_name: &str, handle_type: u16) -> DexFile {
        let strings = vec![string_id(class_desc), string_id(method_name)];
        let types = vec![TypeId { descriptor_idx: 0 }];
        let methods = vec![MethodId {
            class_idx: 0,
            proto_idx: 0,
            name_idx: 1,
        }];
        let method_handles = vec![MethodHandle {
            handle_type,
            field_or_method_idx: 0,
        }];
        let call_sites = vec![vec![EncodedValue::MethodHandle(0)]];
        DexFile::new(
            dummy_header(),
            Vec::new(),
            strings,
            types,
            Vec::new(),
            Vec::new(),
            methods,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            call_sites,
            method_handles,
            Vec::new(),
        )
    }

    #[test]
    fn classifies_known_and_other_bootstraps() {
        let concat = build_dex(
            "Ljava/lang/invoke/StringConcatFactory;",
            "makeConcatWithConstants",
            4,
        );
        assert_eq!(
            classify_call_site(&concat, 0),
            Some(CallSiteKind::StringConcat)
        );
        assert_eq!(CallSiteKind::StringConcat.as_str(), "STRING_CONCAT");

        let lambda = build_dex("Ljava/lang/invoke/LambdaMetafactory;", "metafactory", 4);
        assert_eq!(classify_call_site(&lambda, 0), Some(CallSiteKind::Lambda));

        let record = build_dex("Ljava/lang/runtime/ObjectMethods;", "bootstrap", 4);
        assert_eq!(
            classify_call_site(&record, 0),
            Some(CallSiteKind::ObjectMethods)
        );

        let custom = build_dex("Lcom/example/CustomBootstrap;", "link", 4);
        assert_eq!(classify_call_site(&custom, 0), Some(CallSiteKind::Other));
    }

    #[test]
    fn rejects_invalid_handle_types_and_bounds() {
        // handle_type 0 is a field handle, not a method-invoking bootstrap handle.
        let field_handle = build_dex(
            "Ljava/lang/invoke/StringConcatFactory;",
            "makeConcatWithConstants",
            0,
        );
        assert_eq!(classify_call_site(&field_handle, 0), None);
        assert_eq!(classify_call_site(&field_handle, 99), None);
    }

    #[test]
    fn scans_invoke_custom_instructions_in_code_item() {
        let dex = build_dex("Ljava/lang/invoke/LambdaMetafactory;", "altMetafactory", 4);
        // invoke-custom {v0}, call_site@0  (35c: 0x10fc, 0x0000, 0x0000)
        // return-void                      (10x: 0x000e)
        let code = CodeItem {
            registers_size: 1,
            ins_size: 0,
            outs_size: 1,
            debug_info_off: 0,
            debug_info: None,
            insns: vec![0x10fc, 0x0000, 0x0000, 0x000e],
            tries: Vec::new(),
            handlers: Vec::new(),
        };
        assert_eq!(
            method_call_site_kinds(&dex, &code),
            vec![CallSiteKind::Lambda]
        );
    }
}
