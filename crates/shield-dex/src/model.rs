//! Read-only in-memory model for the DEX ID tables and `class_defs`.
//!
//! Structures mirror the on-disk layout in `docs/shield-dex.md`; parsing
//! lives in [`crate::parser`]. Later work packages extend this model with
//! class data, code items, annotations, and debug info.

use crate::header::{DexHeader, MapItem};

/// One `string_id_item` plus its decoded `string_data_item`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringId {
    /// Offset of the `string_data_item` in the file.
    pub data_offset: u32,
    /// `utf16_size` prefix of the `string_data_item`.
    pub utf16_size: u32,
    /// Raw MUTF-8 bytes without the terminating NUL.
    pub mutf8: Vec<u8>,
    /// Decoded string value.
    pub value: String,
}

/// One `type_id_item`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeId {
    pub descriptor_idx: u32,
}

/// One `proto_id_item`, with the parameter `type_list` resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoId {
    pub shorty_idx: u32,
    pub return_type_idx: u32,
    /// Offset of the parameter `type_list`, or 0 for no parameters.
    pub parameters_off: u32,
    /// Parameter type indices in declaration order.
    pub parameters: Vec<u16>,
}

/// One `field_id_item`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldId {
    pub class_idx: u16,
    pub type_idx: u16,
    pub name_idx: u32,
}

/// One `method_id_item`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodId {
    pub class_idx: u16,
    pub proto_idx: u16,
    pub name_idx: u32,
}

/// One `class_def_item`. Index fields use [`crate::header::NO_INDEX`]
/// where the format allows absence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassDef {
    pub class_idx: u32,
    pub access_flags: u32,
    pub superclass_idx: u32,
    pub interfaces_off: u32,
    pub source_file_idx: u32,
    pub annotations_off: u32,
    pub class_data_off: u32,
    pub static_values_off: u32,
}

/// One `encoded_field` with the differential index already resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedField {
    pub field_idx: u32,
    pub access_flags: u32,
}

/// One `encoded_method` with the differential index already resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedMethod {
    pub method_idx: u32,
    pub access_flags: u32,
    /// Offset of the `code_item`, or 0 for abstract/native methods.
    pub code_off: u32,
    /// Parsed `code_item`; `None` when `code_off` is 0.
    pub code: Option<CodeItem>,
}

/// One `try_item`: protected range in 16-bit code units plus the offset
/// of its handler inside the `encoded_catch_handler_list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TryItem {
    pub start_addr: u32,
    pub insn_count: u16,
    pub handler_off: u16,
}

/// One `encoded_catch_handler` with its list-relative offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatchHandler {
    /// Offset from the start of the `encoded_catch_handler_list`.
    pub offset: u32,
    /// `(type_idx, handler_addr)` pairs in declaration order.
    pub pairs: Vec<(u32, u32)>,
    /// `catch_all` handler address, when present.
    pub catch_all_addr: Option<u32>,
}

/// One parsed `code_item`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeItem {
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub debug_info_off: u32,
    /// Raw Dalvik instruction stream in 16-bit code units.
    pub insns: Vec<u16>,
    pub tries: Vec<TryItem>,
    pub handlers: Vec<CatchHandler>,
}

/// One parsed `class_data_item`. Each member list is in strictly
/// ascending index order, as required by the format.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClassData {
    pub static_fields: Vec<EncodedField>,
    pub instance_fields: Vec<EncodedField>,
    pub direct_methods: Vec<EncodedMethod>,
    pub virtual_methods: Vec<EncodedMethod>,
}

/// A parsed DEX file: header, map list, and ID tables.
///
/// The original bytes are retained so later passes can resolve data
/// section offsets (class data, code items, annotations) without
/// re-reading the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexFile {
    pub header: DexHeader,
    pub map_list: Vec<MapItem>,
    pub strings: Vec<StringId>,
    pub types: Vec<TypeId>,
    pub protos: Vec<ProtoId>,
    pub fields: Vec<FieldId>,
    pub methods: Vec<MethodId>,
    pub class_defs: Vec<ClassDef>,
    /// Parsed `class_data_item` per `class_defs` entry, parallel to
    /// `class_defs`; `None` where `class_data_off` is 0.
    pub class_data: Vec<Option<ClassData>>,
    bytes: Vec<u8>,
}

impl DexFile {
    pub(crate) fn new(
        header: DexHeader,
        map_list: Vec<MapItem>,
        strings: Vec<StringId>,
        types: Vec<TypeId>,
        protos: Vec<ProtoId>,
        fields: Vec<FieldId>,
        methods: Vec<MethodId>,
        class_defs: Vec<ClassDef>,
        class_data: Vec<Option<ClassData>>,
        bytes: Vec<u8>,
    ) -> Self {
        Self {
            header,
            map_list,
            strings,
            types,
            protos,
            fields,
            methods,
            class_defs,
            class_data,
            bytes,
        }
    }

    /// The original file bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// String value by `string_idx`, if in range.
    pub fn string(&self, idx: u32) -> Option<&str> {
        self.strings.get(idx as usize).map(|s| s.value.as_str())
    }

    /// Type descriptor by `type_idx`, if in range.
    pub fn type_descriptor(&self, idx: u32) -> Option<&str> {
        let type_id = self.types.get(idx as usize)?;
        self.string(type_id.descriptor_idx)
    }
}
