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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassDef {
    pub class_idx: u32,
    pub access_flags: u32,
    pub superclass_idx: u32,
    pub interfaces_off: u32,
    /// Resolved interface type indices in declaration order.
    pub interfaces: Vec<u16>,
    pub source_file_idx: u32,
    pub annotations_off: u32,
    pub class_data_off: u32,
    pub static_values_off: u32,
    /// Resolved `encoded_array_item` static initializers.
    pub static_values: Option<Vec<EncodedValue>>,
}

/// One `method_handle_item`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodHandle {
    pub handle_type: u16,
    pub field_or_method_idx: u16,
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
    /// Parsed `debug_info_item`; `None` when `debug_info_off` is 0.
    pub debug_info: Option<DebugInfo>,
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

/// One `encoded_value`. Index variants carry the resolved table index;
/// float/double carry raw IEEE bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodedValue {
    Byte(i8),
    Short(i16),
    Char(u16),
    Int(i32),
    Long(i64),
    Float(u32),
    Double(u64),
    MethodType(u32),
    String(u32),
    Type(u32),
    Field(u32),
    Method(u32),
    Enum(u32),
    /// `method_handle` index into [`DexFile::method_handles`].
    MethodHandle(u32),
    Array(Vec<EncodedValue>),
    Annotation(Box<EncodedAnnotation>),
    Null,
    Boolean(bool),
}

/// One `encoded_annotation`: type plus `(name_idx, value)` elements in
/// strictly ascending `name_idx` order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedAnnotation {
    pub type_idx: u32,
    pub elements: Vec<(u32, EncodedValue)>,
}

/// One `annotation_item` (visibility 0=build, 1=runtime, 2=system).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnotationItem {
    pub visibility: u8,
    pub annotation: EncodedAnnotation,
}

/// One `annotation_set_item`, entries in strictly ascending `type_idx`
/// order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnotationSet {
    pub entries: Vec<AnnotationItem>,
}

/// One `annotations_directory_item` with all sets resolved.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AnnotationsDirectory {
    pub class_annotations: Option<AnnotationSet>,
    pub field_annotations: Vec<(u32, AnnotationSet)>,
    pub method_annotations: Vec<(u32, AnnotationSet)>,
    /// `(method_idx, per-parameter sets)`; `None` entries are parameters
    /// without annotations.
    pub parameter_annotations: Vec<(u32, Vec<Option<AnnotationSet>>)>,
}

/// One `debug_info_item` bytecode instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebugOpcode {
    EndSequence,
    AdvancePc(u32),
    AdvanceLine(i32),
    StartLocal {
        register: u32,
        name_idx: Option<u32>,
        type_idx: Option<u32>,
    },
    StartLocalExtended {
        register: u32,
        name_idx: Option<u32>,
        type_idx: Option<u32>,
        sig_idx: Option<u32>,
    },
    EndLocal(u32),
    RestartLocal(u32),
    SetPrologueEnd,
    SetEpilogueBegin,
    SetFile(Option<u32>),
    /// Special opcode 0x0a..=0xff with decoded line/address deltas.
    Special {
        opcode: u8,
        line_delta: i32,
        addr_delta: u32,
    },
}

/// One parsed `debug_info_item`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugInfo {
    pub line_start: u32,
    pub parameter_names: Vec<Option<u32>>,
    pub opcodes: Vec<DebugOpcode>,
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
    /// Parsed `annotations_directory_item` per `class_defs` entry,
    /// parallel to `class_defs`; `None` where `annotations_off` is 0.
    pub annotations: Vec<Option<AnnotationsDirectory>>,
    /// Resolved `call_site_ids`, each an `encoded_array_item`.
    pub call_sites: Vec<Vec<EncodedValue>>,
    pub method_handles: Vec<MethodHandle>,
    bytes: Vec<u8>,
}

impl DexFile {
    #[allow(clippy::too_many_arguments)]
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
        annotations: Vec<Option<AnnotationsDirectory>>,
        call_sites: Vec<Vec<EncodedValue>>,
        method_handles: Vec<MethodHandle>,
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
            annotations,
            call_sites,
            method_handles,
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
