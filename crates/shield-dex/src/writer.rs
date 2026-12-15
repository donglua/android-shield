//! Deterministic DEX serialization (`docs/shield-dex.md` §2).
//!
//! The writer lays out the header and ID tables first, then the data
//! section (string data, type lists, encoded arrays, annotations,
//! debug info, code items, class data), then the map list. Identical
//! data items are shared. Section alignment follows the format:
//! 4-byte alignment for `type_list`, annotation sets/ref lists/
//! directories, and `code_item`; 1-byte alignment elsewhere.
//! `encoded_value` payloads are re-encoded at minimal width, so an
//! index that crossed a byte boundary during remapping is written at
//! its new width rather than patched in place.
//!
//! Input is a model produced by the parser or the remapping pass.
//! Table sort order is validated, not silently repaired, because
//! repairing it would invalidate every index that references the
//! tables. A link section or `hiddenapi_class_data_item` in the input
//! map list is rejected instead of being dropped.

use std::collections::HashMap;
use std::fmt;

use crate::header::{adler32, map_type, sha1, ENDIAN_TAG, HEADER_SIZE, NO_INDEX};
use crate::leb128::{write_sleb128, write_uleb128, write_uleb128p1};
use crate::model::{
    AnnotationSet, AnnotationsDirectory, ClassData, CodeItem, DebugInfo, DebugOpcode, DexFile,
    EncodedAnnotation, EncodedValue,
};
use crate::mutf8::cmp_mutf8_utf16;

/// Why writing failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriterError {
    /// An ID table is not in its required sort order.
    SortOrderViolation { table: &'static str },
    /// An index references an entry outside its table.
    IndexOutOfBounds { table: &'static str, index: u32 },
    /// A table exceeds the 64K capacity rule.
    DexIndexOverflow,
    /// The model carries a section the writer does not emit
    /// (link section or `hiddenapi_class_data_item`).
    UnsupportedDexFeature,
    /// A structure is internally inconsistent (duplicate member index,
    /// dangling try handler, bad visibility, and similar).
    Malformed { what: &'static str },
}

impl fmt::Display for WriterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SortOrderViolation { table } => {
                write!(f, "DEX table {table} violates sort order")
            }
            Self::IndexOutOfBounds { table, index } => {
                write!(f, "DEX index {index} out of bounds for {table}")
            }
            Self::DexIndexOverflow => write!(f, "DEX index capacity exceeded"),
            Self::UnsupportedDexFeature => write!(f, "DEX feature is not supported by the writer"),
            Self::Malformed { what } => write!(f, "malformed {what}"),
        }
    }
}

impl std::error::Error for WriterError {}

fn check(table: &'static str, index: u32, size: usize) -> Result<(), WriterError> {
    if index as usize >= size {
        return Err(WriterError::IndexOutOfBounds { table, index });
    }
    Ok(())
}

fn validate_tables(dex: &DexFile) -> Result<(), WriterError> {
    if dex.header.link_size != 0
        || dex
            .map_list
            .iter()
            .any(|item| !map_type::is_known(item.type_code))
    {
        // Hiddenapi and unmodeled sections would be dropped by the
        // rewrite; refuse rather than lose them silently.
        return Err(WriterError::UnsupportedDexFeature);
    }
    if dex.types.len() > crate::rules::MAX_INDEX_TABLE
        || dex.protos.len() > crate::rules::MAX_INDEX_TABLE
        || dex.fields.len() > crate::rules::MAX_INDEX_TABLE
        || dex.methods.len() > crate::rules::MAX_INDEX_TABLE
    {
        return Err(WriterError::DexIndexOverflow);
    }
    for pair in dex.strings.windows(2) {
        if cmp_mutf8_utf16(&pair[0].mutf8, &pair[1].mutf8)
            .map_err(|_| WriterError::Malformed { what: "string_ids" })?
            != std::cmp::Ordering::Less
        {
            return Err(WriterError::SortOrderViolation {
                table: "string_ids",
            });
        }
    }
    for (i, ty) in dex.types.iter().enumerate() {
        check("string_ids", ty.descriptor_idx, dex.strings.len())?;
        if i > 0 && dex.types[i - 1].descriptor_idx >= ty.descriptor_idx {
            return Err(WriterError::SortOrderViolation { table: "type_ids" });
        }
    }
    for (i, proto) in dex.protos.iter().enumerate() {
        check("string_ids", proto.shorty_idx, dex.strings.len())?;
        check("type_ids", proto.return_type_idx, dex.types.len())?;
        for &param in &proto.parameters {
            check("type_ids", u32::from(param), dex.types.len())?;
        }
        if i > 0 {
            let prev = &dex.protos[i - 1];
            if (prev.return_type_idx, &prev.parameters)
                >= (proto.return_type_idx, &proto.parameters)
            {
                return Err(WriterError::SortOrderViolation { table: "proto_ids" });
            }
        }
    }
    for (i, field) in dex.fields.iter().enumerate() {
        check("type_ids", u32::from(field.class_idx), dex.types.len())?;
        check("type_ids", u32::from(field.type_idx), dex.types.len())?;
        check("string_ids", field.name_idx, dex.strings.len())?;
        if i > 0 {
            let prev = &dex.fields[i - 1];
            if (prev.class_idx, prev.name_idx, prev.type_idx)
                >= (field.class_idx, field.name_idx, field.type_idx)
            {
                return Err(WriterError::SortOrderViolation { table: "field_ids" });
            }
        }
    }
    for (i, method) in dex.methods.iter().enumerate() {
        check("type_ids", u32::from(method.class_idx), dex.types.len())?;
        check("proto_ids", u32::from(method.proto_idx), dex.protos.len())?;
        check("string_ids", method.name_idx, dex.strings.len())?;
        if i > 0 {
            let prev = &dex.methods[i - 1];
            if (prev.class_idx, prev.name_idx, prev.proto_idx)
                >= (method.class_idx, method.name_idx, method.proto_idx)
            {
                return Err(WriterError::SortOrderViolation {
                    table: "method_ids",
                });
            }
        }
    }
    Ok(())
}

fn write_encoded_value(out: &mut Vec<u8>, value: &EncodedValue) {
    fn signed(out: &mut Vec<u8>, value_type: u8, value: i64) {
        let mut width = 1usize;
        while width < 8 {
            let shift = 64 - 8 * width as u32;
            if ((value << shift) >> shift) == value {
                break;
            }
            width += 1;
        }
        out.push(((width as u8 - 1) << 5) | value_type);
        out.extend_from_slice(&(value as u64).to_le_bytes()[..width]);
    }
    fn unsigned(out: &mut Vec<u8>, value_type: u8, value: u64) {
        let width = (8 - (value.leading_zeros() / 8) as usize).max(1);
        out.push(((width as u8 - 1) << 5) | value_type);
        out.extend_from_slice(&value.to_le_bytes()[..width]);
    }
    fn high_bytes(out: &mut Vec<u8>, value_type: u8, bits: u64, total: usize) {
        // Float/double payloads hold the most significant bytes; trim
        // trailing zero bytes from the low side.
        let bytes = bits.to_le_bytes();
        let mut width = total;
        while width > 1 && bytes[total - width] == 0 {
            width -= 1;
        }
        out.push(((width as u8 - 1) << 5) | value_type);
        out.extend_from_slice(&bytes[total - width..total]);
    }
    match value {
        EncodedValue::Byte(v) => signed(out, 0x00, i64::from(*v)),
        EncodedValue::Short(v) => signed(out, 0x02, i64::from(*v)),
        EncodedValue::Char(v) => unsigned(out, 0x03, u64::from(*v)),
        EncodedValue::Int(v) => signed(out, 0x04, i64::from(*v)),
        EncodedValue::Long(v) => signed(out, 0x06, *v),
        EncodedValue::Float(bits) => high_bytes(out, 0x10, u64::from(*bits), 4),
        EncodedValue::Double(bits) => high_bytes(out, 0x11, *bits, 8),
        EncodedValue::MethodType(idx) => unsigned(out, 0x15, u64::from(*idx)),
        EncodedValue::MethodHandle(idx) => unsigned(out, 0x16, u64::from(*idx)),
        EncodedValue::String(idx) => unsigned(out, 0x17, u64::from(*idx)),
        EncodedValue::Type(idx) => unsigned(out, 0x18, u64::from(*idx)),
        EncodedValue::Field(idx) => unsigned(out, 0x19, u64::from(*idx)),
        EncodedValue::Method(idx) => unsigned(out, 0x1a, u64::from(*idx)),
        EncodedValue::Enum(idx) => unsigned(out, 0x1b, u64::from(*idx)),
        EncodedValue::Array(values) => {
            out.push(0x1c);
            write_uleb128(out, values.len() as u32);
            for value in values {
                write_encoded_value(out, value);
            }
        }
        EncodedValue::Annotation(annotation) => {
            out.push(0x1d);
            write_encoded_annotation(out, annotation);
        }
        EncodedValue::Null => out.push(0x1e),
        EncodedValue::Boolean(v) => out.push(if *v { 0x3f } else { 0x1f }),
    }
}

fn write_encoded_annotation(out: &mut Vec<u8>, annotation: &EncodedAnnotation) {
    write_uleb128(out, annotation.type_idx);
    let mut elements: Vec<&(u32, EncodedValue)> = annotation.elements.iter().collect();
    elements.sort_by_key(|(name_idx, _)| *name_idx);
    write_uleb128(out, elements.len() as u32);
    for (name_idx, value) in elements {
        write_uleb128(out, *name_idx);
        write_encoded_value(out, value);
    }
}

fn encoded_array_bytes(values: &[EncodedValue]) -> Vec<u8> {
    let mut out = Vec::new();
    write_uleb128(&mut out, values.len() as u32);
    for value in values {
        write_encoded_value(&mut out, value);
    }
    out
}

fn debug_info_bytes(debug: &DebugInfo) -> Vec<u8> {
    let mut out = Vec::new();
    write_uleb128(&mut out, debug.line_start);
    write_uleb128(&mut out, debug.parameter_names.len() as u32);
    for name in &debug.parameter_names {
        write_uleb128p1(&mut out, *name);
    }
    for opcode in &debug.opcodes {
        match opcode {
            DebugOpcode::EndSequence => out.push(0x00),
            DebugOpcode::AdvancePc(delta) => {
                out.push(0x01);
                write_uleb128(&mut out, *delta);
            }
            DebugOpcode::AdvanceLine(delta) => {
                out.push(0x02);
                write_sleb128(&mut out, *delta);
            }
            DebugOpcode::StartLocal {
                register,
                name_idx,
                type_idx,
            } => {
                out.push(0x03);
                write_uleb128(&mut out, *register);
                write_uleb128p1(&mut out, *name_idx);
                write_uleb128p1(&mut out, *type_idx);
            }
            DebugOpcode::StartLocalExtended {
                register,
                name_idx,
                type_idx,
                sig_idx,
            } => {
                out.push(0x04);
                write_uleb128(&mut out, *register);
                write_uleb128p1(&mut out, *name_idx);
                write_uleb128p1(&mut out, *type_idx);
                write_uleb128p1(&mut out, *sig_idx);
            }
            DebugOpcode::EndLocal(register) => {
                out.push(0x05);
                write_uleb128(&mut out, *register);
            }
            DebugOpcode::RestartLocal(register) => {
                out.push(0x06);
                write_uleb128(&mut out, *register);
            }
            DebugOpcode::SetPrologueEnd => out.push(0x07),
            DebugOpcode::SetEpilogueBegin => out.push(0x08),
            DebugOpcode::SetFile(name_idx) => {
                out.push(0x09);
                write_uleb128p1(&mut out, *name_idx);
            }
            DebugOpcode::Special { opcode, .. } => out.push(*opcode),
        }
    }
    if !matches!(debug.opcodes.last(), Some(DebugOpcode::EndSequence)) {
        out.push(0x00);
    }
    out
}

fn code_item_bytes(code: &CodeItem, debug_info_off: u32) -> Result<Vec<u8>, WriterError> {
    if code.ins_size > code.registers_size {
        return Err(WriterError::Malformed { what: "code_item" });
    }
    // Serialize the handler list first so try entries can reference
    // the new handler offsets.
    let mut handler_list = Vec::new();
    write_uleb128(&mut handler_list, code.handlers.len() as u32);
    let mut handler_offsets: HashMap<u32, u16> = HashMap::new();
    for handler in &code.handlers {
        let new_offset = handler_list.len();
        let new_offset =
            u16::try_from(new_offset).map_err(|_| WriterError::Malformed { what: "code_item" })?;
        if handler_offsets.insert(handler.offset, new_offset).is_some() {
            return Err(WriterError::Malformed { what: "code_item" });
        }
        let pairs = handler.pairs.len() as i32;
        let size = if handler.catch_all_addr.is_some() {
            -pairs
        } else {
            pairs
        };
        write_sleb128(&mut handler_list, size);
        for (type_idx, addr) in &handler.pairs {
            write_uleb128(&mut handler_list, *type_idx);
            write_uleb128(&mut handler_list, *addr);
        }
        if let Some(addr) = handler.catch_all_addr {
            write_uleb128(&mut handler_list, addr);
        }
    }

    let mut out = Vec::new();
    for value in [
        code.registers_size,
        code.ins_size,
        code.outs_size,
        code.tries.len() as u16,
    ] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(&debug_info_off.to_le_bytes());
    out.extend_from_slice(&(code.insns.len() as u32).to_le_bytes());
    for insn in &code.insns {
        out.extend_from_slice(&insn.to_le_bytes());
    }
    if !code.tries.is_empty() {
        if code.insns.len() % 2 == 1 {
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        for item in &code.tries {
            let handler_off = handler_offsets
                .get(&u32::from(item.handler_off))
                .ok_or(WriterError::Malformed { what: "code_item" })?;
            out.extend_from_slice(&item.start_addr.to_le_bytes());
            out.extend_from_slice(&item.insn_count.to_le_bytes());
            out.extend_from_slice(&handler_off.to_le_bytes());
        }
        out.extend_from_slice(&handler_list);
    } else if !code.handlers.is_empty() {
        return Err(WriterError::Malformed { what: "code_item" });
    }
    Ok(out)
}

fn class_data_bytes(
    data: &ClassData,
    code_offsets: &HashMap<usize, u32>,
    method_positions: &HashMap<usize, usize>,
) -> Result<Vec<u8>, WriterError> {
    fn write_fields(
        out: &mut Vec<u8>,
        fields: &[crate::model::EncodedField],
    ) -> Result<(), WriterError> {
        let mut sorted: Vec<_> = fields.iter().collect();
        sorted.sort_by_key(|f| f.field_idx);
        let mut prev = 0u32;
        for (i, field) in sorted.iter().enumerate() {
            if i > 0 && field.field_idx <= prev {
                return Err(WriterError::Malformed {
                    what: "class_data_item",
                });
            }
            write_uleb128(out, field.field_idx - prev);
            write_uleb128(out, field.access_flags);
            prev = field.field_idx;
        }
        Ok(())
    }
    let mut out = Vec::new();
    write_uleb128(&mut out, data.static_fields.len() as u32);
    write_uleb128(&mut out, data.instance_fields.len() as u32);
    write_uleb128(&mut out, data.direct_methods.len() as u32);
    write_uleb128(&mut out, data.virtual_methods.len() as u32);
    write_fields(&mut out, &data.static_fields)?;
    write_fields(&mut out, &data.instance_fields)?;
    for methods in [&data.direct_methods, &data.virtual_methods] {
        let mut sorted: Vec<_> = methods.iter().collect();
        sorted.sort_by_key(|m| m.method_idx);
        let mut prev = 0u32;
        for (i, method) in sorted.iter().enumerate() {
            if i > 0 && method.method_idx <= prev {
                return Err(WriterError::Malformed {
                    what: "class_data_item",
                });
            }
            write_uleb128(&mut out, method.method_idx - prev);
            write_uleb128(&mut out, method.access_flags);
            let code_off = match &method.code {
                None => 0,
                Some(_) => {
                    let position = method_positions
                        .get(&(*method as *const _ as usize))
                        .ok_or(WriterError::Malformed {
                            what: "class_data_item",
                        })?;
                    *code_offsets.get(position).ok_or(WriterError::Malformed {
                        what: "class_data_item",
                    })?
                }
            };
            write_uleb128(&mut out, code_off);
            prev = method.method_idx;
        }
    }
    Ok(out)
}

struct Layout {
    bytes: Vec<u8>,
    map_entries: Vec<(u16, u32, u32)>, // type, size, offset
}

impl Layout {
    fn align4(&mut self) {
        while !self.bytes.len().is_multiple_of(4) {
            self.bytes.push(0);
        }
    }

    fn offset(&self) -> u32 {
        self.bytes.len() as u32
    }
}

/// Serialize a DEX model to bytes with recomputed layout, map list,
/// SHA-1 signature, and Adler-32 checksum. Output is deterministic
/// for a given model: identical data items are shared and every
/// section is emitted in model order.
pub fn write_dex(dex: &DexFile) -> Result<Vec<u8>, WriterError> {
    validate_tables(dex)?;
    if dex.class_data.len() != dex.class_defs.len() || dex.annotations.len() != dex.class_defs.len()
    {
        return Err(WriterError::Malformed { what: "class_defs" });
    }

    let mut layout = Layout {
        bytes: vec![0u8; HEADER_SIZE],
        map_entries: Vec::new(),
    };
    let table = |layout: &mut Layout, type_code: u16, size: usize, item_size: usize| -> u32 {
        if size == 0 {
            return 0;
        }
        let offset = layout.offset();
        layout
            .bytes
            .resize(layout.bytes.len() + size * item_size, 0);
        layout.map_entries.push((type_code, size as u32, offset));
        offset
    };
    let string_ids_off = table(&mut layout, map_type::STRING_ID_ITEM, dex.strings.len(), 4);
    let type_ids_off = table(&mut layout, map_type::TYPE_ID_ITEM, dex.types.len(), 4);
    let proto_ids_off = table(&mut layout, map_type::PROTO_ID_ITEM, dex.protos.len(), 12);
    let field_ids_off = table(&mut layout, map_type::FIELD_ID_ITEM, dex.fields.len(), 8);
    let method_ids_off = table(&mut layout, map_type::METHOD_ID_ITEM, dex.methods.len(), 8);
    let class_defs_off = table(
        &mut layout,
        map_type::CLASS_DEF_ITEM,
        dex.class_defs.len(),
        32,
    );
    let call_site_ids_off = table(
        &mut layout,
        map_type::CALL_SITE_ID_ITEM,
        dex.call_sites.len(),
        4,
    );
    let method_handles_off = table(
        &mut layout,
        map_type::METHOD_HANDLE_ITEM,
        dex.method_handles.len(),
        8,
    );
    let data_off = layout.offset();

    // String data, in string_id order.
    let mut string_offsets = Vec::with_capacity(dex.strings.len());
    for string in &dex.strings {
        string_offsets.push(layout.offset());
        write_uleb128(&mut layout.bytes, string.utf16_size);
        layout.bytes.extend_from_slice(&string.mutf8);
        layout.bytes.push(0);
    }
    if !dex.strings.is_empty() {
        layout.map_entries.push((
            map_type::STRING_DATA_ITEM,
            dex.strings.len() as u32,
            string_offsets[0],
        ));
    }

    // Type lists (proto parameters and interfaces), deduplicated.
    let mut type_lists: Vec<Vec<u16>> = Vec::new();
    for proto in &dex.protos {
        if !proto.parameters.is_empty() && !type_lists.contains(&proto.parameters) {
            type_lists.push(proto.parameters.clone());
        }
    }
    for def in &dex.class_defs {
        if !def.interfaces.is_empty() && !type_lists.contains(&def.interfaces) {
            type_lists.push(def.interfaces.clone());
        }
    }
    type_lists.sort();
    let mut type_list_offsets: HashMap<Vec<u16>, u32> = HashMap::new();
    for list in &type_lists {
        layout.align4();
        let offset = layout.offset();
        layout
            .bytes
            .extend_from_slice(&(list.len() as u32).to_le_bytes());
        for idx in list {
            layout.bytes.extend_from_slice(&idx.to_le_bytes());
        }
        type_list_offsets.insert(list.clone(), offset);
    }
    if !type_lists.is_empty() {
        let first = *type_list_offsets.values().min().expect("non-empty");
        layout
            .map_entries
            .push((map_type::TYPE_LIST, type_lists.len() as u32, first));
    }

    // Encoded arrays (static values and call sites), deduplicated.
    let mut encoded_arrays: HashMap<Vec<u8>, u32> = HashMap::new();
    let mut encoded_array = |layout: &mut Layout, values: &[EncodedValue]| -> u32 {
        let bytes = encoded_array_bytes(values);
        if let Some(offset) = encoded_arrays.get(&bytes) {
            return *offset;
        }
        let offset = layout.offset();
        layout.bytes.extend_from_slice(&bytes);
        encoded_arrays.insert(bytes, offset);
        offset
    };
    let mut static_value_offsets: Vec<u32> = Vec::with_capacity(dex.class_defs.len());
    for def in &dex.class_defs {
        static_value_offsets.push(match &def.static_values {
            None => 0,
            Some(values) => encoded_array(&mut layout, values),
        });
    }
    let mut call_site_offsets: Vec<u32> = Vec::with_capacity(dex.call_sites.len());
    for values in &dex.call_sites {
        call_site_offsets.push(encoded_array(&mut layout, values));
    }
    if !encoded_arrays.is_empty() {
        let first = *encoded_arrays.values().min().expect("non-empty");
        layout.map_entries.push((
            0x2005, // encoded_array_item
            encoded_arrays.len() as u32,
            first,
        ));
    }

    // Annotation items, sets, ref lists, directories.
    fn collect_sets<'a>(dex: &'a DexFile, out: &mut Vec<&'a AnnotationSet>) {
        for directory in dex.annotations.iter().flatten() {
            if let Some(set) = &directory.class_annotations {
                out.push(set);
            }
            for (_, set) in &directory.field_annotations {
                out.push(set);
            }
            for (_, set) in &directory.method_annotations {
                out.push(set);
            }
            for (_, sets) in &directory.parameter_annotations {
                for set in sets.iter().flatten() {
                    out.push(set);
                }
            }
        }
    }
    let mut all_sets = Vec::new();
    collect_sets(dex, &mut all_sets);
    let mut annotation_items: HashMap<Vec<u8>, u32> = HashMap::new();
    for set in &all_sets {
        for entry in &set.entries {
            if entry.visibility > 2 {
                return Err(WriterError::Malformed { what: "annotation" });
            }
            let mut bytes = vec![entry.visibility];
            write_encoded_annotation(&mut bytes, &entry.annotation);
            annotation_items.entry(bytes.clone()).or_insert_with(|| {
                let offset = layout.offset();
                layout.bytes.extend_from_slice(&bytes);
                offset
            });
        }
    }
    if !annotation_items.is_empty() {
        let first = *annotation_items.values().min().expect("non-empty");
        layout.map_entries.push((
            0x2004, // annotation_item
            annotation_items.len() as u32,
            first,
        ));
    }
    let set_bytes =
        |set: &AnnotationSet, items: &HashMap<Vec<u8>, u32>| -> Result<Vec<u8>, WriterError> {
            let mut entries: Vec<_> = set.entries.iter().collect();
            entries.sort_by_key(|entry| entry.annotation.type_idx);
            let mut out = Vec::new();
            out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            for entry in entries {
                let mut bytes = vec![entry.visibility];
                write_encoded_annotation(&mut bytes, &entry.annotation);
                let offset = items
                    .get(&bytes)
                    .ok_or(WriterError::Malformed { what: "annotation" })?;
                out.extend_from_slice(&offset.to_le_bytes());
            }
            Ok(out)
        };
    let mut annotation_sets: HashMap<Vec<u8>, u32> = HashMap::new();
    let mut set_offset = |layout: &mut Layout, set: &AnnotationSet| -> Result<u32, WriterError> {
        let bytes = set_bytes(set, &annotation_items)?;
        if let Some(offset) = annotation_sets.get(&bytes) {
            return Ok(*offset);
        }
        layout.align4();
        let offset = layout.offset();
        layout.bytes.extend_from_slice(&bytes);
        annotation_sets.insert(bytes, offset);
        Ok(offset)
    };
    // Resolve every set first so directories can reference them.
    let mut resolved_sets: HashMap<usize, u32> = HashMap::new();
    for set in &all_sets {
        let offset = set_offset(&mut layout, set)?;
        resolved_sets.insert(*set as *const _ as usize, offset);
    }
    if !annotation_sets.is_empty() {
        let first = *annotation_sets.values().min().expect("non-empty");
        layout.map_entries.push((
            0x1003, // annotation_set_item
            annotation_sets.len() as u32,
            first,
        ));
    }
    // Map-list sections must each occupy one contiguous run: the ART
    // verifier walks a section's items sequentially from its map
    // offset, so ref lists and directories are emitted as two
    // separate runs rather than interleaved per class.
    let mut ref_lists: HashMap<Vec<u8>, u32> = HashMap::new();
    let mut parameter_entries: Vec<Option<Vec<(u32, u32)>>> =
        Vec::with_capacity(dex.class_defs.len());
    for directory in &dex.annotations {
        let Some(directory) = directory else {
            parameter_entries.push(None);
            continue;
        };
        parameter_entries.push(Some(resolve_parameter_entries(
            &mut layout,
            directory,
            &resolved_sets,
            &mut ref_lists,
        )?));
    }
    let mut directory_offsets: Vec<u32> = Vec::with_capacity(dex.class_defs.len());
    for (directory, entries) in dex.annotations.iter().zip(&parameter_entries) {
        let (Some(directory), Some(entries)) = (directory, entries) else {
            directory_offsets.push(0);
            continue;
        };
        directory_offsets.push(write_directory(
            &mut layout,
            directory,
            &resolved_sets,
            entries,
        )?);
    }
    if !ref_lists.is_empty() {
        let first = *ref_lists.values().min().expect("non-empty");
        layout.map_entries.push((
            0x1002, // annotation_set_ref_list
            ref_lists.len() as u32,
            first,
        ));
    }
    let directory_count = directory_offsets.iter().filter(|&&o| o != 0).count();
    if directory_count > 0 {
        let first = *directory_offsets
            .iter()
            .filter(|&&o| o != 0)
            .min()
            .expect("non-empty");
        layout.map_entries.push((
            0x2006, // annotations_directory_item
            directory_count as u32,
            first,
        ));
    }

    // Debug info and code items, deduplicated by serialized form.
    let mut methods_in_order: Vec<&crate::model::EncodedMethod> = Vec::new();
    for data in dex.class_data.iter().flatten() {
        methods_in_order.extend(data.direct_methods.iter());
        methods_in_order.extend(data.virtual_methods.iter());
    }
    let method_positions: HashMap<usize, usize> = methods_in_order
        .iter()
        .enumerate()
        .map(|(i, method)| (*method as *const _ as usize, i))
        .collect();
    // Debug items form their own contiguous map section, emitted
    // before the code items that reference them.
    let mut debug_items: HashMap<Vec<u8>, u32> = HashMap::new();
    let mut debug_offsets: HashMap<usize, u32> = HashMap::new();
    for (position, method) in methods_in_order.iter().enumerate() {
        let Some(debug) = method
            .code
            .as_ref()
            .and_then(|code| code.debug_info.as_ref())
        else {
            continue;
        };
        let bytes = debug_info_bytes(debug);
        let offset = if let Some(offset) = debug_items.get(&bytes) {
            *offset
        } else {
            let offset = layout.offset();
            layout.bytes.extend_from_slice(&bytes);
            debug_items.insert(bytes, offset);
            offset
        };
        debug_offsets.insert(position, offset);
    }
    let mut code_items: HashMap<Vec<u8>, u32> = HashMap::new();
    let mut code_offsets: HashMap<usize, u32> = HashMap::new();
    for (position, method) in methods_in_order.iter().enumerate() {
        let Some(code) = &method.code else {
            continue;
        };
        let debug_off = debug_offsets.get(&position).copied().unwrap_or(0);
        let bytes = code_item_bytes(code, debug_off)?;
        let offset = if let Some(offset) = code_items.get(&bytes) {
            *offset
        } else {
            layout.align4();
            let offset = layout.offset();
            layout.bytes.extend_from_slice(&bytes);
            code_items.insert(bytes, offset);
            offset
        };
        code_offsets.insert(position, offset);
    }
    if !debug_items.is_empty() {
        let first = *debug_items.values().min().expect("non-empty");
        layout
            .map_entries
            .push((0x2003, debug_items.len() as u32, first)); // debug_info_item
    }
    if !code_items.is_empty() {
        let first = *code_items.values().min().expect("non-empty");
        layout
            .map_entries
            .push((map_type::CODE_ITEM, code_items.len() as u32, first));
    }

    // Class data.
    let mut class_data_items: HashMap<Vec<u8>, u32> = HashMap::new();
    let mut class_data_offsets: Vec<u32> = Vec::with_capacity(dex.class_defs.len());
    for data in &dex.class_data {
        let Some(data) = data else {
            class_data_offsets.push(0);
            continue;
        };
        let bytes = class_data_bytes(data, &code_offsets, &method_positions)?;
        let offset = if let Some(offset) = class_data_items.get(&bytes) {
            *offset
        } else {
            let offset = layout.offset();
            layout.bytes.extend_from_slice(&bytes);
            class_data_items.insert(bytes, offset);
            offset
        };
        class_data_offsets.push(offset);
    }
    if !class_data_items.is_empty() {
        let first = *class_data_items.values().min().expect("non-empty");
        layout.map_entries.push((
            map_type::CLASS_DATA_ITEM,
            class_data_items.len() as u32,
            first,
        ));
    }

    // Map list, sorted by offset, header entry first.
    layout.align4();
    let map_off = layout.offset();
    let mut entries: Vec<(u16, u32, u32)> = vec![(map_type::HEADER_ITEM, 1, 0)];
    entries.extend(layout.map_entries.iter().copied());
    entries.push((map_type::MAP_LIST, 1, map_off));
    entries.sort_by_key(|(_, _, offset)| *offset);
    layout
        .bytes
        .extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (type_code, size, offset) in &entries {
        layout.bytes.extend_from_slice(&type_code.to_le_bytes());
        layout.bytes.extend_from_slice(&0u16.to_le_bytes());
        layout.bytes.extend_from_slice(&size.to_le_bytes());
        layout.bytes.extend_from_slice(&offset.to_le_bytes());
    }

    // Backfill ID tables and class defs.
    let put_u32 = |bytes: &mut [u8], at: usize, value: u32| {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    let put_u16 = |bytes: &mut [u8], at: usize, value: u16| {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    };
    for (i, offset) in string_offsets.iter().enumerate() {
        put_u32(&mut layout.bytes, string_ids_off as usize + i * 4, *offset);
    }
    for (i, ty) in dex.types.iter().enumerate() {
        put_u32(
            &mut layout.bytes,
            type_ids_off as usize + i * 4,
            ty.descriptor_idx,
        );
    }
    for (i, proto) in dex.protos.iter().enumerate() {
        let base = proto_ids_off as usize + i * 12;
        put_u32(&mut layout.bytes, base, proto.shorty_idx);
        put_u32(&mut layout.bytes, base + 4, proto.return_type_idx);
        let parameters_off = if proto.parameters.is_empty() {
            0
        } else {
            type_list_offsets[&proto.parameters]
        };
        put_u32(&mut layout.bytes, base + 8, parameters_off);
    }
    for (i, field) in dex.fields.iter().enumerate() {
        let base = field_ids_off as usize + i * 8;
        put_u16(&mut layout.bytes, base, field.class_idx);
        put_u16(&mut layout.bytes, base + 2, field.type_idx);
        put_u32(&mut layout.bytes, base + 4, field.name_idx);
    }
    for (i, method) in dex.methods.iter().enumerate() {
        let base = method_ids_off as usize + i * 8;
        put_u16(&mut layout.bytes, base, method.class_idx);
        put_u16(&mut layout.bytes, base + 2, method.proto_idx);
        put_u32(&mut layout.bytes, base + 4, method.name_idx);
    }
    for (i, def) in dex.class_defs.iter().enumerate() {
        check("type_ids", def.class_idx, dex.types.len())?;
        if def.superclass_idx != NO_INDEX {
            check("type_ids", def.superclass_idx, dex.types.len())?;
        }
        if def.source_file_idx != NO_INDEX {
            check("string_ids", def.source_file_idx, dex.strings.len())?;
        }
        let base = class_defs_off as usize + i * 32;
        let interfaces_off = if def.interfaces.is_empty() {
            0
        } else {
            type_list_offsets[&def.interfaces]
        };
        for (slot, value) in [
            def.class_idx,
            def.access_flags,
            def.superclass_idx,
            interfaces_off,
            def.source_file_idx,
            directory_offsets[i],
            class_data_offsets[i],
            static_value_offsets[i],
        ]
        .into_iter()
        .enumerate()
        {
            put_u32(&mut layout.bytes, base + slot * 4, value);
        }
    }
    for (i, offset) in call_site_offsets.iter().enumerate() {
        put_u32(
            &mut layout.bytes,
            call_site_ids_off as usize + i * 4,
            *offset,
        );
    }
    for (i, handle) in dex.method_handles.iter().enumerate() {
        let base = method_handles_off as usize + i * 8;
        put_u16(&mut layout.bytes, base, handle.handle_type);
        put_u16(&mut layout.bytes, base + 4, handle.field_or_method_idx);
    }

    // Header, then signature, then checksum.
    let file_size = layout.bytes.len() as u32;
    let magic = format!("dex\n{:03}\0", dex.header.version);
    layout.bytes[0..8].copy_from_slice(magic.as_bytes());
    put_u32(&mut layout.bytes, 32, file_size);
    put_u32(&mut layout.bytes, 36, HEADER_SIZE as u32);
    put_u32(&mut layout.bytes, 40, ENDIAN_TAG);
    put_u32(&mut layout.bytes, 52, map_off);
    put_u32(&mut layout.bytes, 56, dex.strings.len() as u32);
    put_u32(&mut layout.bytes, 60, string_ids_off);
    put_u32(&mut layout.bytes, 64, dex.types.len() as u32);
    put_u32(&mut layout.bytes, 68, type_ids_off);
    put_u32(&mut layout.bytes, 72, dex.protos.len() as u32);
    put_u32(&mut layout.bytes, 76, proto_ids_off);
    put_u32(&mut layout.bytes, 80, dex.fields.len() as u32);
    put_u32(&mut layout.bytes, 84, field_ids_off);
    put_u32(&mut layout.bytes, 88, dex.methods.len() as u32);
    put_u32(&mut layout.bytes, 92, method_ids_off);
    put_u32(&mut layout.bytes, 96, dex.class_defs.len() as u32);
    put_u32(&mut layout.bytes, 100, class_defs_off);
    put_u32(&mut layout.bytes, 104, file_size - data_off);
    put_u32(&mut layout.bytes, 108, data_off);
    let signature = sha1(&layout.bytes[32..]);
    layout.bytes[12..32].copy_from_slice(&signature);
    let checksum = adler32(&layout.bytes[12..]);
    put_u32(&mut layout.bytes, 8, checksum);
    Ok(layout.bytes)
}

fn resolve_parameter_entries(
    layout: &mut Layout,
    directory: &AnnotationsDirectory,
    resolved_sets: &HashMap<usize, u32>,
    ref_lists: &mut HashMap<Vec<u8>, u32>,
) -> Result<Vec<(u32, u32)>, WriterError> {
    let set_off = |set: &AnnotationSet| -> Result<u32, WriterError> {
        resolved_sets
            .get(&(set as *const _ as usize))
            .copied()
            .ok_or(WriterError::Malformed { what: "annotation" })
    };
    let mut parameter_entries: Vec<(u32, u32)> = Vec::new();
    let mut parameters: Vec<_> = directory.parameter_annotations.iter().collect();
    parameters.sort_by_key(|(idx, _)| *idx);
    for (method_idx, sets) in parameters {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(sets.len() as u32).to_le_bytes());
        for set in sets {
            let offset = match set {
                None => 0,
                Some(set) => set_off(set)?,
            };
            bytes.extend_from_slice(&offset.to_le_bytes());
        }
        let offset = if let Some(offset) = ref_lists.get(&bytes) {
            *offset
        } else {
            layout.align4();
            let offset = layout.offset();
            layout.bytes.extend_from_slice(&bytes);
            ref_lists.insert(bytes, offset);
            offset
        };
        parameter_entries.push((*method_idx, offset));
    }
    Ok(parameter_entries)
}

fn write_directory(
    layout: &mut Layout,
    directory: &AnnotationsDirectory,
    resolved_sets: &HashMap<usize, u32>,
    parameter_entries: &[(u32, u32)],
) -> Result<u32, WriterError> {
    let set_off = |set: &AnnotationSet| -> Result<u32, WriterError> {
        resolved_sets
            .get(&(set as *const _ as usize))
            .copied()
            .ok_or(WriterError::Malformed { what: "annotation" })
    };
    let mut fields: Vec<_> = directory.field_annotations.iter().collect();
    fields.sort_by_key(|(idx, _)| *idx);
    let mut methods: Vec<_> = directory.method_annotations.iter().collect();
    methods.sort_by_key(|(idx, _)| *idx);

    layout.align4();
    let offset = layout.offset();
    let class_off = match &directory.class_annotations {
        None => 0,
        Some(set) => set_off(set)?,
    };
    for value in [
        class_off,
        fields.len() as u32,
        methods.len() as u32,
        parameter_entries.len() as u32,
    ] {
        layout.bytes.extend_from_slice(&value.to_le_bytes());
    }
    for (field_idx, set) in fields {
        layout.bytes.extend_from_slice(&field_idx.to_le_bytes());
        layout.bytes.extend_from_slice(&set_off(set)?.to_le_bytes());
    }
    for (method_idx, set) in methods {
        layout.bytes.extend_from_slice(&method_idx.to_le_bytes());
        layout.bytes.extend_from_slice(&set_off(set)?.to_le_bytes());
    }
    for (method_idx, ref_off) in parameter_entries {
        layout.bytes.extend_from_slice(&method_idx.to_le_bytes());
        layout.bytes.extend_from_slice(&ref_off.to_le_bytes());
    }
    Ok(offset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remap::{bridge_symbol_additions, bridge_symbols, remap_dex};
    use crate::stub::{generate_stub, StubSpec};

    #[test]
    fn encoded_values_use_minimal_width() {
        let cases: Vec<(EncodedValue, Vec<u8>)> = vec![
            (EncodedValue::Int(-5), vec![0x04, 0xfb]),
            (EncodedValue::Int(0x1234), vec![0x24, 0x34, 0x12]),
            // Index crossing a byte boundary widens to two bytes.
            (EncodedValue::String(0x0110), vec![0x37, 0x10, 0x01]),
            (EncodedValue::Float(0x3f80_0000), vec![0x30, 0x80, 0x3f]),
            (
                EncodedValue::Double(0x3ff0_0000_0000_0000),
                vec![0x31, 0xf0, 0x3f],
            ),
            (EncodedValue::Boolean(true), vec![0x3f]),
            (EncodedValue::Null, vec![0x1e]),
        ];
        for (value, expected) in cases {
            let mut out = Vec::new();
            write_encoded_value(&mut out, &value);
            assert_eq!(out, expected, "{value:?}");
        }
    }

    #[test]
    fn remapped_stub_dex_roundtrips_through_parser() {
        // Start from the remap fixture shape via a minimal parsed DEX,
        // inject bridge symbols, replace the method body with a stub,
        // write, and re-parse.
        let dex = crate::remap::tests_fixture();
        let mut outcome =
            remap_dex(&dex, &bridge_symbol_additions("Lcom/shield/rt/VmpRuntime;")).unwrap();
        let symbols = bridge_symbols(&outcome.dex, "Lcom/shield/rt/VmpRuntime;").unwrap();
        let run_idx = outcome
            .dex
            .methods
            .iter()
            .position(|m| outcome.dex.string(m.name_idx) == Some("run"))
            .unwrap() as u32;
        let return_type = outcome
            .dex
            .types
            .iter()
            .position(|t| outcome.dex.string(t.descriptor_idx) == Some("I"))
            .unwrap() as u32;
        let stub = generate_stub(
            &StubSpec {
                method_id: 3,
                is_static: false,
                parameters: vec![],
                return_descriptor: "I".to_string(),
                return_type_idx: Some(return_type),
            },
            &symbols,
        )
        .unwrap();
        let data = outcome.dex.class_data[0].as_mut().unwrap();
        let method = data
            .virtual_methods
            .iter_mut()
            .find(|m| m.method_idx == run_idx)
            .unwrap();
        method.code = Some(stub);

        let bytes = write_dex(&outcome.dex).unwrap();
        // Deterministic: writing the same model twice is identical.
        assert_eq!(bytes, write_dex(&outcome.dex).unwrap());
        let reparsed = DexFile::parse(&bytes).unwrap();
        assert_eq!(reparsed.strings.len(), outcome.dex.strings.len());
        assert_eq!(reparsed.types.len(), outcome.dex.types.len());
        assert_eq!(reparsed.methods.len(), outcome.dex.methods.len());
        assert_eq!(reparsed.class_defs.len(), 1);
        assert_eq!(reparsed.call_sites.len(), 1);
        assert_eq!(reparsed.method_handles.len(), 1);
        assert!(reparsed.class_defs[0].static_values.is_some());
        assert!(reparsed.annotations[0]
            .as_ref()
            .unwrap()
            .class_annotations
            .is_some());
        let code = reparsed.class_data[0].as_ref().unwrap().virtual_methods[0]
            .code
            .as_ref()
            .unwrap();
        // Stub invokes exec0J (parameterless int method) and
        // returns its narrowed result.
        assert!(code.insns.contains(&(symbols.exec0_methods[1] as u16)));
        assert_eq!(code.insns[code.insns.len() - 1], 0x000f);
        // Map list is present and sorted by offset.
        assert!(!reparsed.map_list.is_empty());
        for pair in reparsed.map_list.windows(2) {
            assert!(pair[0].offset <= pair[1].offset);
        }
    }

    #[test]
    fn odd_insns_with_tries_get_padding() {
        use crate::model::{CatchHandler, TryItem};
        let code = CodeItem {
            registers_size: 1,
            ins_size: 1,
            outs_size: 0,
            debug_info_off: 0,
            debug_info: None,
            insns: vec![0x000e, 0x000e, 0x000e],
            tries: vec![TryItem {
                start_addr: 0,
                insn_count: 3,
                handler_off: 1,
            }],
            handlers: vec![CatchHandler {
                offset: 1,
                pairs: vec![],
                catch_all_addr: Some(2),
            }],
        };
        let bytes = code_item_bytes(&code, 0).unwrap();
        // 16-byte header + 3 insns + 2-byte pad + 8-byte try + handler list.
        assert_eq!(&bytes[22..24], &[0, 0]);
        assert_eq!(bytes.len(), 16 + 6 + 2 + 8 + 3);
    }

    #[test]
    fn map_sections_are_contiguous_for_annotated_dex() {
        // Real dx-produced fixture: several classes carrying class,
        // field, method, and parameter annotations plus debug info.
        // The ART verifier walks each map section's items
        // sequentially from the section offset, so interleaving
        // ref lists with directories (or debug items with code
        // items) makes it misread the following item.
        let encoded = include_str!("test_fixtures/annotated.b64.txt");
        let mut bytes = Vec::new();
        let mut acc = 0u32;
        let mut nbits = 0;
        for c in encoded.bytes().filter(|b| !b.is_ascii_whitespace()) {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => break,
                _ => panic!("bad base64"),
            };
            acc = (acc << 6) | u32::from(v);
            nbits += 6;
            if nbits >= 8 {
                nbits -= 8;
                bytes.push((acc >> nbits) as u8);
            }
        }
        let dex = DexFile::parse(&bytes).unwrap();
        let outcome =
            remap_dex(&dex, &bridge_symbol_additions("Lcom/shield/rt/VmpRuntime;")).unwrap();
        let out = write_dex(&outcome.dex).unwrap();
        let reparsed = DexFile::parse(&out).unwrap();
        let u32_at = |off: usize| u32::from_le_bytes(out[off..off + 4].try_into().unwrap());
        // Walk annotations_directory_item section sequentially.
        let dir_entry = reparsed
            .map_list
            .iter()
            .find(|e| e.type_code == 0x2006)
            .unwrap();
        let mut pos = dir_entry.offset as usize;
        let mut walked = 0;
        while walked < dir_entry.size {
            let fields = u32_at(pos + 4) as usize;
            let methods = u32_at(pos + 8) as usize;
            let params = u32_at(pos + 12) as usize;
            assert!(fields < 1024 && methods < 1024 && params < 1024);
            for i in 0..params {
                let method_idx = u32_at(pos + 16 + (fields + methods + i) * 8);
                assert!((method_idx as usize) < reparsed.methods.len());
            }
            pos += 16 + (fields + methods + params) * 8;
            walked += 1;
        }
        assert_eq!(walked, 9);
        // Ref lists likewise form one run with no directory bytes
        // inside: every list size is a plausible parameter count.
        let ref_entry = reparsed
            .map_list
            .iter()
            .find(|e| e.type_code == 0x1002)
            .unwrap();
        let mut pos = ref_entry.offset as usize;
        for _ in 0..ref_entry.size {
            let size = u32_at(pos) as usize;
            assert!(size < 1024);
            pos += 4 + size * 4;
        }
        // Debug and code sections do not interleave.
        let debug_entry = reparsed
            .map_list
            .iter()
            .find(|e| e.type_code == 0x2003)
            .unwrap();
        let code_entry = reparsed
            .map_list
            .iter()
            .find(|e| e.type_code == map_type::CODE_ITEM)
            .unwrap();
        assert!(debug_entry.offset < code_entry.offset);
    }

    #[test]
    fn unsorted_tables_are_rejected() {
        let mut dex = crate::remap::tests_fixture();
        dex.strings.swap(0, 1);
        assert_eq!(
            write_dex(&dex).unwrap_err(),
            WriterError::SortOrderViolation {
                table: "string_ids"
            }
        );
    }
}
