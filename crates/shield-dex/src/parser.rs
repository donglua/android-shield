//! Read-only DEX parser for versions 35-40.
//!
//! Parses the header, map list, and the string/type/proto/field/method ID
//! tables plus `class_defs`, validating the format invariants from
//! `docs/shield-dex.md` section 2 that apply to those tables: checksum
//! and signature, index bounds, and sort order. Version 41
//! (multi-container format) is rejected explicitly.

use std::cmp::Ordering;
use std::fmt;

use crate::header::{parse_header, parse_map_list, read_u16, read_u32, NO_INDEX};
use crate::leb128::{read_sleb128, read_uleb128, Leb128Error};
use crate::model::{
    CatchHandler, ClassData, ClassDef, CodeItem, DexFile, EncodedField, EncodedMethod, FieldId,
    MethodId, ProtoId, StringId, TryItem, TypeId,
};
use crate::mutf8::{cmp_mutf8_utf16, decode_mutf8, utf16_len, Mutf8Error};

/// Errors returned by [`DexFile::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DexError {
    /// File does not start with the `dex\n` magic.
    BadMagic,
    /// DEX version outside the supported 35..=40 range (41 included).
    UnsupportedVersion(u32),
    /// `header_size` is not 0x70.
    BadHeaderSize(u32),
    /// `endian_tag` is not the standard little-endian tag.
    BadEndianTag(u32),
    /// Header `file_size` disagrees with the actual input length.
    FileSizeMismatch { header: u32, actual: usize },
    /// Stored SHA-1 signature does not match `bytes[32..]`.
    SignatureMismatch,
    /// Stored Adler-32 checksum does not match `bytes[12..]`.
    ChecksumMismatch,
    /// A read ran past the end of the file.
    Truncated { offset: usize },
    /// A table extends past the end of the file.
    TableOutOfBounds { table: &'static str },
    /// An index references an entry outside its table.
    IndexOutOfBounds { table: &'static str, index: u32 },
    /// A table violates its required sort order or contains a duplicate.
    SortOrderViolation { table: &'static str },
    /// `string_data_item` is malformed.
    BadStringData { offset: usize },
    /// `type_list` is malformed.
    BadTypeList { offset: usize },
    /// `class_data_item` is malformed (truncated, differential index
    /// overflow, or a member list that is not strictly ascending).
    BadClassData { offset: usize },
    /// `code_item` is malformed (misaligned, truncated, or a try/handler
    /// range outside the instruction stream).
    BadCodeItem { offset: usize },
    /// LEB128 decoding failed at the given offset.
    Leb128 { offset: usize, source: Leb128Error },
    /// MUTF-8 decoding failed.
    Mutf8(Mutf8Error),
}

impl fmt::Display for DexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DexError::BadMagic => write!(f, "bad DEX magic"),
            DexError::UnsupportedVersion(v) => write!(f, "unsupported DEX version {v}"),
            DexError::BadHeaderSize(s) => write!(f, "bad DEX header size {s:#x}"),
            DexError::BadEndianTag(t) => write!(f, "bad DEX endian tag {t:#010x}"),
            DexError::FileSizeMismatch { header, actual } => {
                write!(f, "DEX file_size {header} != actual length {actual}")
            }
            DexError::SignatureMismatch => write!(f, "DEX signature mismatch"),
            DexError::ChecksumMismatch => write!(f, "DEX checksum mismatch"),
            DexError::Truncated { offset } => write!(f, "truncated DEX at offset {offset}"),
            DexError::TableOutOfBounds { table } => {
                write!(f, "DEX table {table} extends past end of file")
            }
            DexError::IndexOutOfBounds { table, index } => {
                write!(f, "DEX index {index} out of bounds for {table}")
            }
            DexError::SortOrderViolation { table } => {
                write!(f, "DEX table {table} violates sort order")
            }
            DexError::BadStringData { offset } => {
                write!(f, "malformed string_data_item at offset {offset}")
            }
            DexError::BadTypeList { offset } => {
                write!(f, "malformed type_list at offset {offset}")
            }
            DexError::BadClassData { offset } => {
                write!(f, "malformed class_data_item at offset {offset}")
            }
            DexError::BadCodeItem { offset } => {
                write!(f, "malformed code_item at offset {offset}")
            }
            DexError::Leb128 { offset, source } => {
                write!(f, "LEB128 error at offset {offset}: {source}")
            }
            DexError::Mutf8(source) => write!(f, "MUTF-8 error: {source}"),
        }
    }
}

impl std::error::Error for DexError {}

impl From<Mutf8Error> for DexError {
    fn from(source: Mutf8Error) -> Self {
        DexError::Mutf8(source)
    }
}

fn table_range(
    bytes: &[u8],
    table: &'static str,
    offset: u32,
    size: u32,
    item_size: usize,
) -> Result<std::ops::Range<usize>, DexError> {
    if size == 0 {
        return Ok(0..0);
    }
    let start = offset as usize;
    let len = (size as usize)
        .checked_mul(item_size)
        .ok_or(DexError::TableOutOfBounds { table })?;
    let end = start
        .checked_add(len)
        .ok_or(DexError::TableOutOfBounds { table })?;
    if end > bytes.len() {
        return Err(DexError::TableOutOfBounds { table });
    }
    Ok(start..end)
}

fn check_index(table: &'static str, index: u32, size: usize) -> Result<(), DexError> {
    if index as usize >= size {
        return Err(DexError::IndexOutOfBounds { table, index });
    }
    Ok(())
}

fn parse_strings(bytes: &[u8], size: u32, offset: u32) -> Result<Vec<StringId>, DexError> {
    let range = table_range(bytes, "string_ids", offset, size, 4)?;
    let mut strings = Vec::with_capacity(size as usize);
    for i in 0..size as usize {
        let data_offset = read_u32(bytes, range.start + i * 4)?;
        strings.push(parse_string_data(bytes, data_offset)?);
    }
    for pair in strings.windows(2) {
        if cmp_mutf8_utf16(&pair[0].mutf8, &pair[1].mutf8)? != Ordering::Less {
            return Err(DexError::SortOrderViolation {
                table: "string_ids",
            });
        }
    }
    Ok(strings)
}

fn parse_string_data(bytes: &[u8], data_offset: u32) -> Result<StringId, DexError> {
    let offset = data_offset as usize;
    let (utf16_size, mut pos) =
        read_uleb128(bytes, offset).map_err(|source| DexError::Leb128 { offset, source })?;
    let start = pos;
    while pos < bytes.len() && bytes[pos] != 0 {
        pos += 1;
    }
    if pos >= bytes.len() {
        return Err(DexError::BadStringData { offset });
    }
    let mutf8 = bytes[start..pos].to_vec();
    if utf16_len(&mutf8)? != utf16_size as usize {
        return Err(DexError::BadStringData { offset });
    }
    let value = decode_mutf8(&mutf8)?;
    Ok(StringId {
        data_offset,
        utf16_size,
        mutf8,
        value,
    })
}

fn parse_types(
    bytes: &[u8],
    size: u32,
    offset: u32,
    string_count: usize,
) -> Result<Vec<TypeId>, DexError> {
    let range = table_range(bytes, "type_ids", offset, size, 4)?;
    let mut types = Vec::with_capacity(size as usize);
    for i in 0..size as usize {
        let descriptor_idx = read_u32(bytes, range.start + i * 4)?;
        check_index("string_ids", descriptor_idx, string_count)?;
        types.push(TypeId { descriptor_idx });
    }
    for pair in types.windows(2) {
        if pair[0].descriptor_idx >= pair[1].descriptor_idx {
            return Err(DexError::SortOrderViolation { table: "type_ids" });
        }
    }
    Ok(types)
}

fn parse_type_list(bytes: &[u8], offset: u32, type_count: usize) -> Result<Vec<u16>, DexError> {
    if offset == 0 {
        return Ok(Vec::new());
    }
    let base = offset as usize;
    let size = read_u32(bytes, base).map_err(|_| DexError::BadTypeList { offset: base })?;
    let mut list = Vec::with_capacity(size as usize);
    for i in 0..size as usize {
        let type_idx = read_u16(bytes, base + 4 + i * 2)
            .map_err(|_| DexError::BadTypeList { offset: base })?;
        check_index("type_ids", u32::from(type_idx), type_count)?;
        list.push(type_idx);
    }
    Ok(list)
}

fn parse_protos(
    bytes: &[u8],
    size: u32,
    offset: u32,
    string_count: usize,
    type_count: usize,
) -> Result<Vec<ProtoId>, DexError> {
    let range = table_range(bytes, "proto_ids", offset, size, 12)?;
    let mut protos = Vec::with_capacity(size as usize);
    for i in 0..size as usize {
        let base = range.start + i * 12;
        let shorty_idx = read_u32(bytes, base)?;
        let return_type_idx = read_u32(bytes, base + 4)?;
        let parameters_off = read_u32(bytes, base + 8)?;
        check_index("string_ids", shorty_idx, string_count)?;
        check_index("type_ids", return_type_idx, type_count)?;
        let parameters = parse_type_list(bytes, parameters_off, type_count)?;
        protos.push(ProtoId {
            shorty_idx,
            return_type_idx,
            parameters_off,
            parameters,
        });
    }
    for pair in protos.windows(2) {
        let key = |p: &ProtoId| (p.return_type_idx, p.parameters.clone());
        if key(&pair[0]) >= key(&pair[1]) {
            return Err(DexError::SortOrderViolation { table: "proto_ids" });
        }
    }
    Ok(protos)
}

fn parse_fields(
    bytes: &[u8],
    size: u32,
    offset: u32,
    string_count: usize,
    type_count: usize,
) -> Result<Vec<FieldId>, DexError> {
    let range = table_range(bytes, "field_ids", offset, size, 8)?;
    let mut fields = Vec::with_capacity(size as usize);
    for i in 0..size as usize {
        let base = range.start + i * 8;
        let field = FieldId {
            class_idx: read_u16(bytes, base)?,
            type_idx: read_u16(bytes, base + 2)?,
            name_idx: read_u32(bytes, base + 4)?,
        };
        check_index("type_ids", u32::from(field.class_idx), type_count)?;
        check_index("type_ids", u32::from(field.type_idx), type_count)?;
        check_index("string_ids", field.name_idx, string_count)?;
        fields.push(field);
    }
    for pair in fields.windows(2) {
        let key = |f: &FieldId| (f.class_idx, f.name_idx, f.type_idx);
        if key(&pair[0]) >= key(&pair[1]) {
            return Err(DexError::SortOrderViolation { table: "field_ids" });
        }
    }
    Ok(fields)
}

fn parse_methods(
    bytes: &[u8],
    size: u32,
    offset: u32,
    string_count: usize,
    type_count: usize,
    proto_count: usize,
) -> Result<Vec<MethodId>, DexError> {
    let range = table_range(bytes, "method_ids", offset, size, 8)?;
    let mut methods = Vec::with_capacity(size as usize);
    for i in 0..size as usize {
        let base = range.start + i * 8;
        let method = MethodId {
            class_idx: read_u16(bytes, base)?,
            proto_idx: read_u16(bytes, base + 2)?,
            name_idx: read_u32(bytes, base + 4)?,
        };
        check_index("type_ids", u32::from(method.class_idx), type_count)?;
        check_index("proto_ids", u32::from(method.proto_idx), proto_count)?;
        check_index("string_ids", method.name_idx, string_count)?;
        methods.push(method);
    }
    for pair in methods.windows(2) {
        let key = |m: &MethodId| (m.class_idx, m.name_idx, m.proto_idx);
        if key(&pair[0]) >= key(&pair[1]) {
            return Err(DexError::SortOrderViolation {
                table: "method_ids",
            });
        }
    }
    Ok(methods)
}

fn parse_class_defs(
    bytes: &[u8],
    size: u32,
    offset: u32,
    string_count: usize,
    type_count: usize,
) -> Result<Vec<ClassDef>, DexError> {
    let range = table_range(bytes, "class_defs", offset, size, 32)?;
    let mut class_defs = Vec::with_capacity(size as usize);
    for i in 0..size as usize {
        let base = range.start + i * 32;
        let class_def = ClassDef {
            class_idx: read_u32(bytes, base)?,
            access_flags: read_u32(bytes, base + 4)?,
            superclass_idx: read_u32(bytes, base + 8)?,
            interfaces_off: read_u32(bytes, base + 12)?,
            source_file_idx: read_u32(bytes, base + 16)?,
            annotations_off: read_u32(bytes, base + 20)?,
            class_data_off: read_u32(bytes, base + 24)?,
            static_values_off: read_u32(bytes, base + 28)?,
        };
        check_index("type_ids", class_def.class_idx, type_count)?;
        if class_def.superclass_idx != NO_INDEX {
            check_index("type_ids", class_def.superclass_idx, type_count)?;
        }
        if class_def.source_file_idx != NO_INDEX {
            check_index("string_ids", class_def.source_file_idx, string_count)?;
        }
        // Interfaces must resolve as a type_list when present.
        parse_type_list(bytes, class_def.interfaces_off, type_count)?;
        class_defs.push(class_def);
    }
    Ok(class_defs)
}

/// Cursor over a byte slice for LEB128-based data items. Reads past the
/// end surface as the caller's malformed-item error via `bad`.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    item_offset: usize,
}

impl Cursor<'_> {
    fn uleb(&mut self) -> Result<u32, DexError> {
        let offset = self.pos;
        let (value, next) = read_uleb128(self.bytes, offset)
            .map_err(|source| DexError::Leb128 { offset, source })?;
        self.pos = next;
        Ok(value)
    }

    fn sleb(&mut self) -> Result<i32, DexError> {
        let offset = self.pos;
        let (value, next) = read_sleb128(self.bytes, offset)
            .map_err(|source| DexError::Leb128 { offset, source })?;
        self.pos = next;
        Ok(value)
    }
}

fn parse_encoded_fields(
    cursor: &mut Cursor<'_>,
    count: u32,
    field_count: usize,
) -> Result<Vec<EncodedField>, DexError> {
    // Each entry needs at least two bytes; reject counts that cannot fit
    // before allocating.
    if count as usize > cursor.bytes.len().saturating_sub(cursor.pos) / 2 + 1 {
        return Err(DexError::BadClassData {
            offset: cursor.item_offset,
        });
    }
    let mut fields = Vec::with_capacity(count as usize);
    let mut idx: u32 = 0;
    for i in 0..count {
        let diff = cursor.uleb()?;
        if i > 0 && diff == 0 {
            return Err(DexError::BadClassData {
                offset: cursor.item_offset,
            });
        }
        idx = idx.checked_add(diff).ok_or(DexError::BadClassData {
            offset: cursor.item_offset,
        })?;
        check_index("field_ids", idx, field_count)?;
        let access_flags = cursor.uleb()?;
        fields.push(EncodedField {
            field_idx: idx,
            access_flags,
        });
    }
    Ok(fields)
}

/// Parse one `code_item` at `offset` (4-byte aligned per the format),
/// including the try table and `encoded_catch_handler_list` when present.
fn parse_code_item(bytes: &[u8], offset: u32, type_count: usize) -> Result<CodeItem, DexError> {
    let base = offset as usize;
    let bad = || DexError::BadCodeItem { offset: base };
    if offset % 4 != 0 {
        return Err(bad());
    }
    let registers_size = read_u16(bytes, base).map_err(|_| bad())?;
    let ins_size = read_u16(bytes, base + 2).map_err(|_| bad())?;
    let outs_size = read_u16(bytes, base + 4).map_err(|_| bad())?;
    let tries_size = read_u16(bytes, base + 6).map_err(|_| bad())?;
    let debug_info_off = read_u32(bytes, base + 8).map_err(|_| bad())?;
    let insns_size = read_u32(bytes, base + 12).map_err(|_| bad())?;
    if ins_size > registers_size {
        return Err(bad());
    }
    let insns_start = base + 16;
    let insns_end = insns_start
        .checked_add((insns_size as usize).checked_mul(2).ok_or_else(bad)?)
        .ok_or_else(bad)?;
    if insns_end > bytes.len() {
        return Err(bad());
    }
    let mut insns = Vec::with_capacity(insns_size as usize);
    for i in 0..insns_size as usize {
        insns.push(read_u16(bytes, insns_start + i * 2).map_err(|_| bad())?);
    }
    let mut tries = Vec::new();
    let mut handlers = Vec::new();
    if tries_size > 0 {
        // 2-byte padding when insns_size is odd.
        let mut pos = insns_end + if insns_size % 2 == 1 { 2 } else { 0 };
        let tries_end = pos.checked_add(tries_size as usize * 8).ok_or_else(bad)?;
        if tries_end > bytes.len() {
            return Err(bad());
        }
        for _ in 0..tries_size {
            let item = TryItem {
                start_addr: read_u32(bytes, pos).map_err(|_| bad())?,
                insn_count: read_u16(bytes, pos + 4).map_err(|_| bad())?,
                handler_off: read_u16(bytes, pos + 6).map_err(|_| bad())?,
            };
            if item.insn_count == 0
                || item
                    .start_addr
                    .checked_add(u32::from(item.insn_count))
                    .is_none_or(|end| end > insns_size)
            {
                return Err(bad());
            }
            tries.push(item);
            pos += 8;
        }
        let list_start = pos;
        let mut cursor = Cursor {
            bytes,
            pos,
            item_offset: base,
        };
        let handler_count = cursor.uleb()?;
        if handler_count as usize > bytes.len().saturating_sub(cursor.pos) + 1 {
            return Err(bad());
        }
        for _ in 0..handler_count {
            let handler_offset = (cursor.pos - list_start) as u32;
            let size = cursor.sleb()?;
            let pair_count = size.checked_abs().ok_or_else(bad)? as u32;
            if pair_count as usize > bytes.len().saturating_sub(cursor.pos) / 2 + 1 {
                return Err(bad());
            }
            let mut pairs = Vec::with_capacity(pair_count as usize);
            for _ in 0..pair_count {
                let type_idx = cursor.uleb()?;
                check_index("type_ids", type_idx, type_count)?;
                let addr = cursor.uleb()?;
                if addr >= insns_size {
                    return Err(bad());
                }
                pairs.push((type_idx, addr));
            }
            let catch_all_addr = if size <= 0 {
                let addr = cursor.uleb()?;
                if addr >= insns_size {
                    return Err(bad());
                }
                Some(addr)
            } else {
                None
            };
            handlers.push(CatchHandler {
                offset: handler_offset,
                pairs,
                catch_all_addr,
            });
        }
        for item in &tries {
            if !handlers
                .iter()
                .any(|h| h.offset == u32::from(item.handler_off))
            {
                return Err(bad());
            }
        }
    }
    Ok(CodeItem {
        registers_size,
        ins_size,
        outs_size,
        debug_info_off,
        insns,
        tries,
        handlers,
    })
}

fn parse_encoded_methods(
    cursor: &mut Cursor<'_>,
    count: u32,
    method_count: usize,
    type_count: usize,
) -> Result<Vec<EncodedMethod>, DexError> {
    // Each entry needs at least three bytes.
    if count as usize > cursor.bytes.len().saturating_sub(cursor.pos) / 3 + 1 {
        return Err(DexError::BadClassData {
            offset: cursor.item_offset,
        });
    }
    let mut methods = Vec::with_capacity(count as usize);
    let mut idx: u32 = 0;
    for i in 0..count {
        let diff = cursor.uleb()?;
        if i > 0 && diff == 0 {
            return Err(DexError::BadClassData {
                offset: cursor.item_offset,
            });
        }
        idx = idx.checked_add(diff).ok_or(DexError::BadClassData {
            offset: cursor.item_offset,
        })?;
        check_index("method_ids", idx, method_count)?;
        let access_flags = cursor.uleb()?;
        let code_off = cursor.uleb()?;
        let code = if code_off == 0 {
            None
        } else {
            Some(parse_code_item(cursor.bytes, code_off, type_count)?)
        };
        methods.push(EncodedMethod {
            method_idx: idx,
            access_flags,
            code_off,
            code,
        });
    }
    Ok(methods)
}

/// Parse one `class_data_item` at `offset`, resolving differential
/// indices and validating member index bounds and strict ascending order.
fn parse_class_data(
    bytes: &[u8],
    offset: u32,
    field_count: usize,
    method_count: usize,
    type_count: usize,
) -> Result<ClassData, DexError> {
    let mut cursor = Cursor {
        bytes,
        pos: offset as usize,
        item_offset: offset as usize,
    };
    let static_fields_size = cursor.uleb()?;
    let instance_fields_size = cursor.uleb()?;
    let direct_methods_size = cursor.uleb()?;
    let virtual_methods_size = cursor.uleb()?;
    Ok(ClassData {
        static_fields: parse_encoded_fields(&mut cursor, static_fields_size, field_count)?,
        instance_fields: parse_encoded_fields(&mut cursor, instance_fields_size, field_count)?,
        direct_methods: parse_encoded_methods(
            &mut cursor,
            direct_methods_size,
            method_count,
            type_count,
        )?,
        virtual_methods: parse_encoded_methods(
            &mut cursor,
            virtual_methods_size,
            method_count,
            type_count,
        )?,
    })
}

impl DexFile {
    /// Parse a DEX file from its raw bytes.
    pub fn parse(bytes: &[u8]) -> Result<DexFile, DexError> {
        let header = parse_header(bytes)?;
        let map_list = parse_map_list(bytes, header.map_off)?;
        let strings = parse_strings(bytes, header.string_ids_size, header.string_ids_off)?;
        let types = parse_types(
            bytes,
            header.type_ids_size,
            header.type_ids_off,
            strings.len(),
        )?;
        let protos = parse_protos(
            bytes,
            header.proto_ids_size,
            header.proto_ids_off,
            strings.len(),
            types.len(),
        )?;
        let fields = parse_fields(
            bytes,
            header.field_ids_size,
            header.field_ids_off,
            strings.len(),
            types.len(),
        )?;
        let methods = parse_methods(
            bytes,
            header.method_ids_size,
            header.method_ids_off,
            strings.len(),
            types.len(),
            protos.len(),
        )?;
        let class_defs = parse_class_defs(
            bytes,
            header.class_defs_size,
            header.class_defs_off,
            strings.len(),
            types.len(),
        )?;
        let class_data = class_defs
            .iter()
            .map(|def| {
                if def.class_data_off == 0 {
                    Ok(None)
                } else {
                    parse_class_data(
                        bytes,
                        def.class_data_off,
                        fields.len(),
                        methods.len(),
                        types.len(),
                    )
                    .map(Some)
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(DexFile::new(
            header,
            map_list,
            strings,
            types,
            protos,
            fields,
            methods,
            class_defs,
            class_data,
            bytes.to_vec(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::{adler32, sha1, ENDIAN_TAG, HEADER_SIZE};
    use crate::leb128::{write_sleb128, write_uleb128};
    use crate::mutf8::encode_mutf8;

    /// Build a minimal valid DEX with two strings, two types, one proto,
    /// one field, one method, and one class_def.
    fn minimal_dex(version: u32) -> Vec<u8> {
        // Strings sorted by UTF-16 code units: "I" < "Lcom/example/A;" < "V"
        // < "value" is false ('V' < 'v'), so order: I, Lcom/example/A;, V, value.
        let strings = ["I", "Lcom/example/A;", "V", "value"];
        let mut bytes = vec![0u8; HEADER_SIZE];

        let string_ids_off = bytes.len() as u32;
        bytes.resize(bytes.len() + strings.len() * 4, 0);
        let type_ids_off = bytes.len() as u32;
        // type 0 -> string 0 ("I"), type 1 -> string 1 ("Lcom/example/A;")
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        let proto_ids_off = bytes.len() as u32;
        // shorty "V" (string 2), return type 0 ("I"), no parameters.
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        let field_ids_off = bytes.len() as u32;
        bytes.extend_from_slice(&1u16.to_le_bytes()); // class_idx
        bytes.extend_from_slice(&0u16.to_le_bytes()); // type_idx
        bytes.extend_from_slice(&3u32.to_le_bytes()); // name_idx "value"
        let method_ids_off = bytes.len() as u32;
        bytes.extend_from_slice(&1u16.to_le_bytes()); // class_idx
        bytes.extend_from_slice(&0u16.to_le_bytes()); // proto_idx
        bytes.extend_from_slice(&3u32.to_le_bytes()); // name_idx "value"
        let class_defs_off = bytes.len() as u32;
        for value in [1u32, 0x1, NO_INDEX, 0, NO_INDEX, 0, 0, 0] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        let data_off = bytes.len() as u32;
        let mut string_offsets = Vec::new();
        for s in strings {
            string_offsets.push(bytes.len() as u32);
            write_uleb128(&mut bytes, s.encode_utf16().count() as u32);
            bytes.extend_from_slice(&encode_mutf8(s));
            bytes.push(0);
        }
        for (i, offset) in string_offsets.iter().enumerate() {
            let at = string_ids_off as usize + i * 4;
            bytes[at..at + 4].copy_from_slice(&offset.to_le_bytes());
        }

        let file_size = bytes.len() as u32;
        let magic = format!("dex\n{version:03}\0");
        bytes[0..8].copy_from_slice(magic.as_bytes());
        let put = |bytes: &mut Vec<u8>, offset: usize, value: u32| {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        };
        put(&mut bytes, 32, file_size);
        put(&mut bytes, 36, HEADER_SIZE as u32);
        put(&mut bytes, 40, ENDIAN_TAG);
        put(&mut bytes, 52, 0); // map_off
        put(&mut bytes, 56, strings.len() as u32);
        put(&mut bytes, 60, string_ids_off);
        put(&mut bytes, 64, 2);
        put(&mut bytes, 68, type_ids_off);
        put(&mut bytes, 72, 1);
        put(&mut bytes, 76, proto_ids_off);
        put(&mut bytes, 80, 1);
        put(&mut bytes, 84, field_ids_off);
        put(&mut bytes, 88, 1);
        put(&mut bytes, 92, method_ids_off);
        put(&mut bytes, 96, 1);
        put(&mut bytes, 100, class_defs_off);
        put(&mut bytes, 104, file_size - data_off);
        put(&mut bytes, 108, data_off);
        let signature = sha1(&bytes[32..]);
        bytes[12..32].copy_from_slice(&signature);
        let checksum = adler32(&bytes[12..]);
        put(&mut bytes, 8, checksum);
        bytes
    }

    #[test]
    fn parses_minimal_dex() {
        let dex = DexFile::parse(&minimal_dex(35)).unwrap();
        assert_eq!(dex.header.version, 35);
        assert_eq!(dex.strings.len(), 4);
        assert_eq!(dex.string(1), Some("Lcom/example/A;"));
        assert_eq!(dex.type_descriptor(1), Some("Lcom/example/A;"));
        assert_eq!(dex.protos[0].return_type_idx, 0);
        assert!(dex.protos[0].parameters.is_empty());
        assert_eq!(dex.fields[0].name_idx, 3);
        assert_eq!(dex.methods[0].proto_idx, 0);
        assert_eq!(dex.class_defs[0].class_idx, 1);
        assert_eq!(dex.class_defs[0].superclass_idx, NO_INDEX);
    }

    #[test]
    fn accepts_versions_35_to_40() {
        for version in 35..=40 {
            assert!(DexFile::parse(&minimal_dex(version)).is_ok(), "v{version}");
        }
    }

    #[test]
    fn rejects_version_41() {
        assert_eq!(
            DexFile::parse(&minimal_dex(41)),
            Err(DexError::UnsupportedVersion(41))
        );
    }

    #[test]
    fn rejects_bad_magic_and_truncation() {
        let mut bytes = minimal_dex(35);
        bytes[0] = b'X';
        assert_eq!(DexFile::parse(&bytes), Err(DexError::BadMagic));
        assert_eq!(
            DexFile::parse(&minimal_dex(35)[..40]),
            Err(DexError::Truncated { offset: 0 })
        );
    }

    #[test]
    fn rejects_corrupted_body() {
        let mut bytes = minimal_dex(35);
        let last = bytes.len() - 2;
        bytes[last] ^= 0xff;
        assert_eq!(DexFile::parse(&bytes), Err(DexError::SignatureMismatch));
    }

    #[test]
    fn rejects_checksum_mismatch() {
        let mut bytes = minimal_dex(35);
        bytes[8] ^= 0xff;
        assert_eq!(DexFile::parse(&bytes), Err(DexError::ChecksumMismatch));
    }

    fn class_data_bytes() -> Vec<u8> {
        // 1 static field (idx 2), 2 instance fields (idx 0, 3),
        // 1 direct method (idx 1, code_off 0x100), 0 virtual methods.
        let mut bytes = Vec::new();
        for value in [1u32, 2, 1, 0] {
            write_uleb128(&mut bytes, value);
        }
        for value in [2u32, 0x19] {
            write_uleb128(&mut bytes, value);
        }
        for value in [0u32, 0x1, 3, 0x2] {
            write_uleb128(&mut bytes, value);
        }
        for value in [1u32, 0x9, 0] {
            write_uleb128(&mut bytes, value);
        }
        bytes
    }

    #[test]
    fn parses_class_data_differential_indices() {
        let data = parse_class_data(&class_data_bytes(), 0, 4, 2, 2).unwrap();
        assert_eq!(data.static_fields[0].field_idx, 2);
        assert_eq!(data.static_fields[0].access_flags, 0x19);
        assert_eq!(data.instance_fields[0].field_idx, 0);
        assert_eq!(data.instance_fields[1].field_idx, 3);
        assert_eq!(data.direct_methods[0].method_idx, 1);
        assert_eq!(data.direct_methods[0].code_off, 0);
        assert!(data.direct_methods[0].code.is_none());
        assert!(data.virtual_methods.is_empty());
    }

    #[test]
    fn rejects_class_data_non_ascending_and_overflow() {
        // Second instance field repeats the first index (diff 0).
        let mut bytes = Vec::new();
        for value in [0u32, 2, 0, 0, 1, 0x1, 0, 0x2] {
            write_uleb128(&mut bytes, value);
        }
        assert_eq!(
            parse_class_data(&bytes, 0, 4, 2, 2),
            Err(DexError::BadClassData { offset: 0 })
        );
        // Differential index overflows u32.
        let mut bytes = Vec::new();
        for value in [0u32, 2, 0, 0, u32::MAX, 0x1, 1, 0x2] {
            write_uleb128(&mut bytes, value);
        }
        assert_eq!(
            parse_class_data(&bytes, 0, usize::MAX, 2, 2),
            Err(DexError::BadClassData { offset: 0 })
        );
    }

    #[test]
    fn rejects_class_data_index_out_of_bounds_and_truncation() {
        let bytes = class_data_bytes();
        assert_eq!(
            parse_class_data(&bytes, 0, 2, 2, 2),
            Err(DexError::IndexOutOfBounds {
                table: "field_ids",
                index: 2
            })
        );
        assert!(matches!(
            parse_class_data(&bytes[..bytes.len() - 1], 0, 4, 2, 2),
            Err(DexError::Leb128 { .. })
        ));
        // Absurd member count is rejected before allocation.
        let mut bytes = Vec::new();
        for value in [u32::MAX, 0, 0, 0] {
            write_uleb128(&mut bytes, value);
        }
        assert_eq!(
            parse_class_data(&bytes, 0, 4, 2, 2),
            Err(DexError::BadClassData { offset: 0 })
        );
    }
    fn code_item_bytes() -> Vec<u8> {
        let mut bytes = Vec::new();
        for value in [3u16, 1, 1, 1] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off
        bytes.extend_from_slice(&3u32.to_le_bytes()); // insns_size (odd)
        for insn in [0x0012u16, 0x000e, 0x0000] {
            bytes.extend_from_slice(&insn.to_le_bytes());
        }
        bytes.extend_from_slice(&0u16.to_le_bytes()); // padding
        bytes.extend_from_slice(&0u32.to_le_bytes()); // try start_addr
        bytes.extend_from_slice(&2u16.to_le_bytes()); // insn_count
        bytes.extend_from_slice(&1u16.to_le_bytes()); // handler_off
        write_uleb128(&mut bytes, 1); // handler list size
        write_sleb128(&mut bytes, -1); // 1 pair + catch_all
        write_uleb128(&mut bytes, 1); // type_idx
        write_uleb128(&mut bytes, 2); // handler addr
        write_uleb128(&mut bytes, 1); // catch_all addr
        bytes
    }

    #[test]
    fn parses_code_item_with_try_and_handlers() {
        let code = parse_code_item(&code_item_bytes(), 0, 2).unwrap();
        assert_eq!(code.registers_size, 3);
        assert_eq!(code.insns, vec![0x0012, 0x000e, 0x0000]);
        assert_eq!(code.tries.len(), 1);
        assert_eq!(code.handlers[0].offset, 1);
        assert_eq!(code.handlers[0].pairs, vec![(1, 2)]);
        assert_eq!(code.handlers[0].catch_all_addr, Some(1));
    }

    #[test]
    fn rejects_code_item_misaligned_truncated_and_bad_ranges() {
        let bytes = code_item_bytes();
        assert_eq!(
            parse_code_item(&bytes, 2, 2),
            Err(DexError::BadCodeItem { offset: 2 })
        );
        assert_eq!(
            parse_code_item(&bytes[..20], 0, 2),
            Err(DexError::BadCodeItem { offset: 0 })
        );
        // try range past the instruction stream
        let mut bad = bytes.clone();
        bad[16 + 6 + 2 + 4] = 9; // insn_count low byte
        assert_eq!(
            parse_code_item(&bad, 0, 2),
            Err(DexError::BadCodeItem { offset: 0 })
        );
        // handler_off pointing nowhere
        let mut bad = bytes.clone();
        bad[16 + 6 + 2 + 6] = 7;
        assert_eq!(
            parse_code_item(&bad, 0, 2),
            Err(DexError::BadCodeItem { offset: 0 })
        );
        // catch type index out of bounds
        assert_eq!(
            parse_code_item(&bytes, 0, 1),
            Err(DexError::IndexOutOfBounds {
                table: "type_ids",
                index: 1
            })
        );
    }
}
