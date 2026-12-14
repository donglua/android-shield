//! Read-only DEX parser for versions 35-40.
//!
//! Parses the header, map list, and the string/type/proto/field/method ID
//! tables plus `class_defs`, validating the format invariants from
//! `docs/shield-dex.md` section 2 that apply to those tables: checksum
//! and signature, index bounds, and sort order. Version 41
//! (multi-container format) is rejected explicitly.

use std::cmp::Ordering;
use std::fmt;

use crate::header::{map_type, parse_header, parse_map_list, read_u16, read_u32, NO_INDEX};
use crate::leb128::{read_sleb128, read_uleb128, read_uleb128p1, Leb128Error};
use crate::model::{
    AnnotationItem, AnnotationSet, AnnotationsDirectory, CatchHandler, ClassData, ClassDef,
    CodeItem, DebugInfo, DebugOpcode, DexFile, EncodedAnnotation, EncodedField, EncodedMethod,
    EncodedValue, FieldId, MethodHandle, MethodId, ProtoId, StringId, TryItem, TypeId,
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
    /// Annotation structures (`annotations_directory_item`,
    /// `annotation_set_item`, `annotation_item`, `encoded_value`) are
    /// malformed.
    BadAnnotation { offset: usize },
    /// `debug_info_item` is malformed.
    BadDebugInfo { offset: usize },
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
            DexError::BadAnnotation { offset } => {
                write!(f, "malformed annotation at offset {offset}")
            }
            DexError::BadDebugInfo { offset } => {
                write!(f, "malformed debug_info_item at offset {offset}")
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

/// Table sizes used for index bounds checks in data-section parsing.
#[derive(Debug, Clone, Copy)]
struct IndexCounts {
    strings: usize,
    types: usize,
    fields: usize,
    methods: usize,
    protos: usize,
    method_handles: usize,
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
    if size as usize > bytes.len().saturating_sub(base + 4) / 2 {
        return Err(DexError::BadTypeList { offset: base });
    }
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
    counts: IndexCounts,
) -> Result<Vec<ClassDef>, DexError> {
    let range = table_range(bytes, "class_defs", offset, size, 32)?;
    let mut class_defs = Vec::with_capacity(size as usize);
    for i in 0..size as usize {
        let base = range.start + i * 32;
        let interfaces_off = read_u32(bytes, base + 12)?;
        let static_values_off = read_u32(bytes, base + 28)?;
        let class_def = ClassDef {
            class_idx: read_u32(bytes, base)?,
            access_flags: read_u32(bytes, base + 4)?,
            superclass_idx: read_u32(bytes, base + 8)?,
            interfaces_off,
            interfaces: parse_type_list(bytes, interfaces_off, counts.types)?,
            source_file_idx: read_u32(bytes, base + 16)?,
            annotations_off: read_u32(bytes, base + 20)?,
            class_data_off: read_u32(bytes, base + 24)?,
            static_values_off,
            static_values: if static_values_off == 0 {
                None
            } else {
                Some(parse_encoded_array(bytes, static_values_off, counts)?)
            },
        };
        check_index("type_ids", class_def.class_idx, counts.types)?;
        if class_def.superclass_idx != NO_INDEX {
            check_index("type_ids", class_def.superclass_idx, counts.types)?;
        }
        if class_def.source_file_idx != NO_INDEX {
            check_index("string_ids", class_def.source_file_idx, counts.strings)?;
        }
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

    fn ulebp1(&mut self) -> Result<Option<u32>, DexError> {
        let offset = self.pos;
        let (value, next) = read_uleb128p1(self.bytes, offset)
            .map_err(|source| DexError::Leb128 { offset, source })?;
        self.pos = next;
        Ok(value)
    }

    fn byte(&mut self) -> Result<u8, DexError> {
        let value = *self
            .bytes
            .get(self.pos)
            .ok_or(DexError::Truncated { offset: self.pos })?;
        self.pos += 1;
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

const MAX_ENCODED_DEPTH: usize = 64;

fn parse_encoded_value(
    cursor: &mut Cursor<'_>,
    counts: IndexCounts,
    depth: usize,
) -> Result<EncodedValue, DexError> {
    let item_offset = cursor.item_offset;
    let bad = move || DexError::BadAnnotation {
        offset: item_offset,
    };
    if depth > MAX_ENCODED_DEPTH {
        return Err(bad());
    }
    let header = cursor.byte().map_err(|_| bad())?;
    let value_arg = (header >> 5) as usize;
    let value_type = header & 0x1f;
    // value_arg is the payload byte count minus one; each type has a
    // spec maximum. Wider payloads would truncate narrow types and
    // underflow the float/double shifts below.
    let max_value_arg = match value_type {
        0x00 => 0,        // byte
        0x02 | 0x03 => 1, // short, char
        0x04 | 0x10 => 3, // int, float
        0x06 | 0x11 => 7, // long, double
        0x15..=0x1b => 3, // index types
        _ => 7,
    };
    if value_arg > max_value_arg {
        return Err(bad());
    }
    // Raw little-endian payload of value_arg + 1 bytes.
    let raw = |cursor: &mut Cursor<'_>| -> Result<u64, DexError> {
        let mut value: u64 = 0;
        for i in 0..=value_arg {
            value |= u64::from(cursor.byte().map_err(|_| bad())?) << (8 * i);
        }
        Ok(value)
    };
    let signed = |raw: u64| -> i64 {
        let shift: u32 = 64 - 8 * (value_arg as u32 + 1);
        ((raw << shift) as i64) >> shift
    };
    let index =
        |cursor: &mut Cursor<'_>, table: &'static str, size: usize| -> Result<u32, DexError> {
            let value = raw(cursor)?;
            let idx = u32::try_from(value).map_err(|_| bad())?;
            check_index(table, idx, size)?;
            Ok(idx)
        };
    Ok(match value_type {
        0x00 => EncodedValue::Byte(signed(raw(cursor)?) as i8),
        0x02 => EncodedValue::Short(signed(raw(cursor)?) as i16),
        0x03 => EncodedValue::Char(raw(cursor)? as u16),
        0x04 => EncodedValue::Int(signed(raw(cursor)?) as i32),
        0x06 => EncodedValue::Long(signed(raw(cursor)?)),
        // Float/double payloads hold the most significant bytes.
        0x10 => EncodedValue::Float((raw(cursor)? << (32 - 8 * (value_arg + 1))) as u32),
        0x11 => EncodedValue::Double(raw(cursor)? << (64 - 8 * (value_arg + 1))),
        0x15 => EncodedValue::MethodType(index(cursor, "proto_ids", counts.protos)?),
        0x16 => EncodedValue::MethodHandle(index(cursor, "method_handles", counts.method_handles)?),
        0x17 => EncodedValue::String(index(cursor, "string_ids", counts.strings)?),
        0x18 => EncodedValue::Type(index(cursor, "type_ids", counts.types)?),
        0x19 => EncodedValue::Field(index(cursor, "field_ids", counts.fields)?),
        0x1a => EncodedValue::Method(index(cursor, "method_ids", counts.methods)?),
        0x1b => EncodedValue::Enum(index(cursor, "field_ids", counts.fields)?),
        0x1c => {
            if value_arg != 0 {
                return Err(bad());
            }
            let size = cursor.uleb()?;
            if size as usize > cursor.bytes.len().saturating_sub(cursor.pos) + 1 {
                return Err(bad());
            }
            let mut values = Vec::with_capacity(size as usize);
            for _ in 0..size {
                values.push(parse_encoded_value(cursor, counts, depth + 1)?);
            }
            EncodedValue::Array(values)
        }
        0x1d => {
            if value_arg != 0 {
                return Err(bad());
            }
            EncodedValue::Annotation(Box::new(parse_encoded_annotation(
                cursor,
                counts,
                depth + 1,
            )?))
        }
        0x1e => {
            if value_arg != 0 {
                return Err(bad());
            }
            EncodedValue::Null
        }
        0x1f => match value_arg {
            0 => EncodedValue::Boolean(false),
            1 => EncodedValue::Boolean(true),
            _ => return Err(bad()),
        },
        _ => return Err(bad()),
    })
}

fn parse_encoded_array(
    bytes: &[u8],
    offset: u32,
    counts: IndexCounts,
) -> Result<Vec<EncodedValue>, DexError> {
    let mut cursor = Cursor {
        bytes,
        pos: offset as usize,
        item_offset: offset as usize,
    };
    let size = cursor.uleb()?;
    if size as usize > bytes.len().saturating_sub(cursor.pos) + 1 {
        return Err(DexError::BadAnnotation {
            offset: offset as usize,
        });
    }
    let mut values = Vec::with_capacity(size as usize);
    for _ in 0..size {
        values.push(parse_encoded_value(&mut cursor, counts, 0)?);
    }
    Ok(values)
}

fn map_section(
    map_list: &[crate::header::MapItem],
    type_code: u16,
) -> Result<Option<crate::header::MapItem>, DexError> {
    let mut found = None;
    for item in map_list.iter().filter(|item| item.type_code == type_code) {
        if found.replace(*item).is_some() {
            return Err(DexError::TableOutOfBounds { table: "map_list" });
        }
    }
    Ok(found)
}

fn parse_call_sites(
    bytes: &[u8],
    map_list: &[crate::header::MapItem],
    counts: IndexCounts,
) -> Result<Vec<Vec<EncodedValue>>, DexError> {
    let Some(item) = map_section(map_list, map_type::CALL_SITE_ID_ITEM)? else {
        return Ok(Vec::new());
    };
    if !item.offset.is_multiple_of(4) {
        return Err(DexError::BadAnnotation {
            offset: item.offset as usize,
        });
    }
    let range = table_range(bytes, "call_site_ids", item.offset, item.size, 4)?;
    let mut call_sites = Vec::with_capacity(item.size as usize);
    for i in 0..item.size as usize {
        let offset = read_u32(bytes, range.start + i * 4)?;
        call_sites.push(parse_encoded_array(bytes, offset, counts)?);
    }
    Ok(call_sites)
}

fn parse_method_handles(
    bytes: &[u8],
    map_list: &[crate::header::MapItem],
    counts: IndexCounts,
) -> Result<Vec<MethodHandle>, DexError> {
    let Some(item) = map_section(map_list, map_type::METHOD_HANDLE_ITEM)? else {
        return Ok(Vec::new());
    };
    if !item.offset.is_multiple_of(4) {
        return Err(DexError::TableOutOfBounds {
            table: "method_handles",
        });
    }
    let range = table_range(bytes, "method_handles", item.offset, item.size, 8)?;
    let mut handles = Vec::with_capacity(item.size as usize);
    for i in 0..item.size as usize {
        let base = range.start + i * 8;
        let handle = MethodHandle {
            handle_type: read_u16(bytes, base)?,
            field_or_method_idx: read_u16(bytes, base + 4)?,
        };
        match handle.handle_type {
            0..=3 => check_index(
                "field_ids",
                u32::from(handle.field_or_method_idx),
                counts.fields,
            )?,
            4..=8 => check_index(
                "method_ids",
                u32::from(handle.field_or_method_idx),
                counts.methods,
            )?,
            _ => {
                return Err(DexError::TableOutOfBounds {
                    table: "method_handles",
                })
            }
        }
        handles.push(handle);
    }
    Ok(handles)
}

fn parse_encoded_annotation(
    cursor: &mut Cursor<'_>,
    counts: IndexCounts,
    depth: usize,
) -> Result<EncodedAnnotation, DexError> {
    let item_offset = cursor.item_offset;
    let bad = move || DexError::BadAnnotation {
        offset: item_offset,
    };
    if depth > MAX_ENCODED_DEPTH {
        return Err(bad());
    }
    let type_idx = cursor.uleb()?;
    check_index("type_ids", type_idx, counts.types)?;
    let size = cursor.uleb()?;
    if size as usize > cursor.bytes.len().saturating_sub(cursor.pos) / 2 + 1 {
        return Err(bad());
    }
    let mut elements = Vec::with_capacity(size as usize);
    let mut prev_name: Option<u32> = None;
    for _ in 0..size {
        let name_idx = cursor.uleb()?;
        check_index("string_ids", name_idx, counts.strings)?;
        if prev_name.is_some_and(|prev| name_idx <= prev) {
            return Err(bad());
        }
        prev_name = Some(name_idx);
        let value = parse_encoded_value(cursor, counts, depth)?;
        elements.push((name_idx, value));
    }
    Ok(EncodedAnnotation { type_idx, elements })
}

fn parse_annotation_item(
    bytes: &[u8],
    offset: u32,
    counts: IndexCounts,
) -> Result<AnnotationItem, DexError> {
    let mut cursor = Cursor {
        bytes,
        pos: offset as usize,
        item_offset: offset as usize,
    };
    let visibility = cursor.byte().map_err(|_| DexError::BadAnnotation {
        offset: offset as usize,
    })?;
    if visibility > 2 {
        return Err(DexError::BadAnnotation {
            offset: offset as usize,
        });
    }
    let annotation = parse_encoded_annotation(&mut cursor, counts, 0)?;
    Ok(AnnotationItem {
        visibility,
        annotation,
    })
}

fn parse_annotation_set(
    bytes: &[u8],
    offset: u32,
    counts: IndexCounts,
) -> Result<AnnotationSet, DexError> {
    let bad = || DexError::BadAnnotation {
        offset: offset as usize,
    };
    if !offset.is_multiple_of(4) {
        return Err(bad());
    }
    let base = offset as usize;
    let size = read_u32(bytes, base).map_err(|_| bad())?;
    if size as usize > bytes.len().saturating_sub(base + 4) / 4 {
        return Err(bad());
    }
    let mut entries = Vec::with_capacity(size as usize);
    let mut prev_type: Option<u32> = None;
    for i in 0..size as usize {
        let item_off = read_u32(bytes, base + 4 + i * 4).map_err(|_| bad())?;
        let item = parse_annotation_item(bytes, item_off, counts)?;
        if prev_type.is_some_and(|prev| item.annotation.type_idx <= prev) {
            return Err(bad());
        }
        prev_type = Some(item.annotation.type_idx);
        entries.push(item);
    }
    Ok(AnnotationSet { entries })
}

fn parse_annotations_directory(
    bytes: &[u8],
    offset: u32,
    counts: IndexCounts,
) -> Result<AnnotationsDirectory, DexError> {
    let bad = || DexError::BadAnnotation {
        offset: offset as usize,
    };
    if !offset.is_multiple_of(4) {
        return Err(bad());
    }
    let base = offset as usize;
    let read = |at: usize| read_u32(bytes, at).map_err(|_| bad());
    let class_annotations_off = read(base)?;
    let fields_size = read(base + 4)? as usize;
    let methods_size = read(base + 8)? as usize;
    let parameters_size = read(base + 12)? as usize;
    let total = fields_size
        .checked_add(methods_size)
        .and_then(|n| n.checked_add(parameters_size))
        .ok_or_else(bad)?;
    if total > bytes.len().saturating_sub(base + 16) / 8 {
        return Err(bad());
    }
    let class_annotations = if class_annotations_off == 0 {
        None
    } else {
        Some(parse_annotation_set(bytes, class_annotations_off, counts)?)
    };
    let mut pos = base + 16;
    let mut field_annotations = Vec::with_capacity(fields_size);
    let mut prev: Option<u32> = None;
    for _ in 0..fields_size {
        let field_idx = read(pos)?;
        let set_off = read(pos + 4)?;
        pos += 8;
        check_index("field_ids", field_idx, counts.fields)?;
        if prev.is_some_and(|p| field_idx <= p) {
            return Err(bad());
        }
        prev = Some(field_idx);
        field_annotations.push((field_idx, parse_annotation_set(bytes, set_off, counts)?));
    }
    let mut method_annotations = Vec::with_capacity(methods_size);
    prev = None;
    for _ in 0..methods_size {
        let method_idx = read(pos)?;
        let set_off = read(pos + 4)?;
        pos += 8;
        check_index("method_ids", method_idx, counts.methods)?;
        if prev.is_some_and(|p| method_idx <= p) {
            return Err(bad());
        }
        prev = Some(method_idx);
        method_annotations.push((method_idx, parse_annotation_set(bytes, set_off, counts)?));
    }
    let mut parameter_annotations = Vec::with_capacity(parameters_size);
    prev = None;
    for _ in 0..parameters_size {
        let method_idx = read(pos)?;
        let ref_list_off = read(pos + 4)?;
        pos += 8;
        check_index("method_ids", method_idx, counts.methods)?;
        if prev.is_some_and(|p| method_idx <= p) {
            return Err(bad());
        }
        prev = Some(method_idx);
        if !ref_list_off.is_multiple_of(4) {
            return Err(bad());
        }
        let list_base = ref_list_off as usize;
        let size = read(list_base)? as usize;
        if size > bytes.len().saturating_sub(list_base + 4) / 4 {
            return Err(bad());
        }
        let mut sets = Vec::with_capacity(size);
        for i in 0..size {
            let set_off = read(list_base + 4 + i * 4)?;
            sets.push(if set_off == 0 {
                None
            } else {
                Some(parse_annotation_set(bytes, set_off, counts)?)
            });
        }
        parameter_annotations.push((method_idx, sets));
    }
    Ok(AnnotationsDirectory {
        class_annotations,
        field_annotations,
        method_annotations,
        parameter_annotations,
    })
}

/// Parse one `debug_info_item`, walking the state-machine bytecode
/// without evaluating line/address state beyond special-opcode deltas.
fn parse_debug_info(bytes: &[u8], offset: u32, counts: IndexCounts) -> Result<DebugInfo, DexError> {
    let bad = || DexError::BadDebugInfo {
        offset: offset as usize,
    };
    let mut cursor = Cursor {
        bytes,
        pos: offset as usize,
        item_offset: offset as usize,
    };
    let line_start = cursor.uleb()?;
    let parameters_size = cursor.uleb()?;
    if parameters_size as usize > bytes.len().saturating_sub(cursor.pos) + 1 {
        return Err(bad());
    }
    let mut parameter_names = Vec::with_capacity(parameters_size as usize);
    for _ in 0..parameters_size {
        let name = cursor.ulebp1()?;
        if let Some(idx) = name {
            check_index("string_ids", idx, counts.strings)?;
        }
        parameter_names.push(name);
    }
    let check_name = |idx: Option<u32>| -> Result<Option<u32>, DexError> {
        if let Some(i) = idx {
            check_index("string_ids", i, counts.strings)?;
        }
        Ok(idx)
    };
    let check_type = |idx: Option<u32>| -> Result<Option<u32>, DexError> {
        if let Some(i) = idx {
            check_index("type_ids", i, counts.types)?;
        }
        Ok(idx)
    };
    let mut opcodes = Vec::new();
    loop {
        let opcode = cursor.byte().map_err(|_| bad())?;
        match opcode {
            0x00 => {
                opcodes.push(DebugOpcode::EndSequence);
                break;
            }
            0x01 => opcodes.push(DebugOpcode::AdvancePc(cursor.uleb()?)),
            0x02 => opcodes.push(DebugOpcode::AdvanceLine(cursor.sleb()?)),
            0x03 => opcodes.push(DebugOpcode::StartLocal {
                register: cursor.uleb()?,
                name_idx: check_name(cursor.ulebp1()?)?,
                type_idx: check_type(cursor.ulebp1()?)?,
            }),
            0x04 => opcodes.push(DebugOpcode::StartLocalExtended {
                register: cursor.uleb()?,
                name_idx: check_name(cursor.ulebp1()?)?,
                type_idx: check_type(cursor.ulebp1()?)?,
                sig_idx: check_name(cursor.ulebp1()?)?,
            }),
            0x05 => opcodes.push(DebugOpcode::EndLocal(cursor.uleb()?)),
            0x06 => opcodes.push(DebugOpcode::RestartLocal(cursor.uleb()?)),
            0x07 => opcodes.push(DebugOpcode::SetPrologueEnd),
            0x08 => opcodes.push(DebugOpcode::SetEpilogueBegin),
            0x09 => opcodes.push(DebugOpcode::SetFile(check_name(cursor.ulebp1()?)?)),
            0x0a..=0xff => {
                let adjusted = i32::from(opcode) - 0x0a;
                opcodes.push(DebugOpcode::Special {
                    opcode,
                    line_delta: -4 + adjusted % 15,
                    addr_delta: (adjusted / 15) as u32,
                });
            }
        }
        if opcodes.len() > bytes.len() {
            return Err(bad());
        }
    }
    Ok(DebugInfo {
        line_start,
        parameter_names,
        opcodes,
    })
}

/// Parse one `code_item` at `offset` (4-byte aligned per the format),
/// including the try table and `encoded_catch_handler_list` when present.
fn parse_code_item(bytes: &[u8], offset: u32, counts: IndexCounts) -> Result<CodeItem, DexError> {
    let base = offset as usize;
    let bad = || DexError::BadCodeItem { offset: base };
    if !offset.is_multiple_of(4) {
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
                check_index("type_ids", type_idx, counts.types)?;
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
    let debug_info = if debug_info_off == 0 {
        None
    } else {
        Some(parse_debug_info(bytes, debug_info_off, counts)?)
    };
    Ok(CodeItem {
        registers_size,
        ins_size,
        outs_size,
        debug_info_off,
        debug_info,
        insns,
        tries,
        handlers,
    })
}

fn parse_encoded_methods(
    cursor: &mut Cursor<'_>,
    count: u32,
    counts: IndexCounts,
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
        check_index("method_ids", idx, counts.methods)?;
        let access_flags = cursor.uleb()?;
        let code_off = cursor.uleb()?;
        let code = if code_off == 0 {
            None
        } else {
            Some(parse_code_item(cursor.bytes, code_off, counts)?)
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
fn parse_class_data(bytes: &[u8], offset: u32, counts: IndexCounts) -> Result<ClassData, DexError> {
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
        static_fields: parse_encoded_fields(&mut cursor, static_fields_size, counts.fields)?,
        instance_fields: parse_encoded_fields(&mut cursor, instance_fields_size, counts.fields)?,
        direct_methods: parse_encoded_methods(&mut cursor, direct_methods_size, counts)?,
        virtual_methods: parse_encoded_methods(&mut cursor, virtual_methods_size, counts)?,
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
        let counts = IndexCounts {
            strings: strings.len(),
            types: types.len(),
            fields: fields.len(),
            methods: methods.len(),
            protos: protos.len(),
            method_handles: map_section(&map_list, map_type::METHOD_HANDLE_ITEM)?
                .map_or(0, |item| item.size as usize),
        };
        let class_defs =
            parse_class_defs(bytes, header.class_defs_size, header.class_defs_off, counts)?;
        let call_sites = parse_call_sites(bytes, &map_list, counts)?;
        let method_handles = parse_method_handles(bytes, &map_list, counts)?;
        let class_data = class_defs
            .iter()
            .map(|def| {
                if def.class_data_off == 0 {
                    Ok(None)
                } else {
                    parse_class_data(bytes, def.class_data_off, counts).map(Some)
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        let annotations = class_defs
            .iter()
            .map(|def| {
                if def.annotations_off == 0 {
                    Ok(None)
                } else {
                    parse_annotations_directory(bytes, def.annotations_off, counts).map(Some)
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
            annotations,
            call_sites,
            method_handles,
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
    fn string_data_tolerates_unpaired_surrogate() {
        // utf16_size 1, lone high surrogate D83D in three-byte MUTF-8
        // form, NUL terminator. Real-world DEX files contain such
        // strings; parsing must not fail, and the raw bytes are kept
        // for round-tripping while the decoded value is lossy.
        let bytes = [0x01, 0xed, 0xa0, 0xbd, 0x00];
        let string = parse_string_data(&bytes, 0).unwrap();
        assert_eq!(string.utf16_size, 1);
        assert_eq!(string.mutf8, [0xed, 0xa0, 0xbd]);
        assert_eq!(string.value, "\u{fffd}");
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

    fn test_counts() -> IndexCounts {
        IndexCounts {
            strings: 4,
            types: 2,
            fields: 4,
            methods: 2,
            protos: 1,
            method_handles: 0,
        }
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
        let data = parse_class_data(&class_data_bytes(), 0, test_counts()).unwrap();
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
            parse_class_data(&bytes, 0, test_counts()),
            Err(DexError::BadClassData { offset: 0 })
        );
        // Differential index overflows u32.
        let mut bytes = Vec::new();
        for value in [0u32, 2, 0, 0, u32::MAX, 0x1, 1, 0x2] {
            write_uleb128(&mut bytes, value);
        }
        assert_eq!(
            parse_class_data(
                &bytes,
                0,
                IndexCounts {
                    fields: usize::MAX,
                    ..test_counts()
                }
            ),
            Err(DexError::BadClassData { offset: 0 })
        );
    }

    #[test]
    fn rejects_class_data_index_out_of_bounds_and_truncation() {
        let bytes = class_data_bytes();
        assert_eq!(
            parse_class_data(
                &bytes,
                0,
                IndexCounts {
                    fields: 2,
                    ..test_counts()
                }
            ),
            Err(DexError::IndexOutOfBounds {
                table: "field_ids",
                index: 2
            })
        );
        assert!(matches!(
            parse_class_data(&bytes[..bytes.len() - 1], 0, test_counts()),
            Err(DexError::Leb128 { .. })
        ));
        // Absurd member count is rejected before allocation.
        let mut bytes = Vec::new();
        for value in [u32::MAX, 0, 0, 0] {
            write_uleb128(&mut bytes, value);
        }
        assert_eq!(
            parse_class_data(&bytes, 0, test_counts()),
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
        let code = parse_code_item(&code_item_bytes(), 0, test_counts()).unwrap();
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
            parse_code_item(&bytes, 2, test_counts()),
            Err(DexError::BadCodeItem { offset: 2 })
        );
        assert_eq!(
            parse_code_item(&bytes[..20], 0, test_counts()),
            Err(DexError::BadCodeItem { offset: 0 })
        );
        // try range past the instruction stream
        let mut bad = bytes.clone();
        bad[16 + 6 + 2 + 4] = 9; // insn_count low byte
        assert_eq!(
            parse_code_item(&bad, 0, test_counts()),
            Err(DexError::BadCodeItem { offset: 0 })
        );
        // handler_off pointing nowhere
        let mut bad = bytes.clone();
        bad[16 + 6 + 2 + 6] = 7;
        assert_eq!(
            parse_code_item(&bad, 0, test_counts()),
            Err(DexError::BadCodeItem { offset: 0 })
        );
        // catch type index out of bounds
        assert_eq!(
            parse_code_item(
                &bytes,
                0,
                IndexCounts {
                    types: 1,
                    ..test_counts()
                }
            ),
            Err(DexError::IndexOutOfBounds {
                table: "type_ids",
                index: 1
            })
        );
    }
    #[test]
    fn parses_annotations_directory_and_encoded_values() {
        let mut bytes = vec![0u8; 128];
        // annotation_item at 64: runtime visibility, type 1, two elements.
        let mut item = vec![1u8];
        write_uleb128(&mut item, 1); // type_idx
        write_uleb128(&mut item, 2); // element count
        write_uleb128(&mut item, 0); // name_idx
        item.extend_from_slice(&[0x04, 0xfb]); // int -5
        write_uleb128(&mut item, 3); // name_idx
        item.extend_from_slice(&[0x17, 0x02]); // string idx 2
        bytes[64..64 + item.len()].copy_from_slice(&item);
        // annotation_set at 80, directory at 96.
        bytes[80..84].copy_from_slice(&1u32.to_le_bytes());
        bytes[84..88].copy_from_slice(&64u32.to_le_bytes());
        bytes[96..100].copy_from_slice(&80u32.to_le_bytes());
        bytes[100..104].copy_from_slice(&1u32.to_le_bytes());
        bytes[112..116].copy_from_slice(&0u32.to_le_bytes()); // field_idx
        bytes[116..120].copy_from_slice(&80u32.to_le_bytes());
        let dir = parse_annotations_directory(&bytes, 96, test_counts()).unwrap();
        let class_set = dir.class_annotations.unwrap();
        assert_eq!(class_set.entries[0].visibility, 1);
        assert_eq!(
            class_set.entries[0].annotation.elements,
            vec![(0, EncodedValue::Int(-5)), (3, EncodedValue::String(2)),]
        );
        assert_eq!(dir.field_annotations.len(), 1);
        assert_eq!(dir.field_annotations[0].0, 0);
    }

    #[test]
    fn rejects_bad_annotation_visibility_and_unsorted_elements() {
        let mut bytes = vec![0u8; 64];
        bytes[0] = 9; // visibility
        assert_eq!(
            parse_annotation_item(&bytes, 0, test_counts()),
            Err(DexError::BadAnnotation { offset: 0 })
        );
        // Elements out of name_idx order.
        let mut item = vec![1u8];
        write_uleb128(&mut item, 1);
        write_uleb128(&mut item, 2);
        write_uleb128(&mut item, 3);
        item.extend_from_slice(&[0x1e]); // null
        write_uleb128(&mut item, 0);
        item.extend_from_slice(&[0x1e]);
        bytes[..item.len()].copy_from_slice(&item);
        assert_eq!(
            parse_annotation_item(&bytes, 0, test_counts()),
            Err(DexError::BadAnnotation { offset: 0 })
        );
    }

    #[test]
    fn parses_encoded_value_variants() {
        // array [true, null, float 1.0 (only top byte stored), long -1]
        let bytes = [0x1cu8, 4, 0x3f, 0x1e, 0x10, 0x3f, 0x06, 0xff];
        let mut cursor = Cursor {
            bytes: &bytes,
            pos: 0,
            item_offset: 0,
        };
        assert_eq!(
            parse_encoded_value(&mut cursor, test_counts(), 0).unwrap(),
            EncodedValue::Array(vec![
                EncodedValue::Boolean(true),
                EncodedValue::Null,
                EncodedValue::Float(0x3f00_0000),
                EncodedValue::Long(-1),
            ])
        );
        // Unknown value type.
        let bytes = [0x05u8, 0];
        let mut cursor = Cursor {
            bytes: &bytes,
            pos: 0,
            item_offset: 0,
        };
        assert_eq!(
            parse_encoded_value(&mut cursor, test_counts(), 0),
            Err(DexError::BadAnnotation { offset: 0 })
        );
    }

    #[test]
    fn parses_debug_info_state_machine() {
        let mut bytes = Vec::new();
        write_uleb128(&mut bytes, 10); // line_start
        write_uleb128(&mut bytes, 2); // parameters_size
        write_uleb128(&mut bytes, 4); // name string idx 3
        write_uleb128(&mut bytes, 0); // no name
        bytes.push(0x03); // START_LOCAL
        write_uleb128(&mut bytes, 1); // register
        write_uleb128(&mut bytes, 3); // name idx 2
        write_uleb128(&mut bytes, 2); // type idx 1
        bytes.push(0x0a); // special: line -4, addr +0
        bytes.push(0x02); // ADVANCE_LINE
        write_sleb128(&mut bytes, -2);
        bytes.push(0x05); // END_LOCAL
        write_uleb128(&mut bytes, 1);
        bytes.push(0x09); // SET_FILE
        write_uleb128(&mut bytes, 1); // string idx 0
        bytes.push(0x00); // END_SEQUENCE
        let debug = parse_debug_info(&bytes, 0, test_counts()).unwrap();
        assert_eq!(debug.line_start, 10);
        assert_eq!(debug.parameter_names, vec![Some(3), None]);
        assert_eq!(
            debug.opcodes[0],
            DebugOpcode::StartLocal {
                register: 1,
                name_idx: Some(2),
                type_idx: Some(1),
            }
        );
        assert_eq!(
            debug.opcodes[1],
            DebugOpcode::Special {
                opcode: 0x0a,
                line_delta: -4,
                addr_delta: 0,
            }
        );
        assert_eq!(debug.opcodes.last(), Some(&DebugOpcode::EndSequence));
        // Missing END_SEQUENCE is truncated.
        assert!(parse_debug_info(&bytes[..bytes.len() - 1], 0, test_counts()).is_err());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn get_u32(bytes: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
    }

    /// Recompute signature and checksum after mutating a fixture so
    /// parsing reaches the structural checks past the header.
    fn reseal(bytes: &mut [u8]) {
        let signature = sha1(&bytes[32..]);
        bytes[12..32].copy_from_slice(&signature);
        let checksum = adler32(&bytes[12..]);
        put_u32(bytes, 8, checksum);
    }

    #[test]
    fn rejects_id_tables_extending_past_eof() {
        // Absurd string_ids size.
        let mut bytes = minimal_dex(35);
        put_u32(&mut bytes, 56, u32::MAX);
        reseal(&mut bytes);
        assert_eq!(
            DexFile::parse(&bytes),
            Err(DexError::TableOutOfBounds {
                table: "string_ids"
            })
        );
        // class_defs table starting too close to EOF for one item.
        let mut bytes = minimal_dex(35);
        let near_eof = (bytes.len() - 16) as u32;
        put_u32(&mut bytes, 100, near_eof);
        reseal(&mut bytes);
        assert_eq!(
            DexFile::parse(&bytes),
            Err(DexError::TableOutOfBounds {
                table: "class_defs"
            })
        );
        // Table offset near u32::MAX must not wrap into range.
        let mut bytes = minimal_dex(35);
        put_u32(&mut bytes, 68, u32::MAX - 1); // type_ids_off
        reseal(&mut bytes);
        assert_eq!(
            DexFile::parse(&bytes),
            Err(DexError::TableOutOfBounds { table: "type_ids" })
        );
        // A zero-size table ignores its offset entirely.
        let mut bytes = minimal_dex(35);
        put_u32(&mut bytes, 96, 0); // class_defs_size
        put_u32(&mut bytes, 100, u32::MAX);
        reseal(&mut bytes);
        assert!(DexFile::parse(&bytes).unwrap().class_defs.is_empty());
    }

    #[test]
    fn rejects_unsorted_string_and_type_tables() {
        // Swap the first two string_id offsets: "Lcom/example/A;"
        // now precedes "I".
        let mut bytes = minimal_dex(35);
        let string_ids_off = get_u32(&bytes, 60) as usize;
        let first = get_u32(&bytes, string_ids_off);
        let second = get_u32(&bytes, string_ids_off + 4);
        put_u32(&mut bytes, string_ids_off, second);
        put_u32(&mut bytes, string_ids_off + 4, first);
        reseal(&mut bytes);
        assert_eq!(
            DexFile::parse(&bytes),
            Err(DexError::SortOrderViolation {
                table: "string_ids"
            })
        );
        // Duplicate type descriptor index.
        let mut bytes = minimal_dex(35);
        let type_ids_off = get_u32(&bytes, 68) as usize;
        put_u32(&mut bytes, type_ids_off + 4, 0);
        reseal(&mut bytes);
        assert_eq!(
            DexFile::parse(&bytes),
            Err(DexError::SortOrderViolation { table: "type_ids" })
        );
    }

    #[test]
    fn id_table_index_bounds_and_sort_order() {
        let counts = test_counts();
        // type_ids descriptor index.
        assert_eq!(
            parse_types(&9u32.to_le_bytes(), 1, 0, counts.strings),
            Err(DexError::IndexOutOfBounds {
                table: "string_ids",
                index: 9
            })
        );
        // proto_ids shorty / return type indices and duplicate key.
        let proto = |shorty: u32, ret: u32| {
            let mut bytes = Vec::new();
            for value in [shorty, ret, 0] {
                bytes.extend_from_slice(&value.to_le_bytes());
            }
            bytes
        };
        assert!(matches!(
            parse_protos(&proto(9, 0), 1, 0, counts.strings, counts.types),
            Err(DexError::IndexOutOfBounds {
                table: "string_ids",
                ..
            })
        ));
        assert!(matches!(
            parse_protos(&proto(0, 9), 1, 0, counts.strings, counts.types),
            Err(DexError::IndexOutOfBounds {
                table: "type_ids",
                ..
            })
        ));
        let mut dup = proto(0, 0);
        dup.extend_from_slice(&proto(1, 0));
        assert_eq!(
            parse_protos(&dup, 2, 0, counts.strings, counts.types),
            Err(DexError::SortOrderViolation { table: "proto_ids" })
        );
        // field_ids / method_ids indices and duplicate keys.
        let field = |class: u16, ty: u16, name: u32| {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&class.to_le_bytes());
            bytes.extend_from_slice(&ty.to_le_bytes());
            bytes.extend_from_slice(&name.to_le_bytes());
            bytes
        };
        assert!(matches!(
            parse_fields(&field(9, 0, 0), 1, 0, counts.strings, counts.types),
            Err(DexError::IndexOutOfBounds {
                table: "type_ids",
                ..
            })
        ));
        assert!(matches!(
            parse_fields(&field(0, 0, 9), 1, 0, counts.strings, counts.types),
            Err(DexError::IndexOutOfBounds {
                table: "string_ids",
                ..
            })
        ));
        let mut dup = field(0, 0, 0);
        dup.extend_from_slice(&field(0, 0, 0));
        assert_eq!(
            parse_fields(&dup, 2, 0, counts.strings, counts.types),
            Err(DexError::SortOrderViolation { table: "field_ids" })
        );
        let method = |class: u16, proto_idx: u16, name: u32| {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&class.to_le_bytes());
            bytes.extend_from_slice(&proto_idx.to_le_bytes());
            bytes.extend_from_slice(&name.to_le_bytes());
            bytes
        };
        assert!(matches!(
            parse_methods(
                &method(0, 9, 0),
                1,
                0,
                counts.strings,
                counts.types,
                counts.protos
            ),
            Err(DexError::IndexOutOfBounds {
                table: "proto_ids",
                ..
            })
        ));
        let mut dup = method(0, 0, 0);
        dup.extend_from_slice(&method(0, 0, 0));
        assert_eq!(
            parse_methods(&dup, 2, 0, counts.strings, counts.types, counts.protos),
            Err(DexError::SortOrderViolation {
                table: "method_ids"
            })
        );
        // class_defs indices; NO_INDEX is accepted only for
        // superclass and source file.
        let class_def = |class: u32, superclass: u32, source: u32| {
            let mut bytes = vec![0u8; 32];
            put_u32(&mut bytes, 0, class);
            put_u32(&mut bytes, 8, superclass);
            put_u32(&mut bytes, 16, source);
            bytes
        };
        assert!(parse_class_defs(&class_def(1, NO_INDEX, NO_INDEX), 1, 0, counts).is_ok());
        for (bytes, table) in [
            (class_def(9, NO_INDEX, NO_INDEX), "type_ids"),
            (class_def(1, 9, NO_INDEX), "type_ids"),
            (class_def(1, NO_INDEX, 9), "string_ids"),
        ] {
            assert!(matches!(
                parse_class_defs(&bytes, 1, 0, counts),
                Err(DexError::IndexOutOfBounds { table: t, .. }) if t == table
            ));
        }
    }

    #[test]
    fn string_data_malformed_variants() {
        // Empty string: utf16_size 0 and an immediate terminator.
        let empty = parse_string_data(&[0, 0], 0).unwrap();
        assert_eq!(empty.value, "");
        // Declared UTF-16 length disagrees with the payload.
        assert_eq!(
            parse_string_data(&[2, b'A', 0], 0),
            Err(DexError::BadStringData { offset: 0 })
        );
        assert_eq!(
            parse_string_data(&[0, b'A', 0], 0),
            Err(DexError::BadStringData { offset: 0 })
        );
        // Missing NUL terminator runs to EOF.
        assert_eq!(
            parse_string_data(&[1, b'A'], 0),
            Err(DexError::BadStringData { offset: 0 })
        );
        // Offset past EOF fails in the length prefix.
        assert!(matches!(
            parse_string_data(b"abc", 100),
            Err(DexError::Leb128 { offset: 100, .. })
        ));
        // Invalid MUTF-8 payload byte.
        assert!(parse_string_data(&[1, 0xff, 0], 0).is_err());
    }

    #[test]
    fn type_list_malformed_variants() {
        // Offset zero means "no list" regardless of buffer contents.
        assert_eq!(parse_type_list(&[], 0, 2).unwrap(), Vec::<u16>::new());
        // A real list lives at a non-zero offset (0 is the sentinel).
        let mut bytes = vec![0u8; 4];
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        assert_eq!(parse_type_list(&bytes, 4, 2).unwrap(), vec![0, 1]);
        // Declared size overruns the buffer.
        let mut bad = bytes.clone();
        put_u32(&mut bad, 4, 3);
        assert_eq!(
            parse_type_list(&bad, 4, 4),
            Err(DexError::BadTypeList { offset: 4 })
        );
        // Entry index out of bounds.
        assert_eq!(
            parse_type_list(&bytes, 4, 1),
            Err(DexError::IndexOutOfBounds {
                table: "type_ids",
                index: 1
            })
        );
        // Truncated size field and offset past EOF.
        assert_eq!(
            parse_type_list(&[0, 1, 0], 1, 2),
            Err(DexError::BadTypeList { offset: 1 })
        );
        assert_eq!(
            parse_type_list(&bytes, 100, 2),
            Err(DexError::BadTypeList { offset: 100 })
        );
    }

    #[test]
    fn map_section_call_site_and_method_handle_malformed() {
        use crate::header::MapItem;
        let counts = test_counts();
        let item = |type_code: u16, size: u32, offset: u32| MapItem {
            type_code,
            size,
            offset,
        };
        // A duplicated section type in the map list is rejected.
        let dup = vec![
            item(map_type::METHOD_HANDLE_ITEM, 1, 0),
            item(map_type::METHOD_HANDLE_ITEM, 1, 8),
        ];
        assert_eq!(
            map_section(&dup, map_type::METHOD_HANDLE_ITEM),
            Err(DexError::TableOutOfBounds { table: "map_list" })
        );
        // Method handle: unknown type, field index out of bounds,
        // misaligned section offset; a valid method handle parses.
        let handle = |handle_type: u16, idx: u16| {
            let mut bytes = vec![0u8; 8];
            bytes[0..2].copy_from_slice(&handle_type.to_le_bytes());
            bytes[4..6].copy_from_slice(&idx.to_le_bytes());
            bytes
        };
        let section = vec![item(map_type::METHOD_HANDLE_ITEM, 1, 0)];
        assert_eq!(
            parse_method_handles(&handle(9, 0), &section, counts),
            Err(DexError::TableOutOfBounds {
                table: "method_handles"
            })
        );
        assert_eq!(
            parse_method_handles(&handle(0, 99), &section, counts),
            Err(DexError::IndexOutOfBounds {
                table: "field_ids",
                index: 99
            })
        );
        assert_eq!(
            parse_method_handles(&handle(4, 1), &section, counts).unwrap()[0].field_or_method_idx,
            1
        );
        let misaligned = vec![item(map_type::METHOD_HANDLE_ITEM, 1, 2)];
        assert!(parse_method_handles(&handle(4, 1), &misaligned, counts).is_err());
        // Call sites: misaligned section, entry offset past EOF, and
        // a valid one-element encoded array.
        let misaligned = vec![item(map_type::CALL_SITE_ID_ITEM, 1, 2)];
        assert!(matches!(
            parse_call_sites(&[0u8; 8], &misaligned, counts),
            Err(DexError::BadAnnotation { offset: 2 })
        ));
        let section = vec![item(map_type::CALL_SITE_ID_ITEM, 1, 0)];
        assert!(parse_call_sites(&1000u32.to_le_bytes(), &section, counts).is_err());
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes.extend_from_slice(&[1, 0x1e]); // array of one null
        assert_eq!(
            parse_call_sites(&bytes, &section, counts).unwrap(),
            vec![vec![EncodedValue::Null]]
        );
    }

    #[test]
    fn encoded_value_depth_width_and_index_limits() {
        let counts = test_counts();
        let parse = |bytes: &[u8]| {
            let mut cursor = Cursor {
                bytes,
                pos: 0,
                item_offset: 0,
            };
            parse_encoded_value(&mut cursor, counts, 0)
        };
        // Nesting past the depth cap is rejected, shallow nesting ok.
        let mut deep = Vec::new();
        for _ in 0..70 {
            deep.extend_from_slice(&[0x1c, 0x01]); // array, one element
        }
        deep.push(0x1e);
        assert_eq!(parse(&deep), Err(DexError::BadAnnotation { offset: 0 }));
        let mut shallow = Vec::new();
        for _ in 0..10 {
            shallow.extend_from_slice(&[0x1c, 0x01]);
        }
        shallow.push(0x1e);
        assert!(parse(&shallow).is_ok());
        // value_arg wider than the type allows.
        assert!(parse(&[0x5f]).is_err()); // boolean with arg 2
        assert!(parse(&[0x20, 0x01, 0x02]).is_err()); // byte with arg 1
        assert!(parse(&[0x3c, 0x00]).is_err()); // array with arg 1
        assert!(parse(&[0x3e]).is_err()); // null with arg 1
                                          // Index payloads are bounds-checked per table.
        assert_eq!(
            parse(&[0x17, 99]),
            Err(DexError::IndexOutOfBounds {
                table: "string_ids",
                index: 99
            })
        );
        assert_eq!(
            parse(&[0x1b, 99]),
            Err(DexError::IndexOutOfBounds {
                table: "field_ids",
                index: 99
            })
        );
        // Truncated payload.
        assert!(parse(&[0x04]).is_err());
        // Absurd encoded-array element count fails before allocation.
        let mut bytes = Vec::new();
        write_uleb128(&mut bytes, u32::MAX);
        assert_eq!(
            parse_encoded_array(&bytes, 0, counts),
            Err(DexError::BadAnnotation { offset: 0 })
        );
    }

    #[test]
    fn code_item_register_handler_and_debug_bounds() {
        let counts = test_counts();
        let bytes = code_item_bytes();
        // ins_size larger than registers_size.
        let mut bad = bytes.clone();
        bad[0..2].copy_from_slice(&1u16.to_le_bytes());
        bad[2..4].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            parse_code_item(&bad, 0, counts),
            Err(DexError::BadCodeItem { offset: 0 })
        );
        // insns_size that cannot fit in the file.
        let mut bad = bytes.clone();
        put_u32(&mut bad, 12, u32::MAX);
        assert_eq!(
            parse_code_item(&bad, 0, counts),
            Err(DexError::BadCodeItem { offset: 0 })
        );
        // Handler and catch-all addresses must land inside insns
        // (handler list layout: size, sleb size, type, addr, catch).
        let mut bad = bytes.clone();
        bad[35] = 3; // handler addr == insns_size
        assert_eq!(
            parse_code_item(&bad, 0, counts),
            Err(DexError::BadCodeItem { offset: 0 })
        );
        let mut bad = bytes.clone();
        bad[36] = 3; // catch-all addr == insns_size
        assert_eq!(
            parse_code_item(&bad, 0, counts),
            Err(DexError::BadCodeItem { offset: 0 })
        );
        // Absurd handler count and a missing handler list.
        let mut bad = bytes.clone();
        bad[32] = 100;
        assert_eq!(
            parse_code_item(&bad, 0, counts),
            Err(DexError::BadCodeItem { offset: 0 })
        );
        assert!(parse_code_item(&bytes[..32], 0, counts).is_err());
        // debug_info_off past EOF.
        let mut bad = bytes.clone();
        put_u32(&mut bad, 8, 1000);
        assert!(matches!(
            parse_code_item(&bad, 0, counts),
            Err(DexError::Leb128 { offset: 1000, .. })
        ));
    }

    #[test]
    fn debug_info_index_and_count_bounds() {
        let counts = test_counts();
        // Absurd parameter count fails before allocation.
        let mut bytes = Vec::new();
        write_uleb128(&mut bytes, 1); // line_start
        write_uleb128(&mut bytes, u32::MAX); // parameters_size
        assert_eq!(
            parse_debug_info(&bytes, 0, counts),
            Err(DexError::BadDebugInfo { offset: 0 })
        );
        // Parameter name index out of bounds (uleb128p1: 99 -> 98).
        let mut bytes = Vec::new();
        write_uleb128(&mut bytes, 1);
        write_uleb128(&mut bytes, 1);
        write_uleb128(&mut bytes, 99);
        bytes.push(0x00);
        assert_eq!(
            parse_debug_info(&bytes, 0, counts),
            Err(DexError::IndexOutOfBounds {
                table: "string_ids",
                index: 98
            })
        );
        // START_LOCAL with an out-of-bounds type index.
        let mut bytes = Vec::new();
        write_uleb128(&mut bytes, 1);
        write_uleb128(&mut bytes, 0);
        bytes.push(0x03);
        write_uleb128(&mut bytes, 0); // register
        write_uleb128(&mut bytes, 0); // no name
        write_uleb128(&mut bytes, 99); // type idx 98
        bytes.push(0x00);
        assert_eq!(
            parse_debug_info(&bytes, 0, counts),
            Err(DexError::IndexOutOfBounds {
                table: "type_ids",
                index: 98
            })
        );
        // SET_FILE with an out-of-bounds name index.
        let mut bytes = Vec::new();
        write_uleb128(&mut bytes, 1);
        write_uleb128(&mut bytes, 0);
        bytes.push(0x09);
        write_uleb128(&mut bytes, 99);
        bytes.push(0x00);
        assert!(matches!(
            parse_debug_info(&bytes, 0, counts),
            Err(DexError::IndexOutOfBounds {
                table: "string_ids",
                ..
            })
        ));
    }
}
