//! Minimal binary Android XML (`AndroidManifest.xml`) reader.
//!
//! Only one fact is extracted: the `package` attribute of the root
//! `<manifest>` element, used to derive default protection rules
//! when no configuration file is supplied. This is a bounds-checked
//! chunk walker over the documented ResChunk format (string pool,
//! start-element chunks), not a general XML parser: namespaces,
//! resource maps, and typed values other than strings are skipped.

const CHUNK_STRING_POOL: u16 = 0x0001;
const CHUNK_XML: u16 = 0x0003;
const CHUNK_START_ELEMENT: u16 = 0x0102;
const STRING_POOL_UTF8: u32 = 1 << 8;
const NO_INDEX: u32 = 0xffff_ffff;
/// Res_value data type for a string-pool reference.
const TYPE_STRING: u8 = 0x03;

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    bytes
        .get(offset..offset + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes
        .get(offset..offset + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Decoded string pool of a binary XML document.
struct StringPool {
    strings: Vec<String>,
}

impl StringPool {
    fn parse(bytes: &[u8], chunk_offset: usize, chunk_size: usize) -> Option<Self> {
        // ResStringPool_header: type, headerSize, size, stringCount,
        // styleCount, flags, stringsStart, stylesStart.
        let header_size = u16_at(bytes, chunk_offset + 2)? as usize;
        let string_count = u32_at(bytes, chunk_offset + 8)? as usize;
        let flags = u32_at(bytes, chunk_offset + 16)?;
        let strings_start = u32_at(bytes, chunk_offset + 20)? as usize;
        let chunk_end = chunk_offset.checked_add(chunk_size)?;
        if header_size < 28 || strings_start > chunk_size {
            return None;
        }
        let utf8 = flags & STRING_POOL_UTF8 != 0;
        let mut strings = Vec::with_capacity(string_count.min(1 << 20));
        for i in 0..string_count {
            let relative = u32_at(bytes, chunk_offset + header_size + i * 4)? as usize;
            let at = chunk_offset
                .checked_add(strings_start)?
                .checked_add(relative)?;
            if at >= chunk_end {
                return None;
            }
            strings.push(if utf8 {
                decode_utf8_string(bytes, at, chunk_end)?
            } else {
                decode_utf16_string(bytes, at, chunk_end)?
            });
        }
        Some(Self { strings })
    }

    fn get(&self, index: u32) -> Option<&str> {
        if index == NO_INDEX {
            return None;
        }
        self.strings.get(index as usize).map(String::as_str)
    }
}

/// UTF-8 pool entry: u8/u16 character length, u8/u16 byte length
/// (high bit set means a second byte follows), bytes, NUL.
fn decode_utf8_string(bytes: &[u8], mut at: usize, end: usize) -> Option<String> {
    let read_len = |bytes: &[u8], at: &mut usize| -> Option<usize> {
        let first = *bytes.get(*at)? as usize;
        *at += 1;
        if first & 0x80 != 0 {
            let second = *bytes.get(*at)? as usize;
            *at += 1;
            Some(((first & 0x7f) << 8) | second)
        } else {
            Some(first)
        }
    };
    let _char_len = read_len(bytes, &mut at)?;
    let byte_len = read_len(bytes, &mut at)?;
    let stop = at.checked_add(byte_len)?;
    if stop > end {
        return None;
    }
    String::from_utf8(bytes.get(at..stop)?.to_vec()).ok()
}

/// UTF-16 pool entry: u16 length (0x8000 flag means a second u16
/// follows), UTF-16LE code units, NUL terminator.
fn decode_utf16_string(bytes: &[u8], at: usize, end: usize) -> Option<String> {
    let first = u16_at(bytes, at)? as usize;
    let (len, start) = if first & 0x8000 != 0 {
        let second = u16_at(bytes, at + 2)? as usize;
        (((first & 0x7fff) << 16) | second, at + 4)
    } else {
        (first, at + 2)
    };
    let stop = start.checked_add(len.checked_mul(2)?)?;
    if stop > end {
        return None;
    }
    let units: Vec<u16> = (0..len)
        .map(|i| u16_at(bytes, start + i * 2))
        .collect::<Option<Vec<_>>>()?;
    String::from_utf16(&units).ok()
}

/// Extract the `package` attribute of the root `<manifest>` element
/// from binary `AndroidManifest.xml` bytes. Returns `None` for
/// malformed input, a missing manifest element, or a missing/empty
/// package attribute.
pub fn manifest_package_name(bytes: &[u8]) -> Option<String> {
    // ResChunk_header of the whole document.
    if u16_at(bytes, 0)? != CHUNK_XML {
        return None;
    }
    let header_size = u16_at(bytes, 2)? as usize;
    let total_size = (u32_at(bytes, 4)? as usize).min(bytes.len());
    if header_size < 8 || header_size > total_size {
        return None;
    }

    let mut pool: Option<StringPool> = None;
    let mut offset = header_size;
    while offset + 8 <= total_size {
        let chunk_type = u16_at(bytes, offset)?;
        let chunk_header = u16_at(bytes, offset + 2)? as usize;
        let chunk_size = u32_at(bytes, offset + 4)? as usize;
        if chunk_size < 8 || offset.checked_add(chunk_size)? > total_size {
            return None;
        }
        match chunk_type {
            CHUNK_STRING_POOL => {
                pool = Some(StringPool::parse(bytes, offset, chunk_size)?);
            }
            CHUNK_START_ELEMENT => {
                let pool = pool.as_ref()?;
                return start_element_package(bytes, offset, chunk_header, chunk_size, pool);
            }
            _ => {}
        }
        offset += chunk_size;
    }
    None
}

/// Inspect one start-element chunk; the first element of a manifest
/// document is `<manifest>`, so any other root means no package.
fn start_element_package(
    bytes: &[u8],
    offset: usize,
    chunk_header: usize,
    chunk_size: usize,
    pool: &StringPool,
) -> Option<String> {
    // ResXMLTree_node (16 bytes) + ResXMLTree_attrExt:
    // ns, name, attributeStart, attributeSize, attributeCount, ...
    if chunk_header < 16 || chunk_size < 36 {
        return None;
    }
    let name_index = u32_at(bytes, offset + 20)?;
    if pool.get(name_index)? != "manifest" {
        return None;
    }
    let attribute_start = u16_at(bytes, offset + 24)? as usize;
    let attribute_size = u16_at(bytes, offset + 26)? as usize;
    let attribute_count = u16_at(bytes, offset + 28)? as usize;
    if attribute_size < 20 {
        return None;
    }
    // Attributes begin after the attrExt struct (20 bytes past the
    // node header); attributeStart is relative to that point.
    let attributes_at = offset + 16 + attribute_start;
    for i in 0..attribute_count {
        let at = attributes_at.checked_add(i.checked_mul(attribute_size)?)?;
        if at + 20 > offset + chunk_size {
            return None;
        }
        // ResXMLTree_attribute: ns, name, rawValue, typedValue.
        let attr_name = u32_at(bytes, at + 4)?;
        if pool.get(attr_name) != Some("package") {
            continue;
        }
        let raw_value = u32_at(bytes, at + 8)?;
        if let Some(value) = pool.get(raw_value) {
            return non_empty(value);
        }
        // Typed value: size(2), res0(1), dataType(1), data(4).
        if *bytes.get(at + 15)? == TYPE_STRING {
            let data = u32_at(bytes, at + 16)?;
            return non_empty(pool.get(data)?);
        }
        return None;
    }
    None
}

fn non_empty(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal binary manifest: string pool + one
    /// `<manifest package="...">` start element. `utf8` selects the
    /// pool encoding; `raw_value` selects rawValue vs typed string.
    pub(crate) fn fixture_manifest(package: &str, utf8: bool, raw_value: bool) -> Vec<u8> {
        let strings = ["manifest", "package", package];
        let mut pool_data = Vec::new();
        let mut offsets = Vec::new();
        for s in strings {
            offsets.push(pool_data.len() as u32);
            if utf8 {
                pool_data.push(s.chars().count() as u8);
                pool_data.push(s.len() as u8);
                pool_data.extend_from_slice(s.as_bytes());
                pool_data.push(0);
            } else {
                pool_data.extend_from_slice(&(s.encode_utf16().count() as u16).to_le_bytes());
                for unit in s.encode_utf16() {
                    pool_data.extend_from_slice(&unit.to_le_bytes());
                }
                pool_data.extend_from_slice(&0u16.to_le_bytes());
            }
        }
        while pool_data.len() % 4 != 0 {
            pool_data.push(0);
        }
        let pool_header = 28usize;
        let strings_start = pool_header + offsets.len() * 4;
        let pool_size = strings_start + pool_data.len();

        let mut pool = Vec::new();
        pool.extend_from_slice(&CHUNK_STRING_POOL.to_le_bytes());
        pool.extend_from_slice(&(pool_header as u16).to_le_bytes());
        pool.extend_from_slice(&(pool_size as u32).to_le_bytes());
        pool.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes()); // styleCount
        pool.extend_from_slice(&(if utf8 { STRING_POOL_UTF8 } else { 0 }).to_le_bytes());
        pool.extend_from_slice(&(strings_start as u32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes()); // stylesStart
        for offset in &offsets {
            pool.extend_from_slice(&offset.to_le_bytes());
        }
        pool.extend_from_slice(&pool_data);

        // Start element: node header 16 + attrExt 20 + one attribute 20.
        let element_size = 16 + 20 + 20;
        let mut element = Vec::new();
        element.extend_from_slice(&CHUNK_START_ELEMENT.to_le_bytes());
        element.extend_from_slice(&16u16.to_le_bytes());
        element.extend_from_slice(&(element_size as u32).to_le_bytes());
        element.extend_from_slice(&0u32.to_le_bytes()); // lineNumber
        element.extend_from_slice(&NO_INDEX.to_le_bytes()); // comment
        element.extend_from_slice(&NO_INDEX.to_le_bytes()); // ns
        element.extend_from_slice(&0u32.to_le_bytes()); // name = "manifest"
        element.extend_from_slice(&20u16.to_le_bytes()); // attributeStart
        element.extend_from_slice(&20u16.to_le_bytes()); // attributeSize
        element.extend_from_slice(&1u16.to_le_bytes()); // attributeCount
        element.extend_from_slice(&0u16.to_le_bytes()); // idIndex
        element.extend_from_slice(&0u16.to_le_bytes()); // classIndex
        element.extend_from_slice(&0u16.to_le_bytes()); // styleIndex
        // Attribute: ns, name = "package", rawValue, typedValue.
        element.extend_from_slice(&NO_INDEX.to_le_bytes());
        element.extend_from_slice(&1u32.to_le_bytes());
        element.extend_from_slice(&(if raw_value { 2 } else { NO_INDEX }).to_le_bytes());
        element.extend_from_slice(&8u16.to_le_bytes()); // typed size
        element.push(0); // res0
        element.push(TYPE_STRING);
        element.extend_from_slice(&2u32.to_le_bytes()); // typed data index

        let total = 8 + pool.len() + element.len();
        let mut out = Vec::new();
        out.extend_from_slice(&CHUNK_XML.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(&pool);
        out.extend_from_slice(&element);
        out
    }

    #[test]
    fn parses_package_utf8_and_utf16_pools() {
        for utf8 in [true, false] {
            for raw_value in [true, false] {
                let bytes = fixture_manifest("com.example.app", utf8, raw_value);
                assert_eq!(
                    manifest_package_name(&bytes).as_deref(),
                    Some("com.example.app"),
                    "utf8={utf8} raw={raw_value}"
                );
            }
        }
    }

    #[test]
    fn rejects_malformed_input() {
        assert_eq!(manifest_package_name(&[]), None);
        assert_eq!(manifest_package_name(&[3, 0, 8, 0].repeat(16)), None);
        let mut bytes = fixture_manifest("com.example.app", true, true);
        bytes.truncate(bytes.len() - 10);
        assert_eq!(manifest_package_name(&bytes), None);
        assert_eq!(
            manifest_package_name(&fixture_manifest("", true, true)),
            None
        );
    }
}
