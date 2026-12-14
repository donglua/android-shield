//! Minimal binary Android XML (`AndroidManifest.xml`) reader.
//!
//! Facts extracted: the `package` attribute of the root
//! `<manifest>` element (default protection rules), split-APK
//! markers, `minSdkVersion`, and the `extractNativeLibs` /
//! `useEmbeddedDex` application flags (input-form gating). This is
//! a bounds-checked chunk walker over the documented ResChunk
//! format (string pool, start-element chunks), not a general XML
//! parser: namespaces and resource maps are skipped.

const CHUNK_STRING_POOL: u16 = 0x0001;
const CHUNK_XML: u16 = 0x0003;
const CHUNK_START_ELEMENT: u16 = 0x0102;
const STRING_POOL_UTF8: u32 = 1 << 8;
const NO_INDEX: u32 = 0xffff_ffff;
/// Res_value data type for a string-pool reference.
const TYPE_STRING: u8 = 0x03;
/// Res_value data type for a 32-bit integer.
const TYPE_INT_DEC: u8 = 0x10;
/// Res_value data type for a boolean (data != 0 is true).
const TYPE_BOOLEAN: u8 = 0x12;

/// Manifest facts the protection pipeline gates on. Every field is
/// optional: absence means the attribute was not present (or the
/// document could not be parsed), never a guessed default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManifestInfo {
    pub package: Option<String>,
    /// `split` attribute: present on split APKs (config/feature).
    pub split: Option<String>,
    pub is_split_required: Option<bool>,
    pub config_for_split: Option<String>,
    pub min_sdk_version: Option<u32>,
    pub extract_native_libs: Option<bool>,
    pub use_embedded_dex: Option<bool>,
}

impl ManifestInfo {
    /// True when the manifest marks this as a split APK rather
    /// than a standalone base APK.
    pub fn is_split(&self) -> bool {
        self.split.is_some() || self.config_for_split.is_some()
    }
}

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
    manifest_info(bytes).package
}

/// Walk every start-element chunk and collect the [`ManifestInfo`]
/// facts. Malformed input yields the facts gathered before the
/// malformed chunk (possibly none); callers treat missing facts as
/// unknown, not as defaults.
pub fn manifest_info(bytes: &[u8]) -> ManifestInfo {
    let mut info = ManifestInfo::default();
    let Some(header_size) = u16_at(bytes, 2).map(usize::from) else {
        return info;
    };
    if u16_at(bytes, 0) != Some(CHUNK_XML) {
        return info;
    }
    let total_size = match u32_at(bytes, 4) {
        Some(size) => (size as usize).min(bytes.len()),
        None => return info,
    };
    if header_size < 8 || header_size > total_size {
        return info;
    }
    let mut pool: Option<StringPool> = None;
    let mut offset = header_size;
    while offset + 8 <= total_size {
        let (Some(chunk_type), Some(chunk_header), Some(chunk_size)) = (
            u16_at(bytes, offset),
            u16_at(bytes, offset + 2).map(usize::from),
            u32_at(bytes, offset + 4).map(|v| v as usize),
        ) else {
            break;
        };
        if chunk_size < 8
            || offset
                .checked_add(chunk_size)
                .is_none_or(|e| e > total_size)
        {
            break;
        }
        match chunk_type {
            CHUNK_STRING_POOL => match StringPool::parse(bytes, offset, chunk_size) {
                Some(parsed) => pool = Some(parsed),
                None => break,
            },
            CHUNK_START_ELEMENT => {
                if let Some(pool) = pool.as_ref() {
                    collect_element(bytes, offset, chunk_header, chunk_size, pool, &mut info);
                }
            }
            _ => {}
        }
        offset += chunk_size;
    }
    info
}

/// One attribute value: raw string, typed string, integer, boolean.
enum AttrValue {
    Str(String),
    Int(u32),
    Bool(bool),
}

impl AttrValue {
    fn as_bool(&self) -> Option<bool> {
        match self {
            AttrValue::Bool(v) => Some(*v),
            AttrValue::Str(v) => match v.trim() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            },
            AttrValue::Int(_) => None,
        }
    }
}

fn collect_element(
    bytes: &[u8],
    offset: usize,
    chunk_header: usize,
    chunk_size: usize,
    pool: &StringPool,
    info: &mut ManifestInfo,
) {
    if chunk_header < 16 || chunk_size < 36 {
        return;
    }
    let Some(element) = u32_at(bytes, offset + 20).and_then(|i| pool.get(i)) else {
        return;
    };
    if !matches!(element, "manifest" | "uses-sdk" | "application") {
        return;
    }
    let (Some(attribute_start), Some(attribute_size), Some(attribute_count)) = (
        u16_at(bytes, offset + 24).map(usize::from),
        u16_at(bytes, offset + 26).map(usize::from),
        u16_at(bytes, offset + 28).map(usize::from),
    ) else {
        return;
    };
    if attribute_size < 20 {
        return;
    }
    let attributes_at = offset + 16 + attribute_start;
    for i in 0..attribute_count {
        let Some(at) = i
            .checked_mul(attribute_size)
            .and_then(|delta| attributes_at.checked_add(delta))
        else {
            return;
        };
        if at + 20 > offset + chunk_size {
            return;
        }
        let Some(attr_name) = u32_at(bytes, at + 4).and_then(|i| pool.get(i)) else {
            continue;
        };
        let value = attr_value(bytes, at, pool);
        match (element, attr_name, value) {
            ("manifest", "package", Some(AttrValue::Str(v))) => {
                info.package = non_empty(&v);
            }
            ("manifest", "split", Some(AttrValue::Str(v))) => info.split = non_empty(&v),
            ("manifest", "isSplitRequired", Some(value)) => {
                info.is_split_required = value.as_bool();
            }
            ("manifest", "configForSplit", Some(AttrValue::Str(v))) => {
                info.config_for_split = non_empty(&v);
            }
            ("uses-sdk", "minSdkVersion", Some(AttrValue::Int(v))) => {
                info.min_sdk_version = Some(v);
            }
            ("uses-sdk", "minSdkVersion", Some(AttrValue::Str(v))) => {
                info.min_sdk_version = v.trim().parse().ok();
            }
            ("application", "extractNativeLibs", Some(value)) => {
                info.extract_native_libs = value.as_bool();
            }
            ("application", "useEmbeddedDex", Some(value)) => {
                info.use_embedded_dex = value.as_bool();
            }
            _ => {}
        }
    }
}

fn attr_value(bytes: &[u8], at: usize, pool: &StringPool) -> Option<AttrValue> {
    if let Some(raw) = u32_at(bytes, at + 8).and_then(|i| pool.get(i)) {
        return Some(AttrValue::Str(raw.to_string()));
    }
    let data_type = *bytes.get(at + 15)?;
    let data = u32_at(bytes, at + 16)?;
    match data_type {
        TYPE_STRING => pool.get(data).map(|s| AttrValue::Str(s.to_string())),
        TYPE_INT_DEC => Some(AttrValue::Int(data)),
        TYPE_BOOLEAN => Some(AttrValue::Bool(data != 0)),
        _ => None,
    }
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
    fn parses_real_aapt2_split_manifest() {
        // Binary manifest produced by aapt2 link (build-tools
        // 29.0.3): split config APK, minSdk 21,
        // extractNativeLibs=false. Base64 text fixture.
        let encoded = include_str!("test_fixtures/aapt2-split-manifest.b64.txt");
        let bytes = crate::keystore::base64_decode(encoded).unwrap();
        let info = manifest_info(&bytes);
        assert_eq!(info.package.as_deref(), Some("com.example.probe"));
        assert_eq!(info.split.as_deref(), Some("config.arm64_v8a"));
        assert!(info.is_split());
        assert_eq!(info.min_sdk_version, Some(21));
        assert_eq!(info.extract_native_libs, Some(false));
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

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn malformed_chunk_and_string_pool_variants() {
        let base = fixture_manifest("com.example.app", true, true);
        // String pool chunk starts at 8; its header fields follow.
        // Wrong root chunk type / header size / total size.
        let mut bytes = base.clone();
        put_u16(&mut bytes, 0, 0x0002);
        assert_eq!(manifest_package_name(&bytes), None);
        let mut bytes = base.clone();
        put_u16(&mut bytes, 2, 4);
        assert_eq!(manifest_package_name(&bytes), None);
        let mut bytes = base.clone();
        put_u32(&mut bytes, 4, 4);
        assert_eq!(manifest_package_name(&bytes), None);
        // Zero chunk size must terminate the walk, not loop.
        let mut bytes = base.clone();
        put_u32(&mut bytes, 12, 0);
        assert_eq!(manifest_package_name(&bytes), None);
        // Absurd string count (allocation is capped; the offset
        // table read then fails).
        let mut bytes = base.clone();
        put_u32(&mut bytes, 16, u32::MAX);
        assert_eq!(manifest_package_name(&bytes), None);
        // stringsStart past the pool chunk.
        let mut bytes = base.clone();
        put_u32(&mut bytes, 28, u32::MAX);
        assert_eq!(manifest_package_name(&bytes), None);
        // First string offset pointing past the chunk.
        let mut bytes = base.clone();
        put_u32(&mut bytes, 36, u32::MAX);
        assert_eq!(manifest_package_name(&bytes), None);
        // UTF-8 pool entry whose byte length overruns the chunk:
        // pool data starts at 8 + stringsStart (28 + 3 * 4 = 40).
        let mut bytes = base.clone();
        bytes[8 + 40 + 1] = 200; // byte_len of "manifest"
        assert_eq!(manifest_package_name(&bytes), None);
    }

    #[test]
    fn malformed_element_and_attribute_variants() {
        let base = fixture_manifest("com.example.app", true, false);
        let pool_size = u32_at(&base, 12).unwrap() as usize;
        let element = 8 + pool_size;
        let attribute = element + 36;
        // Element name index out of bounds.
        let mut bytes = base.clone();
        put_u32(&mut bytes, element + 20, 99);
        assert_eq!(manifest_package_name(&bytes), None);
        // Attribute record size below the 20-byte minimum.
        let mut bytes = base.clone();
        put_u16(&mut bytes, element + 26, 19);
        assert_eq!(manifest_package_name(&bytes), None);
        // Attribute name index out of bounds.
        let mut bytes = base.clone();
        put_u32(&mut bytes, attribute + 4, 99);
        assert_eq!(manifest_package_name(&bytes), None);
        // Typed string value index out of bounds (no raw value).
        let mut bytes = base.clone();
        put_u32(&mut bytes, attribute + 16, 99);
        assert_eq!(manifest_package_name(&bytes), None);
        // An absurd attribute count still yields the facts gathered
        // from the attributes that fit inside the chunk.
        let mut bytes = base.clone();
        put_u16(&mut bytes, element + 28, u16::MAX);
        assert_eq!(
            manifest_package_name(&bytes).as_deref(),
            Some("com.example.app")
        );
        // Package values are trimmed; whitespace-only is missing.
        assert_eq!(
            manifest_package_name(&fixture_manifest(" com.example.app ", true, true)).as_deref(),
            Some("com.example.app")
        );
        assert_eq!(
            manifest_package_name(&fixture_manifest("   ", true, true)),
            None
        );
    }
}
