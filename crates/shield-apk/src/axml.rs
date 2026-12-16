//! Minimal binary Android XML (`AndroidManifest.xml`) reader and
//! provider injector.
//!
//! Facts extracted: the `package` attribute of the root
//! `<manifest>` element (default protection rules), split-APK
//! markers, `minSdkVersion`, and the `extractNativeLibs` /
//! `useEmbeddedDex` application flags (input-form gating). This is
//! a bounds-checked chunk walker over the documented ResChunk
//! format (string pool, start-element chunks), not a general XML
//! parser. [`inject_content_provider`] additionally rewrites the
//! document structurally (string pool, resource map, element
//! chunks) to declare the DEX-extraction provider.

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
    /// `android:name` of `<application>`: the Application subclass
    /// the system instantiates before any ContentProvider runs.
    pub application_name: Option<String>,
    /// `android:appComponentFactory` of `<application>`: also
    /// instantiated before providers, ahead of the Application.
    pub app_component_factory: Option<String>,
    /// Every declared `<provider>`, in declaration order.
    pub providers: Vec<ProviderInfo>,
}

/// One declared `<provider>`: class name and `android:initOrder`
/// (`None` when absent, which the platform treats as 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderInfo {
    pub name: String,
    pub init_order: Option<i32>,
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

/// Every string in the binary manifest's string pool (element and
/// attribute names and values, including declared component class
/// names). `None` when the document or its pool cannot be parsed,
/// so callers can treat the manifest as unscannable rather than
/// empty.
pub fn manifest_strings(bytes: &[u8]) -> Option<Vec<String>> {
    let header_size = u16_at(bytes, 2).map(usize::from)?;
    if u16_at(bytes, 0) != Some(CHUNK_XML) {
        return None;
    }
    let total_size = (u32_at(bytes, 4)? as usize).min(bytes.len());
    if header_size < 8 || header_size > total_size {
        return None;
    }
    let mut offset = header_size;
    while offset + 8 <= total_size {
        let chunk_type = u16_at(bytes, offset)?;
        let chunk_size = u32_at(bytes, offset + 4)? as usize;
        if chunk_size < 8
            || offset
                .checked_add(chunk_size)
                .is_none_or(|e| e > total_size)
        {
            return None;
        }
        if chunk_type == CHUNK_STRING_POOL {
            return StringPool::parse(bytes, offset, chunk_size).map(|pool| pool.strings);
        }
        offset += chunk_size;
    }
    None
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
    if !matches!(
        element,
        "manifest" | "uses-sdk" | "application" | "provider"
    ) {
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
    let mut provider_name: Option<String> = None;
    let mut provider_init_order: Option<i32> = None;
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
            ("application", "name", Some(AttrValue::Str(v))) => {
                info.application_name = non_empty(&v);
            }
            ("application", "appComponentFactory", Some(AttrValue::Str(v))) => {
                info.app_component_factory = non_empty(&v);
            }
            ("provider", "name", Some(AttrValue::Str(v))) => {
                provider_name = non_empty(&v);
            }
            ("provider", "initOrder", Some(AttrValue::Int(v))) => {
                provider_init_order = Some(v as i32);
            }
            ("provider", "initOrder", Some(AttrValue::Str(v))) => {
                provider_init_order = v.trim().parse().ok();
            }
            _ => {}
        }
    }
    if element == "provider" {
        if let Some(name) = provider_name {
            info.providers.push(ProviderInfo {
                name,
                init_order: provider_init_order,
            });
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

/// Android namespace URI every framework attribute lives in.
const ANDROID_NAMESPACE: &str = "http://schemas.android.com/apk/res/android";
const CHUNK_RESOURCE_MAP: u16 = 0x0180;
const CHUNK_START_NAMESPACE: u16 = 0x0100;
const CHUNK_END_NAMESPACE: u16 = 0x0101;
const CHUNK_END_ELEMENT: u16 = 0x0103;
const STRING_POOL_SORTED: u32 = 1 << 0;
/// Framework attribute resource IDs (`android.R.attr`) written into
/// the resource map for the injected provider attributes. The
/// package manager resolves manifest attributes by resource ID, so
/// a name string without a map entry would be silently ignored.
const ATTR_NAME_ID: u32 = 0x0101_0003;
const ATTR_EXPORTED_ID: u32 = 0x0101_0010;
const ATTR_AUTHORITIES_ID: u32 = 0x0101_0018;
const ATTR_INIT_ORDER_ID: u32 = 0x0101_001a;
const ATTR_VALUE_ID: u32 = 0x0101_0024;
const ATTR_APP_COMPONENT_FACTORY_ID: u32 = 0x0101_057a;

fn bad_manifest(reason: impl Into<String>) -> crate::error::ApkError {
    crate::error::ApkError::BadManifest {
        reason: reason.into(),
    }
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Encode one string-pool entry in the pool's own encoding.
fn encode_pool_string(out: &mut Vec<u8>, value: &str, utf8: bool) {
    if utf8 {
        let write_len = |out: &mut Vec<u8>, len: usize| {
            if len >= 0x80 {
                out.push(((len >> 8) as u8) | 0x80);
                out.push((len & 0xff) as u8);
            } else {
                out.push(len as u8);
            }
        };
        write_len(out, value.chars().count());
        write_len(out, value.len());
        out.extend_from_slice(value.as_bytes());
        out.push(0);
    } else {
        let units: Vec<u16> = value.encode_utf16().collect();
        if units.len() >= 0x8000 {
            push_u16(out, ((units.len() >> 16) as u16) | 0x8000);
            push_u16(out, (units.len() & 0xffff) as u16);
        } else {
            push_u16(out, units.len() as u16);
        }
        for unit in units {
            push_u16(out, unit);
        }
        push_u16(out, 0);
    }
}

/// One start-element attribute: namespace index, name index, raw
/// string index (or `NO_INDEX`), typed value.
struct InjectAttr {
    name: u32,
    raw: u32,
    data_type: u8,
    data: u32,
}

fn start_element_chunk(name: u32, attrs: &[InjectAttr], ns: u32) -> Vec<u8> {
    let size = 36 + attrs.len() * 20;
    let mut out = Vec::with_capacity(size);
    push_u16(&mut out, CHUNK_START_ELEMENT);
    push_u16(&mut out, 16);
    push_u32(&mut out, size as u32);
    push_u32(&mut out, 0); // lineNumber
    push_u32(&mut out, NO_INDEX); // comment
    push_u32(&mut out, NO_INDEX); // element namespace
    push_u32(&mut out, name);
    push_u16(&mut out, 20); // attributeStart
    push_u16(&mut out, 20); // attributeSize
    push_u16(&mut out, attrs.len() as u16);
    push_u16(&mut out, 0); // idIndex
    push_u16(&mut out, 0); // classIndex
    push_u16(&mut out, 0); // styleIndex
    for attr in attrs {
        push_u32(&mut out, ns);
        push_u32(&mut out, attr.name);
        push_u32(&mut out, attr.raw);
        push_u16(&mut out, 8); // typed value size
        out.push(0); // res0
        out.push(attr.data_type);
        push_u32(&mut out, attr.data);
    }
    out
}

fn end_element_chunk(name: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    push_u16(&mut out, CHUNK_END_ELEMENT);
    push_u16(&mut out, 16);
    push_u32(&mut out, 24);
    push_u32(&mut out, 0);
    push_u32(&mut out, NO_INDEX);
    push_u32(&mut out, NO_INDEX);
    push_u32(&mut out, name);
    out
}

fn namespace_chunk(chunk_type: u16, prefix: u32, uri: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    push_u16(&mut out, chunk_type);
    push_u16(&mut out, 16);
    push_u32(&mut out, 24);
    push_u32(&mut out, 0);
    push_u32(&mut out, NO_INDEX);
    push_u32(&mut out, prefix);
    push_u32(&mut out, uri);
    out
}

/// Inject a `<provider>` element as the first child of
/// `<application>` in a binary `AndroidManifest.xml`, with
/// `android:exported="false"` and the highest possible
/// `android:initOrder` so it installs before every other provider.
///
/// The rewrite is structural, not textual: missing strings are
/// appended to the string pool (the sorted flag is cleared, since
/// appended strings break sort order), the resource map is
/// extended with the framework attribute IDs, and an Android
/// namespace declaration is added when the document has none.
/// Existing chunks are copied verbatim otherwise. Malformed
/// documents, a missing `<application>` element, an already
/// declared provider of the same class, and an authority collision
/// are explicit errors: silently shipping an APK whose provider
/// never installs would strand the extracted code.
pub fn inject_content_provider(
    bytes: &[u8],
    class_name: &str,
    authority: &str,
) -> Result<Vec<u8>, crate::error::ApkError> {
    if class_name.is_empty() || authority.is_empty() {
        return Err(bad_manifest(
            "provider class and authority must not be empty",
        ));
    }
    if u16_at(bytes, 0) != Some(CHUNK_XML) {
        return Err(bad_manifest("not a binary AndroidManifest.xml"));
    }
    let root_header = u16_at(bytes, 2).map(usize::from).unwrap_or(0);
    let total_size = u32_at(bytes, 4).map(|v| v as usize).unwrap_or(0);
    if root_header < 8 || total_size > bytes.len() || root_header > total_size {
        return Err(bad_manifest("malformed binary XML root chunk"));
    }

    // Walk the top-level chunks once, recording what the rewrite
    // needs to replace or anchor on.
    #[derive(Clone, Copy)]
    struct Chunk {
        chunk_type: u16,
        header_size: usize,
        offset: usize,
        size: usize,
    }
    let mut chunks: Vec<Chunk> = Vec::new();
    let mut offset = root_header;
    while offset + 8 <= total_size {
        let (Some(chunk_type), Some(header_size), Some(size)) = (
            u16_at(bytes, offset),
            u16_at(bytes, offset + 2).map(usize::from),
            u32_at(bytes, offset + 4).map(|v| v as usize),
        ) else {
            break;
        };
        if size < 8 || offset.checked_add(size).is_none_or(|e| e > total_size) {
            return Err(bad_manifest("malformed chunk in binary manifest"));
        }
        chunks.push(Chunk {
            chunk_type,
            header_size,
            offset,
            size,
        });
        offset += size;
    }
    if offset != total_size {
        return Err(bad_manifest(
            "binary manifest has trailing or truncated chunks",
        ));
    }
    let pool_chunk = chunks
        .iter()
        .find(|c| c.chunk_type == CHUNK_STRING_POOL)
        .copied()
        .ok_or_else(|| bad_manifest("binary manifest has no string pool"))?;
    let pool = StringPool::parse(bytes, pool_chunk.offset, pool_chunk.size)
        .ok_or_else(|| bad_manifest("cannot parse manifest string pool"))?;

    // Existing provider declarations: refuse duplicates and
    // authority collisions instead of producing an ambiguous
    // install order.
    let mut application_chunk: Option<Chunk> = None;
    for chunk in &chunks {
        if chunk.chunk_type != CHUNK_START_ELEMENT {
            continue;
        }
        let Some(element) = u32_at(bytes, chunk.offset + 20).and_then(|i| pool.get(i)) else {
            continue;
        };
        if element == "application" && application_chunk.is_none() {
            application_chunk = Some(*chunk);
        }
        if element == "provider" {
            for (attr_name, value) in
                element_string_attrs(bytes, chunk.offset, chunk.header_size, chunk.size, &pool)
            {
                if attr_name == "name" && value == class_name {
                    return Err(bad_manifest(format!(
                        "provider {class_name} is already declared in the manifest"
                    )));
                }
                if attr_name == "authorities" && value == authority {
                    return Err(bad_manifest(format!(
                        "provider authority {authority} is already declared in the manifest"
                    )));
                }
            }
        }
    }
    let application_chunk =
        application_chunk.ok_or_else(|| bad_manifest("manifest has no <application> element"))?;

    // Assign string indices, appending the ones the pool lacks.
    let namespace_missing = !pool.strings.iter().any(|s| s == ANDROID_NAMESPACE);
    let mut strings: Vec<String> = pool.strings.clone();
    let mut index_of = |value: &str| -> u32 {
        if let Some(pos) = strings.iter().position(|s| s == value) {
            return pos as u32;
        }
        strings.push(value.to_string());
        (strings.len() - 1) as u32
    };
    let provider_idx = index_of("provider");
    let name_idx = index_of("name");
    let authorities_idx = index_of("authorities");
    let exported_idx = index_of("exported");
    let init_order_idx = index_of("initOrder");
    let class_idx = index_of(class_name);
    let authority_idx = index_of(authority);
    let namespace_idx = index_of(ANDROID_NAMESPACE);
    let prefix_idx = if namespace_missing {
        index_of("android")
    } else {
        NO_INDEX
    };

    let new_pool = rebuild_string_pool(bytes, pool_chunk.offset, pool_chunk.size, &pool, &strings)?;
    let new_resource_map = rebuild_resource_map(
        bytes,
        chunks
            .iter()
            .find(|c| c.chunk_type == CHUNK_RESOURCE_MAP)
            .map(|c| (c.offset, c.size)),
        strings.len(),
        &[
            (name_idx, ATTR_NAME_ID),
            (authorities_idx, ATTR_AUTHORITIES_ID),
            (exported_idx, ATTR_EXPORTED_ID),
            (init_order_idx, ATTR_INIT_ORDER_ID),
        ],
    )?;
    let provider_chunks = {
        let mut out = start_element_chunk(
            provider_idx,
            &[
                InjectAttr {
                    name: name_idx,
                    raw: class_idx,
                    data_type: TYPE_STRING,
                    data: class_idx,
                },
                InjectAttr {
                    name: authorities_idx,
                    raw: authority_idx,
                    data_type: TYPE_STRING,
                    data: authority_idx,
                },
                InjectAttr {
                    name: exported_idx,
                    raw: NO_INDEX,
                    data_type: TYPE_BOOLEAN,
                    data: 0,
                },
                InjectAttr {
                    name: init_order_idx,
                    raw: NO_INDEX,
                    data_type: TYPE_INT_DEC,
                    data: i32::MAX as u32,
                },
            ],
            namespace_idx,
        );
        out.extend_from_slice(&end_element_chunk(provider_idx));
        out
    };

    let mut out: Vec<u8> = Vec::with_capacity(total_size + 512);
    out.extend_from_slice(&bytes[..root_header]);
    let mut namespace_opened = false;
    for chunk in &chunks {
        if chunk.offset == pool_chunk.offset {
            out.extend_from_slice(&new_pool);
            if !chunks.iter().any(|c| c.chunk_type == CHUNK_RESOURCE_MAP) {
                out.extend_from_slice(&new_resource_map);
            }
            continue;
        }
        if chunk.chunk_type == CHUNK_RESOURCE_MAP {
            out.extend_from_slice(&new_resource_map);
            continue;
        }
        if namespace_missing && !namespace_opened && chunk.chunk_type == CHUNK_START_ELEMENT {
            out.extend_from_slice(&namespace_chunk(
                CHUNK_START_NAMESPACE,
                prefix_idx,
                namespace_idx,
            ));
            namespace_opened = true;
        }
        out.extend_from_slice(&bytes[chunk.offset..chunk.offset + chunk.size]);
        if chunk.offset == application_chunk.offset {
            out.extend_from_slice(&provider_chunks);
        }
    }
    if namespace_missing {
        out.extend_from_slice(&namespace_chunk(
            CHUNK_END_NAMESPACE,
            prefix_idx,
            namespace_idx,
        ));
    }
    let total = u32::try_from(out.len())
        .map_err(|_| bad_manifest("rewritten manifest exceeds u32 size"))?;
    out[4..8].copy_from_slice(&total.to_le_bytes());
    Ok(out)
}

/// Resolve a manifest class name (`android:name` or
/// `android:appComponentFactory`) against `package` into a fully
/// qualified Java class name.
fn resolve_manifest_class_name(package: Option<&str>, name: &str) -> String {
    if let Some(rest) = name.strip_prefix('.') {
        match package {
            Some(pkg) if !pkg.is_empty() => format!("{pkg}.{rest}"),
            _ => rest.to_string(),
        }
    } else if name.contains('.') {
        name.to_string()
    } else {
        match package {
            Some(pkg) if !pkg.is_empty() => format!("{pkg}.{name}"),
            _ => name.to_string(),
        }
    }
}

/// Rewrite `<application>` entry points for the dual-entry standalone
/// shell (`StubAppComponentFactory` for API 28+ and `StubApplication`
/// for API 24-27), preserving any original
/// `android:appComponentFactory` and `android:name` in `<meta-data>`
/// children of `<application>`.
pub fn rewrite_application_entry(
    bytes: &[u8],
    stub_app_component_factory: &str,
    stub_application: &str,
    original_factory_meta_key: &str,
    original_app_meta_key: &str,
    extra_meta: &[(&str, &str)],
) -> Result<Vec<u8>, crate::error::ApkError> {
    if stub_app_component_factory.is_empty()
        || stub_application.is_empty()
        || original_factory_meta_key.is_empty()
        || original_app_meta_key.is_empty()
    {
        return Err(bad_manifest(
            "stub entry classes and meta-data keys must not be empty",
        ));
    }
    if u16_at(bytes, 0) != Some(CHUNK_XML) {
        return Err(bad_manifest("not a binary AndroidManifest.xml"));
    }
    let root_header = u16_at(bytes, 2).map(usize::from).unwrap_or(0);
    let total_size = u32_at(bytes, 4).map(|v| v as usize).unwrap_or(0);
    if root_header < 8 || total_size > bytes.len() || root_header > total_size {
        return Err(bad_manifest("malformed binary XML root chunk"));
    }

    #[derive(Clone, Copy)]
    struct Chunk {
        chunk_type: u16,
        header_size: usize,
        offset: usize,
        size: usize,
    }
    let mut chunks: Vec<Chunk> = Vec::new();
    let mut offset = root_header;
    while offset + 8 <= total_size {
        let (Some(chunk_type), Some(header_size), Some(size)) = (
            u16_at(bytes, offset),
            u16_at(bytes, offset + 2).map(usize::from),
            u32_at(bytes, offset + 4).map(|v| v as usize),
        ) else {
            break;
        };
        if size < 8 || offset.checked_add(size).is_none_or(|e| e > total_size) {
            return Err(bad_manifest("malformed chunk in binary manifest"));
        }
        chunks.push(Chunk {
            chunk_type,
            header_size,
            offset,
            size,
        });
        offset += size;
    }
    if offset != total_size {
        return Err(bad_manifest(
            "binary manifest has trailing or truncated chunks",
        ));
    }
    let pool_chunk = chunks
        .iter()
        .find(|c| c.chunk_type == CHUNK_STRING_POOL)
        .copied()
        .ok_or_else(|| bad_manifest("binary manifest has no string pool"))?;
    let pool = StringPool::parse(bytes, pool_chunk.offset, pool_chunk.size)
        .ok_or_else(|| bad_manifest("cannot parse manifest string pool"))?;

    let mut existing_res_ids: Vec<u32> = Vec::new();
    if let Some(res_chunk) = chunks.iter().find(|c| c.chunk_type == CHUNK_RESOURCE_MAP) {
        if res_chunk.size >= 8 && (res_chunk.size - 8) % 4 == 0 {
            for i in 0..(res_chunk.size - 8) / 4 {
                existing_res_ids.push(u32_at(bytes, res_chunk.offset + 8 + i * 4).unwrap_or(0));
            }
        }
    }

    let mut package_name: Option<String> = None;
    let mut application_chunk: Option<Chunk> = None;
    for chunk in &chunks {
        if chunk.chunk_type != CHUNK_START_ELEMENT {
            continue;
        }
        let Some(element) = u32_at(bytes, chunk.offset + 20).and_then(|i| pool.get(i)) else {
            continue;
        };
        if element == "manifest" && package_name.is_none() {
            for (attr_name, value) in
                element_string_attrs(bytes, chunk.offset, chunk.header_size, chunk.size, &pool)
            {
                if attr_name == "package" {
                    package_name = Some(value);
                    break;
                }
            }
        }
        if element == "application" && application_chunk.is_none() {
            application_chunk = Some(*chunk);
        }
    }
    let application_chunk =
        application_chunk.ok_or_else(|| bad_manifest("manifest has no <application> element"))?;

    let mut orig_app_name: Option<String> = None;
    let mut orig_factory_name: Option<String> = None;
    for (attr_name, value) in element_string_attrs(
        bytes,
        application_chunk.offset,
        application_chunk.header_size,
        application_chunk.size,
        &pool,
    ) {
        match attr_name.as_str() {
            "name" if !value.is_empty() && value != stub_application => {
                orig_app_name = Some(resolve_manifest_class_name(package_name.as_deref(), &value));
            }
            "appComponentFactory" if !value.is_empty() && value != stub_app_component_factory => {
                orig_factory_name =
                    Some(resolve_manifest_class_name(package_name.as_deref(), &value));
            }
            _ => {}
        }
    }

    let namespace_missing = !pool.strings.iter().any(|s| s == ANDROID_NAMESPACE);
    let mut strings: Vec<String> = pool.strings.clone();
    let mut index_of = |value: &str| -> u32 {
        if let Some(pos) = strings.iter().position(|s| s == value) {
            return pos as u32;
        }
        strings.push(value.to_string());
        (strings.len() - 1) as u32
    };
    let name_idx = index_of("name");
    let value_idx = index_of("value");
    let factory_attr_idx = index_of("appComponentFactory");
    let meta_data_idx = index_of("meta-data");
    let stub_app_idx = index_of(stub_application);
    let stub_factory_idx = index_of(stub_app_component_factory);
    let orig_app_meta_key_idx = orig_app_name
        .as_ref()
        .map(|_| index_of(original_app_meta_key));
    let orig_app_val_idx = orig_app_name.as_deref().map(&mut index_of);
    let orig_factory_meta_key_idx = orig_factory_name
        .as_ref()
        .map(|_| index_of(original_factory_meta_key));
    let orig_factory_val_idx = orig_factory_name.as_deref().map(&mut index_of);
    let mut extra_meta_indices: Vec<(u32, u32)> = Vec::with_capacity(extra_meta.len());
    for &(key, value) in extra_meta {
        if !key.is_empty() && !value.is_empty() {
            extra_meta_indices.push((index_of(key), index_of(value)));
        }
    }
    let namespace_idx = index_of(ANDROID_NAMESPACE);
    let prefix_idx = if namespace_missing {
        index_of("android")
    } else {
        NO_INDEX
    };

    let new_pool = rebuild_string_pool(bytes, pool_chunk.offset, pool_chunk.size, &pool, &strings)?;
    let new_resource_map = rebuild_resource_map(
        bytes,
        chunks
            .iter()
            .find(|c| c.chunk_type == CHUNK_RESOURCE_MAP)
            .map(|c| (c.offset, c.size)),
        strings.len(),
        &[
            (name_idx, ATTR_NAME_ID),
            (value_idx, ATTR_VALUE_ID),
            (factory_attr_idx, ATTR_APP_COMPONENT_FACTORY_ID),
        ],
    )?;

    // Build effective resource-id lookup for attribute sorting.
    let res_id_of = |str_idx: u32| -> u32 {
        if str_idx == name_idx {
            return ATTR_NAME_ID;
        }
        if str_idx == value_idx {
            return ATTR_VALUE_ID;
        }
        if str_idx == factory_attr_idx {
            return ATTR_APP_COMPONENT_FACTORY_ID;
        }
        existing_res_ids.get(str_idx as usize).copied().unwrap_or(0)
    };

    // Rewrite <application> start-element chunk with updated/inserted
    // android:name and android:appComponentFactory sorted by resource ID.
    let rewritten_app_chunk = {
        let app_off = application_chunk.offset;
        let app_hdr = application_chunk.header_size;
        let app_sz = application_chunk.size;
        if app_hdr < 16 || app_sz < 36 {
            return Err(bad_manifest("malformed <application> start element"));
        }
        let attr_start = u16_at(bytes, app_off + 24).map(usize::from).unwrap_or(20);
        let attr_size = u16_at(bytes, app_off + 26).map(usize::from).unwrap_or(20);
        let attr_count = u16_at(bytes, app_off + 28).map(usize::from).unwrap_or(0);
        if attr_size < 20 {
            return Err(bad_manifest("unsupported <application> attribute size"));
        }
        let attrs_at = app_off + 16 + attr_start;
        #[derive(Clone)]
        struct RawAttr {
            ns: u32,
            name: u32,
            raw: u32,
            data_type: u8,
            data: u32,
        }
        let mut attrs: Vec<RawAttr> = Vec::with_capacity(attr_count + 2);
        let mut has_name = false;
        let mut has_factory = false;
        for i in 0..attr_count {
            let at = attrs_at + i * attr_size;
            if at + 20 > app_off + app_sz {
                return Err(bad_manifest("truncated <application> attributes"));
            }
            let ns = u32_at(bytes, at).unwrap_or(NO_INDEX);
            let name = u32_at(bytes, at + 4).unwrap_or(NO_INDEX);
            let raw = u32_at(bytes, at + 8).unwrap_or(NO_INDEX);
            let data_type = bytes[at + 15];
            let data = u32_at(bytes, at + 16).unwrap_or(0);
            if name == name_idx && (ns == namespace_idx || res_id_of(name) == ATTR_NAME_ID) {
                has_name = true;
                attrs.push(RawAttr {
                    ns: namespace_idx,
                    name: name_idx,
                    raw: stub_app_idx,
                    data_type: TYPE_STRING,
                    data: stub_app_idx,
                });
            } else if name == factory_attr_idx
                && (ns == namespace_idx || res_id_of(name) == ATTR_APP_COMPONENT_FACTORY_ID)
            {
                has_factory = true;
                attrs.push(RawAttr {
                    ns: namespace_idx,
                    name: factory_attr_idx,
                    raw: stub_factory_idx,
                    data_type: TYPE_STRING,
                    data: stub_factory_idx,
                });
            } else {
                attrs.push(RawAttr {
                    ns,
                    name,
                    raw,
                    data_type,
                    data,
                });
            }
        }
        if !has_name {
            attrs.push(RawAttr {
                ns: namespace_idx,
                name: name_idx,
                raw: stub_app_idx,
                data_type: TYPE_STRING,
                data: stub_app_idx,
            });
        }
        if !has_factory {
            attrs.push(RawAttr {
                ns: namespace_idx,
                name: factory_attr_idx,
                raw: stub_factory_idx,
                data_type: TYPE_STRING,
                data: stub_factory_idx,
            });
        }
        attrs.sort_by_key(|a| {
            let id = res_id_of(a.name);
            if id == 0 {
                u32::MAX
            } else {
                id
            }
        });

        let new_size = 36 + attrs.len() * 20;
        let mut out = Vec::with_capacity(new_size);
        out.extend_from_slice(&bytes[app_off..app_off + 24]);
        // Normalize attributeStart=20, attributeSize=20, attributeCount=attrs.len()
        push_u16(&mut out, 20);
        push_u16(&mut out, 20);
        push_u16(&mut out, attrs.len() as u16);
        // Reset idIndex/classIndex/styleIndex to 0 since attribute positions may shift.
        push_u16(&mut out, 0);
        push_u16(&mut out, 0);
        push_u16(&mut out, 0);
        out[4..8].copy_from_slice(&(new_size as u32).to_le_bytes());
        for a in attrs {
            push_u32(&mut out, a.ns);
            push_u32(&mut out, a.name);
            push_u32(&mut out, a.raw);
            push_u16(&mut out, 8);
            out.push(0);
            out.push(a.data_type);
            push_u32(&mut out, a.data);
        }
        out
    };

    let mut meta_chunks = Vec::new();
    if let (Some(k_idx), Some(v_idx)) = (orig_factory_meta_key_idx, orig_factory_val_idx) {
        meta_chunks.extend_from_slice(&start_element_chunk(
            meta_data_idx,
            &[
                InjectAttr {
                    name: name_idx,
                    raw: k_idx,
                    data_type: TYPE_STRING,
                    data: k_idx,
                },
                InjectAttr {
                    name: value_idx,
                    raw: v_idx,
                    data_type: TYPE_STRING,
                    data: v_idx,
                },
            ],
            namespace_idx,
        ));
        meta_chunks.extend_from_slice(&end_element_chunk(meta_data_idx));
    }
    if let (Some(k_idx), Some(v_idx)) = (orig_app_meta_key_idx, orig_app_val_idx) {
        meta_chunks.extend_from_slice(&start_element_chunk(
            meta_data_idx,
            &[
                InjectAttr {
                    name: name_idx,
                    raw: k_idx,
                    data_type: TYPE_STRING,
                    data: k_idx,
                },
                InjectAttr {
                    name: value_idx,
                    raw: v_idx,
                    data_type: TYPE_STRING,
                    data: v_idx,
                },
            ],
            namespace_idx,
        ));
        meta_chunks.extend_from_slice(&end_element_chunk(meta_data_idx));
    }
    for (k_idx, v_idx) in extra_meta_indices {
        meta_chunks.extend_from_slice(&start_element_chunk(
            meta_data_idx,
            &[
                InjectAttr {
                    name: name_idx,
                    raw: k_idx,
                    data_type: TYPE_STRING,
                    data: k_idx,
                },
                InjectAttr {
                    name: value_idx,
                    raw: v_idx,
                    data_type: TYPE_STRING,
                    data: v_idx,
                },
            ],
            namespace_idx,
        ));
        meta_chunks.extend_from_slice(&end_element_chunk(meta_data_idx));
    }

    let mut out: Vec<u8> = Vec::with_capacity(total_size + 512);
    out.extend_from_slice(&bytes[..root_header]);
    let mut namespace_opened = false;
    for chunk in &chunks {
        if chunk.offset == pool_chunk.offset {
            out.extend_from_slice(&new_pool);
            if !chunks.iter().any(|c| c.chunk_type == CHUNK_RESOURCE_MAP) {
                out.extend_from_slice(&new_resource_map);
            }
            continue;
        }
        if chunk.chunk_type == CHUNK_RESOURCE_MAP {
            out.extend_from_slice(&new_resource_map);
            continue;
        }
        if namespace_missing && !namespace_opened && chunk.chunk_type == CHUNK_START_ELEMENT {
            out.extend_from_slice(&namespace_chunk(
                CHUNK_START_NAMESPACE,
                prefix_idx,
                namespace_idx,
            ));
            namespace_opened = true;
        }
        if chunk.offset == application_chunk.offset {
            out.extend_from_slice(&rewritten_app_chunk);
            out.extend_from_slice(&meta_chunks);
        } else {
            out.extend_from_slice(&bytes[chunk.offset..chunk.offset + chunk.size]);
        }
    }
    if namespace_missing {
        out.extend_from_slice(&namespace_chunk(
            CHUNK_END_NAMESPACE,
            prefix_idx,
            namespace_idx,
        ));
    }
    let total = u32::try_from(out.len())
        .map_err(|_| bad_manifest("rewritten manifest exceeds u32 size"))?;
    out[4..8].copy_from_slice(&total.to_le_bytes());
    Ok(out)
}

/// String-valued attributes of one start-element chunk, as
/// `(attribute name, value)` pairs.
fn element_string_attrs(
    bytes: &[u8],
    offset: usize,
    header_size: usize,
    size: usize,
    pool: &StringPool,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if header_size < 16 || size < 36 {
        return out;
    }
    let (Some(attribute_start), Some(attribute_size), Some(attribute_count)) = (
        u16_at(bytes, offset + 24).map(usize::from),
        u16_at(bytes, offset + 26).map(usize::from),
        u16_at(bytes, offset + 28).map(usize::from),
    ) else {
        return out;
    };
    if attribute_size < 20 {
        return out;
    }
    let attributes_at = offset + 16 + attribute_start;
    for i in 0..attribute_count {
        let Some(at) = i
            .checked_mul(attribute_size)
            .and_then(|delta| attributes_at.checked_add(delta))
        else {
            break;
        };
        if at + 20 > offset + size {
            break;
        }
        let Some(attr_name) = u32_at(bytes, at + 4).and_then(|i| pool.get(i)) else {
            continue;
        };
        if let Some(AttrValue::Str(value)) = attr_value(bytes, at, pool) {
            out.push((attr_name.to_string(), value));
        }
    }
    out
}

/// Rebuild the string-pool chunk with `strings` (original entries
/// first, appended entries after). Original string and style data
/// are copied verbatim; only the offset table grows.
fn rebuild_string_pool(
    bytes: &[u8],
    offset: usize,
    size: usize,
    pool: &StringPool,
    strings: &[String],
) -> Result<Vec<u8>, crate::error::ApkError> {
    let header_size = u16_at(bytes, offset + 2).map(usize::from).unwrap_or(0);
    let string_count = u32_at(bytes, offset + 8).unwrap_or(0) as usize;
    let style_count = u32_at(bytes, offset + 12).unwrap_or(0) as usize;
    let flags = u32_at(bytes, offset + 16).unwrap_or(0);
    let strings_start = u32_at(bytes, offset + 20).unwrap_or(0) as usize;
    let styles_start = u32_at(bytes, offset + 24).unwrap_or(0) as usize;
    if header_size < 28 || string_count != pool.strings.len() || strings_start > size {
        return Err(bad_manifest("unsupported manifest string pool layout"));
    }
    let utf8 = flags & STRING_POOL_UTF8 != 0;
    let string_data_end = if style_count > 0 && styles_start > strings_start {
        styles_start
    } else {
        size
    };
    if string_data_end > size || (style_count > 0 && styles_start > size) {
        return Err(bad_manifest("manifest string pool styles out of bounds"));
    }
    let original_data = &bytes[offset + strings_start..offset + string_data_end];
    let style_offsets: Vec<u32> = (0..style_count)
        .map(|i| {
            u32_at(bytes, offset + header_size + (string_count + i) * 4)
                .ok_or_else(|| bad_manifest("manifest string pool style offsets truncated"))
        })
        .collect::<Result<_, _>>()?;
    let style_data: &[u8] = if style_count > 0 {
        &bytes[offset + styles_start..offset + size]
    } else {
        &[]
    };
    let original_offsets: Vec<u32> = (0..string_count)
        .map(|i| {
            u32_at(bytes, offset + header_size + i * 4)
                .ok_or_else(|| bad_manifest("manifest string pool offsets truncated"))
        })
        .collect::<Result<_, _>>()?;

    let mut appended = Vec::new();
    let mut appended_offsets = Vec::new();
    for value in &strings[string_count..] {
        appended_offsets.push((original_data.len() + appended.len()) as u32);
        encode_pool_string(&mut appended, value, utf8);
    }

    let new_strings_start = header_size + (strings.len() + style_count) * 4;
    let mut string_data = Vec::with_capacity(original_data.len() + appended.len() + 4);
    string_data.extend_from_slice(original_data);
    string_data.extend_from_slice(&appended);
    while string_data.len() % 4 != 0 {
        string_data.push(0);
    }
    let new_styles_start = if style_count > 0 {
        new_strings_start + string_data.len()
    } else {
        0
    };
    let new_size = new_strings_start + string_data.len() + style_data.len();

    let mut out = Vec::with_capacity(new_size);
    push_u16(&mut out, CHUNK_STRING_POOL);
    push_u16(&mut out, header_size as u16);
    push_u32(&mut out, new_size as u32);
    push_u32(&mut out, strings.len() as u32);
    push_u32(&mut out, style_count as u32);
    // Appended strings are not in sorted order; clear the flag so
    // lookups fall back to a linear scan instead of binary search
    // over a partially unsorted pool.
    push_u32(&mut out, flags & !STRING_POOL_SORTED);
    push_u32(&mut out, new_strings_start as u32);
    push_u32(&mut out, new_styles_start as u32);
    // Preserve any header bytes past the fixed 28-byte header.
    if header_size > 28 {
        out.extend_from_slice(&bytes[offset + 28..offset + header_size]);
    }
    for value in original_offsets.iter().chain(appended_offsets.iter()) {
        push_u32(&mut out, *value);
    }
    for value in &style_offsets {
        push_u32(&mut out, *value);
    }
    debug_assert_eq!(out.len(), new_strings_start);
    out.extend_from_slice(&string_data);
    out.extend_from_slice(style_data);
    Ok(out)
}

/// Rebuild (or create) the resource-map chunk so every injected
/// attribute name index maps to its framework resource ID.
fn rebuild_resource_map(
    bytes: &[u8],
    chunk: Option<(usize, usize)>,
    string_count: usize,
    required: &[(u32, u32)],
) -> Result<Vec<u8>, crate::error::ApkError> {
    let mut ids: Vec<u32> = Vec::new();
    if let Some((offset, size)) = chunk {
        if size < 8 || (size - 8) % 4 != 0 {
            return Err(bad_manifest("malformed manifest resource map"));
        }
        for i in 0..(size - 8) / 4 {
            ids.push(
                u32_at(bytes, offset + 8 + i * 4)
                    .ok_or_else(|| bad_manifest("manifest resource map truncated"))?,
            );
        }
    }
    if ids.len() < string_count {
        ids.resize(string_count, 0);
    }
    for &(index, id) in required {
        let slot = &mut ids[index as usize];
        if *slot != 0 && *slot != id {
            return Err(bad_manifest(format!(
                "manifest resource map already maps attribute string {index} to {slot:#010x}"
            )));
        }
        *slot = id;
    }
    let mut out = Vec::with_capacity(8 + ids.len() * 4);
    push_u16(&mut out, CHUNK_RESOURCE_MAP);
    push_u16(&mut out, 8);
    push_u32(&mut out, (8 + ids.len() * 4) as u32);
    for id in ids {
        push_u32(&mut out, id);
    }
    Ok(out)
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

    /// Binary manifest with `<manifest><application/></manifest>`,
    /// an optional resource map (deliberately shorter than the
    /// string pool), an optional Android namespace declaration,
    /// and an optional pre-existing provider. The pool carries
    /// the sorted flag so injection must clear it.
    fn fixture_manifest_with_application(
        utf8: bool,
        with_resource_map: bool,
        with_namespace: bool,
        existing_provider: Option<(&str, &str)>,
    ) -> Vec<u8> {
        let mut strings: Vec<String> = [
            "manifest",
            "package",
            "com.example.app",
            "application",
            "android",
            ANDROID_NAMESPACE,
            "name",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        if let Some((class, authority)) = existing_provider {
            strings.push("provider".to_string());
            strings.push(class.to_string());
            strings.push("authorities".to_string());
            strings.push(authority.to_string());
        }
        let mut pool_data = Vec::new();
        let mut offsets = Vec::new();
        for s in &strings {
            offsets.push(pool_data.len() as u32);
            encode_pool_string(&mut pool_data, s, utf8);
        }
        while pool_data.len() % 4 != 0 {
            pool_data.push(0);
        }
        let strings_start = 28 + strings.len() * 4;
        let pool_size = strings_start + pool_data.len();
        let mut pool = Vec::new();
        push_u16(&mut pool, CHUNK_STRING_POOL);
        push_u16(&mut pool, 28);
        push_u32(&mut pool, pool_size as u32);
        push_u32(&mut pool, strings.len() as u32);
        push_u32(&mut pool, 0);
        push_u32(
            &mut pool,
            STRING_POOL_SORTED | if utf8 { STRING_POOL_UTF8 } else { 0 },
        );
        push_u32(&mut pool, strings_start as u32);
        push_u32(&mut pool, 0);
        for offset in &offsets {
            push_u32(&mut pool, *offset);
        }
        pool.extend_from_slice(&pool_data);

        let mut body = pool;
        if with_resource_map {
            // Short map: only the first four strings have entries.
            push_u16(&mut body, CHUNK_RESOURCE_MAP);
            push_u16(&mut body, 8);
            push_u32(&mut body, 8 + 4 * 4);
            for _ in 0..4 {
                push_u32(&mut body, 0);
            }
        }
        if with_namespace {
            body.extend_from_slice(&namespace_chunk(CHUNK_START_NAMESPACE, 4, 5));
        }
        body.extend_from_slice(&start_element_chunk(
            0,
            &[InjectAttr {
                name: 1,
                raw: 2,
                data_type: TYPE_STRING,
                data: 2,
            }],
            NO_INDEX,
        ));
        body.extend_from_slice(&start_element_chunk(3, &[], NO_INDEX));
        if existing_provider.is_some() {
            body.extend_from_slice(&start_element_chunk(
                7,
                &[
                    InjectAttr {
                        name: 6,
                        raw: 8,
                        data_type: TYPE_STRING,
                        data: 8,
                    },
                    InjectAttr {
                        name: 9,
                        raw: 10,
                        data_type: TYPE_STRING,
                        data: 10,
                    },
                ],
                5,
            ));
            body.extend_from_slice(&end_element_chunk(7));
        }
        body.extend_from_slice(&end_element_chunk(3));
        body.extend_from_slice(&end_element_chunk(0));
        if with_namespace {
            body.extend_from_slice(&namespace_chunk(CHUNK_END_NAMESPACE, 4, 5));
        }

        let mut out = Vec::new();
        push_u16(&mut out, CHUNK_XML);
        push_u16(&mut out, 8);
        push_u32(&mut out, (8 + body.len()) as u32);
        out.extend_from_slice(&body);
        out
    }

    /// `(element, [(attr, data_type, data, string_value)])` for
    /// every start element, in document order.
    type AttrSummary = (String, u8, u32, Option<String>);

    fn start_elements(bytes: &[u8]) -> Vec<(String, Vec<AttrSummary>)> {
        let total = u32_at(bytes, 4).unwrap() as usize;
        assert_eq!(total, bytes.len());
        let mut pool: Option<StringPool> = None;
        let mut out = Vec::new();
        let mut offset = 8usize;
        while offset + 8 <= total {
            let chunk_type = u16_at(bytes, offset).unwrap();
            let size = u32_at(bytes, offset + 4).unwrap() as usize;
            match chunk_type {
                CHUNK_STRING_POOL => {
                    pool = StringPool::parse(bytes, offset, size);
                }
                CHUNK_START_ELEMENT => {
                    let pool = pool.as_ref().unwrap();
                    let element = pool
                        .get(u32_at(bytes, offset + 20).unwrap())
                        .unwrap()
                        .to_string();
                    let count = u16_at(bytes, offset + 28).unwrap() as usize;
                    let mut attrs = Vec::new();
                    for i in 0..count {
                        let at = offset + 36 + i * 20;
                        let name = pool
                            .get(u32_at(bytes, at + 4).unwrap())
                            .unwrap()
                            .to_string();
                        let value = match attr_value(bytes, at, pool) {
                            Some(AttrValue::Str(v)) => Some(v),
                            _ => None,
                        };
                        attrs.push((name, bytes[at + 15], u32_at(bytes, at + 16).unwrap(), value));
                    }
                    out.push((element, attrs));
                }
                _ => {}
            }
            offset += size;
        }
        out
    }

    fn resource_map_ids(bytes: &[u8]) -> Vec<u32> {
        let total = u32_at(bytes, 4).unwrap() as usize;
        let mut offset = 8usize;
        while offset + 8 <= total {
            let chunk_type = u16_at(bytes, offset).unwrap();
            let size = u32_at(bytes, offset + 4).unwrap() as usize;
            if chunk_type == CHUNK_RESOURCE_MAP {
                return (0..(size - 8) / 4)
                    .map(|i| u32_at(bytes, offset + 8 + i * 4).unwrap())
                    .collect();
            }
            offset += size;
        }
        Vec::new()
    }

    fn pool_strings_and_flags(bytes: &[u8]) -> (Vec<String>, u32) {
        let total = u32_at(bytes, 4).unwrap() as usize;
        let mut offset = 8usize;
        while offset + 8 <= total {
            let chunk_type = u16_at(bytes, offset).unwrap();
            let size = u32_at(bytes, offset + 4).unwrap() as usize;
            if chunk_type == CHUNK_STRING_POOL {
                let pool = StringPool::parse(bytes, offset, size).unwrap();
                return (pool.strings, u32_at(bytes, offset + 16).unwrap());
            }
            offset += size;
        }
        panic!("no string pool");
    }

    #[test]
    fn injects_provider_as_first_application_child() {
        for utf8 in [true, false] {
            let manifest = fixture_manifest_with_application(utf8, true, true, None);
            let out = inject_content_provider(
                &manifest,
                "com.shield.rt.ShieldProvider",
                "com.example.app.shield.provider",
            )
            .unwrap();
            assert_eq!(
                manifest_package_name(&out).as_deref(),
                Some("com.example.app"),
                "utf8={utf8}"
            );
            let elements = start_elements(&out);
            let names: Vec<&str> = elements.iter().map(|(n, _)| n.as_str()).collect();
            assert_eq!(
                names,
                ["manifest", "application", "provider"],
                "utf8={utf8}"
            );
            let attrs = &elements[2].1;
            assert_eq!(attrs.len(), 4);
            assert_eq!(attrs[0].0, "name");
            assert_eq!(attrs[0].3.as_deref(), Some("com.shield.rt.ShieldProvider"));
            assert_eq!(attrs[1].0, "authorities");
            assert_eq!(
                attrs[1].3.as_deref(),
                Some("com.example.app.shield.provider")
            );
            assert_eq!(attrs[2].0, "exported");
            assert_eq!((attrs[2].1, attrs[2].2), (TYPE_BOOLEAN, 0));
            assert_eq!(attrs[3].0, "initOrder");
            assert_eq!((attrs[3].1, attrs[3].2), (TYPE_INT_DEC, i32::MAX as u32));
            // Resource map extended with framework attribute IDs.
            let (strings, flags) = pool_strings_and_flags(&out);
            assert_eq!(flags & STRING_POOL_SORTED, 0, "sorted flag cleared");
            let ids = resource_map_ids(&out);
            assert!(ids.len() >= strings.len());
            for (attr, id) in [
                ("name", ATTR_NAME_ID),
                ("authorities", ATTR_AUTHORITIES_ID),
                ("exported", ATTR_EXPORTED_ID),
                ("initOrder", ATTR_INIT_ORDER_ID),
            ] {
                let index = strings.iter().position(|s| s == attr).unwrap();
                assert_eq!(ids[index], id, "attr {attr}");
            }
        }
    }

    #[test]
    fn injects_provider_without_resource_map_or_namespace() {
        let manifest = fixture_manifest_with_application(true, false, false, None);
        let out = inject_content_provider(
            &manifest,
            "com.shield.rt.ShieldProvider",
            "com.example.app.shield.provider",
        )
        .unwrap();
        assert_eq!(
            manifest_package_name(&out).as_deref(),
            Some("com.example.app")
        );
        let elements = start_elements(&out);
        assert_eq!(elements[2].0, "provider");
        assert!(!resource_map_ids(&out).is_empty());
        let (strings, _) = pool_strings_and_flags(&out);
        assert!(strings.iter().any(|s| s == ANDROID_NAMESPACE));
    }

    #[test]
    fn inject_provider_rejects_duplicates_collisions_and_missing_application() {
        let duplicate = fixture_manifest_with_application(
            true,
            true,
            true,
            Some(("com.shield.rt.ShieldProvider", "com.example.other")),
        );
        assert!(inject_content_provider(
            &duplicate,
            "com.shield.rt.ShieldProvider",
            "com.example.app.shield.provider"
        )
        .is_err());
        let collision = fixture_manifest_with_application(
            true,
            true,
            true,
            Some((
                "com.example.OtherProvider",
                "com.example.app.shield.provider",
            )),
        );
        assert!(inject_content_provider(
            &collision,
            "com.shield.rt.ShieldProvider",
            "com.example.app.shield.provider"
        )
        .is_err());
        // No <application> element (package-only fixture).
        assert!(inject_content_provider(
            &fixture_manifest("com.example.app", true, true),
            "com.shield.rt.ShieldProvider",
            "com.example.app.shield.provider"
        )
        .is_err());
        assert!(inject_content_provider(&[0u8; 64], "a.B", "a.b").is_err());
        assert!(inject_content_provider(&[], "a.B", "a.b").is_err());
    }

    #[test]
    fn manifest_strings_returns_pool_or_none() {
        for utf8 in [true, false] {
            let bytes = fixture_manifest("com.example.app", utf8, true);
            assert_eq!(
                manifest_strings(&bytes).unwrap(),
                vec!["manifest", "package", "com.example.app"]
            );
        }
        assert_eq!(manifest_strings(&[0u8; 64]), None);
        assert_eq!(manifest_strings(&[]), None);
    }

    #[test]
    fn rewrite_application_entry_sets_stubs_and_preserves_metadata() {
        // First rewrite adds StubApplication & StubAppComponentFactory;
        // a second rewrite with different stub names exercises updating
        // existing attributes and preserving the previous names in meta-data.
        let base = fixture_manifest_with_application(true, true, true, None);
        let first = rewrite_application_entry(
            &base,
            "androidx.core.app.CoreComponentFactory",
            ".MyApp",
            "com.shield.original_app_component_factory",
            "com.shield.original_application",
            &[("com.shield.skip_processes", ":push,:webview")],
        )
        .unwrap();
        let rewritten = rewrite_application_entry(
            &first,
            "com.shield.rt.StubAppComponentFactory",
            "com.shield.rt.StubApplication",
            "com.shield.original_app_component_factory",
            "com.shield.original_application",
            &[("com.shield.skip_processes", ":push,:webview")],
        )
        .unwrap();
        let info = manifest_info(&rewritten);
        assert_eq!(
            info.application_name.as_deref(),
            Some("com.shield.rt.StubApplication")
        );
        assert_eq!(
            info.app_component_factory.as_deref(),
            Some("com.shield.rt.StubAppComponentFactory")
        );
        let strings = manifest_strings(&rewritten).unwrap();
        assert!(strings.iter().any(|s| s == "com.example.app.MyApp"));
        assert!(strings
            .iter()
            .any(|s| s == "androidx.core.app.CoreComponentFactory"));
        assert!(strings
            .iter()
            .any(|s| s == "com.shield.original_application"));
        assert!(strings
            .iter()
            .any(|s| s == "com.shield.original_app_component_factory"));
        assert!(strings.iter().any(|s| s == "com.shield.skip_processes"));
        assert!(strings.iter().any(|s| s == ":push,:webview"));
    }

    #[test]
    fn rewrite_application_entry_inserts_missing_attributes() {
        let base = fixture_manifest_with_application(true, true, true, None);
        let rewritten = rewrite_application_entry(
            &base,
            "com.shield.rt.StubAppComponentFactory",
            "com.shield.rt.StubApplication",
            "com.shield.original_app_component_factory",
            "com.shield.original_application",
            &[],
        )
        .unwrap();
        let info = manifest_info(&rewritten);
        assert_eq!(
            info.application_name.as_deref(),
            Some("com.shield.rt.StubApplication")
        );
        assert_eq!(
            info.app_component_factory.as_deref(),
            Some("com.shield.rt.StubAppComponentFactory")
        );
        assert!(rewrite_application_entry(&[], "a", "b", "c", "d", &[]).is_err());
    }
}
