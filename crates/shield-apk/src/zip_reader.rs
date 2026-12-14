//! Read-only ZIP parsing for APK containers, per `docs/shield-apk.md`
//! section 3.1.
//!
//! Locates the End of Central Directory by reverse search, parses the
//! Central Directory, cross-checks each Local File Header, and records
//! the APK Signing Block range when one sits between the entries and the
//! Central Directory. ZIP64 and multi-disk archives are rejected
//! explicitly: APK entries must fit the classic ZIP limits.

use std::collections::HashSet;
use std::ops::Range;

use crate::error::{read_u16, read_u32, read_u64, ApkError};

pub const EOCD_SIGNATURE: u32 = 0x0605_4b50;
pub const CENTRAL_DIRECTORY_SIGNATURE: u32 = 0x0201_4b50;
pub const LOCAL_FILE_HEADER_SIGNATURE: u32 = 0x0403_4b50;
pub const SIGNING_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";

const EOCD_FIXED_LEN: usize = 22;
const CENTRAL_DIRECTORY_FIXED_LEN: usize = 46;
const LOCAL_FILE_HEADER_FIXED_LEN: usize = 30;
const MAX_COMMENT_LEN: usize = u16::MAX as usize;

/// Compression method of a ZIP entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionMethod {
    Stored,
    Deflated,
    Other(u16),
}

impl CompressionMethod {
    pub fn from_raw(raw: u16) -> Self {
        match raw {
            0 => CompressionMethod::Stored,
            8 => CompressionMethod::Deflated,
            other => CompressionMethod::Other(other),
        }
    }

    pub fn raw(self) -> u16 {
        match self {
            CompressionMethod::Stored => 0,
            CompressionMethod::Deflated => 8,
            CompressionMethod::Other(raw) => raw,
        }
    }
}

/// One Central Directory entry with its resolved data location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntry {
    pub name: String,
    pub method: CompressionMethod,
    pub flags: u16,
    pub crc32: u32,
    pub compressed_size: u32,
    pub uncompressed_size: u32,
    /// Offset of the Local File Header.
    pub local_header_offset: usize,
    /// Offset of the (possibly compressed) entry data.
    pub data_offset: usize,
    /// `extra` field from the Central Directory record.
    pub central_extra: Vec<u8>,
    /// `extra` field from the Local File Header (may carry align padding).
    pub local_extra: Vec<u8>,
}

impl ZipEntry {
    pub fn data_range(&self) -> Range<usize> {
        self.data_offset..self.data_offset + self.compressed_size as usize
    }

    pub fn is_directory(&self) -> bool {
        self.name.ends_with('/')
    }
}

/// Parsed End of Central Directory record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndOfCentralDirectory {
    /// Offset of the EOCD record itself.
    pub offset: usize,
    pub central_directory_offset: usize,
    pub central_directory_size: usize,
    pub total_entries: u16,
    pub comment: Vec<u8>,
}

/// A parsed APK/ZIP container. Borrows nothing; entry payloads are read
/// from the original byte slice via [`ZipEntry::data_range`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipArchive {
    pub entries: Vec<ZipEntry>,
    pub eocd: EndOfCentralDirectory,
    /// Byte range of the APK Signing Block, when present.
    pub signing_block: Option<Range<usize>>,
}

impl ZipArchive {
    pub fn parse(bytes: &[u8]) -> Result<Self, ApkError> {
        let eocd = find_eocd(bytes)?;
        let cd_start = eocd.central_directory_offset;
        let cd_end = cd_start
            .checked_add(eocd.central_directory_size)
            .ok_or(ApkError::CentralDirectoryOutOfBounds)?;
        if cd_end > eocd.offset {
            return Err(ApkError::CentralDirectoryOutOfBounds);
        }
        let signing_block = detect_signing_block(bytes, cd_start)?;
        // Entry data must end where the signing block (or the Central
        // Directory, when unsigned) begins.
        let entries_end = signing_block
            .as_ref()
            .map(|range| range.start)
            .unwrap_or(cd_start);

        let mut entries = Vec::with_capacity(eocd.total_entries as usize);
        let mut names = HashSet::new();
        let mut offset = cd_start;
        while offset < cd_end {
            let (entry, next) = parse_central_directory_entry(bytes, offset, entries_end)?;
            if !names.insert(entry.name.clone()) {
                return Err(ApkError::DuplicateEntry { name: entry.name });
            }
            entries.push(entry);
            offset = next;
        }
        if offset != cd_end {
            return Err(ApkError::CentralDirectoryOutOfBounds);
        }
        if entries.len() != eocd.total_entries as usize {
            return Err(ApkError::EntryCountMismatch {
                eocd: eocd.total_entries,
                parsed: entries.len(),
            });
        }
        Ok(ZipArchive {
            entries,
            eocd,
            signing_block,
        })
    }

    pub fn entry(&self, name: &str) -> Option<&ZipEntry> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    /// Entries retained when repacking: old v1 signature entries are
    /// dropped per `docs/shield-apk.md` section 3.1.
    pub fn retained_entries(&self) -> impl Iterator<Item = &ZipEntry> {
        self.entries
            .iter()
            .filter(|entry| !is_v1_signature_entry(&entry.name))
    }

    /// `classes*.dex` entries in numeric order (`classes.dex` first).
    pub fn dex_entries(&self) -> Vec<&ZipEntry> {
        let mut dex: Vec<&ZipEntry> = self
            .entries
            .iter()
            .filter(|entry| dex_index(&entry.name).is_some())
            .collect();
        dex.sort_by_key(|entry| dex_index(&entry.name).unwrap_or(u32::MAX));
        dex
    }

    /// Distinct ABIs present under `lib/<abi>/`, in first-seen order.
    pub fn native_abis(&self) -> Vec<&str> {
        let mut abis = Vec::new();
        for entry in &self.entries {
            if let Some(abi) = native_lib_abi(&entry.name) {
                if !abis.contains(&abi) {
                    abis.push(abi);
                }
            }
        }
        abis
    }
}

/// True for legacy JAR/v1 signature entries removed before repacking.
pub fn is_v1_signature_entry(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("META-INF/") else {
        return false;
    };
    if rest.contains('/') {
        return false;
    }
    let upper = rest.to_ascii_uppercase();
    upper == "MANIFEST.MF"
        || upper.ends_with(".SF")
        || upper.ends_with(".RSA")
        || upper.ends_with(".DSA")
        || upper.ends_with(".EC")
        || upper.starts_with("SIG-")
}

/// Numeric index of a `classes*.dex` entry name: `classes.dex` is 1,
/// `classes2.dex` is 2, and so on. `None` for non-DEX names.
pub fn dex_index(name: &str) -> Option<u32> {
    let stem = name.strip_suffix(".dex")?;
    if stem == "classes" {
        return Some(1);
    }
    let digits = stem.strip_prefix("classes")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|&index| index >= 2)
}

/// ABI component of a `lib/<abi>/<name>.so` entry name.
pub fn native_lib_abi(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("lib/")?;
    let (abi, file) = rest.split_once('/')?;
    if abi.is_empty() || file.is_empty() || file.contains('/') || !file.ends_with(".so") {
        return None;
    }
    Some(abi)
}

fn find_eocd(bytes: &[u8]) -> Result<EndOfCentralDirectory, ApkError> {
    if bytes.len() < EOCD_FIXED_LEN {
        return Err(ApkError::Truncated { offset: 0 });
    }
    let search_floor = bytes.len().saturating_sub(EOCD_FIXED_LEN + MAX_COMMENT_LEN);
    let mut offset = bytes.len() - EOCD_FIXED_LEN;
    loop {
        if read_u32(bytes, offset)? == EOCD_SIGNATURE {
            let comment_len = read_u16(bytes, offset + 20)? as usize;
            if offset + EOCD_FIXED_LEN + comment_len == bytes.len() {
                return parse_eocd(bytes, offset, comment_len);
            }
        }
        if offset == search_floor {
            return Err(ApkError::EocdNotFound);
        }
        offset -= 1;
    }
}

fn parse_eocd(
    bytes: &[u8],
    offset: usize,
    comment_len: usize,
) -> Result<EndOfCentralDirectory, ApkError> {
    let disk = read_u16(bytes, offset + 4)?;
    let cd_disk = read_u16(bytes, offset + 6)?;
    let entries_this_disk = read_u16(bytes, offset + 8)?;
    let total_entries = read_u16(bytes, offset + 10)?;
    let cd_size = read_u32(bytes, offset + 12)?;
    let cd_offset = read_u32(bytes, offset + 16)?;
    if disk != 0 || cd_disk != 0 || entries_this_disk != total_entries {
        return Err(ApkError::MultiDisk);
    }
    if total_entries == u16::MAX || cd_size == u32::MAX || cd_offset == u32::MAX {
        return Err(ApkError::Zip64Unsupported);
    }
    Ok(EndOfCentralDirectory {
        offset,
        central_directory_offset: cd_offset as usize,
        central_directory_size: cd_size as usize,
        total_entries,
        comment: bytes[offset + EOCD_FIXED_LEN..offset + EOCD_FIXED_LEN + comment_len].to_vec(),
    })
}

/// Detect the APK Signing Block immediately before the Central Directory.
/// Returns `None` when the magic is absent (unsigned APK); a present but
/// inconsistent block is an error, never silently ignored.
pub fn detect_signing_block(
    bytes: &[u8],
    central_directory_offset: usize,
) -> Result<Option<Range<usize>>, ApkError> {
    // Footer: u64 size + 16-byte magic.
    if central_directory_offset < 24 {
        return Ok(None);
    }
    let magic_start = central_directory_offset - 16;
    if &bytes[magic_start..central_directory_offset] != SIGNING_BLOCK_MAGIC {
        return Ok(None);
    }
    let size = read_u64(bytes, central_directory_offset - 24)?;
    // `size` counts everything after the leading u64 size field.
    let total = size.checked_add(8).ok_or(ApkError::BadSigningBlock {
        reason: "size overflow",
    })?;
    let total = usize::try_from(total).map_err(|_| ApkError::BadSigningBlock {
        reason: "size overflow",
    })?;
    if total < 32 || total > central_directory_offset {
        return Err(ApkError::BadSigningBlock {
            reason: "size out of range",
        });
    }
    let start = central_directory_offset - total;
    if read_u64(bytes, start)? != size {
        return Err(ApkError::BadSigningBlock {
            reason: "leading and trailing sizes differ",
        });
    }
    Ok(Some(start..central_directory_offset))
}

fn parse_central_directory_entry(
    bytes: &[u8],
    offset: usize,
    entries_end: usize,
) -> Result<(ZipEntry, usize), ApkError> {
    let signature = read_u32(bytes, offset)?;
    if signature != CENTRAL_DIRECTORY_SIGNATURE {
        return Err(ApkError::BadSignature {
            offset,
            found: signature,
        });
    }
    let flags = read_u16(bytes, offset + 8)?;
    let method = CompressionMethod::from_raw(read_u16(bytes, offset + 10)?);
    let crc32 = read_u32(bytes, offset + 16)?;
    let compressed_size = read_u32(bytes, offset + 20)?;
    let uncompressed_size = read_u32(bytes, offset + 24)?;
    let name_len = read_u16(bytes, offset + 28)? as usize;
    let extra_len = read_u16(bytes, offset + 30)? as usize;
    let comment_len = read_u16(bytes, offset + 32)? as usize;
    let disk_start = read_u16(bytes, offset + 34)?;
    let local_header_offset = read_u32(bytes, offset + 42)?;
    if disk_start != 0 {
        return Err(ApkError::MultiDisk);
    }
    if compressed_size == u32::MAX
        || uncompressed_size == u32::MAX
        || local_header_offset == u32::MAX
    {
        return Err(ApkError::Zip64Unsupported);
    }
    let name_start = offset + CENTRAL_DIRECTORY_FIXED_LEN;
    let name_bytes = bytes
        .get(name_start..name_start + name_len)
        .ok_or(ApkError::Truncated { offset: name_start })?;
    let name = std::str::from_utf8(name_bytes)
        .map_err(|_| ApkError::BadEntryName { offset: name_start })?
        .to_owned();
    if flags & 0x0001 != 0 {
        return Err(ApkError::EncryptedEntry { name });
    }
    let extra_start = name_start + name_len;
    let central_extra = bytes
        .get(extra_start..extra_start + extra_len)
        .ok_or(ApkError::Truncated {
            offset: extra_start,
        })?
        .to_vec();
    let next = extra_start + extra_len + comment_len;
    if next > bytes.len() {
        return Err(ApkError::Truncated {
            offset: extra_start,
        });
    }

    let (data_offset, local_extra) =
        parse_local_header(bytes, local_header_offset as usize, &name, method)?;
    let data_end = data_offset
        .checked_add(compressed_size as usize)
        .ok_or_else(|| ApkError::EntryDataOutOfBounds { name: name.clone() })?;
    if data_end > entries_end {
        return Err(ApkError::EntryDataOutOfBounds { name });
    }

    Ok((
        ZipEntry {
            name,
            method,
            flags,
            crc32,
            compressed_size,
            uncompressed_size,
            local_header_offset: local_header_offset as usize,
            data_offset,
            central_extra,
            local_extra,
        },
        next,
    ))
}

fn parse_local_header(
    bytes: &[u8],
    offset: usize,
    expected_name: &str,
    expected_method: CompressionMethod,
) -> Result<(usize, Vec<u8>), ApkError> {
    let signature = read_u32(bytes, offset)?;
    if signature != LOCAL_FILE_HEADER_SIGNATURE {
        return Err(ApkError::BadSignature {
            offset,
            found: signature,
        });
    }
    let method = CompressionMethod::from_raw(read_u16(bytes, offset + 8)?);
    let name_len = read_u16(bytes, offset + 26)? as usize;
    let extra_len = read_u16(bytes, offset + 28)? as usize;
    let name_start = offset + LOCAL_FILE_HEADER_FIXED_LEN;
    let name_bytes = bytes
        .get(name_start..name_start + name_len)
        .ok_or(ApkError::Truncated { offset: name_start })?;
    if name_bytes != expected_name.as_bytes() || method != expected_method {
        return Err(ApkError::LocalHeaderMismatch {
            name: expected_name.to_owned(),
        });
    }
    let extra_start = name_start + name_len;
    let extra = bytes
        .get(extra_start..extra_start + extra_len)
        .ok_or(ApkError::Truncated {
            offset: extra_start,
        })?
        .to_vec();
    Ok((extra_start + extra_len, extra))
}

#[cfg(test)]
pub(crate) mod test_support {
    /// Build a minimal ZIP archive in memory. Each entry is
    /// `(name, method, data, local_extra)`; data is stored verbatim
    /// regardless of method (fixtures never decompress). An optional
    /// signing-block-sized gap of `signing_block_len` bytes (with a valid
    /// footer) is inserted before the Central Directory.
    pub fn build_zip(
        entries: &[(&str, u16, &[u8], &[u8])],
        signing_block_len: usize,
        comment: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, method, data, local_extra) in entries {
            let local_offset = out.len() as u32;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc32 (fixture)
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(local_extra);
            out.extend_from_slice(data);

            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes()); // version made by
            central.extend_from_slice(&20u16.to_le_bytes()); // version needed
            central.extend_from_slice(&0u16.to_le_bytes()); // flags
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra len
            central.extend_from_slice(&0u16.to_le_bytes()); // comment len
            central.extend_from_slice(&0u16.to_le_bytes()); // disk start
            central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        if signing_block_len > 0 {
            let size = (signing_block_len - 8) as u64;
            out.extend_from_slice(&size.to_le_bytes());
            out.resize(out.len() + signing_block_len - 32, 0);
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(b"APK Sig Block 42");
        }
        let cd_offset = out.len() as u32;
        let cd_size = central.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        out.extend_from_slice(comment);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::build_zip;
    use super::*;

    #[test]
    fn parses_entries_and_offsets() {
        let zip = build_zip(
            &[
                ("classes.dex", 8, b"dex-bytes", &[]),
                ("lib/arm64-v8a/libx.so", 0, b"elf", &[0u8; 5]),
                ("resources.arsc", 0, b"arsc", &[]),
            ],
            0,
            b"",
        );
        let archive = ZipArchive::parse(&zip).unwrap();
        assert_eq!(archive.entries.len(), 3);
        assert_eq!(archive.signing_block, None);
        let so = archive.entry("lib/arm64-v8a/libx.so").unwrap();
        assert_eq!(so.method, CompressionMethod::Stored);
        assert_eq!(&zip[so.data_range()], b"elf");
        assert_eq!(so.local_extra.len(), 5);
        assert_eq!(archive.native_abis(), vec!["arm64-v8a"]);
        assert_eq!(archive.dex_entries().len(), 1);
    }

    #[test]
    fn detects_signing_block_and_comment() {
        let zip = build_zip(&[("classes.dex", 0, b"x", &[])], 4096, b"hello");
        let archive = ZipArchive::parse(&zip).unwrap();
        let block = archive.signing_block.unwrap();
        assert_eq!(block.len(), 4096);
        assert_eq!(block.end, archive.eocd.central_directory_offset);
        assert_eq!(archive.eocd.comment, b"hello");
    }

    #[test]
    fn rejects_missing_eocd_and_truncation() {
        assert_eq!(
            ZipArchive::parse(b"not a zip"),
            Err(ApkError::Truncated { offset: 0 })
        );
        let mut zip = build_zip(&[("a.txt", 0, b"x", &[])], 0, b"");
        zip.truncate(zip.len() - 4);
        assert_eq!(ZipArchive::parse(&zip), Err(ApkError::EocdNotFound));
    }

    #[test]
    fn rejects_duplicate_entries() {
        let zip = build_zip(&[("a.txt", 0, b"x", &[]), ("a.txt", 0, b"y", &[])], 0, b"");
        assert_eq!(
            ZipArchive::parse(&zip),
            Err(ApkError::DuplicateEntry {
                name: "a.txt".to_owned()
            })
        );
    }

    #[test]
    fn v1_signature_cleanup_predicate() {
        for name in [
            "META-INF/MANIFEST.MF",
            "META-INF/CERT.SF",
            "META-INF/CERT.RSA",
            "META-INF/CERT.DSA",
            "META-INF/CERT.EC",
            "META-INF/SIG-TEST",
        ] {
            assert!(is_v1_signature_entry(name), "{name}");
        }
        for name in [
            "META-INF/services/com.example.Plugin",
            "META-INF/androidx.core_core.version",
            "classes.dex",
        ] {
            assert!(!is_v1_signature_entry(name), "{name}");
        }
    }

    #[test]
    fn dex_index_ordering() {
        assert_eq!(dex_index("classes.dex"), Some(1));
        assert_eq!(dex_index("classes2.dex"), Some(2));
        assert_eq!(dex_index("classes10.dex"), Some(10));
        assert_eq!(dex_index("classes1.dex"), None);
        assert_eq!(dex_index("assets/classes2.dex"), None);
        assert_eq!(dex_index("classes.dex.bak"), None);
    }

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn get_u32(bytes: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
    }

    /// (eocd_offset, cd_offset) for a fixture built without a comment.
    fn offsets(zip: &[u8]) -> (usize, usize) {
        let eocd = zip.len() - 22;
        (eocd, get_u32(zip, eocd + 16) as usize)
    }

    #[test]
    fn rejects_multi_disk_and_zip64_eocd() {
        let base = build_zip(&[("a.txt", 0, b"x", &[])], 0, b"");
        let (eocd, _) = offsets(&base);
        // Non-zero disk numbers and per-disk count disagreement.
        for (at, value) in [(eocd + 4, 1u16), (eocd + 6, 1), (eocd + 8, 0)] {
            let mut zip = base.clone();
            put_u16(&mut zip, at, value);
            assert_eq!(ZipArchive::parse(&zip), Err(ApkError::MultiDisk));
        }
        // ZIP64 sentinels in each EOCD field.
        let mut zip = base.clone();
        put_u16(&mut zip, eocd + 8, u16::MAX);
        put_u16(&mut zip, eocd + 10, u16::MAX);
        assert_eq!(ZipArchive::parse(&zip), Err(ApkError::Zip64Unsupported));
        for at in [eocd + 12, eocd + 16] {
            let mut zip = base.clone();
            put_u32(&mut zip, at, u32::MAX);
            assert_eq!(ZipArchive::parse(&zip), Err(ApkError::Zip64Unsupported));
        }
    }

    #[test]
    fn rejects_cd_overrun_count_mismatch_and_bad_signature() {
        let base = build_zip(&[("a.txt", 0, b"x", &[])], 0, b"");
        let (eocd, cd) = offsets(&base);
        // Central Directory size running into the EOCD.
        let mut zip = base.clone();
        let cd_size = get_u32(&zip, eocd + 12);
        put_u32(&mut zip, eocd + 12, cd_size + 1);
        assert_eq!(
            ZipArchive::parse(&zip),
            Err(ApkError::CentralDirectoryOutOfBounds)
        );
        // Central Directory offset at the EOCD itself.
        let mut zip = base.clone();
        put_u32(&mut zip, eocd + 16, eocd as u32);
        assert_eq!(
            ZipArchive::parse(&zip),
            Err(ApkError::CentralDirectoryOutOfBounds)
        );
        // EOCD claims two entries, the directory holds one.
        let mut zip = base.clone();
        put_u16(&mut zip, eocd + 8, 2);
        put_u16(&mut zip, eocd + 10, 2);
        assert_eq!(
            ZipArchive::parse(&zip),
            Err(ApkError::EntryCountMismatch { eocd: 2, parsed: 1 })
        );
        // Corrupt Central Directory signature.
        let mut zip = base.clone();
        zip[cd] ^= 0xff;
        assert!(matches!(
            ZipArchive::parse(&zip),
            Err(ApkError::BadSignature { offset, .. }) if offset == cd
        ));
    }

    #[test]
    fn rejects_encrypted_non_utf8_and_zip64_entries() {
        let base = build_zip(&[("a.txt", 0, b"x", &[])], 0, b"");
        let (_, cd) = offsets(&base);
        // Encryption flag bit.
        let mut zip = base.clone();
        put_u16(&mut zip, cd + 8, 0x0001);
        assert_eq!(
            ZipArchive::parse(&zip),
            Err(ApkError::EncryptedEntry {
                name: "a.txt".to_owned()
            })
        );
        // Non-UTF-8 entry name in the Central Directory.
        let mut zip = base.clone();
        zip[cd + 46] = 0xff;
        assert_eq!(
            ZipArchive::parse(&zip),
            Err(ApkError::BadEntryName { offset: cd + 46 })
        );
        // ZIP64 sentinels in entry sizes / local header offset.
        for at in [cd + 20, cd + 24, cd + 42] {
            let mut zip = base.clone();
            put_u32(&mut zip, at, u32::MAX);
            assert_eq!(ZipArchive::parse(&zip), Err(ApkError::Zip64Unsupported));
        }
        // Entry starting on another disk.
        let mut zip = base.clone();
        put_u16(&mut zip, cd + 34, 1);
        assert_eq!(ZipArchive::parse(&zip), Err(ApkError::MultiDisk));
    }

    #[test]
    fn rejects_local_header_mismatch_and_data_overrun() {
        let base = build_zip(&[("a.txt", 0, b"x", &[])], 0, b"");
        let (_, cd) = offsets(&base);
        // Local name disagrees with the Central Directory.
        let mut zip = base.clone();
        zip[30] = b'b';
        assert_eq!(
            ZipArchive::parse(&zip),
            Err(ApkError::LocalHeaderMismatch {
                name: "a.txt".to_owned()
            })
        );
        // Local method disagrees (deflated locally, stored centrally).
        let mut zip = base.clone();
        put_u16(&mut zip, 8, 8);
        assert!(matches!(
            ZipArchive::parse(&zip),
            Err(ApkError::LocalHeaderMismatch { .. })
        ));
        // Compressed size reaching into the Central Directory.
        let mut zip = base.clone();
        put_u32(&mut zip, cd + 20, 1000);
        assert_eq!(
            ZipArchive::parse(&zip),
            Err(ApkError::EntryDataOutOfBounds {
                name: "a.txt".to_owned()
            })
        );
        // Local header offset pointing at the Central Directory or
        // past EOF.
        let mut zip = base.clone();
        put_u32(&mut zip, cd + 42, cd as u32);
        assert!(matches!(
            ZipArchive::parse(&zip),
            Err(ApkError::BadSignature { offset, .. }) if offset == cd
        ));
        let mut zip = base.clone();
        let past_eof = (zip.len() + 100) as u32;
        put_u32(&mut zip, cd + 42, past_eof);
        assert!(matches!(
            ZipArchive::parse(&zip),
            Err(ApkError::Truncated { .. })
        ));
    }

    #[test]
    fn signing_block_size_inconsistencies_are_rejected() {
        let base = build_zip(&[("a.txt", 0, b"x", &[])], 4096, b"");
        let (_, cd) = offsets(&base);
        let block_start = cd - 4096;
        // Leading and trailing size fields must agree with each other
        // and with the block extent.
        let mut zip = base.clone();
        zip[block_start] ^= 0xff;
        assert!(matches!(
            ZipArchive::parse(&zip),
            Err(ApkError::BadSigningBlock { .. })
        ));
        let mut zip = base.clone();
        zip[cd - 24] ^= 0xff;
        assert!(matches!(
            ZipArchive::parse(&zip),
            Err(ApkError::BadSigningBlock { .. })
        ));
        // Declared size smaller than header plus footer.
        let mut zip = base.clone();
        zip[block_start..block_start + 8].copy_from_slice(&16u64.to_le_bytes());
        zip[cd - 24..cd - 16].copy_from_slice(&16u64.to_le_bytes());
        assert!(matches!(
            ZipArchive::parse(&zip),
            Err(ApkError::BadSigningBlock { .. })
        ));
        // Size field that would overflow when the leading field is
        // added back.
        let mut zip = base.clone();
        zip[cd - 24..cd - 16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(
            ZipArchive::parse(&zip),
            Err(ApkError::BadSigningBlock { .. })
        ));
        // Entry data must end where the signing block begins, not
        // merely before the Central Directory.
        let mut zip = base.clone();
        put_u32(&mut zip, cd + 20, 100);
        assert_eq!(
            ZipArchive::parse(&zip),
            Err(ApkError::EntryDataOutOfBounds {
                name: "a.txt".to_owned()
            })
        );
    }

    #[test]
    fn eocd_search_skips_false_signatures_and_bounds_comment() {
        // An EOCD signature embedded in the comment whose comment
        // length does not line up must not shadow the real record.
        let mut comment = Vec::new();
        comment.extend_from_slice(&EOCD_SIGNATURE.to_le_bytes());
        comment.extend_from_slice(&[0u8; 18]);
        comment.extend_from_slice(b"xyz");
        let zip = build_zip(&[("a.txt", 0, b"x", &[])], 0, &comment);
        let archive = ZipArchive::parse(&zip).unwrap();
        assert_eq!(archive.eocd.comment, comment);
        assert_eq!(archive.entries.len(), 1);
        // Trailing garbage after the EOCD invalidates the record.
        let mut zip = build_zip(&[("a.txt", 0, b"x", &[])], 0, b"");
        zip.extend_from_slice(b"junk");
        assert_eq!(ZipArchive::parse(&zip), Err(ApkError::EocdNotFound));
        // Empty archive: a bare EOCD parses with no entries.
        let archive = ZipArchive::parse(&build_zip(&[], 0, b"")).unwrap();
        assert!(archive.entries.is_empty());
        assert_eq!(archive.signing_block, None);
        // Maximal comment length still finds the record.
        let comment = vec![b'c'; u16::MAX as usize];
        let zip = build_zip(&[("a.txt", 0, b"x", &[])], 0, &comment);
        let archive = ZipArchive::parse(&zip).unwrap();
        assert_eq!(archive.eocd.comment.len(), u16::MAX as usize);
    }

    #[test]
    fn entry_name_classification_edges() {
        assert_eq!(dex_index("classes0.dex"), None);
        assert_eq!(dex_index("classes01.dex"), None);
        assert_eq!(dex_index("classes4294967296.dex"), None); // u32 overflow
        assert_eq!(dex_index("classes2.DEX"), None);
        assert_eq!(dex_index("classes-2.dex"), None);
        assert_eq!(native_lib_abi("lib/arm64-v8a/libx.so"), Some("arm64-v8a"));
        assert_eq!(native_lib_abi("lib//libx.so"), None);
        assert_eq!(native_lib_abi("lib/arm64-v8a/sub/libx.so"), None);
        assert_eq!(native_lib_abi("lib/arm64-v8a/libx.so.bak"), None);
        assert_eq!(native_lib_abi("lib/arm64-v8a/"), None);
        // v1 cleanup matches the extension case-insensitively but
        // requires the exact META-INF/ prefix.
        assert!(is_v1_signature_entry("META-INF/cert.sf"));
        assert!(!is_v1_signature_entry("meta-inf/CERT.SF"));
        assert!(!is_v1_signature_entry("META-INF/sub/CERT.SF"));
    }
}
