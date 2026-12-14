//! Deterministic ZIP writing for APK repacking, per
//! `docs/shield-apk.md` sections 2-3.
//!
//! Entries are written in workspace order with a fixed DOS timestamp
//! (1980-01-01), no data descriptors (general-purpose bit 3 clear),
//! CRC-32 and sizes in the Local File Header, and alignment padding
//! appended to the Local File Header `extra` field only. Identical
//! workspace contents therefore produce identical bytes. The APK
//! Signing Block is not written here; signing inserts it afterwards
//! without moving any entry.

use crate::align::{clean_extra, padding_needed, required_alignment, strip_zip64_extra};
use crate::deflate::{crc32, deflate};
use crate::error::ApkError;
use crate::zip_reader::{
    dex_index, CompressionMethod, CENTRAL_DIRECTORY_SIGNATURE, EOCD_SIGNATURE,
    LOCAL_FILE_HEADER_SIGNATURE,
};

/// Fixed DOS date/time: 1980-01-01 00:00:00, the ZIP epoch. Entry
/// timestamps carry no meaning in an APK and are normalized away so
/// repacking is reproducible.
const DOS_TIME: u16 = 0;
const DOS_DATE: u16 = (1 << 5) | 1; // month=1, day=1, year offset 0 (1980)

/// General-purpose flag bit 11: entry names are UTF-8.
const FLAG_UTF8: u16 = 0x0800;

/// One entry ready to write: uncompressed payload plus the metadata
/// retained from the source archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteEntry {
    pub name: String,
    pub method: CompressionMethod,
    /// Uncompressed entry contents.
    pub data: Vec<u8>,
    /// `extra` field retained for the Central Directory record.
    pub central_extra: Vec<u8>,
    /// `extra` field retained for the Local File Header; alignment
    /// padding is appended after its valid TLV records.
    pub local_extra: Vec<u8>,
    /// Original DEFLATE stream for an unchanged entry, copied
    /// verbatim instead of recompressing. Recompressing untouched
    /// entries (native libraries, resources, assets) with any
    /// encoder other than the original toolchain's only grows the
    /// archive; the compressed bytes are position-independent, so
    /// alignment padding can still change around them. Only valid
    /// with `CompressionMethod::Deflated`.
    pub precompressed: Option<Vec<u8>>,
}

impl WriteEntry {
    pub fn new(name: &str, method: CompressionMethod, data: Vec<u8>) -> Self {
        WriteEntry {
            name: name.to_string(),
            method,
            data,
            central_extra: Vec::new(),
            local_extra: Vec::new(),
            precompressed: None,
        }
    }
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn checked_u32(value: usize) -> Result<u32, ApkError> {
    // 0xFFFF_FFFF is the ZIP64 sentinel, never a valid classic value:
    // emitting it would produce an archive our own reader rejects.
    if value >= u32::MAX as usize {
        return Err(ApkError::BadWorkspace {
            reason: "entry or archive size exceeds classic ZIP limits".to_string(),
        });
    }
    Ok(value as u32)
}

/// Serialize entries into a complete unsigned ZIP/APK byte stream.
///
/// Compression policy is the caller's (see `workspace`): this writer
/// honors each entry's method, rejecting methods other than `STORED`
/// and `DEFLATED`. Duplicate names and directory entries with
/// payloads are workspace invariant violations.
pub fn write_zip(entries: &[WriteEntry]) -> Result<Vec<u8>, ApkError> {
    if entries.len() >= u16::MAX as usize {
        return Err(ApkError::BadWorkspace {
            reason: "entry count exceeds classic ZIP limits".to_string(),
        });
    }
    let mut seen = std::collections::HashSet::new();
    for entry in entries {
        if entry.name.is_empty() || !seen.insert(entry.name.as_str()) {
            return Err(ApkError::BadWorkspace {
                reason: "empty or duplicate entry name".to_string(),
            });
        }
        if entry.name.ends_with('/') && !entry.data.is_empty() {
            return Err(ApkError::BadWorkspace {
                reason: "directory entry carries a payload".to_string(),
            });
        }
        if !matches!(
            entry.method,
            CompressionMethod::Stored | CompressionMethod::Deflated
        ) {
            return Err(ApkError::BadWorkspace {
                reason: "unsupported compression method for repacking".to_string(),
            });
        }
        if entry.central_extra.len() > u16::MAX as usize
            || entry.local_extra.len() > u16::MAX as usize
            || entry.name.len() > u16::MAX as usize
        {
            return Err(ApkError::BadWorkspace {
                reason: "entry name or extra field exceeds classic ZIP limits".to_string(),
            });
        }
    }

    let mut out = Vec::new();
    // (entry, crc, compressed size, local header offset)
    // (entry, effective method, crc, compressed size, local offset)
    let mut central: Vec<(&WriteEntry, CompressionMethod, u32, u32, u32)> =
        Vec::with_capacity(entries.len());

    for entry in entries {
        // Incompressible payloads (already-compressed assets, media)
        // fall back to STORED instead of growing under DEFLATE.
        let (method, compressed) = match entry.method {
            CompressionMethod::Stored => (CompressionMethod::Stored, entry.data.clone()),
            CompressionMethod::Deflated if entry.precompressed.is_some() => (
                CompressionMethod::Deflated,
                entry.precompressed.clone().expect("checked above"),
            ),
            CompressionMethod::Deflated => {
                let compressed = deflate(&entry.data);
                if compressed.len() >= entry.data.len()
                    && !entry.data.is_empty()
                    && dex_index(&entry.name).is_none()
                {
                    (CompressionMethod::Stored, entry.data.clone())
                } else {
                    (CompressionMethod::Deflated, compressed)
                }
            }
            CompressionMethod::Other(_) => unreachable!("checked above"),
        };
        let crc = crc32(&entry.data);
        let local_offset = checked_u32(out.len())?;

        let stripped_local = strip_zip64_extra(&entry.local_extra);
        let clean_local = clean_extra(&entry.name, &stripped_local)?;
        let alignment = required_alignment(&entry.name, method);
        let pad = padding_needed(&entry.name, out.len(), clean_local.len(), alignment)?;

        push_u32(&mut out, LOCAL_FILE_HEADER_SIGNATURE);
        push_u16(&mut out, version_needed(method));
        push_u16(&mut out, FLAG_UTF8);
        push_u16(&mut out, method.raw());
        push_u16(&mut out, DOS_TIME);
        push_u16(&mut out, DOS_DATE);
        push_u32(&mut out, crc);
        push_u32(&mut out, checked_u32(compressed.len())?);
        push_u32(&mut out, checked_u32(entry.data.len())?);
        push_u16(&mut out, entry.name.len() as u16);
        push_u16(&mut out, (clean_local.len() + pad) as u16);
        out.extend_from_slice(entry.name.as_bytes());
        out.extend_from_slice(clean_local);
        out.resize(out.len() + pad, 0);
        debug_assert!(alignment <= 1 || out.len() % alignment == 0);
        out.extend_from_slice(&compressed);

        central.push((
            entry,
            method,
            crc,
            checked_u32(compressed.len())?,
            local_offset,
        ));
    }

    let cd_offset = checked_u32(out.len())?;
    for (entry, method, crc, compressed_size, local_offset) in &central {
        let central_extra = strip_zip64_extra(&entry.central_extra);
        push_u32(&mut out, CENTRAL_DIRECTORY_SIGNATURE);
        push_u16(&mut out, version_needed(*method)); // version made by
        push_u16(&mut out, version_needed(*method)); // version needed
        push_u16(&mut out, FLAG_UTF8);
        push_u16(&mut out, method.raw());
        push_u16(&mut out, DOS_TIME);
        push_u16(&mut out, DOS_DATE);
        push_u32(&mut out, *crc);
        push_u32(&mut out, *compressed_size);
        push_u32(&mut out, checked_u32(entry.data.len())?);
        push_u16(&mut out, entry.name.len() as u16);
        push_u16(&mut out, central_extra.len() as u16);
        push_u16(&mut out, 0); // comment length
        push_u16(&mut out, 0); // disk number start
        push_u16(&mut out, 0); // internal attributes
        push_u32(&mut out, 0); // external attributes
        push_u32(&mut out, *local_offset);
        out.extend_from_slice(entry.name.as_bytes());
        out.extend_from_slice(&central_extra);
    }
    let cd_size = checked_u32(out.len())? - cd_offset;

    push_u32(&mut out, EOCD_SIGNATURE);
    push_u16(&mut out, 0); // disk number
    push_u16(&mut out, 0); // central directory disk
    push_u16(&mut out, entries.len() as u16);
    push_u16(&mut out, entries.len() as u16);
    push_u32(&mut out, cd_size);
    push_u32(&mut out, cd_offset);
    push_u16(&mut out, 0); // comment length
    Ok(out)
}

fn version_needed(method: CompressionMethod) -> u16 {
    match method {
        CompressionMethod::Deflated => 20,
        _ => 10,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::align::audit_alignment;
    use crate::deflate::inflate;
    use crate::ZipArchive;

    fn sample_entries() -> Vec<WriteEntry> {
        vec![
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                [0x03, 0x00, 0x08, 0x00].repeat(64),
            ),
            WriteEntry::new(
                "classes.dex",
                CompressionMethod::Deflated,
                b"dex\n035\0".repeat(128),
            ),
            WriteEntry::new(
                "resources.arsc",
                CompressionMethod::Stored,
                [0x02, 0x00, 0x0c, 0x00].repeat(32),
            ),
            WriteEntry::new(
                "lib/arm64-v8a/libx.so",
                CompressionMethod::Stored,
                [0x7f, b'E', b'L', b'F'].repeat(256),
            ),
            WriteEntry::new(
                "lib/armeabi-v7a/libx.so",
                CompressionMethod::Stored,
                [0x7f, b'E', b'L', b'F'].repeat(128),
            ),
            WriteEntry::new(
                "assets/shield.dat",
                CompressionMethod::Stored,
                b"SHLD".repeat(64),
            ),
        ]
    }

    #[test]
    fn roundtrip_preserves_entries_and_alignment() {
        let entries = sample_entries();
        let bytes = write_zip(&entries).unwrap();
        let archive = ZipArchive::parse(&bytes).unwrap();
        assert_eq!(archive.entries.len(), entries.len());
        assert!(audit_alignment(&archive.entries).is_empty());
        for (written, parsed) in entries.iter().zip(&archive.entries) {
            assert_eq!(written.name, parsed.name);
            assert_eq!(written.method, parsed.method);
            assert_eq!(parsed.crc32, crc32(&written.data));
            let raw = &bytes[parsed.data_range()];
            let data = match parsed.method {
                CompressionMethod::Stored => raw.to_vec(),
                CompressionMethod::Deflated => inflate(raw, written.data.len()).unwrap(),
                CompressionMethod::Other(_) => unreachable!(),
            };
            assert_eq!(data, written.data);
        }
        let so64 = archive.entry("lib/arm64-v8a/libx.so").unwrap();
        assert_eq!(so64.data_offset % 16_384, 0);
        let so32 = archive.entry("lib/armeabi-v7a/libx.so").unwrap();
        assert_eq!(so32.data_offset % 4_096, 0);
    }

    #[test]
    fn writing_is_deterministic() {
        let entries = sample_entries();
        assert_eq!(write_zip(&entries).unwrap(), write_zip(&entries).unwrap());
    }

    #[test]
    fn rejects_duplicates_and_unknown_methods() {
        let dup = vec![
            WriteEntry::new("a.txt", CompressionMethod::Stored, vec![1]),
            WriteEntry::new("a.txt", CompressionMethod::Stored, vec![2]),
        ];
        assert!(matches!(
            write_zip(&dup),
            Err(ApkError::BadWorkspace { .. })
        ));
        let other = vec![WriteEntry::new(
            "a.txt",
            CompressionMethod::Other(12),
            vec![1],
        )];
        assert!(matches!(
            write_zip(&other),
            Err(ApkError::BadWorkspace { .. })
        ));
    }

    #[test]
    fn rejects_empty_name_directory_payload_and_oversized_fields() {
        let bad = |entries: Vec<WriteEntry>| {
            assert!(matches!(
                write_zip(&entries),
                Err(ApkError::BadWorkspace { .. })
            ));
        };
        bad(vec![WriteEntry::new(
            "",
            CompressionMethod::Stored,
            vec![1],
        )]);
        // Directory entries must not carry a payload.
        bad(vec![WriteEntry::new(
            "assets/",
            CompressionMethod::Stored,
            vec![1],
        )]);
        // Name and extra fields are u16-length-prefixed in ZIP.
        bad(vec![WriteEntry::new(
            &"a".repeat(u16::MAX as usize + 1),
            CompressionMethod::Stored,
            vec![1],
        )]);
        let mut entry = WriteEntry::new("a.txt", CompressionMethod::Stored, vec![1]);
        entry.local_extra = vec![0u8; u16::MAX as usize + 1];
        bad(vec![entry]);
        let mut entry = WriteEntry::new("a.txt", CompressionMethod::Stored, vec![1]);
        entry.central_extra = vec![0u8; u16::MAX as usize + 1];
        bad(vec![entry]);
    }

    #[test]
    fn empty_archive_directory_and_empty_file_roundtrip() {
        // No entries: a bare EOCD that our reader accepts.
        let bytes = write_zip(&[]).unwrap();
        assert_eq!(bytes.len(), 22);
        assert!(ZipArchive::parse(&bytes).unwrap().entries.is_empty());
        // Directory entry plus an empty deflated file.
        let entries = vec![
            WriteEntry::new("assets/", CompressionMethod::Stored, Vec::new()),
            WriteEntry::new("assets/empty.txt", CompressionMethod::Deflated, Vec::new()),
        ];
        let bytes = write_zip(&entries).unwrap();
        let archive = ZipArchive::parse(&bytes).unwrap();
        assert!(archive.entries[0].is_directory());
        let empty = archive.entry("assets/empty.txt").unwrap();
        assert_eq!(empty.uncompressed_size, 0);
        assert_eq!(
            inflate(&bytes[empty.data_range()], 0).unwrap(),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn incompressible_fallback_except_dex_entries() {
        // Deterministic pseudo-random payload: DEFLATE cannot shrink
        // it, so a plain entry falls back to STORED while a dex
        // entry stays DEFLATED (dex entries must remain deflated
        // for the runtime loader policy).
        let mut state = 0x1234_5678u32;
        let data: Vec<u8> = (0..4096)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect();
        let entries = vec![
            WriteEntry::new("assets/blob.bin", CompressionMethod::Deflated, data.clone()),
            WriteEntry::new("classes2.dex", CompressionMethod::Deflated, data.clone()),
        ];
        let bytes = write_zip(&entries).unwrap();
        let archive = ZipArchive::parse(&bytes).unwrap();
        assert_eq!(
            archive.entry("assets/blob.bin").unwrap().method,
            CompressionMethod::Stored
        );
        let dex = archive.entry("classes2.dex").unwrap();
        assert_eq!(dex.method, CompressionMethod::Deflated);
        assert_eq!(inflate(&bytes[dex.data_range()], data.len()).unwrap(), data);
    }
}
