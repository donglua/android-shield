//! ZIP entry alignment policy and padding math, per
//! `docs/shield-apk.md` sections 3.1-3.2 (zipalign-compatible).
//!
//! Alignment is achieved by appending zero bytes to the Local File
//! Header `extra` field only; the Central Directory `extra` field is
//! left untouched, matching AOSP `zipalign`.

use crate::error::ApkError;
use crate::zip_reader::{native_lib_abi, CompressionMethod, ZipEntry};

pub const ALIGN_64BIT_SO: usize = 16_384;
pub const ALIGN_32BIT_SO: usize = 4_096;
pub const ALIGN_STORED: usize = 4;

pub fn is_64bit_abi(abi: &str) -> bool {
    matches!(abi, "arm64-v8a" | "x86_64")
}

pub fn is_32bit_abi(abi: &str) -> bool {
    matches!(abi, "armeabi-v7a" | "x86")
}

/// Required data-offset alignment for an entry, per the spec table.
/// `DEFLATED` entries need no alignment. Unknown ABIs under `lib/` are
/// treated as 64-bit so the stricter boundary applies.
pub fn required_alignment(name: &str, method: CompressionMethod) -> usize {
    if method != CompressionMethod::Stored {
        return 1;
    }
    if let Some(abi) = native_lib_abi(name) {
        if is_32bit_abi(abi) {
            return ALIGN_32BIT_SO;
        }
        return ALIGN_64BIT_SO;
    }
    ALIGN_STORED
}

/// Strip trailing zero padding from a Local File Header `extra` field,
/// keeping valid standard TLV records. A non-zero malformed tail is an
/// error rather than silently dropped metadata.
pub fn clean_extra<'a>(name: &str, extra: &'a [u8]) -> Result<&'a [u8], ApkError> {
    let mut offset = 0;
    while offset + 4 <= extra.len() {
        let size = u16::from_le_bytes([extra[offset + 2], extra[offset + 3]]) as usize;
        let record_end = offset + 4 + size;
        if record_end > extra.len() {
            break;
        }
        // A header ID of zero with zero size inside the padding region is
        // indistinguishable from padding; stop at the first all-zero
        // record header so padding is stripped, not preserved.
        if extra[offset..offset + 4].iter().all(|&b| b == 0) {
            break;
        }
        offset = record_end;
    }
    if extra[offset..].iter().any(|&b| b != 0) {
        return Err(ApkError::BadExtraField {
            name: name.to_owned(),
        });
    }
    Ok(&extra[..offset])
}

/// ZIP64 extended information extra field ID.
pub const EXTRA_ZIP64: u16 = 0x0001;

/// Return `extra` with any ZIP64 TLV records removed. Repacking
/// rewrites sizes and offsets in classic fields, so a retained ZIP64
/// record would carry stale values that ZIP64-aware readers prefer
/// over the corrected classic fields. Malformed tails are preserved
/// here; [`clean_extra`] reports them on the local-header path.
pub fn strip_zip64_extra(extra: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(extra.len());
    let mut offset = 0;
    while offset + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[offset], extra[offset + 1]]);
        let size = u16::from_le_bytes([extra[offset + 2], extra[offset + 3]]) as usize;
        let record_end = offset + 4 + size;
        if record_end > extra.len() {
            break;
        }
        if id != EXTRA_ZIP64 {
            out.extend_from_slice(&extra[offset..record_end]);
        }
        offset = record_end;
    }
    out.extend_from_slice(&extra[offset..]);
    out
}

/// Zero padding bytes to append to the local `extra` field so entry data
/// starts at an `alignment` boundary:
/// `pad = (A - (raw_data_offset % A)) % A`.
pub fn padding_needed(
    name: &str,
    local_header_offset: usize,
    clean_extra_len: usize,
    alignment: usize,
) -> Result<usize, ApkError> {
    if alignment <= 1 {
        return Ok(0);
    }
    let raw_data_offset = local_header_offset + 30 + name.len() + clean_extra_len;
    let pad = (alignment - (raw_data_offset % alignment)) % alignment;
    if clean_extra_len + pad > u16::MAX as usize {
        return Err(ApkError::AlignmentOverflow {
            name: name.to_owned(),
        });
    }
    debug_assert_eq!((raw_data_offset + pad) % alignment, 0);
    Ok(pad)
}

/// One entry whose data offset violates its required alignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlignmentViolation {
    pub name: String,
    pub data_offset: usize,
    pub required_alignment: usize,
}

/// Check every entry against the alignment table (verify contract,
/// `docs/shield-apk.md` section 7).
pub fn audit_alignment(entries: &[ZipEntry]) -> Vec<AlignmentViolation> {
    entries
        .iter()
        .filter_map(|entry| {
            let required = required_alignment(&entry.name, entry.method);
            (required > 1 && entry.data_offset % required != 0).then(|| AlignmentViolation {
                name: entry.name.clone(),
                data_offset: entry.data_offset,
                required_alignment: required,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zip_reader::test_support::build_zip;
    use crate::ZipArchive;

    #[test]
    fn alignment_table() {
        use CompressionMethod::*;
        assert_eq!(required_alignment("lib/arm64-v8a/a.so", Stored), 16_384);
        assert_eq!(required_alignment("lib/x86_64/a.so", Stored), 16_384);
        assert_eq!(required_alignment("lib/armeabi-v7a/a.so", Stored), 4_096);
        assert_eq!(required_alignment("lib/x86/a.so", Stored), 4_096);
        assert_eq!(required_alignment("resources.arsc", Stored), 4);
        assert_eq!(required_alignment("assets/shield.dat", Stored), 4);
        assert_eq!(required_alignment("lib/arm64-v8a/a.so", Deflated), 1);
        assert_eq!(required_alignment("classes.dex", Deflated), 1);
    }

    #[test]
    fn padding_math() {
        // lfh 0, name 10, extra 0 -> raw 40; 16K boundary needs 16344.
        assert_eq!(padding_needed("0123456789", 0, 0, 16_384).unwrap(), 16_344);
        // Already aligned.
        assert_eq!(padding_needed("ab", 0, 0, 4).unwrap(), 0);
        assert_eq!(padding_needed("a", 0, 0, 4).unwrap(), 1);
        assert_eq!(padding_needed("anything", 123, 45, 1).unwrap(), 0);
    }

    #[test]
    fn clean_extra_strips_zero_padding_keeps_tlv() {
        // One TLV record (id 0x5455, 1 byte) followed by 10 zero pad bytes.
        let mut extra = vec![0x55, 0x54, 0x01, 0x00, 0xAA];
        extra.extend_from_slice(&[0u8; 10]);
        assert_eq!(clean_extra("a.so", &extra).unwrap(), &extra[..5]);
        assert_eq!(clean_extra("a.so", &[0u8; 7]).unwrap(), &[] as &[u8]);
        assert_eq!(clean_extra("a.so", &[]).unwrap(), &[] as &[u8]);
        // Non-zero malformed tail is rejected.
        assert!(matches!(
            clean_extra("a.so", &[0x55, 0x54, 0x09, 0x00, 0xAA]),
            Err(ApkError::BadExtraField { .. })
        ));
    }

    #[test]
    fn strip_zip64_extra_removes_only_zip64_records() {
        // ZIP64 record (id 0x0001, stale 8-byte size) + timestamp TLV.
        let mut extra = vec![0x01, 0x00, 0x08, 0x00];
        extra.extend_from_slice(&12345u64.to_le_bytes());
        extra.extend_from_slice(&[0x55, 0x54, 0x01, 0x00, 0xAA]);
        assert_eq!(
            strip_zip64_extra(&extra),
            vec![0x55, 0x54, 0x01, 0x00, 0xAA]
        );
        assert_eq!(strip_zip64_extra(&[]), Vec::<u8>::new());
    }

    #[test]
    fn audit_flags_misaligned_stored_so() {
        let zip = build_zip(
            &[
                ("resources.arsc", 0, b"arsc", &[]),
                ("lib/arm64-v8a/a.so", 0, b"elf", &[]),
                ("lib/arm64-v8a/b.so", 8, b"elf", &[]),
            ],
            0,
            b"",
        );
        let archive = ZipArchive::parse(&zip).unwrap();
        let violations = audit_alignment(&archive.entries);
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].name, "lib/arm64-v8a/a.so");
        assert_eq!(violations[0].required_alignment, 16_384);
    }

    #[test]
    fn alignment_unknown_abi_and_padding_overflow() {
        use CompressionMethod::*;
        // Unknown ABIs under lib/ get the stricter 64-bit boundary
        // when stored; deflated entries never need alignment.
        assert_eq!(required_alignment("lib/riscv64/a.so", Stored), 16_384);
        assert_eq!(required_alignment("lib/riscv64/a.so", Deflated), 1);
        assert_eq!(required_alignment("lib/riscv64/a.so", Other(12)), 1);
        // Alignment 0 and 1 are no-ops.
        assert_eq!(padding_needed("a.so", 100, 0, 0).unwrap(), 0);
        assert_eq!(padding_needed("a.so", 100, 0, 1).unwrap(), 0);
        // Padding that would push the local extra field past the
        // u16 length limit is an error, not a truncated write.
        assert!(matches!(
            padding_needed("a", 0, u16::MAX as usize, 16_384),
            Err(ApkError::AlignmentOverflow { .. })
        ));
        // Exactly at the limit still fits when no padding is needed:
        // raw offset 30 + 1 + 65535 = 65566, 65566 % 4 = 2, so use
        // alignment 2 to need zero padding.
        assert_eq!(padding_needed("a", 0, u16::MAX as usize, 2).unwrap(), 0);
    }

    #[test]
    fn extra_field_malformed_tails() {
        // Short non-zero tails (1-3 bytes) cannot be TLV records.
        for tail in [&[0x55u8][..], &[0x55, 0x54][..], &[0x55, 0x54, 0x01][..]] {
            assert!(matches!(
                clean_extra("a.so", tail),
                Err(ApkError::BadExtraField { .. })
            ));
        }
        // Short all-zero tails are alignment padding.
        assert_eq!(clean_extra("a.so", &[0u8; 3]).unwrap(), &[] as &[u8]);
        // A valid record followed by a malformed non-zero tail.
        let mut extra = vec![0x55, 0x54, 0x01, 0x00, 0xAA];
        extra.extend_from_slice(&[0x01, 0x00, 0x08, 0x00, 0x01]);
        assert!(matches!(
            clean_extra("a.so", &extra),
            Err(ApkError::BadExtraField { .. })
        ));
        // strip_zip64_extra removes every ZIP64 record and preserves
        // a malformed tail verbatim for clean_extra to report.
        let mut extra = Vec::new();
        extra.extend_from_slice(&[0x01, 0x00, 0x08, 0x00]);
        extra.extend_from_slice(&[7u8; 8]);
        extra.extend_from_slice(&[0x55, 0x54, 0x01, 0x00, 0xAA]);
        extra.extend_from_slice(&[0x01, 0x00, 0x04, 0x00]);
        extra.extend_from_slice(&[9u8; 4]);
        assert_eq!(
            strip_zip64_extra(&extra),
            vec![0x55, 0x54, 0x01, 0x00, 0xAA]
        );
        let malformed_tail = [0x01, 0x00, 0x08, 0x00, 0x01];
        assert_eq!(strip_zip64_extra(&malformed_tail), malformed_tail.to_vec());
    }
}
