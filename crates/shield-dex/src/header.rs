//! DEX header (`header_item`, 0x70 bytes) and `map_list` parsing and
//! validation, per `docs/shield-dex.md` sections 1-2.

use crate::parser::DexError;

/// Size of `header_item` in bytes.
pub const HEADER_SIZE: usize = 0x70;
/// `endian_tag` value for standard little-endian DEX files.
pub const ENDIAN_TAG: u32 = 0x1234_5678;
/// `reverse_endian_tag`; files carrying it are rejected.
pub const REVERSE_ENDIAN_TAG: u32 = 0x7856_3412;
/// `NO_INDEX` sentinel used by `class_defs` fields.
pub const NO_INDEX: u32 = 0xffff_ffff;

/// Parsed `header_item`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexHeader {
    /// DEX version number, 35..=40 for supported files.
    pub version: u32,
    /// Adler-32 of `bytes[12..]`, as stored in the file.
    pub checksum: u32,
    /// SHA-1 of `bytes[32..]`, as stored in the file.
    pub signature: [u8; 20],
    pub file_size: u32,
    pub header_size: u32,
    pub endian_tag: u32,
    pub link_size: u32,
    pub link_off: u32,
    pub map_off: u32,
    pub string_ids_size: u32,
    pub string_ids_off: u32,
    pub type_ids_size: u32,
    pub type_ids_off: u32,
    pub proto_ids_size: u32,
    pub proto_ids_off: u32,
    pub field_ids_size: u32,
    pub field_ids_off: u32,
    pub method_ids_size: u32,
    pub method_ids_off: u32,
    pub class_defs_size: u32,
    pub class_defs_off: u32,
    pub data_size: u32,
    pub data_off: u32,
}

/// One `map_item` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapItem {
    pub type_code: u16,
    pub size: u32,
    pub offset: u32,
}

/// Well-known `map_item` type codes relevant to this crate.
pub mod map_type {
    pub const HEADER_ITEM: u16 = 0x0000;
    pub const STRING_ID_ITEM: u16 = 0x0001;
    pub const TYPE_ID_ITEM: u16 = 0x0002;
    pub const PROTO_ID_ITEM: u16 = 0x0003;
    pub const FIELD_ID_ITEM: u16 = 0x0004;
    pub const METHOD_ID_ITEM: u16 = 0x0005;
    pub const CLASS_DEF_ITEM: u16 = 0x0006;
    pub const CALL_SITE_ID_ITEM: u16 = 0x0007;
    pub const METHOD_HANDLE_ITEM: u16 = 0x0008;
    pub const MAP_LIST: u16 = 0x1000;
    pub const TYPE_LIST: u16 = 0x1001;
    pub const ANNOTATION_SET_REF_LIST: u16 = 0x1002;
    pub const ANNOTATION_SET_ITEM: u16 = 0x1003;
    pub const CLASS_DATA_ITEM: u16 = 0x2000;
    pub const CODE_ITEM: u16 = 0x2001;
    pub const STRING_DATA_ITEM: u16 = 0x2002;
    pub const DEBUG_INFO_ITEM: u16 = 0x2003;
    pub const ANNOTATION_ITEM: u16 = 0x2004;
    pub const ENCODED_ARRAY_ITEM: u16 = 0x2005;
    pub const ANNOTATIONS_DIRECTORY_ITEM: u16 = 0x2006;
    pub const HIDDENAPI_CLASS_DATA_ITEM: u16 = 0xf000;

    /// True for section types this crate models. Anything else in
    /// the map list would be silently dropped by a rewrite, so
    /// callers must refuse instead.
    pub fn is_known(type_code: u16) -> bool {
        matches!(
            type_code,
            HEADER_ITEM
                | STRING_ID_ITEM
                | TYPE_ID_ITEM
                | PROTO_ID_ITEM
                | FIELD_ID_ITEM
                | METHOD_ID_ITEM
                | CLASS_DEF_ITEM
                | CALL_SITE_ID_ITEM
                | METHOD_HANDLE_ITEM
                | MAP_LIST
                | TYPE_LIST
                | ANNOTATION_SET_REF_LIST
                | ANNOTATION_SET_ITEM
                | CLASS_DATA_ITEM
                | CODE_ITEM
                | STRING_DATA_ITEM
                | DEBUG_INFO_ITEM
                | ANNOTATION_ITEM
                | ENCODED_ARRAY_ITEM
                | ANNOTATIONS_DIRECTORY_ITEM
        )
    }
}

pub(crate) fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, DexError> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or(DexError::Truncated { offset })?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

pub(crate) fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, DexError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(DexError::Truncated { offset })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Adler-32 checksum as used by the DEX header.
pub fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    // 5552 is the largest block length that cannot overflow u32.
    for chunk in bytes.chunks(5552) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

/// SHA-1 digest, implemented locally to keep the workspace dependency-free.
pub fn sha1(bytes: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(bytes.len() + 72);
    padded.extend_from_slice(bytes);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut digest = [0u8; 20];
    for (i, value) in h.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&value.to_be_bytes());
    }
    digest
}

/// Parse and validate the DEX header.
///
/// Supported versions are 35..=40; version 41 (multi-container format) is
/// rejected with [`DexError::UnsupportedVersion`] as the spec requires.
pub fn parse_header(bytes: &[u8]) -> Result<DexHeader, DexError> {
    if bytes.len() < HEADER_SIZE {
        return Err(DexError::Truncated { offset: 0 });
    }
    let magic = &bytes[0..8];
    if &magic[0..4] != b"dex\n" || magic[7] != 0 {
        return Err(DexError::BadMagic);
    }
    let version_digits = &magic[4..7];
    if !version_digits.iter().all(|b| b.is_ascii_digit()) {
        return Err(DexError::BadMagic);
    }
    let version = version_digits
        .iter()
        .fold(0u32, |acc, b| acc * 10 + u32::from(b - b'0'));
    if !(35..=40).contains(&version) {
        return Err(DexError::UnsupportedVersion(version));
    }

    let header = DexHeader {
        version,
        checksum: read_u32(bytes, 8)?,
        signature: bytes[12..32].try_into().expect("20-byte slice"),
        file_size: read_u32(bytes, 32)?,
        header_size: read_u32(bytes, 36)?,
        endian_tag: read_u32(bytes, 40)?,
        link_size: read_u32(bytes, 44)?,
        link_off: read_u32(bytes, 48)?,
        map_off: read_u32(bytes, 52)?,
        string_ids_size: read_u32(bytes, 56)?,
        string_ids_off: read_u32(bytes, 60)?,
        type_ids_size: read_u32(bytes, 64)?,
        type_ids_off: read_u32(bytes, 68)?,
        proto_ids_size: read_u32(bytes, 72)?,
        proto_ids_off: read_u32(bytes, 76)?,
        field_ids_size: read_u32(bytes, 80)?,
        field_ids_off: read_u32(bytes, 84)?,
        method_ids_size: read_u32(bytes, 88)?,
        method_ids_off: read_u32(bytes, 92)?,
        class_defs_size: read_u32(bytes, 96)?,
        class_defs_off: read_u32(bytes, 100)?,
        data_size: read_u32(bytes, 104)?,
        data_off: read_u32(bytes, 108)?,
    };

    if header.header_size as usize != HEADER_SIZE {
        return Err(DexError::BadHeaderSize(header.header_size));
    }
    if header.endian_tag != ENDIAN_TAG {
        return Err(DexError::BadEndianTag(header.endian_tag));
    }
    if header.file_size as usize != bytes.len() {
        return Err(DexError::FileSizeMismatch {
            header: header.file_size,
            actual: bytes.len(),
        });
    }
    if sha1(&bytes[32..]) != header.signature {
        return Err(DexError::SignatureMismatch);
    }
    if adler32(&bytes[12..]) != header.checksum {
        return Err(DexError::ChecksumMismatch);
    }
    Ok(header)
}

/// Parse the `map_list` at `map_off`. A zero `map_off` yields an empty list.
pub fn parse_map_list(bytes: &[u8], map_off: u32) -> Result<Vec<MapItem>, DexError> {
    if map_off == 0 {
        return Ok(Vec::new());
    }
    let base = map_off as usize;
    let size = read_u32(bytes, base)? as usize;
    // Bound the allocation by what the file can actually contain:
    // a corrupt size must not trigger a huge allocation.
    if size > bytes.len().saturating_sub(base + 4) / 12 {
        return Err(DexError::TableOutOfBounds { table: "map_list" });
    }
    let mut items = Vec::with_capacity(size);
    for i in 0..size {
        let offset = base + 4 + i * 12;
        items.push(MapItem {
            type_code: read_u16(bytes, offset)?,
            // bytes offset+2..offset+4 are unused padding
            size: read_u32(bytes, offset + 4)?,
            offset: read_u32(bytes, offset + 8)?,
        });
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adler32_vectors() {
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
    }

    #[test]
    fn sha1_vectors() {
        assert_eq!(
            sha1(b"abc"),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
            ]
        );
        assert_eq!(
            sha1(b""),
            [
                0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60,
                0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09
            ]
        );
    }

    /// Smallest structurally valid header: 0x70 bytes, no sections.
    fn bare_header() -> Vec<u8> {
        let mut bytes = vec![0u8; HEADER_SIZE];
        bytes[0..8].copy_from_slice(b"dex\n035\0");
        let put = |bytes: &mut Vec<u8>, offset: usize, value: u32| {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        };
        put(&mut bytes, 32, HEADER_SIZE as u32); // file_size
        put(&mut bytes, 36, HEADER_SIZE as u32); // header_size
        put(&mut bytes, 40, ENDIAN_TAG);
        let signature = sha1(&bytes[32..]);
        bytes[12..32].copy_from_slice(&signature);
        let checksum = adler32(&bytes[12..]);
        put(&mut bytes, 8, checksum);
        bytes
    }

    #[test]
    fn parse_header_accepts_bare_header_and_rejects_magic_variants() {
        let header = parse_header(&bare_header()).unwrap();
        assert_eq!(header.version, 35);
        assert_eq!(header.file_size as usize, HEADER_SIZE);
        assert_eq!(header.map_off, 0);
        assert_eq!(header.string_ids_size, 0);

        // Truncation at and below the fixed header size.
        assert_eq!(
            parse_header(&bare_header()[..HEADER_SIZE - 1]),
            Err(DexError::Truncated { offset: 0 })
        );
        assert_eq!(parse_header(&[]), Err(DexError::Truncated { offset: 0 }));

        // Non-digit version bytes and a missing NUL terminator are
        // bad magic, not an unsupported version.
        for magic in [b"dex\n03a\0", b"dex\n035x", b"dex 035\0", b"odex035\0"] {
            let mut bytes = bare_header();
            bytes[0..8].copy_from_slice(magic);
            assert_eq!(parse_header(&bytes), Err(DexError::BadMagic), "{magic:?}");
        }
        // Digit versions outside 35..=40 report the parsed number.
        for (magic, version) in [(b"dex\n034\0", 34), (b"dex\n999\0", 999)] {
            let mut bytes = bare_header();
            bytes[0..8].copy_from_slice(magic);
            assert_eq!(
                parse_header(&bytes),
                Err(DexError::UnsupportedVersion(version))
            );
        }
    }

    #[test]
    fn parse_header_rejects_bad_header_size_endian_and_file_size() {
        // These fields are validated before signature/checksum, so
        // mutating them in place reaches the specific error.
        for bad_size in [0u32, 0x6c, 0x74, u32::MAX] {
            let mut bytes = bare_header();
            bytes[36..40].copy_from_slice(&bad_size.to_le_bytes());
            assert_eq!(parse_header(&bytes), Err(DexError::BadHeaderSize(bad_size)));
        }
        for bad_tag in [0u32, REVERSE_ENDIAN_TAG, ENDIAN_TAG ^ 1] {
            let mut bytes = bare_header();
            bytes[40..44].copy_from_slice(&bad_tag.to_le_bytes());
            assert_eq!(parse_header(&bytes), Err(DexError::BadEndianTag(bad_tag)));
        }
        // file_size smaller and larger than the actual input, plus a
        // trailing byte appended to an otherwise valid file.
        for bad_len in [0u32, (HEADER_SIZE - 1) as u32, (HEADER_SIZE + 1) as u32] {
            let mut bytes = bare_header();
            bytes[32..36].copy_from_slice(&bad_len.to_le_bytes());
            assert_eq!(
                parse_header(&bytes),
                Err(DexError::FileSizeMismatch {
                    header: bad_len,
                    actual: HEADER_SIZE,
                })
            );
        }
        let mut bytes = bare_header();
        bytes.push(0);
        assert_eq!(
            parse_header(&bytes),
            Err(DexError::FileSizeMismatch {
                header: HEADER_SIZE as u32,
                actual: HEADER_SIZE + 1,
            })
        );
    }

    #[test]
    fn parse_map_list_boundaries() {
        // Zero map_off is an empty list even for an empty file.
        assert_eq!(parse_map_list(&[], 0).unwrap(), Vec::new());
        assert_eq!(parse_map_list(&bare_header(), 0).unwrap(), Vec::new());

        // One exact-fit item; the two padding bytes are ignored.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&map_type::STRING_ID_ITEM.to_le_bytes());
        bytes.extend_from_slice(&0xbeefu16.to_le_bytes()); // unused padding
        bytes.extend_from_slice(&7u32.to_le_bytes());
        bytes.extend_from_slice(&0x70u32.to_le_bytes());
        assert_eq!(
            parse_map_list(&bytes, 0).unwrap(),
            Vec::new(),
            "map_off 0 never reads the list"
        );
        let mut prefixed = vec![0u8; 4];
        prefixed.extend_from_slice(&bytes);
        assert_eq!(
            parse_map_list(&prefixed, 4).unwrap(),
            vec![MapItem {
                type_code: map_type::STRING_ID_ITEM,
                size: 7,
                offset: 0x70,
            }]
        );

        // Zero items at a valid offset.
        assert_eq!(parse_map_list(&[9, 0, 0, 0, 0], 1).unwrap(), Vec::new());

        // Offset at/past EOF cannot even read the size field.
        assert_eq!(
            parse_map_list(&bytes, bytes.len() as u32),
            Err(DexError::Truncated {
                offset: bytes.len()
            })
        );
        assert!(matches!(
            parse_map_list(&bytes, u32::MAX),
            Err(DexError::Truncated { .. })
        ));
    }

    #[test]
    fn parse_map_list_rejects_size_overrun_without_huge_allocation() {
        // Declared size one item past what the buffer can hold, and
        // the maximal size: both must fail on the bounds check that
        // runs before any allocation sized by the corrupt field.
        for size in [2u32, 1_000_000, u32::MAX] {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&size.to_le_bytes());
            bytes.extend_from_slice(&[0u8; 12]); // room for one item
            let mut prefixed = vec![0u8; 4];
            prefixed.extend_from_slice(&bytes);
            assert_eq!(
                parse_map_list(&prefixed, 4),
                Err(DexError::TableOutOfBounds { table: "map_list" }),
                "size={size}"
            );
        }
        // A list whose last item is cut short by one byte.
        let mut bytes = vec![0u8; 4];
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 11]);
        assert_eq!(
            parse_map_list(&bytes, 4),
            Err(DexError::TableOutOfBounds { table: "map_list" })
        );
    }

    #[test]
    fn sha1_padding_boundaries() {
        // Lengths around the 55/56-byte padding edge and block
        // boundaries; digests cross-checked against a reference
        // implementation for data[i] = (i * 7 + 3) % 256.
        let cases: [(usize, &str); 6] = [
            (55, "ddf57317ef34bfee3b6df83d359098930eb278bc"),
            (56, "a0d492bb0fc889d0eca3bc137066ab6f4f74f369"),
            (63, "c55856749bef509bdfe6bfebfc7bf4e793e82132"),
            (64, "bede92be29c3874e1b54ddc77988d606fc857a8e"),
            (65, "b05a80522b053d6dc7e0a517d0e70212c7dad11f"),
            (120, "82134b02fb3f702491be9bed581eeab59334acb2"),
        ];
        for (len, expected_hex) in cases {
            let data: Vec<u8> = (0..len).map(|i| ((i * 7 + 3) % 256) as u8).collect();
            let digest = sha1(&data);
            let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, expected_hex, "len={len}");
        }
    }

    #[test]
    fn adler32_chunk_boundaries() {
        // 5552 is the internal block size; values cross-checked
        // against a reference implementation for
        // data[i] = (i * 31 + 7) % 256.
        let cases: [(usize, u32); 5] = [
            (5551, 0x5f26_cd87),
            (5552, 0x2cf4_cdbf),
            (5553, 0xfb0a_ce16),
            (11104, 0x4089_9b8c),
            (20000, 0xa42c_eb2b),
        ];
        for (len, expected) in cases {
            let data: Vec<u8> = (0..len).map(|i| ((i * 31 + 7) % 256) as u8).collect();
            assert_eq!(adler32(&data), expected, "len={len}");
        }
        // All-0xff input maximizes the accumulators per block.
        assert_eq!(adler32(&[0xff; 5552]), adler32(&[0xff; 5552]));
        assert_ne!(adler32(&[0xff; 5552]), adler32(&[0xff; 5553]));
    }
}
