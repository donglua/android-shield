//! ULEB128 / ULEB128p1 / SLEB128 codecs with bounds and canonical-form
//! validation, per `docs/shield-dex.md` section 1.
//!
//! DEX stores 32-bit values, so encodings are at most 5 bytes. Decoders
//! reject truncated input, values that overflow 32 bits, and non-canonical
//! encodings that use more bytes than the value requires.

use std::fmt;

/// Errors returned by the LEB128 decoders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leb128Error {
    /// Input ended before a terminating byte (high bit clear) was found.
    Truncated,
    /// Encoding exceeds 5 bytes or carries bits beyond the 32-bit range.
    Overflow,
    /// Encoding uses more bytes than the value requires.
    NonCanonical,
}

impl fmt::Display for Leb128Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Leb128Error::Truncated => write!(f, "truncated LEB128 encoding"),
            Leb128Error::Overflow => write!(f, "LEB128 value overflows 32 bits"),
            Leb128Error::NonCanonical => write!(f, "non-canonical LEB128 encoding"),
        }
    }
}

impl std::error::Error for Leb128Error {}

/// Maximum encoded length of a 32-bit LEB128 value.
pub const MAX_ENCODED_LEN: usize = 5;

/// Number of bytes `value` occupies as ULEB128.
pub fn uleb128_len(mut value: u32) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

/// Append `value` to `out` as ULEB128.
pub fn write_uleb128(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Append `value` to `out` as ULEB128p1 (stored value is `value + 1`, so
/// `None` is represented by the encoded value 0).
pub fn write_uleb128p1(out: &mut Vec<u8>, value: Option<u32>) {
    let stored = value.map_or(0, |v| v.wrapping_add(1));
    write_uleb128(out, stored);
}

/// Append `value` to `out` as SLEB128.
pub fn write_sleb128(out: &mut Vec<u8>, mut value: i32) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        let sign_bit_set = byte & 0x40 != 0;
        if (value == 0 && !sign_bit_set) || (value == -1 && sign_bit_set) {
            out.push(byte);
            break;
        }
        byte |= 0x80;
        out.push(byte);
    }
}

/// Read a ULEB128 value from `bytes` starting at `offset`.
///
/// On success returns the value and the offset just past the encoding.
pub fn read_uleb128(bytes: &[u8], offset: usize) -> Result<(u32, usize), Leb128Error> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    let mut pos = offset;
    loop {
        let byte = *bytes.get(pos).ok_or(Leb128Error::Truncated)?;
        pos += 1;
        let payload = u64::from(byte & 0x7f);
        // The fifth byte may only contribute the low 4 bits of a u32.
        if shift == 28 && payload > 0x0f {
            return Err(Leb128Error::Overflow);
        }
        result |= payload << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift >= 35 {
            return Err(Leb128Error::Overflow);
        }
    }
    let value = result as u32;
    if pos - offset != uleb128_len(value) {
        return Err(Leb128Error::NonCanonical);
    }
    Ok((value, pos))
}

/// Read a ULEB128p1 value: stored 0 decodes to `None`, anything else to
/// `Some(stored - 1)`.
pub fn read_uleb128p1(bytes: &[u8], offset: usize) -> Result<(Option<u32>, usize), Leb128Error> {
    let (stored, pos) = read_uleb128(bytes, offset)?;
    Ok((stored.checked_sub(1), pos))
}

/// Read an SLEB128 value from `bytes` starting at `offset`.
pub fn read_sleb128(bytes: &[u8], offset: usize) -> Result<(i32, usize), Leb128Error> {
    let mut result: i64 = 0;
    let mut shift = 0u32;
    let mut pos = offset;
    loop {
        let byte = *bytes.get(pos).ok_or(Leb128Error::Truncated)?;
        pos += 1;
        result |= i64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && byte & 0x40 != 0 {
                result |= -1i64 << shift;
            }
            break;
        }
        if shift >= 35 {
            return Err(Leb128Error::Overflow);
        }
    }
    if result < i64::from(i32::MIN) || result > i64::from(i32::MAX) {
        return Err(Leb128Error::Overflow);
    }
    let value = result as i32;
    // Canonical form is the shortest encoding that round-trips.
    let mut encoded = Vec::new();
    write_sleb128(&mut encoded, value);
    if encoded.len() != pos - offset {
        return Err(Leb128Error::NonCanonical);
    }
    Ok((value, pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_uleb(value: u32) {
        let mut buf = Vec::new();
        write_uleb128(&mut buf, value);
        assert_eq!(buf.len(), uleb128_len(value));
        let (decoded, pos) = read_uleb128(&buf, 0).unwrap();
        assert_eq!(decoded, value);
        assert_eq!(pos, buf.len());
    }

    #[test]
    fn uleb128_boundaries() {
        for value in [
            0,
            1,
            0x7f,
            0x80,
            0x3fff,
            0x4000,
            0x1f_ffff,
            0x20_0000,
            0x0fff_ffff,
            0x1000_0000,
            u32::MAX,
        ] {
            roundtrip_uleb(value);
        }
        let mut buf = Vec::new();
        write_uleb128(&mut buf, u32::MAX);
        assert_eq!(buf, [0xff, 0xff, 0xff, 0xff, 0x0f]);
    }

    #[test]
    fn uleb128_reads_at_offset() {
        let bytes = [0xaa, 0xe5, 0x8e, 0x26, 0xbb];
        let (value, pos) = read_uleb128(&bytes, 1).unwrap();
        assert_eq!(value, 624_485);
        assert_eq!(pos, 4);
    }

    #[test]
    fn uleb128_rejects_truncated() {
        assert_eq!(read_uleb128(&[], 0), Err(Leb128Error::Truncated));
        assert_eq!(read_uleb128(&[0x80], 0), Err(Leb128Error::Truncated));
        assert_eq!(read_uleb128(&[0xff, 0xff], 0), Err(Leb128Error::Truncated));
        assert_eq!(read_uleb128(&[0x00], 5), Err(Leb128Error::Truncated));
    }

    #[test]
    fn uleb128_rejects_overflow() {
        // Fifth byte carries bits beyond bit 31.
        assert_eq!(
            read_uleb128(&[0xff, 0xff, 0xff, 0xff, 0x1f], 0),
            Err(Leb128Error::Overflow)
        );
        // Continuation past the fifth byte.
        assert_eq!(
            read_uleb128(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x01], 0),
            Err(Leb128Error::Overflow)
        );
    }

    #[test]
    fn uleb128_rejects_non_canonical() {
        assert_eq!(
            read_uleb128(&[0x80, 0x00], 0),
            Err(Leb128Error::NonCanonical)
        );
        assert_eq!(
            read_uleb128(&[0xff, 0x00], 0),
            Err(Leb128Error::NonCanonical)
        );
    }

    #[test]
    fn uleb128p1_roundtrip() {
        for value in [None, Some(0), Some(1), Some(0x7e), Some(u32::MAX - 1)] {
            let mut buf = Vec::new();
            write_uleb128p1(&mut buf, value);
            let (decoded, pos) = read_uleb128p1(&buf, 0).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(pos, buf.len());
        }
        assert_eq!(read_uleb128p1(&[0x00], 0).unwrap().0, None);
    }

    #[test]
    fn sleb128_boundaries() {
        for value in [0, 1, -1, 63, 64, -64, -65, 8191, -8192, i32::MAX, i32::MIN] {
            let mut buf = Vec::new();
            write_sleb128(&mut buf, value);
            assert!(buf.len() <= MAX_ENCODED_LEN);
            let (decoded, pos) = read_sleb128(&buf, 0).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(pos, buf.len());
        }
        let mut buf = Vec::new();
        write_sleb128(&mut buf, -1);
        assert_eq!(buf, [0x7f]);
    }

    #[test]
    fn sleb128_rejects_bad_encodings() {
        assert_eq!(read_sleb128(&[0x80], 0), Err(Leb128Error::Truncated));
        assert_eq!(
            read_sleb128(&[0x80, 0x00], 0),
            Err(Leb128Error::NonCanonical)
        );
        // Value beyond i32 range (2^31).
        assert_eq!(
            read_sleb128(&[0x80, 0x80, 0x80, 0x80, 0x08], 0),
            Err(Leb128Error::Overflow)
        );
        // Sign-extended padding of -1 is non-canonical, not overflow.
        assert_eq!(
            read_sleb128(&[0xff, 0xff, 0xff, 0xff, 0x7f], 0),
            Err(Leb128Error::NonCanonical)
        );
        assert_eq!(
            read_sleb128(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x01], 0),
            Err(Leb128Error::Overflow)
        );
    }
}
