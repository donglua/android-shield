//! Modified UTF-8 (MUTF-8) codec and UTF-16 code-unit ordering.
//!
//! DEX strings use MUTF-8: U+0000 is encoded as `0xC0 0x80`, and
//! supplementary characters are encoded as a UTF-16 surrogate pair with
//! each surrogate in three-byte form. Four-byte sequences never appear.
//!
//! `string_ids` are sorted by the decoded UTF-16 code-unit sequence, not
//! by MUTF-8 bytes (see `docs/shield-dex.md` section 2), so ordering goes
//! through [`cmp_mutf8_utf16`].

use std::cmp::Ordering;
use std::fmt;

/// Errors returned by the MUTF-8 decoders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mutf8Error {
    /// Input ended in the middle of a multi-byte sequence.
    Truncated,
    /// Byte sequence is not valid MUTF-8 (bad lead/continuation byte, raw
    /// NUL, overlong form other than `0xC0 0x80`, or a four-byte sequence).
    Invalid,
}

impl fmt::Display for Mutf8Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Mutf8Error::Truncated => write!(f, "truncated MUTF-8 sequence"),
            Mutf8Error::Invalid => write!(f, "invalid MUTF-8 sequence"),
        }
    }
}

impl std::error::Error for Mutf8Error {}

/// Encode a string as MUTF-8 bytes (without a terminating NUL).
pub fn encode_mutf8(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for unit in s.encode_utf16() {
        encode_unit(&mut out, unit);
    }
    out
}

fn encode_unit(out: &mut Vec<u8>, unit: u16) {
    match unit {
        0x0000 => out.extend_from_slice(&[0xc0, 0x80]),
        0x0001..=0x007f => out.push(unit as u8),
        0x0080..=0x07ff => {
            out.push(0xc0 | (unit >> 6) as u8);
            out.push(0x80 | (unit & 0x3f) as u8);
        }
        _ => {
            out.push(0xe0 | (unit >> 12) as u8);
            out.push(0x80 | ((unit >> 6) & 0x3f) as u8);
            out.push(0x80 | (unit & 0x3f) as u8);
        }
    }
}

/// Iterator over the UTF-16 code units of a MUTF-8 byte string.
struct Units<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Iterator for Units<'_> {
    type Item = Result<u16, Mutf8Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let first = *self.bytes.get(self.pos)?;
        let result = decode_unit(self.bytes, self.pos);
        match result {
            Ok((unit, len)) => {
                self.pos += len;
                Some(Ok(unit))
            }
            Err(err) => {
                self.pos = self.bytes.len();
                let _ = first;
                Some(Err(err))
            }
        }
    }
}

fn decode_unit(bytes: &[u8], pos: usize) -> Result<(u16, usize), Mutf8Error> {
    let first = bytes[pos];
    match first {
        // Raw NUL never appears in MUTF-8 data; it is the terminator.
        0x00 => Err(Mutf8Error::Invalid),
        0x01..=0x7f => Ok((u16::from(first), 1)),
        0xc0..=0xdf => {
            let second = *bytes.get(pos + 1).ok_or(Mutf8Error::Truncated)?;
            if second & 0xc0 != 0x80 {
                return Err(Mutf8Error::Invalid);
            }
            let unit = (u16::from(first & 0x1f) << 6) | u16::from(second & 0x3f);
            // The only legal overlong form is 0xC0 0x80 for U+0000.
            if unit != 0 && unit < 0x80 {
                return Err(Mutf8Error::Invalid);
            }
            Ok((unit, 2))
        }
        0xe0..=0xef => {
            let second = *bytes.get(pos + 1).ok_or(Mutf8Error::Truncated)?;
            let third = *bytes.get(pos + 2).ok_or(Mutf8Error::Truncated)?;
            if second & 0xc0 != 0x80 || third & 0xc0 != 0x80 {
                return Err(Mutf8Error::Invalid);
            }
            let unit = (u16::from(first & 0x0f) << 12)
                | (u16::from(second & 0x3f) << 6)
                | u16::from(third & 0x3f);
            if unit < 0x800 {
                return Err(Mutf8Error::Invalid);
            }
            Ok((unit, 3))
        }
        // Continuation bytes and four-byte lead bytes are invalid in MUTF-8.
        _ => Err(Mutf8Error::Invalid),
    }
}

/// Decode MUTF-8 bytes into UTF-16 code units.
pub fn decode_utf16_units(bytes: &[u8]) -> Result<Vec<u16>, Mutf8Error> {
    Units { bytes, pos: 0 }.collect()
}

/// Decode MUTF-8 bytes into a Rust `String`.
///
/// A well-formed surrogate pair combines into its supplementary
/// character. An unpaired surrogate has no `char` representation, so it
/// decodes as U+FFFD instead of failing: Java strings are UTF-16 code
/// unit sequences and real-world DEX files do contain lone surrogates
/// (for example in obfuscated string constants), which the runtime
/// tolerates. The raw MUTF-8 bytes remain the source of truth for
/// round-tripping; this decoded form is only for inspection and
/// matching. Use [`decode_utf16_units`] when the raw units matter.
pub fn decode_mutf8(bytes: &[u8]) -> Result<String, Mutf8Error> {
    let units = decode_utf16_units(bytes)?;
    Ok(char::decode_utf16(units)
        .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect())
}

/// True when the MUTF-8 bytes contain a surrogate code unit that
/// is not part of a well-formed pair. Such strings round-trip by
/// raw bytes, but identity keys built from the decoded form would
/// collide, so identifier positions must be gated on this.
pub fn has_unpaired_surrogate(bytes: &[u8]) -> bool {
    let Ok(units) = decode_utf16_units(bytes) else {
        return false;
    };
    let mut i = 0;
    while i < units.len() {
        match units[i] {
            0xd800..=0xdbff => {
                if units.get(i + 1).is_some_and(|u| (0xdc00..=0xdfff).contains(u)) {
                    i += 2;
                } else {
                    return true;
                }
            }
            0xdc00..=0xdfff => return true,
            _ => i += 1,
        }
    }
    false
}

/// Number of UTF-16 code units in a MUTF-8 byte string (the `utf16_size`
/// stored in `string_data_item`).
pub fn utf16_len(bytes: &[u8]) -> Result<usize, Mutf8Error> {
    let mut count = 0;
    for unit in (Units { bytes, pos: 0 }) {
        unit?;
        count += 1;
    }
    Ok(count)
}

/// Compare two MUTF-8 strings by their decoded UTF-16 code-unit sequence.
///
/// This is the ordering `string_ids` must follow. It differs from MUTF-8
/// byte order for U+0000 (encoded `0xC0 0x80`) and for supplementary
/// characters, whose high surrogate (0xD800..=0xDBFF) sorts below BMP
/// characters in 0xE000..=0xFFFF.
pub fn cmp_mutf8_utf16(a: &[u8], b: &[u8]) -> Result<Ordering, Mutf8Error> {
    let mut a_units = Units { bytes: a, pos: 0 };
    let mut b_units = Units { bytes: b, pos: 0 };
    loop {
        match (a_units.next(), b_units.next()) {
            (None, None) => return Ok(Ordering::Equal),
            (None, Some(_)) => return Ok(Ordering::Less),
            (Some(_), None) => return Ok(Ordering::Greater),
            (Some(x), Some(y)) => match x?.cmp(&y?) {
                Ordering::Equal => continue,
                other => return Ok(other),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_known_values() {
        assert_eq!(encode_mutf8(""), Vec::<u8>::new());
        assert_eq!(encode_mutf8("A"), [0x41]);
        assert_eq!(encode_mutf8("\0"), [0xc0, 0x80]);
        assert_eq!(encode_mutf8("é"), [0xc3, 0xa9]);
        // BMP CJK character U+4E2D.
        assert_eq!(encode_mutf8("中"), [0xe4, 0xb8, 0xad]);
        // U+1F600 encodes as the surrogate pair D83D DE00, three bytes each.
        assert_eq!(
            encode_mutf8("\u{1f600}"),
            [0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80]
        );
    }

    #[test]
    fn roundtrip() {
        for s in [
            "",
            "hello",
            "a\0b",
            "中文测试",
            "emoji \u{1f600} end",
            "\u{ffff}",
        ] {
            let encoded = encode_mutf8(s);
            assert_eq!(decode_mutf8(&encoded).unwrap(), s);
            assert_eq!(utf16_len(&encoded).unwrap(), s.encode_utf16().count());
        }
    }

    #[test]
    fn decode_rejects_invalid() {
        assert_eq!(decode_mutf8(&[0x00]), Err(Mutf8Error::Invalid));
        assert_eq!(decode_mutf8(&[0x80]), Err(Mutf8Error::Invalid));
        // Four-byte UTF-8 sequence is not MUTF-8.
        assert_eq!(
            decode_mutf8(&[0xf0, 0x9f, 0x98, 0x80]),
            Err(Mutf8Error::Invalid)
        );
        // Overlong two-byte form other than C0 80.
        assert_eq!(decode_mutf8(&[0xc0, 0x81]), Err(Mutf8Error::Invalid));
        assert_eq!(decode_mutf8(&[0xc1, 0xbf]), Err(Mutf8Error::Invalid));
        // Overlong three-byte form.
        assert_eq!(decode_mutf8(&[0xe0, 0x80, 0x80]), Err(Mutf8Error::Invalid));
        // Bad continuation byte.
        assert_eq!(decode_mutf8(&[0xc3, 0x28]), Err(Mutf8Error::Invalid));
    }

    #[test]
    fn decode_rejects_truncated() {
        assert_eq!(decode_mutf8(&[0xc3]), Err(Mutf8Error::Truncated));
        assert_eq!(decode_mutf8(&[0xe4, 0xb8]), Err(Mutf8Error::Truncated));
    }

    #[test]
    fn decode_tolerates_unpaired_surrogates() {
        // Lone high surrogate D83D and lone low surrogate DE00 each
        // decode as U+FFFD; the raw units remain available.
        assert_eq!(decode_mutf8(&[0xed, 0xa0, 0xbd]).unwrap(), "\u{fffd}");
        assert_eq!(decode_mutf8(&[0xed, 0xb8, 0x80]).unwrap(), "\u{fffd}");
        assert_eq!(decode_utf16_units(&[0xed, 0xa0, 0xbd]).unwrap(), [0xd83d]);
        assert_eq!(utf16_len(&[0xed, 0xa0, 0xbd]).unwrap(), 1);

        // Unpaired surrogates inside otherwise valid text, including a
        // high surrogate followed by a non-surrogate and a reversed pair.
        let mut bytes = encode_mutf8("a");
        bytes.extend_from_slice(&[0xed, 0xa0, 0xbd]); // lone D83D
        bytes.extend_from_slice(&encode_mutf8("b"));
        bytes.extend_from_slice(&[0xed, 0xb8, 0x80, 0xed, 0xa0, 0xbd]); // DE00 D83D
        assert_eq!(decode_mutf8(&bytes).unwrap(), "a\u{fffd}b\u{fffd}\u{fffd}");

        // A well-formed pair still combines into the supplementary
        // character, even next to an unpaired surrogate.
        let mut bytes = encode_mutf8("\u{1f600}");
        bytes.extend_from_slice(&[0xed, 0xa0, 0xbd]);
        assert_eq!(decode_mutf8(&bytes).unwrap(), "\u{1f600}\u{fffd}");
    }

    #[test]
    fn utf16_ordering_differs_from_byte_order() {
        // U+0000 sorts first by code unit, although its encoding starts
        // with 0xC0.
        let nul = encode_mutf8("\0");
        let a = encode_mutf8("A");
        assert_eq!(cmp_mutf8_utf16(&nul, &a).unwrap(), Ordering::Less);
        assert!(nul > a);

        // U+1F600 (high surrogate D83D) sorts below U+FFFF by code unit,
        // although its first MUTF-8 byte (0xED) is below 0xEF as well;
        // compare against U+E000 where byte order would agree but the
        // code-unit order is the one that must hold.
        let emoji = encode_mutf8("\u{1f600}");
        let bmp_high = encode_mutf8("\u{ffff}");
        assert_eq!(cmp_mutf8_utf16(&emoji, &bmp_high).unwrap(), Ordering::Less);

        // Prefix and equality.
        assert_eq!(
            cmp_mutf8_utf16(&encode_mutf8("ab"), &encode_mutf8("abc")).unwrap(),
            Ordering::Less
        );
        assert_eq!(
            cmp_mutf8_utf16(&encode_mutf8("中文"), &encode_mutf8("中文")).unwrap(),
            Ordering::Equal
        );
    }

    #[test]
    fn cmp_propagates_errors() {
        assert_eq!(cmp_mutf8_utf16(&[0xf0], b"a"), Err(Mutf8Error::Invalid));
    }
}
