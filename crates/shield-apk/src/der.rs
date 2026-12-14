//! Minimal DER walking shared by certificate, keystore, and signer
//! parsing. Only the TLV framing needed here; no schema validation
//! beyond tag/length consistency.

use crate::error::ApkError;

#[derive(Debug, Clone, Copy)]
pub(crate) struct DerElement<'a> {
    pub tag: u8,
    /// Full TLV bytes.
    pub raw: &'a [u8],
    /// Content bytes.
    pub content: &'a [u8],
}

pub(crate) fn read_der(bytes: &[u8]) -> Result<(DerElement<'_>, &[u8]), ApkError> {
    let bad = ApkError::BadSignerData {
        reason: "malformed DER",
    };
    if bytes.len() < 2 {
        return Err(bad);
    }
    let tag = bytes[0];
    let first_len = bytes[1];
    let (len, header_len) = if first_len & 0x80 == 0 {
        (first_len as usize, 2)
    } else {
        let len_bytes = (first_len & 0x7f) as usize;
        if len_bytes == 0 || len_bytes > 4 || bytes.len() < 2 + len_bytes {
            return Err(bad);
        }
        let mut len = 0usize;
        for i in 0..len_bytes {
            len = (len << 8) | bytes[2 + i] as usize;
        }
        (len, 2 + len_bytes)
    };
    let total = header_len + len;
    if total > bytes.len() {
        return Err(bad);
    }
    Ok((
        DerElement {
            tag,
            raw: &bytes[..total],
            content: &bytes[header_len..total],
        },
        &bytes[total..],
    ))
}

pub(crate) fn der_children(content: &[u8]) -> Result<Vec<DerElement<'_>>, ApkError> {
    let mut children = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let (element, next) = read_der(rest)?;
        children.push(element);
        rest = next;
    }
    Ok(children)
}

/// INTEGER content as big-endian magnitude bytes (sign byte stripped).
/// Rejects negative integers.
pub(crate) fn der_integer_bytes(element: &DerElement<'_>) -> Result<Vec<u8>, ApkError> {
    let bad = ApkError::BadSignerData {
        reason: "malformed DER integer",
    };
    if element.tag != 0x02 || element.content.is_empty() {
        return Err(bad);
    }
    if element.content[0] & 0x80 != 0 {
        return Err(bad); // negative
    }
    let start = element
        .content
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(element.content.len());
    Ok(element.content[start..].to_vec())
}

/// OID content bytes decoded to dotted-decimal arcs. The first byte
/// packs arcs 0 and 1 (`40 * arc0 + arc1`, with arc0 capped at 2);
/// later arcs are base-128 with the high bit as continuation.
pub(crate) fn der_oid_arcs(element: &DerElement<'_>) -> Result<Vec<u32>, ApkError> {
    let bad = ApkError::BadSignerData {
        reason: "malformed DER OID",
    };
    if element.tag != 0x06 || element.content.is_empty() {
        return Err(bad);
    }
    let first = element.content[0] as u32;
    let mut arcs = if first < 40 {
        vec![0, first]
    } else if first < 80 {
        vec![1, first - 40]
    } else {
        vec![2, first - 80]
    };
    let mut value: u32 = 0;
    let mut in_arc = false;
    for &byte in &element.content[1..] {
        value = value
            .checked_mul(128)
            .and_then(|v| v.checked_add((byte & 0x7f) as u32))
            .ok_or_else(|| bad.clone())?;
        in_arc = true;
        if byte & 0x80 == 0 {
            arcs.push(value);
            value = 0;
            in_arc = false;
        }
    }
    if in_arc {
        return Err(bad); // truncated continuation
    }
    Ok(arcs)
}

/// INTEGER content as `u32`; rejects negative and oversized values.
pub(crate) fn der_integer_u32(element: &DerElement<'_>) -> Result<u32, ApkError> {
    let bytes = der_integer_bytes(element)?;
    if bytes.len() > 4 {
        return Err(ApkError::BadSignerData {
            reason: "DER integer exceeds u32",
        });
    }
    let mut value = 0u32;
    for byte in bytes {
        value = (value << 8) | byte as u32;
    }
    Ok(value)
}

/// Decode a DER string element: UTF8String (0x0c), PrintableString
/// (0x13), IA5String (0x16), TeletexString (0x14, treated as
/// Latin-1), and BMPString (0x1e, UTF-16BE). Other string types
/// are rejected rather than guessed.
pub(crate) fn der_string(element: &DerElement<'_>) -> Result<String, ApkError> {
    let bad = ApkError::BadSignerData {
        reason: "malformed DER string",
    };
    match element.tag {
        0x0c | 0x13 | 0x16 => std::str::from_utf8(element.content)
            .map(str::to_string)
            .map_err(|_| bad),
        0x14 => Ok(element.content.iter().map(|&b| b as char).collect()),
        0x1e => {
            if !element.content.len().is_multiple_of(2) {
                return Err(bad);
            }
            let units: Vec<u16> = element
                .content
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair))
                .collect();
            String::from_utf16(&units).map_err(|_| bad)
        }
        _ => Err(ApkError::BadSignerData {
            reason: "unsupported DER string type",
        }),
    }
}

/// Content of a constructed context-specific `[n]` element, which
/// for EXPLICIT tagging wraps exactly one inner element.
pub(crate) fn der_explicit<'a>(
    element: &DerElement<'a>,
    number: u8,
) -> Result<DerElement<'a>, ApkError> {
    if element.tag != 0xa0 | number {
        return Err(ApkError::BadSignerData {
            reason: "expected explicit context tag",
        });
    }
    let (inner, rest) = read_der(element.content)?;
    if !rest.is_empty() {
        return Err(ApkError::BadSignerData {
            reason: "explicit tag wraps more than one element",
        });
    }
    Ok(inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn element(bytes: &[u8]) -> DerElement<'_> {
        let (element, rest) = read_der(bytes).unwrap();
        assert!(rest.is_empty());
        element
    }

    #[test]
    fn oid_decoding() {
        // 1.2.840.113549.1.12.10.1.2 (pkcs8ShroudedKeyBag)
        let bytes = [
            0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02,
        ];
        assert_eq!(
            der_oid_arcs(&element(&bytes)).unwrap(),
            vec![1, 2, 840, 113549, 1, 12, 10, 1, 2]
        );
        // 2.16.840.1.101.3.4.1.42 (aes256-CBC): first byte 0x60.
        let bytes = [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a,
        ];
        assert_eq!(
            der_oid_arcs(&element(&bytes)).unwrap(),
            vec![2, 16, 840, 1, 101, 3, 4, 1, 42]
        );
        // Truncated continuation and wrong tag are rejected.
        assert!(der_oid_arcs(&element(&[0x06, 0x02, 0x2a, 0x86])).is_err());
        assert!(der_oid_arcs(&element(&[0x02, 0x01, 0x03])).is_err());
    }

    #[test]
    fn integer_and_string_decoding() {
        assert_eq!(
            der_integer_u32(&element(&[0x02, 0x03, 0x01, 0x00, 0x00])).unwrap(),
            65536
        );
        assert_eq!(der_integer_u32(&element(&[0x02, 0x01, 0x00])).unwrap(), 0);
        assert!(der_integer_u32(&element(&[0x02, 0x01, 0x80])).is_err()); // negative
        assert!(der_integer_u32(&element(&[0x02, 0x06, 0x01, 0, 0, 0, 0, 0])).is_err());

        assert_eq!(
            der_string(&element(&[0x0c, 0x05, b'a', b'l', b'i', b'a', b's'])).unwrap(),
            "alias"
        );
        // BMPString "key" in UTF-16BE.
        assert_eq!(
            der_string(&element(&[0x1e, 0x06, 0, b'k', 0, b'e', 0, b'y'])).unwrap(),
            "key"
        );
        assert!(der_string(&element(&[0x1e, 0x03, 0, b'k', 0])).is_err());
        assert!(der_string(&element(&[0x04, 0x01, b'x'])).is_err());
    }

    #[test]
    fn explicit_tag_unwrap() {
        // [0] EXPLICIT OCTET STRING "ab"
        let bytes = [0xa0, 0x04, 0x04, 0x02, b'a', b'b'];
        let inner = der_explicit(&element(&bytes), 0).unwrap();
        assert_eq!(inner.tag, 0x04);
        assert_eq!(inner.content, b"ab");
        assert!(der_explicit(&element(&bytes), 1).is_err());
        // Two inner elements are rejected.
        let bytes = [0xa0, 0x06, 0x04, 0x01, b'a', 0x04, 0x01, b'b'];
        assert!(der_explicit(&element(&bytes), 0).is_err());
    }

    #[test]
    fn read_der_length_boundaries() {
        // Empty and single-byte inputs cannot hold tag plus length.
        assert!(read_der(&[]).is_err());
        assert!(read_der(&[0x30]).is_err());
        // Indefinite length is not DER.
        assert!(read_der(&[0x30, 0x80, 0x00, 0x00]).is_err());
        // Long-form length using more than four bytes.
        assert!(read_der(&[0x30, 0x85, 0, 0, 0, 0, 1, 0]).is_err());
        // Long-form length header itself truncated.
        assert!(read_der(&[0x30, 0x82, 0x01]).is_err());
        // Declared content longer than the buffer.
        assert!(read_der(&[0x04, 0x05, b'a', b'b']).is_err());
        assert!(read_der(&[0x04, 0x82, 0xff, 0xff, b'a']).is_err());
        // Zero-length content and exact long-form length parse, and
        // the remainder is returned untouched.
        let (element, rest) = read_der(&[0x04, 0x00, 0x05, 0x00]).unwrap();
        assert_eq!(element.content, b"");
        assert_eq!(rest, &[0x05, 0x00]);
        let (element, rest) = read_der(&[0x04, 0x82, 0x00, 0x03, b'a', b'b', b'c', 0x00]).unwrap();
        assert_eq!(element.content, b"abc");
        assert_eq!(element.raw.len(), 7);
        assert_eq!(rest, &[0x00]);
        // Children walking rejects a truncated trailing element.
        assert!(der_children(&[0x02, 0x01, 0x05, 0x02]).is_err());
        assert_eq!(der_children(&[]).unwrap().len(), 0);
    }

    #[test]
    fn der_integer_boundaries() {
        // Zero and leading-zero forms collapse to the magnitude.
        assert_eq!(
            der_integer_bytes(&element(&[0x02, 0x01, 0x00])).unwrap(),
            b""
        );
        assert_eq!(
            der_integer_bytes(&element(&[0x02, 0x04, 0x00, 0x00, 0x01, 0x00])).unwrap(),
            [0x01, 0x00]
        );
        // Empty content and wrong tag.
        assert!(der_integer_bytes(&element(&[0x02, 0x00])).is_err());
        assert!(der_integer_bytes(&element(&[0x04, 0x01, 0x01])).is_err());
        // u32 maximum with its sign byte, and one byte past it.
        assert_eq!(
            der_integer_u32(&element(&[0x02, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff])).unwrap(),
            u32::MAX
        );
        assert!(der_integer_u32(&element(&[0x02, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00])).is_err());
    }

    #[test]
    fn der_oid_arc_boundaries() {
        // First byte packs the first two arcs, including arc0 = 2
        // with a large arc1.
        assert_eq!(
            der_oid_arcs(&element(&[0x06, 0x01, 0x2a])).unwrap(),
            vec![1, 2]
        );
        assert_eq!(
            der_oid_arcs(&element(&[0x06, 0x01, 0xff])).unwrap(),
            vec![2, 175]
        );
        // Empty content.
        assert!(der_oid_arcs(&element(&[0x06, 0x00])).is_err());
        // Largest representable arc (u32::MAX) in base-128.
        assert_eq!(
            der_oid_arcs(&element(&[0x06, 0x06, 0x2a, 0x8f, 0xff, 0xff, 0xff, 0x7f])).unwrap(),
            vec![1, 2, u32::MAX]
        );
        // An arc exceeding u32 must be rejected, not wrapped into a
        // different (possibly recognized) OID.
        assert!(der_oid_arcs(&element(&[
            0x06, 0x07, 0x2a, 0x90, 0x80, 0x80, 0x80, 0x80, 0x00
        ]))
        .is_err());
        assert!(der_oid_arcs(&element(&[
            0x06, 0x0a, 0x2a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
        ]))
        .is_err());
    }

    #[test]
    fn der_string_boundaries() {
        // TeletexString bytes map through Latin-1.
        assert_eq!(
            der_string(&element(&[0x14, 0x03, b'c', b'a', 0xe9])).unwrap(),
            "ca\u{e9}"
        );
        // BMPString with a lone surrogate is rejected.
        assert!(der_string(&element(&[0x1e, 0x02, 0xd8, 0x00])).is_err());
        // Invalid UTF-8 in a UTF8String.
        assert!(der_string(&element(&[0x0c, 0x02, 0xff, 0xfe])).is_err());
        // Unsupported string types are not guessed.
        assert!(der_string(&element(&[0x1a, 0x01, b'x'])).is_err());
        assert!(der_string(&element(&[0x1c, 0x04, 0, 0, 0, b'x'])).is_err());
        // Empty strings of each supported type.
        for tag in [0x0c, 0x13, 0x16, 0x14, 0x1e] {
            assert_eq!(der_string(&element(&[tag, 0x00])).unwrap(), "");
        }
    }
}
