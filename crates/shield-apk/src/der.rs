//! Minimal DER walking shared by certificate, keystore, and signer
//! parsing. Only the TLV framing needed here; no schema validation
//! beyond tag/length consistency.

use crate::error::ApkError;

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
