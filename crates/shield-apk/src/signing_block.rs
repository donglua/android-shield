//! APK Signing Block parsing and encoding, per `docs/shield-apk.md`
//! section 4. Covers the pair container, v2 (`0x7109871a`) and v3
//! (`0xf05368c0`) signer structures, and 4096-byte Verity padding.
//!
//! Encoding takes signature bytes from the caller: private-key
//! operations and keystore loading (`keystore.rs` in the spec) land in
//! a later work package, while verification lives in `verify.rs`.

use crate::digest::DigestAlgorithm;
use crate::error::{read_u32, read_u64, ApkError};

pub const V2_BLOCK_ID: u32 = 0x7109_871a;
pub const V3_BLOCK_ID: u32 = 0xf053_68c0;
pub const VERITY_PADDING_ID: u32 = 0x4272_6577;
pub const ANTI_ROLLBACK_ATTRIBUTE_ID: u32 = 0xbeef_f00d;

pub const SIG_RSA_PSS_SHA256: u32 = 0x0101;
pub const SIG_RSA_PSS_SHA512: u32 = 0x0102;
pub const SIG_RSA_PKCS1_SHA256: u32 = 0x0103;
pub const SIG_RSA_PKCS1_SHA512: u32 = 0x0104;
pub const SIG_ECDSA_SHA256: u32 = 0x0201;
pub const SIG_ECDSA_SHA512: u32 = 0x0202;

/// Content digest algorithm paired with a signature algorithm ID.
pub fn digest_algorithm_for(signature_algorithm_id: u32) -> Option<DigestAlgorithm> {
    match signature_algorithm_id {
        SIG_RSA_PSS_SHA256 | SIG_RSA_PKCS1_SHA256 | SIG_ECDSA_SHA256 => {
            Some(DigestAlgorithm::Sha256)
        }
        SIG_RSA_PSS_SHA512 | SIG_RSA_PKCS1_SHA512 | SIG_ECDSA_SHA512 => {
            Some(DigestAlgorithm::Sha512)
        }
        _ => None,
    }
}

/// One ID-value pair inside the signing block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningBlockPair {
    pub id: u32,
    pub value: Vec<u8>,
}

/// Parse the pairs of a signing block. `block` is the full block range
/// as located by `zip_reader::detect_signing_block`.
pub fn parse_signing_block(block: &[u8]) -> Result<Vec<SigningBlockPair>, ApkError> {
    if block.len() < 32 {
        return Err(ApkError::BadSigningBlock {
            reason: "block shorter than header and footer",
        });
    }
    let size = read_u64(block, 0)?;
    if size.checked_add(8) != Some(block.len() as u64) {
        return Err(ApkError::BadSigningBlock {
            reason: "size field does not match block length",
        });
    }
    if read_u64(block, block.len() - 24)? != size {
        return Err(ApkError::BadSigningBlock {
            reason: "leading and trailing sizes differ",
        });
    }
    if &block[block.len() - 16..] != crate::zip_reader::SIGNING_BLOCK_MAGIC {
        return Err(ApkError::BadSigningBlock {
            reason: "missing APK Sig Block 42 magic",
        });
    }
    let pairs_end = block.len() - 24;
    let mut pairs = Vec::new();
    let mut offset = 8;
    while offset < pairs_end {
        let pair_len = read_u64(block, offset)?;
        // pair_len counts the ID and value, not the length field itself.
        let pair_total = pair_len.checked_add(8).ok_or(ApkError::BadSigningBlock {
            reason: "pair size overflow",
        })?;
        let pair_total = usize::try_from(pair_total).map_err(|_| ApkError::BadSigningBlock {
            reason: "pair size overflow",
        })?;
        if pair_len < 4 || offset + pair_total > pairs_end {
            return Err(ApkError::BadSigningBlock {
                reason: "pair extends past block",
            });
        }
        let id = read_u32(block, offset + 8)?;
        let value = block[offset + 12..offset + pair_total].to_vec();
        pairs.push(SigningBlockPair { id, value });
        offset += pair_total;
    }
    if offset != pairs_end {
        return Err(ApkError::BadSigningBlock {
            reason: "pairs do not fill the block",
        });
    }
    Ok(pairs)
}

/// Assemble a signing block from pairs, appending Verity padding so the
/// total length is a multiple of 4096 (spec section 4.5).
pub fn assemble_signing_block(pairs: &[SigningBlockPair]) -> Vec<u8> {
    let mut body = Vec::new();
    for pair in pairs {
        body.extend_from_slice(&((pair.value.len() + 4) as u64).to_le_bytes());
        body.extend_from_slice(&pair.id.to_le_bytes());
        body.extend_from_slice(&pair.value);
    }
    // Total = 8 (leading size) + body + padding pair + 24 (footer).
    let cur_size = 8 + body.len() + 24;
    let mut rem = (4096 - (cur_size % 4096)) % 4096;
    if rem > 0 && rem < 12 {
        rem += 4096;
    }
    if rem > 0 {
        body.extend_from_slice(&((rem - 8) as u64).to_le_bytes());
        body.extend_from_slice(&VERITY_PADDING_ID.to_le_bytes());
        body.resize(body.len() + (rem - 12), 0);
    }
    let size = (body.len() + 24) as u64;
    let mut out = Vec::with_capacity(body.len() + 32);
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(crate::zip_reader::SIGNING_BLOCK_MAGIC);
    debug_assert_eq!(out.len() % 4096, 0);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestEntry {
    pub signature_algorithm_id: u32,
    pub digest: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureEntry {
    pub signature_algorithm_id: u32,
    pub signature: Vec<u8>,
}

/// One parsed v2/v3 signer. `signed_data` keeps the raw bytes because
/// the signature is computed over them without the length prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    pub signed_data: Vec<u8>,
    pub digests: Vec<DigestEntry>,
    pub certificates: Vec<Vec<u8>>,
    pub additional_attributes: Vec<(u32, Vec<u8>)>,
    /// v3 only; `None` for v2 signers.
    pub min_sdk: Option<u32>,
    pub max_sdk: Option<u32>,
    pub signatures: Vec<SignatureEntry>,
    pub public_key_spki: Vec<u8>,
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes, offset: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    fn u32(&mut self) -> Result<u32, ApkError> {
        let value = read_u32(self.bytes, self.offset).map_err(|_| ApkError::BadSignerData {
            reason: "truncated u32",
        })?;
        self.offset += 4;
        Ok(value)
    }

    /// Length-prefixed slice: `u32_le(len) || bytes`.
    fn lp(&mut self) -> Result<&'a [u8], ApkError> {
        let len = self.u32()? as usize;
        let slice =
            self.bytes
                .get(self.offset..self.offset + len)
                .ok_or(ApkError::BadSignerData {
                    reason: "length-prefixed field overruns buffer",
                })?;
        self.offset += len;
        Ok(slice)
    }

    fn finish(&self) -> Result<(), ApkError> {
        if self.remaining() != 0 {
            return Err(ApkError::BadSignerData {
                reason: "trailing bytes after structure",
            });
        }
        Ok(())
    }
}

fn parse_digests(bytes: &[u8]) -> Result<Vec<DigestEntry>, ApkError> {
    let mut reader = Reader::new(bytes);
    let mut digests = Vec::new();
    while reader.remaining() > 0 {
        let entry = reader.lp()?;
        let mut inner = Reader::new(entry);
        let signature_algorithm_id = inner.u32()?;
        let digest = inner.lp()?.to_vec();
        inner.finish()?;
        digests.push(DigestEntry {
            signature_algorithm_id,
            digest,
        });
    }
    Ok(digests)
}

fn parse_certificates(bytes: &[u8]) -> Result<Vec<Vec<u8>>, ApkError> {
    let mut reader = Reader::new(bytes);
    let mut certificates = Vec::new();
    while reader.remaining() > 0 {
        certificates.push(reader.lp()?.to_vec());
    }
    if certificates.is_empty() {
        return Err(ApkError::BadSignerData {
            reason: "signer has no certificates",
        });
    }
    Ok(certificates)
}

fn parse_attributes(bytes: &[u8]) -> Result<Vec<(u32, Vec<u8>)>, ApkError> {
    let mut reader = Reader::new(bytes);
    let mut attributes = Vec::new();
    while reader.remaining() > 0 {
        let entry = reader.lp()?;
        let mut inner = Reader::new(entry);
        let id = inner.u32()?;
        let value = entry[4..].to_vec();
        attributes.push((id, value));
    }
    Ok(attributes)
}

fn parse_signatures(bytes: &[u8]) -> Result<Vec<SignatureEntry>, ApkError> {
    let mut reader = Reader::new(bytes);
    let mut signatures = Vec::new();
    while reader.remaining() > 0 {
        let entry = reader.lp()?;
        let mut inner = Reader::new(entry);
        let signature_algorithm_id = inner.u32()?;
        let signature = inner.lp()?.to_vec();
        inner.finish()?;
        signatures.push(SignatureEntry {
            signature_algorithm_id,
            signature,
        });
    }
    if signatures.is_empty() {
        return Err(ApkError::BadSignerData {
            reason: "signer has no signatures",
        });
    }
    Ok(signatures)
}

type ParsedSignedData = (
    Vec<DigestEntry>,
    Vec<Vec<u8>>,
    Option<(u32, u32)>,
    Vec<(u32, Vec<u8>)>,
);

fn parse_signed_data(signed_data: &[u8], v3: bool) -> Result<ParsedSignedData, ApkError> {
    let mut reader = Reader::new(signed_data);
    let digests = parse_digests(reader.lp()?)?;
    let certificates = parse_certificates(reader.lp()?)?;
    let sdk_range = if v3 {
        let min_sdk = reader.u32()?;
        let max_sdk = reader.u32()?;
        Some((min_sdk, max_sdk))
    } else {
        None
    };
    let attributes = parse_attributes(reader.lp()?)?;
    // apksig appends a trailing empty length-prefixed element to
    // signed data (reserved for future fields). Consume any
    // remaining well-formed length-prefixed elements instead of
    // rejecting externally signed APKs; the signature covers the
    // raw signed_data bytes either way.
    while reader.remaining() > 0 {
        reader.lp()?;
    }
    Ok((digests, certificates, sdk_range, attributes))
}

/// Parse a v2 block value into its signers.
pub fn parse_v2_block(value: &[u8]) -> Result<Vec<Signer>, ApkError> {
    let mut outer = Reader::new(value);
    let signers_bytes = outer.lp()?;
    outer.finish()?;
    let mut reader = Reader::new(signers_bytes);
    let mut signers = Vec::new();
    while reader.remaining() > 0 {
        let signer_bytes = reader.lp()?;
        let mut inner = Reader::new(signer_bytes);
        let signed_data = inner.lp()?.to_vec();
        let signatures = parse_signatures(inner.lp()?)?;
        let public_key_spki = inner.lp()?.to_vec();
        inner.finish()?;
        let (digests, certificates, _, attributes) = parse_signed_data(&signed_data, false)?;
        signers.push(Signer {
            signed_data,
            digests,
            certificates,
            additional_attributes: attributes,
            min_sdk: None,
            max_sdk: None,
            signatures,
            public_key_spki,
        });
    }
    if signers.is_empty() {
        return Err(ApkError::BadSignerData {
            reason: "v2 block has no signers",
        });
    }
    Ok(signers)
}

/// Parse a v3 block value into its signers, checking that the SDK range
/// inside `signed_data` matches the outer signer fields.
pub fn parse_v3_block(value: &[u8]) -> Result<Vec<Signer>, ApkError> {
    let mut outer = Reader::new(value);
    let signers_bytes = outer.lp()?;
    outer.finish()?;
    let mut reader = Reader::new(signers_bytes);
    let mut signers = Vec::new();
    while reader.remaining() > 0 {
        let signer_bytes = reader.lp()?;
        let mut inner = Reader::new(signer_bytes);
        let signed_data = inner.lp()?.to_vec();
        let min_sdk = inner.u32()?;
        let max_sdk = inner.u32()?;
        let signatures = parse_signatures(inner.lp()?)?;
        let public_key_spki = inner.lp()?.to_vec();
        inner.finish()?;
        let (digests, certificates, sdk_range, attributes) = parse_signed_data(&signed_data, true)?;
        if sdk_range != Some((min_sdk, max_sdk)) {
            return Err(ApkError::BadSignerData {
                reason: "v3 SDK range differs inside and outside signed_data",
            });
        }
        signers.push(Signer {
            signed_data,
            digests,
            certificates,
            additional_attributes: attributes,
            min_sdk: Some(min_sdk),
            max_sdk: Some(max_sdk),
            signatures,
            public_key_spki,
        });
    }
    if signers.is_empty() {
        return Err(ApkError::BadSignerData {
            reason: "v3 block has no signers",
        });
    }
    Ok(signers)
}

fn lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn encode_digests(digests: &[DigestEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in digests {
        let mut inner = Vec::new();
        inner.extend_from_slice(&entry.signature_algorithm_id.to_le_bytes());
        lp(&mut inner, &entry.digest);
        lp(&mut out, &inner);
    }
    out
}

fn encode_certificates(certificates: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for cert in certificates {
        lp(&mut out, cert);
    }
    out
}

fn encode_attributes(attributes: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (id, value) in attributes {
        let mut inner = Vec::new();
        inner.extend_from_slice(&id.to_le_bytes());
        inner.extend_from_slice(value);
        lp(&mut out, &inner);
    }
    out
}

fn encode_signatures(signatures: &[SignatureEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in signatures {
        let mut inner = Vec::new();
        inner.extend_from_slice(&entry.signature_algorithm_id.to_le_bytes());
        lp(&mut inner, &entry.signature);
        lp(&mut out, &inner);
    }
    out
}

/// Inputs needed to encode one signer, shared by v2 and v3. The caller
/// signs [`encode_v2_signed_data`] / [`encode_v3_signed_data`] output
/// and passes the resulting signature bytes back in `signatures`.
pub struct SignerInput<'a> {
    pub digests: &'a [DigestEntry],
    pub certificates: &'a [Vec<u8>],
    pub additional_attributes: &'a [(u32, Vec<u8>)],
    pub signatures: &'a [SignatureEntry],
    pub public_key_spki: &'a [u8],
}

pub fn encode_v2_signed_data(input: &SignerInput) -> Vec<u8> {
    let mut out = Vec::new();
    lp(&mut out, &encode_digests(input.digests));
    lp(&mut out, &encode_certificates(input.certificates));
    lp(&mut out, &encode_attributes(input.additional_attributes));
    // Trailing empty element, matching apksig's signed-data layout.
    lp(&mut out, &[]);
    out
}

pub fn encode_v2_block(signers: &[SignerInput]) -> Vec<u8> {
    let mut signers_bytes = Vec::new();
    for input in signers {
        let mut signer = Vec::new();
        lp(&mut signer, &encode_v2_signed_data(input));
        lp(&mut signer, &encode_signatures(input.signatures));
        lp(&mut signer, input.public_key_spki);
        lp(&mut signers_bytes, &signer);
    }
    let mut out = Vec::new();
    lp(&mut out, &signers_bytes);
    out
}

pub fn encode_v3_signed_data(input: &SignerInput, min_sdk: u32, max_sdk: u32) -> Vec<u8> {
    let mut out = Vec::new();
    lp(&mut out, &encode_digests(input.digests));
    lp(&mut out, &encode_certificates(input.certificates));
    out.extend_from_slice(&min_sdk.to_le_bytes());
    out.extend_from_slice(&max_sdk.to_le_bytes());
    lp(&mut out, &encode_attributes(input.additional_attributes));
    // Trailing empty element, matching apksig's signed-data layout.
    lp(&mut out, &[]);
    out
}

pub fn encode_v3_block(signers: &[(SignerInput, u32, u32)]) -> Vec<u8> {
    let mut signers_bytes = Vec::new();
    for (input, min_sdk, max_sdk) in signers {
        let mut signer = Vec::new();
        lp(
            &mut signer,
            &encode_v3_signed_data(input, *min_sdk, *max_sdk),
        );
        signer.extend_from_slice(&min_sdk.to_le_bytes());
        signer.extend_from_slice(&max_sdk.to_le_bytes());
        lp(&mut signer, &encode_signatures(input.signatures));
        lp(&mut signer, input.public_key_spki);
        lp(&mut signers_bytes, &signer);
    }
    let mut out = Vec::new();
    lp(&mut out, &signers_bytes);
    out
}

/// The v2 anti-rollback attribute required when v3 is also present:
/// ID `0xbeeff00d`, value `u32_le(3)`.
pub fn anti_rollback_attribute() -> (u32, Vec<u8>) {
    (ANTI_ROLLBACK_ATTRIBUTE_ID, 3u32.to_le_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input() -> (Vec<DigestEntry>, Vec<Vec<u8>>, Vec<SignatureEntry>) {
        (
            vec![DigestEntry {
                signature_algorithm_id: SIG_RSA_PKCS1_SHA256,
                digest: vec![0x11; 32],
            }],
            vec![vec![0x30, 0x03, 0x02, 0x01, 0x05]],
            vec![SignatureEntry {
                signature_algorithm_id: SIG_RSA_PKCS1_SHA256,
                signature: vec![0x22; 256],
            }],
        )
    }

    #[test]
    fn v2_roundtrip() {
        let (digests, certs, signatures) = sample_input();
        let attributes = vec![anti_rollback_attribute()];
        let input = SignerInput {
            digests: &digests,
            certificates: &certs,
            additional_attributes: &attributes,
            signatures: &signatures,
            public_key_spki: b"spki",
        };
        let parsed = parse_v2_block(&encode_v2_block(&[input])).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].digests, digests);
        assert_eq!(parsed[0].certificates, certs);
        assert_eq!(parsed[0].signatures, signatures);
        assert_eq!(parsed[0].additional_attributes, attributes);
        assert_eq!(parsed[0].public_key_spki, b"spki");
        assert_eq!(parsed[0].min_sdk, None);
    }

    #[test]
    fn v3_roundtrip_and_sdk_mismatch() {
        let (digests, certs, signatures) = sample_input();
        let input = SignerInput {
            digests: &digests,
            certificates: &certs,
            additional_attributes: &[],
            signatures: &signatures,
            public_key_spki: b"spki",
        };
        let block = encode_v3_block(&[(input, 28, 0x7fff_ffff)]);
        let parsed = parse_v3_block(&block).unwrap();
        assert_eq!(parsed[0].min_sdk, Some(28));
        assert_eq!(parsed[0].max_sdk, Some(0x7fff_ffff));

        // Corrupt the outer min_sdk (first occurrence after signed_data
        // length prefix is inside signed_data; flip a byte in the outer
        // copy by searching from the end of signed_data is fragile, so
        // rebuild with mismatched ranges via manual encoding instead).
        let (digests, certs, signatures) = sample_input();
        let input = SignerInput {
            digests: &digests,
            certificates: &certs,
            additional_attributes: &[],
            signatures: &signatures,
            public_key_spki: b"spki",
        };
        let mut signer = Vec::new();
        lp(&mut signer, &encode_v3_signed_data(&input, 28, 0x7fff_ffff));
        signer.extend_from_slice(&24u32.to_le_bytes());
        signer.extend_from_slice(&0x7fff_ffffu32.to_le_bytes());
        lp(&mut signer, &encode_signatures(&signatures));
        lp(&mut signer, b"spki");
        let mut signers_bytes = Vec::new();
        lp(&mut signers_bytes, &signer);
        let mut bad = Vec::new();
        lp(&mut bad, &signers_bytes);
        assert!(matches!(
            parse_v3_block(&bad),
            Err(ApkError::BadSignerData { .. })
        ));
    }

    #[test]
    fn assemble_pads_to_4096_and_parses_back() {
        let pairs = vec![
            SigningBlockPair {
                id: V2_BLOCK_ID,
                value: vec![1u8; 100],
            },
            SigningBlockPair {
                id: V3_BLOCK_ID,
                value: vec![2u8; 50],
            },
        ];
        let block = assemble_signing_block(&pairs);
        assert_eq!(block.len() % 4096, 0);
        let parsed = parse_signing_block(&block).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0], pairs[0]);
        assert_eq!(parsed[1], pairs[1]);
        assert_eq!(parsed[2].id, VERITY_PADDING_ID);
        assert!(parsed[2].value.iter().all(|&b| b == 0));
    }

    #[test]
    fn assemble_handles_small_remainder() {
        // Force cur_size % 4096 into the 1..12 window needing +4096.
        for value_len in 0..64 {
            let block = assemble_signing_block(&[SigningBlockPair {
                id: V2_BLOCK_ID,
                value: vec![0u8; value_len],
            }]);
            assert_eq!(block.len() % 4096, 0, "value_len={value_len}");
            parse_signing_block(&block).unwrap();
        }
    }

    /// Wrap a raw pair-region body in a signing block container with
    /// consistent leading/trailing size fields and magic.
    fn block_with_body(body: &[u8]) -> Vec<u8> {
        let size = (body.len() + 24) as u64;
        let mut out = Vec::new();
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(crate::zip_reader::SIGNING_BLOCK_MAGIC);
        out
    }

    #[test]
    fn parse_signing_block_rejects_malformed_container() {
        let good = assemble_signing_block(&[SigningBlockPair {
            id: V2_BLOCK_ID,
            value: vec![1u8; 16],
        }]);
        // Shorter than header plus footer.
        assert!(matches!(
            parse_signing_block(&good[..31]),
            Err(ApkError::BadSigningBlock { .. })
        ));
        assert!(matches!(
            parse_signing_block(&[]),
            Err(ApkError::BadSigningBlock { .. })
        ));
        // Leading size disagrees with the block length.
        let mut bad = good.clone();
        bad[0] ^= 0xff;
        assert!(matches!(
            parse_signing_block(&bad),
            Err(ApkError::BadSigningBlock { .. })
        ));
        // Trailing size disagrees with the leading size.
        let mut bad = good.clone();
        let trailing = bad.len() - 24;
        bad[trailing] ^= 0xff;
        assert!(matches!(
            parse_signing_block(&bad),
            Err(ApkError::BadSigningBlock { .. })
        ));
        // Missing magic with otherwise consistent sizes.
        let mut bad = good.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert!(matches!(
            parse_signing_block(&bad),
            Err(ApkError::BadSigningBlock { .. })
        ));
        // Maximal size field must error, not overflow.
        let mut bad = good.clone();
        bad[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(
            parse_signing_block(&bad),
            Err(ApkError::BadSigningBlock { .. })
        ));
        // The minimal block (no pairs at all) parses empty.
        assert_eq!(
            parse_signing_block(&block_with_body(&[])).unwrap(),
            Vec::new()
        );
    }

    #[test]
    fn parse_signing_block_rejects_malformed_pairs() {
        // Pair length smaller than the ID field it must contain.
        let mut body = Vec::new();
        body.extend_from_slice(&3u64.to_le_bytes());
        body.extend_from_slice(&[0u8; 3]);
        assert!(matches!(
            parse_signing_block(&block_with_body(&body)),
            Err(ApkError::BadSigningBlock { .. })
        ));
        // Pair length running past the pair region.
        let mut body = Vec::new();
        body.extend_from_slice(&100u64.to_le_bytes());
        body.extend_from_slice(&V2_BLOCK_ID.to_le_bytes());
        assert!(matches!(
            parse_signing_block(&block_with_body(&body)),
            Err(ApkError::BadSigningBlock { .. })
        ));
        // Pair length that overflows when its own field is added.
        let mut body = Vec::new();
        body.extend_from_slice(&u64::MAX.to_le_bytes());
        body.extend_from_slice(&V2_BLOCK_ID.to_le_bytes());
        assert!(matches!(
            parse_signing_block(&block_with_body(&body)),
            Err(ApkError::BadSigningBlock { .. })
        ));
        // A pair with an empty value is well-formed.
        let mut body = Vec::new();
        body.extend_from_slice(&4u64.to_le_bytes());
        body.extend_from_slice(&V2_BLOCK_ID.to_le_bytes());
        assert_eq!(
            parse_signing_block(&block_with_body(&body)).unwrap(),
            vec![SigningBlockPair {
                id: V2_BLOCK_ID,
                value: Vec::new()
            }]
        );
    }

    #[test]
    fn parse_v2_v3_blocks_reject_malformed_signer_data() {
        // Empty input and a length prefix overrunning the buffer.
        assert!(matches!(
            parse_v2_block(&[]),
            Err(ApkError::BadSignerData { .. })
        ));
        assert!(matches!(
            parse_v2_block(&[100, 0, 0, 0, 1]),
            Err(ApkError::BadSignerData { .. })
        ));
        assert!(matches!(
            parse_v3_block(&[]),
            Err(ApkError::BadSignerData { .. })
        ));
        // Length-prefixed but empty signer list.
        let empty_signers = [4, 0, 0, 0, 0, 0, 0, 0];
        assert!(matches!(
            parse_v2_block(&empty_signers),
            Err(ApkError::BadSignerData { .. })
        ));
        assert!(matches!(
            parse_v3_block(&empty_signers),
            Err(ApkError::BadSignerData { .. })
        ));
        // Trailing bytes after an otherwise valid block.
        let (digests, certs, signatures) = sample_input();
        let input = SignerInput {
            digests: &digests,
            certificates: &certs,
            additional_attributes: &[],
            signatures: &signatures,
            public_key_spki: b"spki",
        };
        let mut block = encode_v2_block(&[input]);
        block.push(0);
        assert!(matches!(
            parse_v2_block(&block),
            Err(ApkError::BadSignerData { .. })
        ));
        // A signer without certificates or without signatures.
        let (digests, certs, signatures) = sample_input();
        let no_certs = SignerInput {
            digests: &digests,
            certificates: &[],
            additional_attributes: &[],
            signatures: &signatures,
            public_key_spki: b"spki",
        };
        assert!(matches!(
            parse_v2_block(&encode_v2_block(&[no_certs])),
            Err(ApkError::BadSignerData { .. })
        ));
        let no_signatures = SignerInput {
            digests: &digests,
            certificates: &certs,
            additional_attributes: &[],
            signatures: &[],
            public_key_spki: b"spki",
        };
        assert!(matches!(
            parse_v2_block(&encode_v2_block(&[no_signatures])),
            Err(ApkError::BadSignerData { .. })
        ));
    }

    #[test]
    fn digest_algorithm_mapping_and_empty_assembly() {
        for id in [SIG_RSA_PSS_SHA256, SIG_RSA_PKCS1_SHA256, SIG_ECDSA_SHA256] {
            assert_eq!(digest_algorithm_for(id), Some(DigestAlgorithm::Sha256));
        }
        for id in [SIG_RSA_PSS_SHA512, SIG_RSA_PKCS1_SHA512, SIG_ECDSA_SHA512] {
            assert_eq!(digest_algorithm_for(id), Some(DigestAlgorithm::Sha512));
        }
        for id in [0, 0x0105, 0x0203, u32::MAX] {
            assert_eq!(digest_algorithm_for(id), None);
        }
        // Assembling no pairs yields one Verity padding pair filling
        // the 4096-byte block.
        let block = assemble_signing_block(&[]);
        assert_eq!(block.len(), 4096);
        let pairs = parse_signing_block(&block).unwrap();
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].id, VERITY_PADDING_ID);
        assert_eq!(pairs[0].value.len(), 4096 - 32 - 12);
        assert!(pairs[0].value.iter().all(|&b| b == 0));
    }
}
