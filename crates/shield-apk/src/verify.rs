//! Pure Rust v2/v3 signature verification, per `docs/shield-apk.md`
//! section 7 (`verify` contract, signature portion).
//!
//! Recomputes the chunked content digest over the three ZIP segments
//! (with the EOCD Central Directory offset restored to its
//! pre-signing-block value), checks digest/signature algorithm pairing,
//! the v2 anti-rollback attribute, signer-vs-leaf-certificate public
//! key consistency, RSASSA-PKCS1-v1_5 signatures, and ECDSA P-256
//! with SHA-256 (`0x0201`) signatures. Other algorithms (such as RSA-PSS)
//! report [`ApkError::UnsupportedSignatureAlgorithm`] rather than passing.

use crate::align::{audit_alignment, AlignmentViolation};
use crate::bigint::{big_cmp, big_from_bytes_be, big_modpow, big_to_bytes_be};
use crate::der::{der_children, read_der};
use crate::digest::{chunked_content_digest, sha256, to_hex, DigestAlgorithm};
use crate::error::ApkError;
use p256::ecdsa::{
    signature::Verifier, Signature as P256Signature, VerifyingKey as P256VerifyingKey,
};

use crate::signing_block::{
    digest_algorithm_for, parse_signing_block, parse_v2_block, parse_v3_block, Signer,
    ANTI_ROLLBACK_ATTRIBUTE_ID, SIG_ECDSA_SHA256, SIG_RSA_PKCS1_SHA256, SIG_RSA_PKCS1_SHA512,
    V2_BLOCK_ID, V3_BLOCK_ID,
};
use crate::zip_reader::ZipArchive;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub v2_signers: usize,
    pub v3_signers: usize,
    /// SHA-256 (hex) of each signer's leaf certificate, v2 then v3.
    pub leaf_certificate_sha256: Vec<String>,
    pub alignment_violations: Vec<AlignmentViolation>,
}

/// Verify an APK's v2/v3 signatures and entry alignment.
/// `expect_certificate_sha256` optionally pins the leaf certificate.
pub fn verify_apk(
    bytes: &[u8],
    expect_certificate_sha256: Option<&str>,
) -> Result<VerifyReport, ApkError> {
    let archive = ZipArchive::parse(bytes)?;
    let block_range = archive
        .signing_block
        .clone()
        .ok_or(ApkError::NoSignatureBlock)?;
    let pairs = parse_signing_block(&bytes[block_range.clone()])?;

    let mut v2_signers = Vec::new();
    let mut v3_signers = Vec::new();
    for pair in &pairs {
        match pair.id {
            V2_BLOCK_ID => v2_signers.extend(parse_v2_block(&pair.value)?),
            V3_BLOCK_ID => v3_signers.extend(parse_v3_block(&pair.value)?),
            _ => {}
        }
    }
    if v2_signers.is_empty() && v3_signers.is_empty() {
        return Err(ApkError::NoSignatureBlock);
    }

    // Segments per spec section 4.2. Segment 3 is the EOCD with its
    // Central Directory offset restored to the signing block start.
    let mut eocd = bytes[archive.eocd.offset..].to_vec();
    eocd[16..20].copy_from_slice(&(block_range.start as u32).to_le_bytes());
    let segments: [&[u8]; 3] = [
        &bytes[..block_range.start],
        &bytes[archive.eocd.central_directory_offset..archive.eocd.offset],
        &eocd,
    ];

    let mut leaf_certificate_sha256 = Vec::new();
    for signer in v2_signers.iter().chain(v3_signers.iter()) {
        verify_signer(signer, &segments)?;
        leaf_certificate_sha256.push(to_hex(&sha256(&signer.certificates[0])));
    }

    if !v3_signers.is_empty() {
        for signer in &v2_signers {
            let ok = signer.additional_attributes.iter().any(|(id, value)| {
                *id == ANTI_ROLLBACK_ATTRIBUTE_ID && value == &3u32.to_le_bytes()
            });
            if !ok {
                return Err(ApkError::AntiRollbackViolation);
            }
        }
    }

    if let Some(expected) = expect_certificate_sha256 {
        let expected = expected.to_ascii_lowercase();
        if !leaf_certificate_sha256.iter().any(|hash| hash == &expected) {
            return Err(ApkError::PublicKeyMismatch);
        }
    }

    Ok(VerifyReport {
        v2_signers: v2_signers.len(),
        v3_signers: v3_signers.len(),
        leaf_certificate_sha256,
        alignment_violations: audit_alignment(&archive.entries),
    })
}

fn verify_signer(signer: &Signer, segments: &[&[u8]; 3]) -> Result<(), ApkError> {
    // Digest and signature algorithm IDs must pair up exactly.
    let mut digest_algs: Vec<u32> = signer
        .digests
        .iter()
        .map(|d| d.signature_algorithm_id)
        .collect();
    let mut signature_algs: Vec<u32> = signer
        .signatures
        .iter()
        .map(|s| s.signature_algorithm_id)
        .collect();
    digest_algs.sort_unstable();
    signature_algs.sort_unstable();
    if digest_algs != signature_algs {
        return Err(ApkError::BadSignerData {
            reason: "digest and signature algorithm IDs do not pair up",
        });
    }

    for entry in &signer.digests {
        let algorithm = digest_algorithm_for(entry.signature_algorithm_id).ok_or(
            ApkError::UnsupportedSignatureAlgorithm(entry.signature_algorithm_id),
        )?;
        if entry.digest.len() != algorithm.digest_len() {
            return Err(ApkError::BadSignerData {
                reason: "content digest has wrong length",
            });
        }
        let recomputed = chunked_content_digest(algorithm, *segments);
        if recomputed != entry.digest {
            return Err(ApkError::ContentDigestMismatch);
        }
    }

    let leaf_spki = certificate_spki(&signer.certificates[0])?;
    if leaf_spki != signer.public_key_spki.as_slice() {
        return Err(ApkError::PublicKeyMismatch);
    }

    for entry in &signer.signatures {
        match entry.signature_algorithm_id {
            SIG_RSA_PKCS1_SHA256 => verify_rsa_pkcs1(
                &signer.public_key_spki,
                &signer.signed_data,
                &entry.signature,
                DigestAlgorithm::Sha256,
            )?,
            SIG_RSA_PKCS1_SHA512 => verify_rsa_pkcs1(
                &signer.public_key_spki,
                &signer.signed_data,
                &entry.signature,
                DigestAlgorithm::Sha512,
            )?,
            SIG_ECDSA_SHA256 => verify_ecdsa_p256(
                &signer.public_key_spki,
                &signer.signed_data,
                &entry.signature,
            )?,
            other => return Err(ApkError::UnsupportedSignatureAlgorithm(other)),
        }
    }
    Ok(())
}

/// SubjectPublicKeyInfo raw bytes from an X.509 certificate:
/// Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
/// signatureValue }; inside tbs, SPKI follows version [0] (optional),
/// serial, signature, issuer, validity, and subject.
pub fn certificate_spki(certificate_der: &[u8]) -> Result<&[u8], ApkError> {
    let bad = ApkError::BadSignerData {
        reason: "malformed X.509 certificate",
    };
    let (certificate, _) = read_der(certificate_der)?;
    if certificate.tag != 0x30 {
        return Err(bad);
    }
    let parts = der_children(certificate.content)?;
    let tbs = parts.first().ok_or_else(|| bad.clone())?;
    if tbs.tag != 0x30 {
        return Err(bad);
    }
    let fields = der_children(tbs.content)?;
    let mut index = 0;
    if fields.first().map(|f| f.tag) == Some(0xa0) {
        index += 1; // [0] explicit version
    }
    // serial, signature, issuer, validity, subject, then SPKI.
    let spki = fields.get(index + 5).ok_or_else(|| bad.clone())?;
    if spki.tag != 0x30 {
        return Err(bad);
    }
    Ok(spki.raw)
}

pub(crate) const EC_PUBLIC_KEY_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
pub(crate) const SECP256R1_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// Uncompressed SEC1 point (`0x04 || X || Y`, 65 bytes) from a P-256 SubjectPublicKeyInfo.
pub(crate) fn ec_p256_public_key(spki_der: &[u8]) -> Result<Vec<u8>, ApkError> {
    let bad = ApkError::BadSignerData {
        reason: "malformed P-256 SubjectPublicKeyInfo",
    };
    let (spki, rest) = read_der(spki_der)?;
    if spki.tag != 0x30 || !rest.is_empty() {
        return Err(bad);
    }
    let parts = der_children(spki.content)?;
    if parts.len() != 2 || parts[0].tag != 0x30 || parts[1].tag != 0x03 {
        return Err(bad);
    }
    let alg_parts = der_children(parts[0].content)?;
    if alg_parts.len() != 2
        || alg_parts[0].tag != 0x06
        || alg_parts[0].content != EC_PUBLIC_KEY_OID
        || alg_parts[1].tag != 0x06
        || alg_parts[1].content != SECP256R1_OID
    {
        return Err(bad);
    }
    if parts[1].content.first() != Some(&0) {
        return Err(bad);
    }
    let point = &parts[1].content[1..];
    if point.len() != 65 || point[0] != 0x04 {
        return Err(bad);
    }
    P256VerifyingKey::from_sec1_bytes(point).map_err(|_| bad)?;
    Ok(point.to_vec())
}

fn verify_ecdsa_p256(
    spki_der: &[u8],
    signed_data: &[u8],
    signature_der: &[u8],
) -> Result<(), ApkError> {
    let point = ec_p256_public_key(spki_der)?;
    let verifying_key = P256VerifyingKey::from_sec1_bytes(&point)
        .map_err(|_| ApkError::SignatureVerificationFailed)?;
    let signature = P256Signature::from_der(signature_der)
        .map_err(|_| ApkError::SignatureVerificationFailed)?;
    verifying_key
        .verify(signed_data, &signature)
        .map_err(|_| ApkError::SignatureVerificationFailed)
}

/// RSA modulus and public exponent from a SubjectPublicKeyInfo.
pub(crate) fn rsa_public_key(spki_der: &[u8]) -> Result<(Vec<u8>, Vec<u8>), ApkError> {
    let bad = ApkError::BadSignerData {
        reason: "malformed RSA SubjectPublicKeyInfo",
    };
    let (spki, _) = read_der(spki_der)?;
    let parts = der_children(spki.content)?;
    if parts.len() != 2 || parts[1].tag != 0x03 {
        return Err(bad);
    }
    // BIT STRING content starts with the unused-bits count.
    let key_bytes = parts[1].content.get(1..).ok_or_else(|| bad.clone())?;
    let (key, _) = read_der(key_bytes)?;
    let integers = der_children(key.content)?;
    if integers.len() != 2 {
        return Err(bad);
    }
    let strip = |content: &[u8]| -> Vec<u8> {
        let start = content
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(content.len());
        content[start..].to_vec()
    };
    Ok((strip(integers[0].content), strip(integers[1].content)))
}

pub(crate) const SHA256_DIGEST_INFO_PREFIX: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
pub(crate) const SHA512_DIGEST_INFO_PREFIX: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

fn verify_rsa_pkcs1(
    spki_der: &[u8],
    signed_data: &[u8],
    signature: &[u8],
    algorithm: DigestAlgorithm,
) -> Result<(), ApkError> {
    let (modulus_bytes, exponent_bytes) = rsa_public_key(spki_der)?;
    let modulus = big_from_bytes_be(&modulus_bytes);
    let exponent = big_from_bytes_be(&exponent_bytes);
    let signature_value = big_from_bytes_be(signature);
    if big_cmp(&signature_value, &modulus) != std::cmp::Ordering::Less {
        return Err(ApkError::SignatureVerificationFailed);
    }
    let recovered = big_modpow(&signature_value, &exponent, &modulus);
    let em = big_to_bytes_be(&recovered, modulus_bytes.len());

    let (prefix, digest) = match algorithm {
        DigestAlgorithm::Sha256 => (SHA256_DIGEST_INFO_PREFIX, sha256(signed_data).to_vec()),
        DigestAlgorithm::Sha512 => (
            SHA512_DIGEST_INFO_PREFIX,
            crate::digest::sha512(signed_data).to_vec(),
        ),
    };
    // EM = 0x00 || 0x01 || PS (0xff...) || 0x00 || DigestInfo || H
    let tail_len = prefix.len() + digest.len();
    if em.len() < tail_len + 11 || em[0] != 0x00 || em[1] != 0x01 {
        return Err(ApkError::SignatureVerificationFailed);
    }
    let separator = em.len() - tail_len - 1;
    if em[separator] != 0x00 || em[2..separator].iter().any(|&b| b != 0xff) {
        return Err(ApkError::SignatureVerificationFailed);
    }
    if &em[separator + 1..separator + 1 + prefix.len()] != prefix
        || &em[separator + 1 + prefix.len()..] != digest.as_slice()
    {
        return Err(ApkError::SignatureVerificationFailed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::chunked_content_digest;
    use crate::signing_block::{
        anti_rollback_attribute, assemble_signing_block, encode_v2_block, encode_v2_signed_data,
        encode_v3_block, encode_v3_signed_data, DigestEntry, SignatureEntry, SignerInput,
        SigningBlockPair,
    };
    use crate::zip_reader::test_support::build_zip;

    // Test-only RSA-1024 key (small for fixture speed) generated for these fixtures. Never use
    // for real signing.
    const TEST_MODULUS_HEX: &str = "e9c7269fc4aaf8090da35f25ea6668920a2e8975214ea0377270edc6d98ead4e53712d9a3adf3134e0355e6dc7ff3634bb4b8e4b6600399df0b06bc46e2bd38b310e69ee984316f699fcaaaf64ab8ffd3ca3b4d76e17baeb6fad0fc6a9f82e282266ef8da0af3a7f2b9dacb5cfab27202eb273e4de2c089c43d0589fcaa11a03";
    const TEST_PRIVATE_EXPONENT_HEX: &str = "5c59588faaa023456846ce526b0b3369e56dc6cd277028e85e63effa2a7d2b4712bd55d7644440eaf35b01c77a46fe01ccaf2731efc44cfe705330ef32da4b41229ae02822faac28c9a93f6ee6b6e4d7b85acaf5f35200908a41f790f8b94e9b198e548b0163a1d962fe33d7dee0fefd56ea3611ffda7a042fe07d9178278a41";

    fn hex_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 128 {
            out.push(content.len() as u8);
        } else if content.len() < 256 {
            out.push(0x81);
            out.push(content.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(content.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(content);
        out
    }

    fn der_integer(bytes: &[u8]) -> Vec<u8> {
        let mut content = Vec::new();
        if bytes.first().is_some_and(|&b| b & 0x80 != 0) {
            content.push(0);
        }
        content.extend_from_slice(bytes);
        der(0x02, &content)
    }

    fn test_spki() -> Vec<u8> {
        let modulus = hex_bytes(TEST_MODULUS_HEX);
        let mut key = der_integer(&modulus);
        key.extend_from_slice(&der_integer(&[0x01, 0x00, 0x01]));
        let key = der(0x30, &key);
        let mut bit_string = vec![0u8];
        bit_string.extend_from_slice(&key);
        // AlgorithmIdentifier: rsaEncryption OID + NULL.
        let algorithm = der(
            0x30,
            &[
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
            ],
        );
        let mut spki = algorithm;
        spki.extend_from_slice(&der(0x03, &bit_string));
        der(0x30, &spki)
    }

    fn test_certificate(spki: &[u8]) -> Vec<u8> {
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&der(0xa0, &der_integer(&[2]))); // version v3
        tbs.extend_from_slice(&der_integer(&[1])); // serial
        tbs.extend_from_slice(&der(0x30, &[])); // signature
        tbs.extend_from_slice(&der(0x30, &[])); // issuer
        tbs.extend_from_slice(&der(0x30, &[])); // validity
        tbs.extend_from_slice(&der(0x30, &[])); // subject
        tbs.extend_from_slice(spki);
        let mut cert = der(0x30, &tbs);
        cert.extend_from_slice(&der(0x30, &[]));
        cert.extend_from_slice(&der(0x03, &[0, 0]));
        der(0x30, &cert)
    }

    fn sign_pkcs1_sha256(signed_data: &[u8]) -> Vec<u8> {
        let modulus = hex_bytes(TEST_MODULUS_HEX);
        let digest = sha256(signed_data);
        let mut tail = SHA256_DIGEST_INFO_PREFIX.to_vec();
        tail.extend_from_slice(&digest);
        let mut em = vec![0x00, 0x01];
        em.resize(modulus.len() - tail.len() - 1, 0xff);
        em.push(0x00);
        em.extend_from_slice(&tail);
        let value = big_from_bytes_be(&em);
        let private = big_from_bytes_be(&hex_bytes(TEST_PRIVATE_EXPONENT_HEX));
        let modulus_big = big_from_bytes_be(&modulus);
        big_to_bytes_be(&big_modpow(&value, &private, &modulus_big), modulus.len())
    }

    /// Build a v2+v3 signed APK fixture from an unsigned ZIP.
    fn signed_apk() -> Vec<u8> {
        let unsigned = build_zip(
            &[
                ("classes.dex", 8, b"dex-bytes", &[]),
                ("resources.arsc", 0, b"arsc", &[]),
            ],
            0,
            b"",
        );
        let archive = ZipArchive::parse(&unsigned).unwrap();
        let cd_offset = archive.eocd.central_directory_offset;
        let eocd_offset = archive.eocd.offset;
        let digest = chunked_content_digest(
            DigestAlgorithm::Sha256,
            [
                &unsigned[..cd_offset],
                &unsigned[cd_offset..eocd_offset],
                &unsigned[eocd_offset..],
            ],
        );
        let spki = test_spki();
        let certs = vec![test_certificate(&spki)];
        let digests = vec![DigestEntry {
            signature_algorithm_id: SIG_RSA_PKCS1_SHA256,
            digest,
        }];

        let v2_attributes = vec![anti_rollback_attribute()];
        let v2_input = SignerInput {
            digests: &digests,
            certificates: &certs,
            additional_attributes: &v2_attributes,
            signatures: &[],
            public_key_spki: &spki,
        };
        let v2_signature = sign_pkcs1_sha256(&encode_v2_signed_data(&v2_input));
        let v2_signatures = vec![SignatureEntry {
            signature_algorithm_id: SIG_RSA_PKCS1_SHA256,
            signature: v2_signature,
        }];
        let v2_input = SignerInput {
            signatures: &v2_signatures,
            ..v2_input
        };

        let v3_input = SignerInput {
            digests: &digests,
            certificates: &certs,
            additional_attributes: &[],
            signatures: &[],
            public_key_spki: &spki,
        };
        let v3_signature = sign_pkcs1_sha256(&encode_v3_signed_data(&v3_input, 28, 0x7fff_ffff));
        let v3_signatures = vec![SignatureEntry {
            signature_algorithm_id: SIG_RSA_PKCS1_SHA256,
            signature: v3_signature,
        }];
        let v3_input = SignerInput {
            signatures: &v3_signatures,
            ..v3_input
        };

        let block = assemble_signing_block(&[
            SigningBlockPair {
                id: V2_BLOCK_ID,
                value: encode_v2_block(&[v2_input]),
            },
            SigningBlockPair {
                id: V3_BLOCK_ID,
                value: encode_v3_block(&[(v3_input, 28, 0x7fff_ffff)]),
            },
        ]);

        let mut out = unsigned[..cd_offset].to_vec();
        out.extend_from_slice(&block);
        out.extend_from_slice(&unsigned[cd_offset..]);
        // Patch EOCD cd_offset to the shifted Central Directory.
        let new_eocd = eocd_offset + block.len();
        out[new_eocd + 16..new_eocd + 20]
            .copy_from_slice(&((cd_offset + block.len()) as u32).to_le_bytes());
        out
    }

    #[test]
    fn verifies_v2_and_v3_fixture() {
        let apk = signed_apk();
        let report = verify_apk(&apk, None).unwrap();
        assert_eq!(report.v2_signers, 1);
        assert_eq!(report.v3_signers, 1);
        assert_eq!(report.leaf_certificate_sha256.len(), 2);
        assert_eq!(
            report.leaf_certificate_sha256[0],
            report.leaf_certificate_sha256[1]
        );
        let expected = report.leaf_certificate_sha256[0].clone();
        verify_apk(&apk, Some(&expected)).unwrap();
        assert_eq!(
            verify_apk(&apk, Some(&"00".repeat(32))),
            Err(ApkError::PublicKeyMismatch)
        );
    }

    #[test]
    fn detects_tampering() {
        let apk = signed_apk();
        // Flip one bit in the entries section.
        let mut tampered = apk.clone();
        let data_at = apk
            .windows(9)
            .position(|window| window == b"dex-bytes")
            .unwrap();
        tampered[data_at] ^= 1;
        assert_eq!(
            verify_apk(&tampered, None),
            Err(ApkError::ContentDigestMismatch)
        );
        // Flip one bit in the Central Directory.
        let archive = ZipArchive::parse(&apk).unwrap();
        let mut tampered = apk.clone();
        tampered[archive.eocd.central_directory_offset + 20] ^= 1;
        assert!(verify_apk(&tampered, None).is_err());
        // Unsigned APK has no signature block.
        let unsigned = build_zip(&[("classes.dex", 0, b"x", &[])], 0, b"");
        assert_eq!(verify_apk(&unsigned, None), Err(ApkError::NoSignatureBlock));
    }

    #[test]
    fn certificate_spki_extraction() {
        let spki = test_spki();
        let cert = test_certificate(&spki);
        assert_eq!(certificate_spki(&cert).unwrap(), spki.as_slice());
        let (modulus, exponent) = rsa_public_key(&spki).unwrap();
        assert_eq!(modulus, hex_bytes(TEST_MODULUS_HEX));
        assert_eq!(exponent, vec![0x01, 0x00, 0x01]);
    }
}
