//! Private-key signing and end-to-end APK signing, per
//! `docs/shield-apk.md` sections 4 and 5.
//!
//! Supports RSASSA-PKCS1-v1_5 with SHA-256 (algorithm `0x0103`, the spec
//! default) or SHA-512 (`0x0104`), using CRT recombination when the key
//! carries prime factors, as well as ECDSA P-256 with SHA-256 (`0x0201`).
//! RSA-PSS signing is not implemented and is not offered as an option.

use crate::bigint::{
    big_add, big_cmp, big_from_bytes_be, big_mod, big_modpow, big_mul, big_sub_assign,
    big_to_bytes_be,
};
use crate::digest::{chunked_content_digest, sha256, sha512, DigestAlgorithm};
use crate::error::ApkError;
use p256::ecdsa::{
    signature::Signer as _, Signature as P256Signature, SigningKey as P256SigningKey,
};

use crate::keystore::{EcPrivateKey, PrivateKey, RsaPrivateKey, SigningKey};
use crate::signing_block::{
    anti_rollback_attribute, assemble_signing_block, encode_v2_block, encode_v2_signed_data,
    encode_v3_block, encode_v3_signed_data, DigestEntry, SignatureEntry, SignerInput,
    SigningBlockPair, SIG_ECDSA_SHA256, SIG_ECDSA_SHA512, SIG_RSA_PKCS1_SHA256,
    SIG_RSA_PKCS1_SHA512, V2_BLOCK_ID, V3_BLOCK_ID,
};
use crate::verify::{SHA256_DIGEST_INFO_PREFIX, SHA512_DIGEST_INFO_PREFIX};
use crate::zip_reader::ZipArchive;

/// Sign `data` with RSASSA-PKCS1-v1_5. The encoded message is
/// `0x00 || 0x01 || 0xff... || 0x00 || DigestInfo || H(data)`.
pub fn sign_rsa_pkcs1(
    key: &RsaPrivateKey,
    data: &[u8],
    algorithm: DigestAlgorithm,
) -> Result<Vec<u8>, ApkError> {
    let (prefix, digest): (&[u8], Vec<u8>) = match algorithm {
        DigestAlgorithm::Sha256 => (SHA256_DIGEST_INFO_PREFIX, sha256(data).to_vec()),
        DigestAlgorithm::Sha512 => (SHA512_DIGEST_INFO_PREFIX, sha512(data).to_vec()),
    };
    let modulus_len = key.modulus.len();
    let tail_len = prefix.len() + digest.len();
    if modulus_len < tail_len + 11 {
        return Err(ApkError::UnsupportedKey {
            reason: "RSA modulus too small for DigestInfo padding",
        });
    }
    let mut em = vec![0x00, 0x01];
    em.resize(modulus_len - tail_len - 1, 0xff);
    em.push(0x00);
    em.extend_from_slice(prefix);
    em.extend_from_slice(&digest);

    let message = big_from_bytes_be(&em);
    let modulus = big_from_bytes_be(&key.modulus);
    let signature = if !key.prime1.is_empty() && !key.prime2.is_empty() {
        crt_private_operation(key, &message)
    } else {
        let exponent = big_from_bytes_be(&key.private_exponent);
        big_modpow(&message, &exponent, &modulus)
    };
    Ok(big_to_bytes_be(&signature, modulus_len))
}

/// `message^d mod n` via CRT: halves modulo p and q, recombined as
/// `m2 + h*q` with `h = qinv * (m1 - m2) mod p` (Garner).
fn crt_private_operation(
    key: &RsaPrivateKey,
    message: &crate::bigint::BigUint,
) -> crate::bigint::BigUint {
    let p = big_from_bytes_be(&key.prime1);
    let q = big_from_bytes_be(&key.prime2);
    let dp = big_from_bytes_be(&key.exponent1);
    let dq = big_from_bytes_be(&key.exponent2);
    let qinv = big_from_bytes_be(&key.coefficient);

    let m1 = big_modpow(message, &dp, &p);
    let m2 = big_modpow(message, &dq, &q);
    // diff = (m1 - m2) mod p; m2 reduced mod p first.
    let m2_mod_p = big_mod(m2.clone(), &p);
    let mut diff = m1;
    if big_cmp(&diff, &m2_mod_p) == std::cmp::Ordering::Less {
        diff = big_add(&diff, &p);
    }
    big_sub_assign(&mut diff, &m2_mod_p);
    let h = big_mod(big_mul(&qinv, &diff), &p);
    big_add(&m2, &big_mul(&h, &q))
}

pub fn sign_ecdsa_p256_sha256(key: &EcPrivateKey, data: &[u8]) -> Result<Vec<u8>, ApkError> {
    let signing_key =
        P256SigningKey::from_slice(&key.scalar).map_err(|_| ApkError::BadKeystore {
            reason: "invalid P-256 private key scalar",
        })?;
    let signature: P256Signature = signing_key.sign(data);
    Ok(signature.to_der().as_bytes().to_vec())
}

fn sign_with_key(
    key: &PrivateKey,
    data: &[u8],
    algorithm: DigestAlgorithm,
) -> Result<Vec<u8>, ApkError> {
    match (key, algorithm) {
        (PrivateKey::Rsa(rsa), _) => sign_rsa_pkcs1(rsa, data, algorithm),
        (PrivateKey::EcP256(ec), DigestAlgorithm::Sha256) => sign_ecdsa_p256_sha256(ec, data),
        (PrivateKey::EcP256(_), DigestAlgorithm::Sha512) => {
            Err(ApkError::UnsupportedSignatureAlgorithm(SIG_ECDSA_SHA512))
        }
    }
}

#[derive(Debug, Clone)]
pub struct SignOptions {
    /// Also emit a v3 block (with the v2 anti-rollback attribute).
    pub include_v3: bool,
    /// v3 min SDK; spec default 28.
    pub v3_min_sdk: u32,
    /// Content digest / signature hash. SHA-256 unless set.
    pub digest_algorithm: DigestAlgorithm,
}

impl Default for SignOptions {
    fn default() -> Self {
        SignOptions {
            include_v3: true,
            v3_min_sdk: 28,
            digest_algorithm: DigestAlgorithm::Sha256,
        }
    }
}

/// Sign an APK (unsigned, or previously signed — an existing signing
/// block is stripped first, per spec section 3.1) and return the
/// signed bytes. Entry bytes and alignment are preserved; repacking
/// is `zip_writer`'s job, not the signer's.
pub fn sign_apk(
    bytes: &[u8],
    key: &SigningKey,
    options: &SignOptions,
) -> Result<Vec<u8>, ApkError> {
    let unsigned = strip_signing_block(bytes)?;
    let archive = ZipArchive::parse(&unsigned)?;
    let cd_offset = archive.eocd.central_directory_offset;
    let eocd_offset = archive.eocd.offset;

    let digest = chunked_content_digest(
        options.digest_algorithm,
        [
            &unsigned[..cd_offset],
            &unsigned[cd_offset..eocd_offset],
            &unsigned[eocd_offset..],
        ],
    );
    let signature_algorithm_id = match (&key.private_key, options.digest_algorithm) {
        (PrivateKey::Rsa(_), DigestAlgorithm::Sha256) => SIG_RSA_PKCS1_SHA256,
        (PrivateKey::Rsa(_), DigestAlgorithm::Sha512) => SIG_RSA_PKCS1_SHA512,
        (PrivateKey::EcP256(_), DigestAlgorithm::Sha256) => SIG_ECDSA_SHA256,
        (PrivateKey::EcP256(_), DigestAlgorithm::Sha512) => {
            return Err(ApkError::UnsupportedSignatureAlgorithm(SIG_ECDSA_SHA512));
        }
    };
    let digests = vec![DigestEntry {
        signature_algorithm_id,
        digest,
    }];

    let v2_attributes = if options.include_v3 {
        vec![anti_rollback_attribute()]
    } else {
        Vec::new()
    };
    let v2_unsigned = SignerInput {
        digests: &digests,
        certificates: &key.certificates,
        additional_attributes: &v2_attributes,
        signatures: &[],
        public_key_spki: &key.public_key_spki,
    };
    let v2_signatures = vec![SignatureEntry {
        signature_algorithm_id,
        signature: sign_with_key(
            &key.private_key,
            &encode_v2_signed_data(&v2_unsigned),
            options.digest_algorithm,
        )?,
    }];
    let v2_input = SignerInput {
        signatures: &v2_signatures,
        ..v2_unsigned
    };
    let mut pairs = vec![SigningBlockPair {
        id: V2_BLOCK_ID,
        value: encode_v2_block(&[v2_input]),
    }];

    if options.include_v3 {
        let max_sdk = 0x7fff_ffff;
        let v3_unsigned = SignerInput {
            digests: &digests,
            certificates: &key.certificates,
            additional_attributes: &[],
            signatures: &[],
            public_key_spki: &key.public_key_spki,
        };
        let v3_signatures = vec![SignatureEntry {
            signature_algorithm_id,
            signature: sign_with_key(
                &key.private_key,
                &encode_v3_signed_data(&v3_unsigned, options.v3_min_sdk, max_sdk),
                options.digest_algorithm,
            )?,
        }];
        let v3_input = SignerInput {
            signatures: &v3_signatures,
            ..v3_unsigned
        };
        pairs.push(SigningBlockPair {
            id: V3_BLOCK_ID,
            value: encode_v3_block(&[(v3_input, options.v3_min_sdk, max_sdk)]),
        });
    }

    let block = assemble_signing_block(&pairs);
    let mut out = unsigned[..cd_offset].to_vec();
    out.extend_from_slice(&block);
    out.extend_from_slice(&unsigned[cd_offset..]);
    let new_eocd = eocd_offset + block.len();
    let new_cd_offset = u32::try_from(cd_offset + block.len())
        .ok()
        .filter(|value| *value != u32::MAX)
        .ok_or(ApkError::BadWorkspace {
            reason: "signed archive exceeds classic ZIP limits".to_string(),
        })?;
    out[new_eocd + 16..new_eocd + 20].copy_from_slice(&new_cd_offset.to_le_bytes());
    Ok(out)
}

/// Remove an existing APK Signing Block, restoring the EOCD Central
/// Directory offset. Unsigned input is returned unchanged.
fn strip_signing_block(bytes: &[u8]) -> Result<Vec<u8>, ApkError> {
    let archive = ZipArchive::parse(bytes)?;
    let Some(range) = archive.signing_block else {
        return Ok(bytes.to_vec());
    };
    let mut out = bytes[..range.start].to_vec();
    out.extend_from_slice(&bytes[range.end..]);
    let new_eocd = archive.eocd.offset - range.len();
    out[new_eocd + 16..new_eocd + 20].copy_from_slice(&(range.start as u32).to_le_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::load_pem;
    use crate::keystore::test_support::*;
    use crate::keystore::{load_jks, load_pkcs12};
    use crate::verify::verify_apk;
    use crate::zip_reader::test_support::build_zip;

    fn unsigned_apk() -> Vec<u8> {
        build_zip(
            &[
                ("classes.dex", 8, b"dex-bytes", &[]),
                ("resources.arsc", 0, b"arsc", &[]),
            ],
            0,
            b"",
        )
    }

    #[test]
    fn sign_then_verify_end_to_end() {
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PKCS8_PEM).unwrap();
        let signed = sign_apk(&unsigned_apk(), &key, &SignOptions::default()).unwrap();
        let report = verify_apk(&signed, None).unwrap();
        assert_eq!(report.v2_signers, 1);
        assert_eq!(report.v3_signers, 1);
        // Re-signing strips the old block and still verifies.
        let resigned = sign_apk(&signed, &key, &SignOptions::default()).unwrap();
        verify_apk(&resigned, None).unwrap();
        // Tampering is detected.
        let mut tampered = signed.clone();
        let at = tampered
            .windows(9)
            .position(|window| window == b"dex-bytes")
            .unwrap();
        tampered[at] ^= 1;
        assert!(verify_apk(&tampered, None).is_err());
    }

    #[test]
    fn sign_with_jks_key_end_to_end() {
        let key = load_jks(
            &test_jks_bytes(),
            b"shield-store-pass",
            Some(b"shield-key-pass"),
            Some("shield-test"),
        )
        .unwrap();
        let signed = sign_apk(&unsigned_apk(), &key, &SignOptions::default()).unwrap();
        let report = verify_apk(&signed, None).unwrap();
        assert_eq!((report.v2_signers, report.v3_signers), (1, 1));
        // Tampering is detected.
        let mut tampered = signed.clone();
        let at = tampered
            .windows(9)
            .position(|window| window == b"dex-bytes")
            .unwrap();
        tampered[at] ^= 1;
        assert!(verify_apk(&tampered, None).is_err());
    }

    #[test]
    fn sign_with_pkcs12_key_end_to_end() {
        for bytes in [test_p12_bytes(), test_p12_legacy_bytes()] {
            let key = load_pkcs12(&bytes, b"shield-store-pass", None, Some("shield-test")).unwrap();
            let signed = sign_apk(&unsigned_apk(), &key, &SignOptions::default()).unwrap();
            let report = verify_apk(&signed, None).unwrap();
            assert_eq!((report.v2_signers, report.v3_signers), (1, 1));
            let mut tampered = signed.clone();
            let at = tampered
                .windows(9)
                .position(|window| window == b"dex-bytes")
                .unwrap();
            tampered[at] ^= 1;
            assert!(verify_apk(&tampered, None).is_err());
        }
    }

    #[test]
    fn sign_v2_only_and_sha512() {
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PKCS1_PEM).unwrap();
        let v2_only = SignOptions {
            include_v3: false,
            ..SignOptions::default()
        };
        let signed = sign_apk(&unsigned_apk(), &key, &v2_only).unwrap();
        let report = verify_apk(&signed, None).unwrap();
        assert_eq!((report.v2_signers, report.v3_signers), (1, 0));

        let sha512_options = SignOptions {
            digest_algorithm: DigestAlgorithm::Sha512,
            ..SignOptions::default()
        };
        let signed = sign_apk(&unsigned_apk(), &key, &sha512_options).unwrap();
        verify_apk(&signed, None).unwrap();
    }

    const EC_TEST_CERT_PEM: &str = include_str!("test_fixtures/ec_cert.pem.txt");
    const EC_TEST_KEY_PKCS8_PEM: &str = include_str!("test_fixtures/ec_key_pkcs8.pem.txt");

    #[test]
    fn sign_and_verify_ecdsa_p256_v2_v3() {
        let key = load_pem(EC_TEST_CERT_PEM, EC_TEST_KEY_PKCS8_PEM).unwrap();
        let signed = sign_apk(&unsigned_apk(), &key, &SignOptions::default()).unwrap();
        let report = verify_apk(&signed, None).unwrap();
        assert_eq!((report.v2_signers, report.v3_signers), (1, 1));

        // Tampering the signed APK must fail ECDSA verification.
        let mut tampered = signed.clone();
        tampered[10] ^= 0xff;
        assert!(verify_apk(&tampered, None).is_err());
    }

    #[test]
    fn reject_ecdsa_p256_with_sha512() {
        let key = load_pem(EC_TEST_CERT_PEM, EC_TEST_KEY_PKCS8_PEM).unwrap();
        let opts = SignOptions {
            digest_algorithm: DigestAlgorithm::Sha512,
            ..SignOptions::default()
        };
        assert_eq!(
            sign_apk(&unsigned_apk(), &key, &opts),
            Err(ApkError::UnsupportedSignatureAlgorithm(SIG_ECDSA_SHA512))
        );
    }
}
