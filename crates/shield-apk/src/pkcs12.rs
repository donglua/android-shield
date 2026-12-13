//! PKCS#12 (PFX) container parsing and PBE decryption, per
//! `docs/shield-apk.md` section 5 and RFC 7292.
//!
//! Supported protection schemes:
//! - PBES2 with PBKDF2 (HMAC-SHA1/256/512 PRF) and AES-CBC
//!   (128/192/256) or DES-EDE3-CBC — the modern `keytool` and
//!   OpenSSL defaults (`PBEWithHmacSHA256AndAES_256`).
//! - Legacy PKCS#12 PBE (`pbeWithSHA1And*`): 3DES, 2DES, RC2
//!   (128/40-bit), and RC4 (128/40-bit), keyed by the PKCS#12 KDF.
//! - MAC verification with SHA-1, SHA-256, or SHA-512
//!   (`HmacPBESHA*` in Java terms).
//!
//! Anything else is rejected with [`ApkError::UnsupportedKey`]
//! naming the scheme family, never silently skipped. Passwords
//! are interpreted as UTF-8; PKCS#12 password material uses the
//! BMPString encoding (UTF-16BE plus terminator) where the
//! standard requires it, and raw UTF-8 for PBKDF2.

use crate::der::{
    der_children, der_explicit, der_integer_u32, der_oid_arcs, der_string, read_der, DerElement,
};
use crate::error::ApkError;
use crate::keystore::zeroize;
use crate::pbe::{
    aes_cbc_decrypt, des_cbc_decrypt, hmac, pbkdf2, pkcs12_kdf, rc2_cbc_decrypt, rc4_decrypt,
    HashKind,
};

// ContentInfo / bag OIDs (RFC 7292, RFC 5652).
const OID_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 1];
const OID_ENCRYPTED_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 6];
const OID_KEY_BAG: &[u32] = &[1, 2, 840, 113549, 1, 12, 10, 1, 1];
const OID_SHROUDED_KEY_BAG: &[u32] = &[1, 2, 840, 113549, 1, 12, 10, 1, 2];
const OID_CERT_BAG: &[u32] = &[1, 2, 840, 113549, 1, 12, 10, 1, 3];
const OID_X509_CERT: &[u32] = &[1, 2, 840, 113549, 1, 9, 22, 1];
const OID_FRIENDLY_NAME: &[u32] = &[1, 2, 840, 113549, 1, 9, 20];
const OID_LOCAL_KEY_ID: &[u32] = &[1, 2, 840, 113549, 1, 9, 21];

// Digest OIDs.
const OID_SHA1: &[u32] = &[1, 3, 14, 3, 2, 26];
const OID_SHA256: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 1];
const OID_SHA512: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 3];

// PBE OIDs.
const OID_PBES2: &[u32] = &[1, 2, 840, 113549, 1, 5, 13];
const OID_PBKDF2: &[u32] = &[1, 2, 840, 113549, 1, 5, 12];
const OID_HMAC_SHA1: &[u32] = &[1, 2, 840, 113549, 2, 7];
const OID_HMAC_SHA256: &[u32] = &[1, 2, 840, 113549, 2, 9];
const OID_HMAC_SHA512: &[u32] = &[1, 2, 840, 113549, 2, 11];
const OID_AES128_CBC: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 1, 2];
const OID_AES192_CBC: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 1, 22];
const OID_AES256_CBC: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 1, 42];
const OID_DES_EDE3_CBC: &[u32] = &[1, 2, 840, 113549, 3, 7];
const OID_DES_CBC: &[u32] = &[1, 3, 14, 3, 2, 7];

fn bad(reason: &'static str) -> ApkError {
    ApkError::BadKeystore { reason }
}

fn unsupported(reason: &'static str) -> ApkError {
    ApkError::UnsupportedKey { reason }
}

/// Children of a SEQUENCE (or SET) element.
fn sequence_children<'a>(
    element: &DerElement<'a>,
    reason: &'static str,
) -> Result<Vec<DerElement<'a>>, ApkError> {
    if element.tag != 0x30 && element.tag != 0x31 {
        return Err(bad(reason));
    }
    der_children(element.content).map_err(|_| bad(reason))
}

/// AlgorithmIdentifier ::= SEQUENCE { OID, parameters OPTIONAL }.
/// Returns the OID arcs and the raw parameters element, if any.
fn algorithm_id<'a>(
    element: &DerElement<'a>,
) -> Result<(Vec<u32>, Option<DerElement<'a>>), ApkError> {
    let fields = sequence_children(element, "malformed AlgorithmIdentifier")?;
    let oid = fields
        .first()
        .ok_or_else(|| bad("empty AlgorithmIdentifier"))?;
    let arcs = der_oid_arcs(oid).map_err(|_| bad("malformed algorithm OID"))?;
    Ok((arcs, fields.get(1).copied()))
}

/// Password in PKCS#12 BMPString form: UTF-16BE plus a two-byte
/// terminator. An empty password is ambiguous in the wild: RFC
/// 7292 "no password" is the empty byte string, while OpenSSL and
/// Java encode an empty password as the bare terminator `[0, 0]`.
/// Both encodings are returned for the empty case and callers try
/// each; a non-empty password yields exactly one.
fn password_bmp_variants(password: &[u8]) -> Result<Vec<Vec<u8>>, ApkError> {
    if password.is_empty() {
        return Ok(vec![vec![0, 0], Vec::new()]);
    }
    let text = std::str::from_utf8(password).map_err(|_| ApkError::PasswordSource {
        reason: "password is not valid UTF-8",
    })?;
    let mut out = Vec::with_capacity(text.len() * 2 + 2);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    Ok(vec![out])
}

fn hash_kind(oid: &[u32]) -> Option<HashKind> {
    if oid == OID_SHA1 || oid == OID_HMAC_SHA1 {
        Some(HashKind::Sha1)
    } else if oid == OID_SHA256 || oid == OID_HMAC_SHA256 {
        Some(HashKind::Sha256)
    } else if oid == OID_SHA512 || oid == OID_HMAC_SHA512 {
        Some(HashKind::Sha512)
    } else {
        None
    }
}

/// Legacy PKCS#12 PBE scheme parameters derived from the OID
/// `1.2.840.113549.1.12.1.{1..6}`.
enum LegacyCipher {
    Rc4,
    Des,
    Rc2 { effective_bits: usize },
}

fn legacy_scheme(oid: &[u32]) -> Option<(usize, LegacyCipher)> {
    // (key length in bytes, cipher); IV length is the block size.
    if oid.len() != 8 || oid[..7] != [1, 2, 840, 113549, 1, 12, 1] {
        return None;
    }
    match oid[7] {
        1 => Some((16, LegacyCipher::Rc4)), // pbeWithSHA1And128BitRC4
        2 => Some((5, LegacyCipher::Rc4)),  // pbeWithSHA1And40BitRC4
        3 => Some((24, LegacyCipher::Des)), // pbeWithSHA1And3-KeyTripleDES-CBC
        4 => Some((16, LegacyCipher::Des)), // pbeWithSHA1And2-KeyTripleDES-CBC
        5 => Some((
            16,
            LegacyCipher::Rc2 {
                effective_bits: 128,
            },
        )), // pbeWithSHA1And128BitRC2-CBC
        6 => Some((5, LegacyCipher::Rc2 { effective_bits: 40 })), // pbeWithSHA1And40BitRC2-CBC
        _ => None,
    }
}

/// Decrypt `ciphertext` under an AlgorithmIdentifier (PBES2 or a
/// legacy PKCS#12 PBE scheme). Shared by SafeBag decryption and
/// encrypted PKCS#8 (`EncryptedPrivateKeyInfo`).
pub(crate) fn decrypt_pbe(
    algorithm: &DerElement<'_>,
    password: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ApkError> {
    let (oid, parameters) = algorithm_id(algorithm)?;
    if oid == OID_PBES2 {
        decrypt_pbes2(parameters, password, ciphertext)
    } else if let Some((key_len, cipher)) = legacy_scheme(&oid) {
        decrypt_legacy_pbe(parameters, password, ciphertext, key_len, cipher)
    } else {
        Err(unsupported(
            "unsupported PBE algorithm (supported: PBES2/PBKDF2 with AES-CBC or 3DES-CBC, legacy pbeWithSHA1And*)",
        ))
    }
}

fn decrypt_legacy_pbe(
    parameters: Option<DerElement<'_>>,
    password: &[u8],
    ciphertext: &[u8],
    key_len: usize,
    cipher: LegacyCipher,
) -> Result<Vec<u8>, ApkError> {
    let parameters = parameters.ok_or_else(|| bad("missing PBE parameters"))?;
    let fields = sequence_children(&parameters, "malformed PBE parameters")?;
    if fields.len() != 2 || fields[0].tag != 0x04 {
        return Err(bad("malformed PBE parameters"));
    }
    let salt = fields[0].content;
    let iterations =
        der_integer_u32(&fields[1]).map_err(|_| bad("malformed PBE iteration count"))?;
    if iterations == 0 || iterations > 10_000_000 {
        return Err(bad("unreasonable PBE iteration count"));
    }
    let mut last_error = None;
    for mut bmp in password_bmp_variants(password)? {
        let mut key = pkcs12_kdf(HashKind::Sha1, 1, &bmp, salt, iterations, key_len);
        let result = match cipher {
            LegacyCipher::Rc4 => {
                // RC4 PBE carries no padding; the plaintext is a
                // DER SEQUENCE, which disambiguates the empty
                // password encodings.
                let plain = rc4_decrypt(&key, ciphertext);
                if plain.first() == Some(&0x30) {
                    Ok(plain)
                } else {
                    Err(bad("legacy PBE decryption failed"))
                }
            }
            LegacyCipher::Des => {
                let iv = pkcs12_kdf(HashKind::Sha1, 2, &bmp, salt, iterations, 8);
                des_cbc_decrypt(&key, &iv, ciphertext)
            }
            LegacyCipher::Rc2 { effective_bits } => {
                let iv = pkcs12_kdf(HashKind::Sha1, 2, &bmp, salt, iterations, 8);
                rc2_cbc_decrypt(&key, effective_bits, &iv, ciphertext)
            }
        };
        zeroize(&mut bmp);
        zeroize(&mut key);
        match result {
            Ok(plain) => return Ok(plain),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.expect("at least one password variant"))
}

fn decrypt_pbes2(
    parameters: Option<DerElement<'_>>,
    password: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ApkError> {
    let parameters = parameters.ok_or_else(|| bad("missing PBES2 parameters"))?;
    let fields = sequence_children(&parameters, "malformed PBES2 parameters")?;
    if fields.len() != 2 {
        return Err(bad("malformed PBES2 parameters"));
    }
    let (kdf_oid, kdf_parameters) = algorithm_id(&fields[0])?;
    if kdf_oid != OID_PBKDF2 {
        return Err(unsupported("unsupported PBES2 key derivation function"));
    }
    let kdf_parameters = kdf_parameters.ok_or_else(|| bad("missing PBKDF2 parameters"))?;
    let kdf_fields = sequence_children(&kdf_parameters, "malformed PBKDF2 parameters")?;
    if kdf_fields.len() < 2 || kdf_fields[0].tag != 0x04 {
        return Err(bad("malformed PBKDF2 parameters"));
    }
    let salt = kdf_fields[0].content;
    let iterations =
        der_integer_u32(&kdf_fields[1]).map_err(|_| bad("malformed PBKDF2 iteration count"))?;
    if iterations == 0 || iterations > 10_000_000 {
        return Err(bad("unreasonable PBKDF2 iteration count"));
    }
    let mut key_len: Option<usize> = None;
    let mut prf = HashKind::Sha1; // RFC 8018 default PRF.
    for field in &kdf_fields[2..] {
        if field.tag == 0x02 {
            key_len = Some(
                der_integer_u32(field).map_err(|_| bad("malformed PBKDF2 key length"))? as usize,
            );
        } else if field.tag == 0x30 {
            let (prf_oid, _) = algorithm_id(field)?;
            prf = hash_kind(&prf_oid).ok_or_else(|| {
                unsupported("unsupported PBKDF2 PRF (supported: HMAC-SHA1/256/512)")
            })?;
        } else {
            return Err(bad("malformed PBKDF2 parameters"));
        }
    }

    let (cipher_oid, cipher_parameters) = algorithm_id(&fields[1])?;
    let iv = cipher_parameters
        .filter(|element| element.tag == 0x04)
        .map(|element| element.content)
        .ok_or_else(|| bad("missing CBC IV in PBES2 parameters"))?;
    let cipher_key_len = if cipher_oid == OID_AES128_CBC {
        16
    } else if cipher_oid == OID_AES192_CBC {
        24
    } else if cipher_oid == OID_AES256_CBC {
        32
    } else if cipher_oid == OID_DES_EDE3_CBC {
        24
    } else if cipher_oid == OID_DES_CBC {
        8
    } else {
        return Err(unsupported(
            "unsupported PBES2 cipher (supported: AES-CBC, DES-EDE3-CBC, DES-CBC)",
        ));
    };
    let derive_len = key_len.unwrap_or(cipher_key_len);
    if derive_len == 0 || derive_len > 64 {
        return Err(bad("unreasonable PBKDF2 key length"));
    }
    let mut key = pbkdf2(prf, password, salt, iterations, derive_len);
    let result = if cipher_oid == OID_DES_EDE3_CBC || cipher_oid == OID_DES_CBC {
        des_cbc_decrypt(&key, iv, ciphertext)
    } else {
        aes_cbc_decrypt(&key, iv, ciphertext)
    };
    zeroize(&mut key);
    result
}

/// One decrypted private-key bag: plain PKCS#8 DER plus the
/// friendlyName alias and localKeyId attribute, when present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pkcs12KeyBag {
    pub alias: Option<String>,
    pub local_key_id: Option<Vec<u8>>,
    pub private_key_der: Vec<u8>,
}

/// One certificate bag: X.509 DER plus alias/localKeyId.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pkcs12CertBag {
    pub alias: Option<String>,
    pub local_key_id: Option<Vec<u8>>,
    pub certificate_der: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pkcs12Contents {
    pub key_bags: Vec<Pkcs12KeyBag>,
    pub cert_bags: Vec<Pkcs12CertBag>,
}

/// Parse a PFX container, verify the MAC (when present) with
/// `store_password`, and decrypt all SafeBags. Shrouded key bags
/// use `key_password` (defaulting to the store password);
/// encrypted SafeContents use the store password.
pub fn parse_pkcs12(
    bytes: &[u8],
    store_password: &[u8],
    key_password: Option<&[u8]>,
) -> Result<Pkcs12Contents, ApkError> {
    let (pfx, rest) = read_der(bytes).map_err(|_| bad("malformed PKCS#12 container"))?;
    if !rest.is_empty() {
        return Err(bad("trailing bytes after PKCS#12 container"));
    }
    let fields = sequence_children(&pfx, "malformed PKCS#12 container")?;
    if fields.len() < 2 || fields.len() > 3 {
        return Err(bad("malformed PKCS#12 container"));
    }
    let version = der_integer_u32(&fields[0]).map_err(|_| bad("malformed PKCS#12 version"))?;
    if version != 3 {
        return Err(unsupported("only PKCS#12 version 3 is supported"));
    }
    let auth_safe = content_info_data(&fields[1])?;
    if let Some(mac_data) = fields.get(2) {
        verify_mac(mac_data, auth_safe, store_password)?;
    }

    let (authenticated_safe, rest) =
        read_der(auth_safe).map_err(|_| bad("malformed AuthenticatedSafe"))?;
    if !rest.is_empty() {
        return Err(bad("malformed AuthenticatedSafe"));
    }
    let mut contents = Pkcs12Contents::default();
    for content_info in sequence_children(&authenticated_safe, "malformed AuthenticatedSafe")? {
        let safe_contents = content_info_safe_contents(&content_info, store_password)?;
        parse_safe_contents(
            &safe_contents,
            key_password.unwrap_or(store_password),
            &mut contents,
        )?;
    }
    Ok(contents)
}

/// ContentInfo ::= SEQUENCE { contentType OID, [0] EXPLICIT content }.
/// For `data`, returns the OCTET STRING content bytes.
fn content_info_data<'a>(element: &DerElement<'a>) -> Result<&'a [u8], ApkError> {
    let fields = sequence_children(element, "malformed ContentInfo")?;
    if fields.len() != 2 {
        return Err(bad("malformed ContentInfo"));
    }
    let oid = der_oid_arcs(&fields[0]).map_err(|_| bad("malformed ContentInfo OID"))?;
    if oid != OID_DATA {
        return Err(unsupported(
            "PKCS#12 AuthenticatedSafe must use data ContentInfo",
        ));
    }
    let octet_string = der_explicit(&fields[1], 0).map_err(|_| bad("malformed ContentInfo"))?;
    if octet_string.tag != 0x04 {
        return Err(bad("malformed ContentInfo"));
    }
    Ok(octet_string.content)
}

/// One AuthenticatedSafe entry: plain `data` SafeContents, or
/// `encryptedData` decrypted with the store password.
fn content_info_safe_contents(
    element: &DerElement<'_>,
    store_password: &[u8],
) -> Result<Vec<u8>, ApkError> {
    let fields = sequence_children(element, "malformed ContentInfo")?;
    if fields.len() != 2 {
        return Err(bad("malformed ContentInfo"));
    }
    let oid = der_oid_arcs(&fields[0]).map_err(|_| bad("malformed ContentInfo OID"))?;
    if oid == OID_DATA {
        let octet_string = der_explicit(&fields[1], 0).map_err(|_| bad("malformed ContentInfo"))?;
        if octet_string.tag != 0x04 {
            return Err(bad("malformed ContentInfo"));
        }
        return Ok(octet_string.content.to_vec());
    }
    if oid != OID_ENCRYPTED_DATA {
        return Err(unsupported(
            "unsupported PKCS#12 ContentInfo type (supported: data, encryptedData)",
        ));
    }
    let encrypted_data = der_explicit(&fields[1], 0).map_err(|_| bad("malformed EncryptedData"))?;
    let fields = sequence_children(&encrypted_data, "malformed EncryptedData")?;
    if fields.len() != 2 {
        return Err(bad("malformed EncryptedData"));
    }
    let version =
        der_integer_u32(&fields[0]).map_err(|_| bad("malformed EncryptedData version"))?;
    if version != 0 {
        return Err(unsupported("only EncryptedData version 0 is supported"));
    }
    // EncryptedContentInfo ::= SEQUENCE { contentType, algorithm,
    // [0] IMPLICIT OCTET STRING OPTIONAL }
    let info = sequence_children(&fields[1], "malformed EncryptedContentInfo")?;
    if info.len() != 3 {
        return Err(bad("malformed EncryptedContentInfo"));
    }
    let content_oid = der_oid_arcs(&info[0]).map_err(|_| bad("malformed EncryptedContentInfo"))?;
    if content_oid != OID_DATA {
        return Err(unsupported("EncryptedData content type must be data"));
    }
    if info[2].tag != 0x80 {
        return Err(bad("malformed EncryptedContentInfo"));
    }
    decrypt_pbe(&info[1], store_password, info[2].content)
}

/// MacData ::= SEQUENCE { DigestInfo, macSalt OCTET STRING,
/// iterations INTEGER DEFAULT 1 }. The MAC key comes from the
/// PKCS#12 KDF with ID 3; the MAC is HMAC over the
/// AuthenticatedSafe content bytes.
fn verify_mac(
    mac_data: &DerElement<'_>,
    auth_safe: &[u8],
    store_password: &[u8],
) -> Result<(), ApkError> {
    let fields = sequence_children(mac_data, "malformed MacData")?;
    if fields.len() < 2 || fields.len() > 3 || fields[1].tag != 0x04 {
        return Err(bad("malformed MacData"));
    }
    let digest_info = sequence_children(&fields[0], "malformed MacData DigestInfo")?;
    if digest_info.len() != 2 || digest_info[1].tag != 0x04 {
        return Err(bad("malformed MacData DigestInfo"));
    }
    let (digest_oid, _) = algorithm_id(&digest_info[0])?;
    let kind = hash_kind(&digest_oid)
        .ok_or_else(|| unsupported("unsupported PKCS#12 MAC digest (supported: SHA-1/256/512)"))?;
    let iterations = match fields.get(2) {
        Some(element) => {
            der_integer_u32(element).map_err(|_| bad("malformed MacData iteration count"))?
        }
        None => 1,
    };
    if iterations == 0 || iterations > 10_000_000 {
        return Err(bad("unreasonable MacData iteration count"));
    }
    let mut verified = false;
    for mut bmp in password_bmp_variants(store_password)? {
        let mut key = pkcs12_kdf(
            kind,
            3,
            &bmp,
            fields[1].content,
            iterations,
            kind.output_len(),
        );
        let computed = hmac(kind, &key, auth_safe);
        zeroize(&mut bmp);
        zeroize(&mut key);
        if computed == digest_info[1].content {
            verified = true;
            break;
        }
    }
    if !verified {
        return Err(bad(
            "PKCS#12 MAC verification failed (wrong store password or corrupted file)",
        ));
    }
    Ok(())
}

fn parse_safe_contents(
    bytes: &[u8],
    key_password: &[u8],
    contents: &mut Pkcs12Contents,
) -> Result<(), ApkError> {
    let (sequence, rest) = read_der(bytes).map_err(|_| bad("malformed SafeContents"))?;
    if !rest.is_empty() {
        return Err(bad("malformed SafeContents"));
    }
    for bag in sequence_children(&sequence, "malformed SafeContents")? {
        parse_safe_bag(&bag, key_password, contents)?;
    }
    Ok(())
}

fn parse_safe_bag(
    bag: &DerElement<'_>,
    key_password: &[u8],
    contents: &mut Pkcs12Contents,
) -> Result<(), ApkError> {
    let fields = sequence_children(bag, "malformed SafeBag")?;
    if fields.len() < 2 || fields.len() > 3 {
        return Err(bad("malformed SafeBag"));
    }
    let oid = der_oid_arcs(&fields[0]).map_err(|_| bad("malformed SafeBag OID"))?;
    let value = der_explicit(&fields[1], 0).map_err(|_| bad("malformed SafeBag value"))?;
    let (alias, local_key_id) = match fields.get(2) {
        Some(attributes) => parse_bag_attributes(attributes)?,
        None => (None, None),
    };

    if oid == OID_KEY_BAG {
        contents.key_bags.push(Pkcs12KeyBag {
            alias,
            local_key_id,
            private_key_der: value.raw.to_vec(),
        });
    } else if oid == OID_SHROUDED_KEY_BAG {
        // EncryptedPrivateKeyInfo ::= SEQUENCE { algorithm, OCTET STRING }
        let info = sequence_children(&value, "malformed EncryptedPrivateKeyInfo")?;
        if info.len() != 2 || info[1].tag != 0x04 {
            return Err(bad("malformed EncryptedPrivateKeyInfo"));
        }
        let mut plain =
            decrypt_pbe(&info[0], key_password, info[1].content).map_err(|error| match error {
                ApkError::BadKeystore { .. } => bad(
                    "PKCS#12 private key decryption failed (wrong key password or corrupted entry)",
                ),
                other => other,
            })?;
        contents.key_bags.push(Pkcs12KeyBag {
            alias,
            local_key_id,
            private_key_der: plain.clone(),
        });
        zeroize(&mut plain);
    } else if oid == OID_CERT_BAG {
        // CertBag ::= SEQUENCE { certId OID, [0] EXPLICIT OCTET STRING }
        let cert_bag = sequence_children(&value, "malformed CertBag")?;
        if cert_bag.len() != 2 {
            return Err(bad("malformed CertBag"));
        }
        let cert_oid = der_oid_arcs(&cert_bag[0]).map_err(|_| bad("malformed CertBag OID"))?;
        if cert_oid != OID_X509_CERT {
            return Err(unsupported(
                "only X.509 certificates are supported in PKCS#12 cert bags",
            ));
        }
        let octet_string =
            der_explicit(&cert_bag[1], 0).map_err(|_| bad("malformed CertBag value"))?;
        if octet_string.tag != 0x04 {
            return Err(bad("malformed CertBag value"));
        }
        contents.cert_bags.push(Pkcs12CertBag {
            alias,
            local_key_id,
            certificate_der: octet_string.content.to_vec(),
        });
    }
    // Other bag types (CRL, secret, safeContents) carry no signing
    // material and are ignored, as in other PKCS#12 readers.
    Ok(())
}

/// Bag attributes: SET OF SEQUENCE { OID, SET OF value }.
/// Extracts friendlyName (alias) and localKeyId.
fn parse_bag_attributes(
    attributes: &DerElement<'_>,
) -> Result<(Option<String>, Option<Vec<u8>>), ApkError> {
    let mut alias = None;
    let mut local_key_id = None;
    for attribute in sequence_children(attributes, "malformed SafeBag attributes")? {
        let fields = sequence_children(&attribute, "malformed SafeBag attribute")?;
        if fields.len() != 2 {
            return Err(bad("malformed SafeBag attribute"));
        }
        let oid = der_oid_arcs(&fields[0]).map_err(|_| bad("malformed attribute OID"))?;
        let values = sequence_children(&fields[1], "malformed SafeBag attribute values")?;
        let Some(first) = values.first() else {
            continue;
        };
        if oid == OID_FRIENDLY_NAME {
            alias = Some(der_string(first).map_err(|_| bad("malformed friendlyName attribute"))?);
        } else if oid == OID_LOCAL_KEY_ID && first.tag == 0x04 {
            local_key_id = Some(first.content.to_vec());
        }
    }
    Ok((alias, local_key_id))
}
