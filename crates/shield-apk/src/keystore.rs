//! Keystore loading and password sources, per `docs/shield-apk.md`
//! section 5.
//!
//! Implemented: PEM certificate chain + PKCS#8 / PKCS#1 RSA
//! private key (including encrypted PKCS#8 via
//! [`load_pem_with_password`]), JKS v2 loading (SHA-1 integrity
//! check and SunKeyProtector private-key decryption), PKCS#12
//! loading ([`load_pkcs12`], see [`crate::pkcs12`]), and `env:` /
//! `file:` / `pass:` password sources. Unsupported key types and
//! protection schemes are rejected with
//! [`ApkError::UnsupportedKey`].
//!
//! Passwords and private-key bytes are never logged, and key
//! material is overwritten on drop.

use crate::der::{der_children, der_integer_bytes, read_der};
use crate::digest::sha1;
use crate::error::ApkError;
use p256::ecdsa::SigningKey as P256SigningKey;

use crate::verify::{
    certificate_spki, ec_p256_public_key, rsa_public_key, EC_PUBLIC_KEY_OID, SECP256R1_OID,
};

/// Where a keystore/key password comes from (spec section 5).
/// `env:` and `file:` are preferred; `pass:` leaks into process
/// listings and CI logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordSource {
    Env(String),
    File(String),
    Pass(String),
}

impl PasswordSource {
    pub fn parse(spec: &str) -> Result<Self, ApkError> {
        if let Some(name) = spec.strip_prefix("env:") {
            if name.is_empty() {
                return Err(ApkError::PasswordSource {
                    reason: "empty environment variable name",
                });
            }
            Ok(PasswordSource::Env(name.to_string()))
        } else if let Some(path) = spec.strip_prefix("file:") {
            if path.is_empty() {
                return Err(ApkError::PasswordSource {
                    reason: "empty password file path",
                });
            }
            Ok(PasswordSource::File(path.to_string()))
        } else if let Some(value) = spec.strip_prefix("pass:") {
            Ok(PasswordSource::Pass(value.to_string()))
        } else {
            Err(ApkError::PasswordSource {
                reason: "expected env:VAR, file:PATH, or pass:VALUE",
            })
        }
    }

    /// Resolve to password bytes. File contents have one trailing
    /// newline (`\n` or `\r\n`) stripped. Caller zeroizes after use.
    pub fn resolve(&self) -> Result<Vec<u8>, ApkError> {
        match self {
            PasswordSource::Env(name) => std::env::var_os(name)
                .map(|value| value.to_string_lossy().into_owned().into_bytes())
                .ok_or(ApkError::PasswordSource {
                    reason: "environment variable is not set",
                }),
            PasswordSource::File(path) => {
                let mut bytes = std::fs::read(path).map_err(|_| ApkError::PasswordSource {
                    reason: "password file cannot be read",
                })?;
                if bytes.last() == Some(&b'\n') {
                    bytes.pop();
                    if bytes.last() == Some(&b'\r') {
                        bytes.pop();
                    }
                }
                Ok(bytes)
            }
            PasswordSource::Pass(value) => Ok(value.clone().into_bytes()),
        }
    }
}

pub(crate) fn zeroize(bytes: &mut [u8]) {
    bytes.fill(0);
    // Keep the overwrite observable so it is not optimized away
    // (the crate forbids unsafe code, so no volatile writes).
    std::hint::black_box(bytes);
}

/// RSA private key components, big-endian magnitude bytes.
/// CRT components are present for keys parsed from PKCS#1/PKCS#8.
pub struct RsaPrivateKey {
    pub modulus: Vec<u8>,
    pub public_exponent: Vec<u8>,
    pub private_exponent: Vec<u8>,
    pub prime1: Vec<u8>,
    pub prime2: Vec<u8>,
    pub exponent1: Vec<u8>,
    pub exponent2: Vec<u8>,
    pub coefficient: Vec<u8>,
}

impl Drop for RsaPrivateKey {
    fn drop(&mut self) {
        zeroize(&mut self.private_exponent);
        zeroize(&mut self.prime1);
        zeroize(&mut self.prime2);
        zeroize(&mut self.exponent1);
        zeroize(&mut self.exponent2);
        zeroize(&mut self.coefficient);
    }
}

impl std::fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print key material.
        f.debug_struct("RsaPrivateKey")
            .field("modulus_bits", &(self.modulus.len() * 8))
            .finish_non_exhaustive()
    }
}

/// ECDSA P-256 private key scalar and derived uncompressed point (`0x04 || X || Y`).
pub struct EcPrivateKey {
    pub scalar: [u8; 32],
    pub public_point: Vec<u8>,
}

impl Drop for EcPrivateKey {
    fn drop(&mut self) {
        zeroize(&mut self.scalar);
    }
}

impl std::fmt::Debug for EcPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcPrivateKey")
            .field("curve", &"P-256")
            .finish_non_exhaustive()
    }
}

/// Supported private key algorithms for APK v2/v3 signing.
#[derive(Debug)]
pub enum PrivateKey {
    Rsa(RsaPrivateKey),
    EcP256(EcPrivateKey),
}

impl PrivateKey {
    pub fn as_rsa(&self) -> Option<&RsaPrivateKey> {
        match self {
            PrivateKey::Rsa(key) => Some(key),
            PrivateKey::EcP256(_) => None,
        }
    }

    pub fn as_ec_p256(&self) -> Option<&EcPrivateKey> {
        match self {
            PrivateKey::Rsa(_) => None,
            PrivateKey::EcP256(key) => Some(key),
        }
    }
}

/// A loaded signing identity: private key plus certificate chain
/// (leaf first) and the leaf SubjectPublicKeyInfo.
pub struct SigningKey {
    pub private_key: PrivateKey,
    pub certificates: Vec<Vec<u8>>,
    pub public_key_spki: Vec<u8>,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("private_key", &self.private_key)
            .field("certificates", &self.certificates.len())
            .finish_non_exhaustive()
    }
}

// ---- PEM ----

pub(crate) fn base64_decode(text: &str) -> Result<Vec<u8>, ApkError> {
    let bad = ApkError::BadKeystore {
        reason: "invalid base64 in PEM block",
    };
    let mut table = [255u8; 256];
    for (i, c) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter()
        .enumerate()
    {
        table[*c as usize] = i as u8;
    }
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut acc_bits = 0u32;
    let mut padding = 0usize;
    for &byte in text.as_bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if byte == b'=' {
            padding += 1;
            continue;
        }
        if padding > 0 {
            return Err(bad);
        }
        let value = table[byte as usize];
        if value == 255 {
            return Err(bad);
        }
        acc = (acc << 6) | value as u32;
        acc_bits += 6;
        if acc_bits >= 8 {
            acc_bits -= 8;
            out.push((acc >> acc_bits) as u8);
        }
    }
    if padding > 2 {
        return Err(bad);
    }
    Ok(out)
}

/// All `(label, der)` PEM blocks in `text`, in order.
pub fn parse_pem_blocks(text: &str) -> Result<Vec<(String, Vec<u8>)>, ApkError> {
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(begin) = rest.find("-----BEGIN ") {
        let after = &rest[begin + "-----BEGIN ".len()..];
        let label_end = after.find("-----").ok_or(ApkError::BadKeystore {
            reason: "unterminated PEM header",
        })?;
        let label = after[..label_end].trim().to_string();
        let body = &after[label_end + "-----".len()..];
        let end_marker = format!("-----END {label}-----");
        let body_end = body.find(&end_marker).ok_or(ApkError::BadKeystore {
            reason: "unterminated PEM block",
        })?;
        // Skip any legacy PEM headers (Key: Value lines before blank).
        let mut encoded = &body[..body_end];
        if let Some(blank) = encoded.find("\n\n") {
            if encoded[..blank].contains(':') {
                if encoded[..blank].contains("ENCRYPTED") {
                    return Err(ApkError::UnsupportedKey {
                        reason: "traditional PEM encryption is not supported; convert the key to encrypted PKCS#8",
                    });
                }
                encoded = &encoded[blank + 2..];
            }
        }
        blocks.push((label, base64_decode(encoded)?));
        rest = &body[body_end + end_marker.len()..];
    }
    Ok(blocks)
}

// ---- RSA private key DER ----

const RSA_ENCRYPTION_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

fn parse_pkcs1_rsa(der: &[u8]) -> Result<RsaPrivateKey, ApkError> {
    let bad = ApkError::BadKeystore {
        reason: "malformed PKCS#1 RSA private key",
    };
    let (sequence, rest) = read_der(der).map_err(|_| bad.clone())?;
    if sequence.tag != 0x30 || !rest.is_empty() {
        return Err(bad);
    }
    let fields = der_children(sequence.content).map_err(|_| bad.clone())?;
    if fields.len() < 9 {
        return Err(bad);
    }
    let version = der_integer_bytes(&fields[0]).map_err(|_| bad.clone())?;
    if !version.is_empty() {
        // Multi-prime (version 1) is not supported.
        return Err(ApkError::UnsupportedKey {
            reason: "multi-prime RSA keys are not supported",
        });
    }
    let int = |index: usize| der_integer_bytes(&fields[index]).map_err(|_| bad.clone());
    let key = RsaPrivateKey {
        modulus: int(1)?,
        public_exponent: int(2)?,
        private_exponent: int(3)?,
        prime1: int(4)?,
        prime2: int(5)?,
        exponent1: int(6)?,
        exponent2: int(7)?,
        coefficient: int(8)?,
    };
    if key.modulus.len() < 128 {
        return Err(ApkError::UnsupportedKey {
            reason: "RSA modulus smaller than 1024 bits",
        });
    }
    if key.prime1.is_empty() || key.prime2.is_empty() {
        return Err(bad);
    }
    Ok(key)
}

fn parse_sec1_ec_p256(der: &[u8], expected_curve: Option<&[u8]>) -> Result<EcPrivateKey, ApkError> {
    let bad = ApkError::BadKeystore {
        reason: "malformed SEC1 EC private key",
    };
    let (sequence, rest) = read_der(der).map_err(|_| bad.clone())?;
    if sequence.tag != 0x30 || !rest.is_empty() {
        return Err(bad);
    }
    let fields = der_children(sequence.content).map_err(|_| bad.clone())?;
    if fields.len() < 2 {
        return Err(bad);
    }
    let version = der_integer_bytes(&fields[0]).map_err(|_| bad.clone())?;
    if version != [1] {
        return Err(bad);
    }
    if fields[1].tag != 0x04 {
        return Err(bad);
    }
    let raw_scalar = fields[1].content;
    if raw_scalar.is_empty() || raw_scalar.len() > 32 {
        return Err(ApkError::UnsupportedKey {
            reason: "only P-256 (secp256r1) EC private keys are supported",
        });
    }
    let mut curve_seen = false;
    for field in &fields[2..] {
        if field.tag == 0xa0 {
            let (oid, oid_rest) = read_der(field.content).map_err(|_| bad.clone())?;
            if oid.tag != 0x06 || !oid_rest.is_empty() || oid.content != SECP256R1_OID {
                return Err(ApkError::UnsupportedKey {
                    reason: "only P-256 (secp256r1) EC private keys are supported",
                });
            }
            curve_seen = true;
        }
    }
    if !curve_seen && expected_curve != Some(SECP256R1_OID) {
        return Err(ApkError::UnsupportedKey {
            reason: "EC private key is missing P-256 (secp256r1) curve parameter",
        });
    }
    let mut scalar = [0u8; 32];
    scalar[32 - raw_scalar.len()..].copy_from_slice(raw_scalar);
    let signing_key = match P256SigningKey::from_slice(&scalar) {
        Ok(key) => key,
        Err(_) => {
            zeroize(&mut scalar);
            return Err(bad);
        }
    };
    let public_point = signing_key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    Ok(EcPrivateKey {
        scalar,
        public_point,
    })
}

fn parse_pkcs8_private_key(der: &[u8]) -> Result<PrivateKey, ApkError> {
    let bad = ApkError::BadKeystore {
        reason: "malformed PKCS#8 private key",
    };
    let (sequence, rest) = read_der(der).map_err(|_| bad.clone())?;
    if sequence.tag != 0x30 || !rest.is_empty() {
        return Err(bad);
    }
    let fields = der_children(sequence.content).map_err(|_| bad.clone())?;
    if fields.len() < 3 {
        return Err(bad);
    }
    // AlgorithmIdentifier ::= SEQUENCE { OID, parameters OPTIONAL }
    let algorithm = der_children(fields[1].content).map_err(|_| bad.clone())?;
    let oid = algorithm.first().ok_or_else(|| bad.clone())?;
    if oid.tag != 0x06 {
        return Err(bad);
    }
    if fields[2].tag != 0x04 {
        return Err(bad);
    }
    if oid.content == RSA_ENCRYPTION_OID {
        return Ok(PrivateKey::Rsa(parse_pkcs1_rsa(fields[2].content)?));
    }
    if oid.content == EC_PUBLIC_KEY_OID {
        let curve = algorithm.get(1).ok_or(ApkError::UnsupportedKey {
            reason: "EC PKCS#8 key is missing curve parameter",
        })?;
        if curve.tag != 0x06 || curve.content != SECP256R1_OID {
            return Err(ApkError::UnsupportedKey {
                reason: "only P-256 (secp256r1) EC private keys are supported",
            });
        }
        return Ok(PrivateKey::EcP256(parse_sec1_ec_p256(
            fields[2].content,
            Some(SECP256R1_OID),
        )?));
    }
    Err(ApkError::UnsupportedKey {
        reason: "only RSA and P-256 ECDSA private keys are supported for signing",
    })
}

/// Load a signing identity from PEM text: certificate chain (leaf
/// first, one or more `CERTIFICATE` blocks) and one unencrypted
/// `PRIVATE KEY` (PKCS#8) or `RSA PRIVATE KEY` (PKCS#1) block.
/// The key modulus must match the leaf certificate.
pub fn load_pem(certificate_pem: &str, key_pem: &str) -> Result<SigningKey, ApkError> {
    load_pem_with_password(certificate_pem, key_pem, None)
}

/// [`load_pem`] with a password for an `ENCRYPTED PRIVATE KEY`
/// (encrypted PKCS#8) block. Without a password, an encrypted
/// block is rejected with [`ApkError::UnsupportedKey`].
pub fn load_pem_with_password(
    certificate_pem: &str,
    key_pem: &str,
    key_password: Option<&[u8]>,
) -> Result<SigningKey, ApkError> {
    let certificates: Vec<Vec<u8>> = parse_pem_blocks(certificate_pem)?
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE")
        .map(|(_, der)| der)
        .collect();
    if certificates.is_empty() {
        return Err(ApkError::BadKeystore {
            reason: "no CERTIFICATE block in certificate PEM",
        });
    }

    let key_blocks = parse_pem_blocks(key_pem)?;
    let mut private_key = None;
    for (label, der) in &key_blocks {
        match label.as_str() {
            "PRIVATE KEY" => private_key = Some(parse_pkcs8_private_key(der)?),
            "RSA PRIVATE KEY" => private_key = Some(PrivateKey::Rsa(parse_pkcs1_rsa(der)?)),
            "EC PRIVATE KEY" => {
                private_key = Some(PrivateKey::EcP256(parse_sec1_ec_p256(der, None)?));
            }
            "ENCRYPTED PRIVATE KEY" => {
                let password = key_password.ok_or(ApkError::UnsupportedKey {
                    reason: "encrypted PKCS#8 key requires a key password",
                })?;
                let mut plain = decrypt_encrypted_pkcs8(der, password)?;
                let parsed = parse_pkcs8_private_key(&plain);
                zeroize(&mut plain);
                private_key = Some(parsed?);
            }
            other if other.contains("PRIVATE KEY") => {
                return Err(ApkError::UnsupportedKey {
                    reason: "unsupported private key PEM label (supported: PRIVATE KEY, RSA PRIVATE KEY, ENCRYPTED PRIVATE KEY)",
                });
            }
            _ => {}
        }
    }
    let private_key = private_key.ok_or(ApkError::BadKeystore {
        reason: "no PRIVATE KEY block in key PEM",
    })?;

    signing_key_from_parts(private_key, certificates)
}

/// Assemble a [`SigningKey`], checking the private key against the
/// leaf certificate (modulus and public exponent must match).
fn certificate_matches_key(cert_der: &[u8], private_key: &PrivateKey) -> Result<bool, ApkError> {
    let spki = certificate_spki(cert_der).map_err(|_| ApkError::BadKeystore {
        reason: "malformed leaf certificate",
    })?;
    match private_key {
        PrivateKey::Rsa(rsa) => {
            let (cert_modulus, cert_exponent) =
                rsa_public_key(spki).map_err(|_| ApkError::UnsupportedKey {
                    reason: "leaf certificate does not carry an RSA public key",
                })?;
            Ok(cert_modulus == rsa.modulus && cert_exponent == rsa.public_exponent)
        }
        PrivateKey::EcP256(ec) => {
            let cert_point = ec_p256_public_key(spki).map_err(|_| ApkError::UnsupportedKey {
                reason: "leaf certificate does not carry a P-256 EC public key",
            })?;
            Ok(cert_point == ec.public_point)
        }
    }
}

fn signing_key_from_parts(
    private_key: PrivateKey,
    certificates: Vec<Vec<u8>>,
) -> Result<SigningKey, ApkError> {
    let public_key_spki = certificate_spki(&certificates[0])
        .map_err(|_| ApkError::BadKeystore {
            reason: "malformed leaf certificate",
        })?
        .to_vec();
    if !certificate_matches_key(&certificates[0], &private_key)? {
        return Err(ApkError::BadKeystore {
            reason: "private key does not match leaf certificate",
        });
    }

    Ok(SigningKey {
        private_key,
        certificates,
        public_key_spki,
    })
}

/// Decrypt an `EncryptedPrivateKeyInfo` DER structure
/// (SEQUENCE { algorithm, OCTET STRING }) to plain PKCS#8 bytes.
/// The caller zeroizes the result after parsing.
fn decrypt_encrypted_pkcs8(der: &[u8], password: &[u8]) -> Result<Vec<u8>, ApkError> {
    let bad = ApkError::BadKeystore {
        reason: "malformed EncryptedPrivateKeyInfo",
    };
    let (sequence, rest) = read_der(der).map_err(|_| bad.clone())?;
    if sequence.tag != 0x30 || !rest.is_empty() {
        return Err(bad);
    }
    let fields = der_children(sequence.content).map_err(|_| bad.clone())?;
    if fields.len() != 2 || fields[1].tag != 0x04 {
        return Err(bad);
    }
    crate::pkcs12::decrypt_pbe(&fields[0], password, fields[1].content).map_err(|error| match error
    {
        ApkError::BadKeystore { .. } => ApkError::BadKeystore {
            reason: "encrypted PKCS#8 decryption failed (wrong key password or corrupted key)",
        },
        other => other,
    })
}

/// Raw (issuer, subject) Name DER from an X.509 certificate, for
/// chain assembly. `None` when the certificate does not parse.
fn certificate_names(certificate_der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (certificate, _) = read_der(certificate_der).ok()?;
    if certificate.tag != 0x30 {
        return None;
    }
    let parts = der_children(certificate.content).ok()?;
    let tbs = parts.first()?;
    if tbs.tag != 0x30 {
        return None;
    }
    let fields = der_children(tbs.content).ok()?;
    let mut index = 0;
    if fields.first().map(|f| f.tag) == Some(0xa0) {
        index += 1;
    }
    // serial, signature, issuer, validity, subject.
    let issuer = fields.get(index + 2)?;
    let subject = fields.get(index + 4)?;
    Some((issuer.raw.to_vec(), subject.raw.to_vec()))
}

/// Load a signing identity from a PKCS#12 container (spec
/// section 5): verify the MAC with `store_password`, select a
/// key bag by friendlyName `alias` (case-insensitive; `None`
/// requires exactly one key bag), decrypt it with `key_password`
/// (defaults to the store password), and assemble the certificate
/// chain leaf-first using localKeyId matching when present.
pub fn load_pkcs12(
    bytes: &[u8],
    store_password: &[u8],
    key_password: Option<&[u8]>,
    alias: Option<&str>,
) -> Result<SigningKey, ApkError> {
    let mut contents = crate::pkcs12::parse_pkcs12(bytes, store_password, key_password)?;
    let key_index = match alias {
        Some(wanted) => contents
            .key_bags
            .iter()
            .position(|bag| {
                bag.alias
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(wanted))
            })
            .ok_or(ApkError::BadKeystore {
                reason: "no PKCS#12 key bag with the requested alias",
            })?,
        None => match contents.key_bags.len() {
            1 => 0,
            0 => {
                return Err(ApkError::BadKeystore {
                    reason: "PKCS#12 contains no private key bag",
                })
            }
            _ => {
                return Err(ApkError::BadKeystore {
                    reason: "PKCS#12 contains multiple private key bags; an alias is required",
                })
            }
        },
    };
    let other_key_ids: Vec<Vec<u8>> = contents
        .key_bags
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != key_index)
        .filter_map(|(_, bag)| bag.local_key_id.clone())
        .collect();
    let key_bag = contents.key_bags.remove(key_index);
    let private_key = parse_pkcs8_private_key(&key_bag.private_key_der)?;

    // Cert bags belonging to other key entries (matched by
    // localKeyId) and trusted-cert entries never join this chain.
    let mut pool: Vec<Vec<u8>> = contents
        .cert_bags
        .into_iter()
        .filter(|cert| {
            cert.local_key_id
                .as_ref()
                .is_none_or(|id| !other_key_ids.contains(id))
        })
        .map(|cert| cert.certificate_der)
        .collect();
    if pool.is_empty() {
        return Err(ApkError::BadKeystore {
            reason: "PKCS#12 contains no certificate bag",
        });
    }
    // Leaf: the certificate whose RSA modulus matches the key.
    let leaf_index = pool
        .iter()
        .position(|cert| certificate_matches_key(cert, &private_key).unwrap_or(false))
        .ok_or(ApkError::BadKeystore {
            reason: "PKCS#12 contains no certificate matching the private key",
        })?;
    let mut certificates = vec![pool.remove(leaf_index)];
    // Follow issuer -> subject links; unrelated leftover bags
    // (trusted certs, other chains) are excluded.
    while let Some((issuer, subject)) = certificate_names(certificates.last().unwrap()) {
        if issuer == subject {
            break;
        }
        let Some(next) = pool.iter().position(|cert| {
            certificate_names(cert).is_some_and(|(_, cert_subject)| cert_subject == issuer)
        }) else {
            break;
        };
        certificates.push(pool.remove(next));
    }
    signing_key_from_parts(private_key, certificates)
}

// ---- JKS v2 container ----

const JKS_MAGIC: u32 = 0xfeed_feed;
const JKS_VERSION: u32 = 2;
const JKS_TAG_PRIVATE_KEY: u32 = 1;
const JKS_TAG_TRUSTED_CERT: u32 = 2;
/// Phrase mixed into the JKS integrity digest (spec section 5).
const JKS_INTEGRITY_PHRASE: &str = "Mighty Aphrodite";

/// One private-key entry: SunKeyProtector-protected PKCS#8 bytes
/// (still encrypted) plus its certificate chain, leaf first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JksPrivateKeyEntry {
    pub alias: String,
    pub timestamp_ms: i64,
    pub protected_key: Vec<u8>,
    pub certificates: Vec<Vec<u8>>,
}

/// One trusted-certificate entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JksTrustedCertEntry {
    pub alias: String,
    pub timestamp_ms: i64,
    pub certificate: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JksEntry {
    PrivateKey(JksPrivateKeyEntry),
    TrustedCert(JksTrustedCertEntry),
}

impl JksEntry {
    pub fn alias(&self) -> &str {
        match self {
            JksEntry::PrivateKey(entry) => &entry.alias,
            JksEntry::TrustedCert(entry) => &entry.alias,
        }
    }
}

/// Java `char[]` password encoding for JKS digests: each UTF-16
/// code unit as two big-endian bytes. Password bytes from a
/// [`PasswordSource`] are interpreted as UTF-8.
fn password_utf16be(password: &[u8]) -> Result<Vec<u8>, ApkError> {
    let text = std::str::from_utf8(password).map_err(|_| ApkError::PasswordSource {
        reason: "password is not valid UTF-8",
    })?;
    let mut out = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    Ok(out)
}

struct JksReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> JksReader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], ApkError> {
        let slice =
            self.bytes
                .get(self.offset..self.offset + len)
                .ok_or(ApkError::BadKeystore {
                    reason: "truncated JKS entry",
                })?;
        self.offset += len;
        Ok(slice)
    }

    fn u32_be(&mut self) -> Result<u32, ApkError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn i64_be(&mut self) -> Result<i64, ApkError> {
        let bytes = self.take(8)?;
        let mut buf = [0u8; 8];
        buf.copy_from_slice(bytes);
        Ok(i64::from_be_bytes(buf))
    }

    /// Java `writeUTF`: u16 length + modified UTF-8.
    fn utf(&mut self) -> Result<String, ApkError> {
        let len_bytes = self.take(2)?;
        let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
        decode_modified_utf8(self.take(len)?)
    }

    fn length_prefixed(&mut self) -> Result<Vec<u8>, ApkError> {
        let len = self.u32_be()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn certificate(&mut self) -> Result<Vec<u8>, ApkError> {
        let cert_type = self.utf()?;
        if cert_type != "X.509" {
            return Err(ApkError::UnsupportedKey {
                reason: "only X.509 certificates are supported in JKS entries",
            });
        }
        self.length_prefixed()
    }
}

/// Decode Java modified UTF-8: NUL is `c0 80`, supplementary
/// characters are surrogate pairs of three-byte sequences, and
/// four-byte sequences never appear.
fn decode_modified_utf8(bytes: &[u8]) -> Result<String, ApkError> {
    let bad = ApkError::BadKeystore {
        reason: "invalid modified UTF-8 in JKS string",
    };
    let mut units: Vec<u16> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let first = bytes[i];
        if first == 0 {
            return Err(bad);
        } else if first < 0x80 {
            units.push(first as u16);
            i += 1;
        } else if first & 0xe0 == 0xc0 {
            let second = *bytes.get(i + 1).ok_or_else(|| bad.clone())?;
            if second & 0xc0 != 0x80 {
                return Err(bad);
            }
            units.push(((first as u16 & 0x1f) << 6) | (second as u16 & 0x3f));
            i += 2;
        } else if first & 0xf0 == 0xe0 {
            let second = *bytes.get(i + 1).ok_or_else(|| bad.clone())?;
            let third = *bytes.get(i + 2).ok_or_else(|| bad.clone())?;
            if second & 0xc0 != 0x80 || third & 0xc0 != 0x80 {
                return Err(bad);
            }
            units.push(
                ((first as u16 & 0x0f) << 12)
                    | ((second as u16 & 0x3f) << 6)
                    | (third as u16 & 0x3f),
            );
            i += 3;
        } else {
            return Err(bad);
        }
    }
    String::from_utf16(&units).map_err(|_| bad)
}

/// Parse a JKS v2 container and verify the trailing integrity
/// digest, per spec section 5 and the OpenJDK `JavaKeyStore`
/// algorithm: `SHA-1(password_utf16be || "Mighty Aphrodite" ||
/// body)`, where the password uses Java `char[]` encoding (each
/// UTF-16 code unit as two big-endian bytes) but the phrase is
/// plain UTF-8 bytes. The digest covers the whole body (magic,
/// version, count, entries) and is stored as the last 20 bytes.
/// A wrong store password and a tampered body are
/// indistinguishable and both fail the integrity check; format
/// problems (magic, version) are reported separately before it.
/// Private keys stay SunKeyProtector-encrypted in the returned
/// entries.
pub fn parse_jks(bytes: &[u8], store_password: &[u8]) -> Result<Vec<JksEntry>, ApkError> {
    if bytes.len() < 12 + 20 {
        return Err(ApkError::BadKeystore {
            reason: "JKS file too short (not a JKS keystore)",
        });
    }
    let (body, stored_digest) = bytes.split_at(bytes.len() - 20);

    // Format checks first, so an unsupported or non-JKS file is
    // not misreported as a password problem.
    let mut reader = JksReader {
        bytes: body,
        offset: 0,
    };
    if reader.u32_be()? != JKS_MAGIC {
        return Err(ApkError::BadKeystore {
            reason: "bad JKS magic (not a JKS keystore)",
        });
    }
    if reader.u32_be()? != JKS_VERSION {
        return Err(ApkError::UnsupportedKey {
            reason: "only JKS version 2 is supported",
        });
    }

    let mut password = password_utf16be(store_password)?;
    let mut preimage = password.clone();
    preimage.extend_from_slice(JKS_INTEGRITY_PHRASE.as_bytes());
    preimage.extend_from_slice(body);
    let computed = sha1(&preimage);
    zeroize(&mut password);
    zeroize(&mut preimage);
    if computed != stored_digest {
        return Err(ApkError::BadKeystore {
            reason: "JKS integrity check failed: wrong store password \
                     (or the file is corrupted); verify the password \
                     with keytool -list",
        });
    }
    let count = reader.u32_be()?;
    let mut entries = Vec::new();
    for _ in 0..count {
        let tag = reader.u32_be()?;
        let alias = reader.utf()?;
        let timestamp_ms = reader.i64_be()?;
        match tag {
            JKS_TAG_PRIVATE_KEY => {
                let protected_key = reader.length_prefixed()?;
                let chain_len = reader.u32_be()?;
                let mut certificates = Vec::new();
                for _ in 0..chain_len {
                    certificates.push(reader.certificate()?);
                }
                if certificates.is_empty() {
                    return Err(ApkError::BadKeystore {
                        reason: "JKS private key entry has no certificate chain",
                    });
                }
                entries.push(JksEntry::PrivateKey(JksPrivateKeyEntry {
                    alias,
                    timestamp_ms,
                    protected_key,
                    certificates,
                }));
            }
            JKS_TAG_TRUSTED_CERT => {
                let certificate = reader.certificate()?;
                entries.push(JksEntry::TrustedCert(JksTrustedCertEntry {
                    alias,
                    timestamp_ms,
                    certificate,
                }));
            }
            _ => {
                return Err(ApkError::BadKeystore {
                    reason: "unknown JKS entry tag",
                })
            }
        }
    }
    if reader.offset != body.len() {
        return Err(ApkError::BadKeystore {
            reason: "trailing bytes after JKS entries",
        });
    }
    Ok(entries)
}

/// JavaSoft proprietary key-protection OID
/// (`1.3.6.1.4.1.42.2.17.1.1`) as DER content bytes.
const KEY_PROTECTOR_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x2a, 0x02, 0x11, 0x01, 0x01];

/// Decrypt a SunKeyProtector-protected private key. As stored by
/// OpenJDK `JavaKeyStore`, the protected bytes are an
/// `EncryptedPrivateKeyInfo` DER structure
/// (`SEQUENCE { SEQUENCE { OID 1.3.6.1.4.1.42.2.17.1.1 },
/// OCTET STRING }`) whose octet string holds
/// `salt(20) || XOR(plain, keystream) || checksum(20)`, where the
/// keystream blocks are `SHA-1(password || salt)` then
/// `SHA-1(password || previous block)`, and the checksum is
/// `SHA-1(password || plain)`; the password uses Java `char[]`
/// (UTF-16BE) encoding in every digest. Returns the plain PKCS#8
/// bytes; the caller zeroizes them after parsing.
fn decrypt_protected_key(protected: &[u8], key_password: &[u8]) -> Result<Vec<u8>, ApkError> {
    let bad = ApkError::BadKeystore {
        reason: "malformed EncryptedPrivateKeyInfo in JKS private key entry",
    };
    let (sequence, rest) = read_der(protected).map_err(|_| bad.clone())?;
    if sequence.tag != 0x30 || !rest.is_empty() {
        return Err(bad);
    }
    let fields = der_children(sequence.content).map_err(|_| bad.clone())?;
    if fields.len() != 2 || fields[0].tag != 0x30 || fields[1].tag != 0x04 {
        return Err(bad);
    }
    let algorithm = der_children(fields[0].content).map_err(|_| bad.clone())?;
    let oid = algorithm.first().ok_or_else(|| bad.clone())?;
    if oid.tag != 0x06 || oid.content != KEY_PROTECTOR_OID {
        return Err(ApkError::UnsupportedKey {
            reason: "unsupported JKS private key protection algorithm",
        });
    }
    let protected = fields[1].content;
    if protected.len() < 40 {
        return Err(ApkError::BadKeystore {
            reason: "protected JKS private key too short",
        });
    }
    let (salt, rest) = protected.split_at(20);
    let (encrypted, stored_checksum) = rest.split_at(rest.len() - 20);
    let mut password = password_utf16be(key_password)?;

    let mut plain = Vec::with_capacity(encrypted.len());
    let mut block_input = password.clone();
    block_input.extend_from_slice(salt);
    let mut keystream_block = sha1(&block_input);
    for (index, &byte) in encrypted.iter().enumerate() {
        if index > 0 && index % 20 == 0 {
            block_input.truncate(password.len());
            block_input.extend_from_slice(&keystream_block);
            keystream_block = sha1(&block_input);
        }
        plain.push(byte ^ keystream_block[index % 20]);
    }

    let mut checksum_input = password.clone();
    checksum_input.extend_from_slice(&plain);
    let checksum = sha1(&checksum_input);
    zeroize(&mut password);
    zeroize(&mut block_input);
    zeroize(&mut checksum_input);
    if checksum != stored_checksum {
        zeroize(&mut plain);
        return Err(ApkError::BadKeystore {
            reason: "JKS private key decryption failed (wrong key password or corrupted entry)",
        });
    }
    Ok(plain)
}

/// Load a signing identity from a JKS v2 container (spec section 5):
/// verify store integrity with `store_password`, select a private
/// key entry by `alias` (case-insensitive, as in Java; `None`
/// requires exactly one private key entry), decrypt it with
/// `key_password` (defaults to the store password, the `keytool`
/// default), and check the key against its leaf certificate.
pub fn load_jks(
    bytes: &[u8],
    store_password: &[u8],
    key_password: Option<&[u8]>,
    alias: Option<&str>,
) -> Result<SigningKey, ApkError> {
    let entries = parse_jks(bytes, store_password)?;
    let private_entries: Vec<&JksPrivateKeyEntry> = entries
        .iter()
        .filter_map(|entry| match entry {
            JksEntry::PrivateKey(private) => Some(private),
            JksEntry::TrustedCert(_) => None,
        })
        .collect();
    let entry = match alias {
        Some(wanted) => private_entries
            .iter()
            .find(|entry| entry.alias.eq_ignore_ascii_case(wanted))
            .copied()
            .ok_or(ApkError::BadKeystore {
                reason: "no JKS private key entry with the requested alias",
            })?,
        None => match private_entries.as_slice() {
            [only] => only,
            [] => {
                return Err(ApkError::BadKeystore {
                    reason: "JKS contains no private key entry",
                })
            }
            _ => {
                return Err(ApkError::BadKeystore {
                    reason: "JKS contains multiple private key entries; an alias is required",
                })
            }
        },
    };

    let mut plain =
        decrypt_protected_key(&entry.protected_key, key_password.unwrap_or(store_password))
            .map_err(|error| {
                // The store password already passed the integrity
                // check, so a checksum failure here with no separate
                // key password almost always means the key password
                // differs from the store password (common for older
                // signing keys; `keytool -list` only verifies the
                // store password). Say so instead of implying the
                // entry is corrupted.
                if key_password.is_none()
                    && matches!(
                error,
                ApkError::BadKeystore {
                    reason:
                        "JKS private key decryption failed (wrong key password or corrupted entry)"
                }
            ) {
                    ApkError::BadKeystore {
                        reason: "JKS private key decryption failed: the key password \
                             likely differs from the store password; provide it \
                             separately (--key-pass)",
                    }
                } else {
                    error
                }
            })?;
    let private_key = parse_pkcs8_private_key(&plain);
    zeroize(&mut plain);
    signing_key_from_parts(private_key?, entry.certificates.clone())
}

#[cfg(test)]
pub(crate) mod test_support {
    // Test-only RSA-2048 key and self-signed certificate generated for
    // these fixtures. Never use for real signing.
    pub const TEST_CERT_PEM: &str = include_str!("test_fixtures/cert.pem.txt");
    pub const TEST_KEY_PKCS8_PEM: &str = include_str!("test_fixtures/key_pkcs8.pem.txt");
    pub const TEST_KEY_PKCS1_PEM: &str = include_str!("test_fixtures/key_pkcs1.pem.txt");
    pub const TEST_KEY_ENCRYPTED_PEM: &str = include_str!("test_fixtures/key_enc.pem.txt");
    // Test-only JKS v2 store (base64 text; `*.jks` is gitignored and
    // snapshot pushes are text-only). Store password
    // `shield-store-pass`, key password `shield-key-pass`, private
    // key alias `shield-test`, trusted cert alias `shield-ca`.
    // Generated with an independent JKS writer following the
    // OpenJDK JavaKeyStore algorithm around the PEM fixtures
    // above (integrity digest: password in UTF-16BE, phrase in
    // UTF-8; protected key wrapped in EncryptedPrivateKeyInfo
    // DER with the JavaSoft OID). Never use for real signing.
    pub const TEST_JKS_B64: &str = include_str!("test_fixtures/test.jks.b64.txt");
    // Same store with a non-ASCII (CJK) private key alias, as
    // produced by keytool when the alias is not ASCII.
    pub const TEST_JKS_CN_B64: &str = include_str!("test_fixtures/test-cn.jks.b64.txt");
    // Real keytool-produced JKS stores (OpenJDK 21 `keytool
    // -genkeypair -storetype JKS`), kept as regression fixtures so
    // format details are verified against the reference tool
    // rather than only an independent writer. Both hold one
    // RSA-1024 / SHA1withRSA private key entry with a non-ASCII
    // (CJK) alias. `keytool.jks` uses `shield-store-pass` for
    // both store and key; `keytool-diff-keypass.jks` uses store
    // password `shield-store-pass` and key password
    // `shield-key-pass`. Test-only keys; never use for real
    // signing.
    pub const TEST_JKS_KEYTOOL_B64: &str = include_str!("test_fixtures/keytool.jks.b64.txt");
    pub const TEST_JKS_KEYTOOL_DIFF_B64: &str =
        include_str!("test_fixtures/keytool-diff-keypass.jks.b64.txt");
    // Test-only PKCS#12 stores (base64 text; `*.p12` is gitignored
    // and snapshot pushes are text-only), generated with OpenSSL
    // around the PEM fixtures above. Store/key password
    // `shield-store-pass`, key alias `shield-test`. The modern
    // store uses PBES2/PBKDF2-HMAC-SHA256/AES-256-CBC with a
    // SHA-256 MAC; the legacy store uses pbeWithSHA1And40BitRC2-CBC
    // cert protection, pbeWithSHA1And3-KeyTripleDES-CBC key
    // protection, and a SHA-1 MAC. Never use for real signing.
    pub const TEST_P12_B64: &str = include_str!("test_fixtures/test.p12.b64.txt");
    pub const TEST_P12_LEGACY_B64: &str = include_str!("test_fixtures/test-legacy.p12.b64.txt");
    // OpenSSL-generated three-level chain (leaf -> intermediate ->
    // root, subjects CN=shield-test-{leaf,inter,root}), store
    // password `shield-store-pass`, alias `shield-test`; plus
    // empty-password stores in modern and legacy form. Test-only
    // keys; never use for real signing.
    pub const TEST_P12_CHAIN_B64: &str = include_str!("test_fixtures/chain.p12.b64.txt");
    pub const TEST_P12_EMPTY_B64: &str = include_str!("test_fixtures/empty.p12.b64.txt");
    pub const TEST_P12_EMPTY_LEGACY_B64: &str =
        include_str!("test_fixtures/empty-legacy.p12.b64.txt");

    pub fn test_p12_bytes() -> Vec<u8> {
        super::base64_decode(TEST_P12_B64).unwrap()
    }

    pub fn test_p12_legacy_bytes() -> Vec<u8> {
        super::base64_decode(TEST_P12_LEGACY_B64).unwrap()
    }

    pub fn test_jks_bytes() -> Vec<u8> {
        super::base64_decode(TEST_JKS_B64).unwrap()
    }

    pub fn test_jks_cn_bytes() -> Vec<u8> {
        super::base64_decode(TEST_JKS_CN_B64).unwrap()
    }

    pub fn test_jks_keytool_bytes() -> Vec<u8> {
        super::base64_decode(TEST_JKS_KEYTOOL_B64).unwrap()
    }

    pub fn test_jks_keytool_diff_bytes() -> Vec<u8> {
        super::base64_decode(TEST_JKS_KEYTOOL_DIFF_B64).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    #[test]
    fn pkcs12_chain_is_leaf_first_in_issuer_order() {
        let bytes = base64_decode(TEST_P12_CHAIN_B64).unwrap();
        let key = load_pkcs12(&bytes, b"shield-store-pass", None, Some("shield-test")).unwrap();
        assert_eq!(key.certificates.len(), 3);
        let subjects: Vec<String> = key
            .certificates
            .iter()
            .map(|cert| {
                let (_, subject) = certificate_names(cert).unwrap();
                String::from_utf8_lossy(&subject).into_owned()
            })
            .collect();
        assert!(subjects[0].contains("shield-test-leaf"), "{subjects:?}");
        assert!(subjects[1].contains("shield-test-inter"), "{subjects:?}");
        assert!(subjects[2].contains("shield-test-root"), "{subjects:?}");
    }

    #[test]
    fn pkcs12_empty_password_openssl_variants() {
        for fixture in [TEST_P12_EMPTY_B64, TEST_P12_EMPTY_LEGACY_B64] {
            let bytes = base64_decode(fixture).unwrap();
            let key = load_pkcs12(&bytes, b"", None, Some("shield-test")).unwrap();
            assert_eq!(key.certificates.len(), 1);
        }
    }

    #[test]
    fn pem_unsupported_labels_and_traditional_encryption_are_clear() {
        // EC PRIVATE KEY is supported now; a malformed SEC1 body is a
        // clear BadKeystore, not UnsupportedKey.
        let ec = "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n";
        assert!(matches!(
            load_pem(TEST_CERT_PEM, ec),
            Err(ApkError::BadKeystore { .. })
        ));
        let dsa = "-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----\n";
        assert!(matches!(
            load_pem(TEST_CERT_PEM, dsa),
            Err(ApkError::UnsupportedKey { .. })
        ));
        let traditional = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        assert!(matches!(
            load_pem(TEST_CERT_PEM, traditional),
            Err(ApkError::UnsupportedKey { .. })
        ));
    }

    #[test]
    fn loads_pkcs8_and_pkcs1_pem() {
        for key_pem in [TEST_KEY_PKCS8_PEM, TEST_KEY_PKCS1_PEM] {
            let key = load_pem(TEST_CERT_PEM, key_pem).unwrap();
            assert_eq!(key.private_key.as_rsa().unwrap().modulus.len(), 256);
            assert_eq!(key.certificates.len(), 1);
            assert!(!key.public_key_spki.is_empty());
            // Debug output must not contain key material.
            let debug = format!("{key:?}");
            assert!(debug.contains("2048"));
        }
    }

    #[test]
    fn rejects_encrypted_and_mismatched() {
        assert!(matches!(
            load_pem(TEST_CERT_PEM, TEST_KEY_ENCRYPTED_PEM),
            Err(ApkError::UnsupportedKey { .. })
        ));
        assert!(matches!(
            load_pem(TEST_KEY_PKCS8_PEM, TEST_KEY_PKCS8_PEM),
            Err(ApkError::BadKeystore { .. })
        ));
        assert!(load_pem("not pem", TEST_KEY_PKCS8_PEM).is_err());
        assert!(load_pem(TEST_CERT_PEM, "not pem").is_err());
    }

    #[test]
    fn parses_jks_container_and_integrity() {
        let bytes = test_jks_bytes();
        let entries = parse_jks(&bytes, b"shield-store-pass").unwrap();
        assert_eq!(entries.len(), 2);
        match &entries[0] {
            JksEntry::PrivateKey(entry) => {
                assert_eq!(entry.alias, "shield-test");
                assert_eq!(entry.timestamp_ms, 1_765_000_000_000);
                // EncryptedPrivateKeyInfo DER wrapping
                // salt + encrypted PKCS#8 + checksum, still encrypted.
                assert_eq!(entry.protected_key.len(), 22 + 20 + 1219 + 20);
                assert_eq!(entry.protected_key[0], 0x30);
                assert_eq!(entry.certificates.len(), 1);
            }
            other => panic!("expected private key entry, got {other:?}"),
        }
        match &entries[1] {
            JksEntry::TrustedCert(entry) => {
                assert_eq!(entry.alias, "shield-ca");
                assert!(!entry.certificate.is_empty());
            }
            other => panic!("expected trusted cert entry, got {other:?}"),
        }

        // Wrong store password fails the integrity check.
        assert!(matches!(
            parse_jks(&bytes, b"wrong-password"),
            Err(ApkError::BadKeystore { .. })
        ));
        // Tampering with the body fails the integrity check.
        let mut tampered = bytes.clone();
        tampered[20] ^= 1;
        assert!(parse_jks(&tampered, b"shield-store-pass").is_err());
        // Truncation and bad magic are rejected.
        assert!(parse_jks(&bytes[..40], b"shield-store-pass").is_err());
        assert!(parse_jks(b"not a keystore at all........", b"x").is_err());
    }

    #[test]
    fn loads_jks_signing_key() {
        let bytes = test_jks_bytes();
        // Explicit alias (case-insensitive) and separate key password.
        let key = load_jks(
            &bytes,
            b"shield-store-pass",
            Some(b"shield-key-pass"),
            Some("SHIELD-TEST"),
        )
        .unwrap();
        assert_eq!(key.private_key.as_rsa().unwrap().modulus.len(), 256);
        assert_eq!(key.certificates.len(), 1);
        // Same key material as the PEM fixture.
        let pem_key = load_pem(TEST_CERT_PEM, TEST_KEY_PKCS8_PEM).unwrap();
        assert_eq!(
            key.private_key.as_rsa().unwrap().modulus,
            pem_key.private_key.as_rsa().unwrap().modulus
        );
        assert_eq!(key.certificates, pem_key.certificates);

        // No alias: exactly one private key entry, so it is selected.
        let key = load_jks(&bytes, b"shield-store-pass", Some(b"shield-key-pass"), None).unwrap();
        assert_eq!(key.private_key.as_rsa().unwrap().modulus.len(), 256);
    }

    #[test]
    fn loads_jks_with_non_ascii_alias() {
        // keytool stores non-ASCII aliases as modified UTF-8; the
        // integrity digest covers them as raw body bytes.
        let bytes = test_jks_cn_bytes();
        let entries = parse_jks(&bytes, b"shield-store-pass").unwrap();
        assert_eq!(entries[0].alias(), "测试密钥");
        let key = load_jks(
            &bytes,
            b"shield-store-pass",
            Some(b"shield-key-pass"),
            Some("测试密钥"),
        )
        .unwrap();
        assert_eq!(key.private_key.as_rsa().unwrap().modulus.len(), 256);
        // No alias: the single private key entry is selected.
        let key = load_jks(&bytes, b"shield-store-pass", Some(b"shield-key-pass"), None).unwrap();
        assert_eq!(key.private_key.as_rsa().unwrap().modulus.len(), 256);
    }

    #[test]
    fn loads_real_keytool_jks() {
        // Fixture generated by OpenJDK keytool itself (RSA-1024,
        // SHA1withRSA, non-ASCII alias, store password reused as
        // key password): the full container, DER wrapping, and
        // SunKeyProtector decryption must match the reference
        // tool byte for byte.
        let bytes = test_jks_keytool_bytes();
        let entries = parse_jks(&bytes, b"shield-store-pass").unwrap();
        assert_eq!(entries.len(), 1);
        let key = load_jks(&bytes, b"shield-store-pass", None, None).unwrap();
        assert_eq!(key.private_key.as_rsa().unwrap().modulus.len(), 128);
        assert_eq!(key.certificates.len(), 1);
    }

    #[test]
    fn real_keytool_jks_with_distinct_key_password() {
        // Same keytool store shape, but the key password differs
        // from the store password. Omitting the key password
        // fails with a message naming that cause; providing it
        // loads the key.
        let bytes = test_jks_keytool_diff_bytes();
        let error = match load_jks(&bytes, b"shield-store-pass", None, None) {
            Ok(_) => panic!("distinct key password must not load with store password"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("differs from the store password"),
            "unexpected error: {error}"
        );
        let key = load_jks(&bytes, b"shield-store-pass", Some(b"shield-key-pass"), None).unwrap();
        assert_eq!(key.private_key.as_rsa().unwrap().modulus.len(), 128);
    }

    #[test]
    fn rejects_jks_wrong_passwords_and_alias() {
        let bytes = test_jks_bytes();
        // Wrong store password: integrity check fails.
        assert!(load_jks(&bytes, b"wrong", Some(b"shield-key-pass"), None).is_err());
        // Wrong key password: SunKeyProtector checksum fails.
        assert!(matches!(
            load_jks(&bytes, b"shield-store-pass", Some(b"wrong"), None),
            Err(ApkError::BadKeystore { .. })
        ));
        // Key password omitted defaults to the store password, which
        // differs in this fixture, so decryption fails.
        assert!(load_jks(&bytes, b"shield-store-pass", None, None).is_err());
        // Unknown alias, and a trusted-cert alias is not a key entry.
        assert!(load_jks(
            &bytes,
            b"shield-store-pass",
            Some(b"shield-key-pass"),
            Some("missing"),
        )
        .is_err());
        assert!(load_jks(
            &bytes,
            b"shield-store-pass",
            Some(b"shield-key-pass"),
            Some("shield-ca"),
        )
        .is_err());
    }

    #[test]
    fn modified_utf8_decoding() {
        assert_eq!(decode_modified_utf8(b"alias").unwrap(), "alias");
        assert_eq!(decode_modified_utf8(&[0xc0, 0x80]).unwrap(), "\0");
        // U+1F600 as a surrogate pair of three-byte sequences.
        assert_eq!(
            decode_modified_utf8(&[0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80]).unwrap(),
            "\u{1f600}"
        );
        assert!(decode_modified_utf8(&[0x00]).is_err());
        assert!(decode_modified_utf8(&[0xf0, 0x9f, 0x98, 0x80]).is_err());
        assert!(decode_modified_utf8(&[0xc3]).is_err());
    }

    #[test]
    fn loads_encrypted_pkcs8_pem() {
        // Fixture password is `shield-key-pass` (PBES2/PBKDF2-
        // HMAC-SHA256/AES-256-CBC).
        let key = load_pem_with_password(
            TEST_CERT_PEM,
            TEST_KEY_ENCRYPTED_PEM,
            Some(b"shield-key-pass"),
        )
        .unwrap();
        let pem_key = load_pem(TEST_CERT_PEM, TEST_KEY_PKCS8_PEM).unwrap();
        assert_eq!(
            key.private_key.as_rsa().unwrap().modulus,
            pem_key.private_key.as_rsa().unwrap().modulus
        );
        // Wrong password fails decryption; no password is an
        // explicit UnsupportedKey, never a silent skip.
        assert!(
            load_pem_with_password(TEST_CERT_PEM, TEST_KEY_ENCRYPTED_PEM, Some(b"wrong")).is_err()
        );
        assert!(matches!(
            load_pem(TEST_CERT_PEM, TEST_KEY_ENCRYPTED_PEM),
            Err(ApkError::UnsupportedKey { .. })
        ));
    }

    #[test]
    fn loads_pkcs12_modern_and_legacy() {
        for bytes in [test_p12_bytes(), test_p12_legacy_bytes()] {
            let key = load_pkcs12(&bytes, b"shield-store-pass", None, Some("SHIELD-TEST")).unwrap();
            assert_eq!(key.private_key.as_rsa().unwrap().modulus.len(), 256);
            assert_eq!(key.certificates.len(), 1);
            let pem_key = load_pem(TEST_CERT_PEM, TEST_KEY_PKCS8_PEM).unwrap();
            assert_eq!(
                key.private_key.as_rsa().unwrap().modulus,
                pem_key.private_key.as_rsa().unwrap().modulus
            );
            assert_eq!(key.certificates, pem_key.certificates);
            // No alias: exactly one key bag, so it is selected.
            let key = load_pkcs12(&bytes, b"shield-store-pass", None, None).unwrap();
            assert_eq!(key.private_key.as_rsa().unwrap().modulus.len(), 256);
        }
    }

    #[test]
    fn rejects_pkcs12_wrong_password_alias_and_tamper() {
        for bytes in [test_p12_bytes(), test_p12_legacy_bytes()] {
            // Wrong store password fails the MAC check.
            assert!(matches!(
                load_pkcs12(&bytes, b"wrong", None, None),
                Err(ApkError::BadKeystore { .. })
            ));
            // Unknown alias.
            assert!(load_pkcs12(&bytes, b"shield-store-pass", None, Some("missing")).is_err());
            // Tampering anywhere in the AuthenticatedSafe breaks
            // the MAC (offset 40 is inside the content).
            let mut tampered = bytes.clone();
            tampered[40] ^= 1;
            assert!(load_pkcs12(&tampered, b"shield-store-pass", None, None).is_err());
            // Truncation is rejected.
            assert!(load_pkcs12(&bytes[..60], b"shield-store-pass", None, None).is_err());
        }
        assert!(load_pkcs12(b"not a keystore", b"x", None, None).is_err());
    }

    #[test]
    fn password_sources() {
        assert_eq!(
            PasswordSource::parse("pass:secret")
                .unwrap()
                .resolve()
                .unwrap(),
            b"secret"
        );
        std::env::set_var("SHIELD_TEST_PW", "from-env");
        assert_eq!(
            PasswordSource::parse("env:SHIELD_TEST_PW")
                .unwrap()
                .resolve()
                .unwrap(),
            b"from-env"
        );
        assert!(PasswordSource::parse("env:SHIELD_TEST_PW_MISSING_XYZ")
            .unwrap()
            .resolve()
            .is_err());
        let path = std::env::temp_dir().join("shield-test-pw.txt");
        std::fs::write(&path, "from-file\r\n").unwrap();
        let spec = format!("file:{}", path.display());
        assert_eq!(
            PasswordSource::parse(&spec).unwrap().resolve().unwrap(),
            b"from-file"
        );
        std::fs::remove_file(&path).ok();
        assert!(PasswordSource::parse("bogus").is_err());
        assert!(PasswordSource::parse("env:").is_err());
    }

    const EC_TEST_CERT_PEM: &str = include_str!("test_fixtures/ec_cert.pem.txt");
    const EC_TEST_KEY_PKCS8_PEM: &str = include_str!("test_fixtures/ec_key_pkcs8.pem.txt");
    const EC_TEST_KEY_SEC1_PEM: &str = include_str!("test_fixtures/ec_key_sec1.pem.txt");
    const EC_TEST_P12_B64: &str = include_str!("test_fixtures/ec_test.p12.b64.txt");

    #[test]
    fn load_ec_p256_pem_pkcs8_and_sec1_and_pkcs12() {
        let pkcs8_key = load_pem(EC_TEST_CERT_PEM, EC_TEST_KEY_PKCS8_PEM).unwrap();
        let sec1_key = load_pem(EC_TEST_CERT_PEM, EC_TEST_KEY_SEC1_PEM).unwrap();
        let ec1 = pkcs8_key.private_key.as_ec_p256().unwrap();
        let ec2 = sec1_key.private_key.as_ec_p256().unwrap();
        assert_eq!(ec1.scalar, ec2.scalar);
        assert_eq!(ec1.public_point, ec2.public_point);
        assert_eq!(ec1.public_point.len(), 65);
        assert_eq!(ec1.public_point[0], 0x04);

        let p12_bytes = base64_decode(EC_TEST_P12_B64).unwrap();
        let p12_key = load_pkcs12(&p12_bytes, b"testpass", None, None).unwrap();
        assert_eq!(
            p12_key.private_key.as_ec_p256().unwrap().public_point,
            ec1.public_point
        );
    }

    #[test]
    fn reject_mismatched_ec_and_rsa_cert() {
        let err = load_pem(TEST_CERT_PEM, EC_TEST_KEY_PKCS8_PEM).unwrap_err();
        assert!(matches!(err, ApkError::UnsupportedKey { .. }));
    }
}
