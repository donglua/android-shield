//! Keystore loading and password sources, per `docs/shield-apk.md`
//! section 5.
//!
//! Implemented: PEM certificate chain + unencrypted PKCS#8 / PKCS#1
//! RSA private key, and `env:` / `file:` / `pass:` password sources.
//! Encrypted PKCS#8, PKCS#12, and JKS containers are recognized and
//! rejected with [`ApkError::UnsupportedKey`] until their work
//! packages land; nothing here pretends to have loaded them.
//!
//! Passwords and private-key bytes are never logged, and key
//! material is overwritten on drop.

use crate::der::{der_children, der_integer_bytes, read_der};
use crate::error::ApkError;
use crate::verify::{certificate_spki, rsa_public_key};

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

/// A loaded signing identity: private key plus certificate chain
/// (leaf first) and the leaf SubjectPublicKeyInfo.
pub struct SigningKey {
    pub private_key: RsaPrivateKey,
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

fn base64_decode(text: &str) -> Result<Vec<u8>, ApkError> {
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
    Ok(key)
}

fn parse_pkcs8_rsa(der: &[u8]) -> Result<RsaPrivateKey, ApkError> {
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
    if oid.tag != 0x06 || oid.content != RSA_ENCRYPTION_OID {
        return Err(ApkError::UnsupportedKey {
            reason: "only RSA private keys are supported for signing",
        });
    }
    if fields[2].tag != 0x04 {
        return Err(bad);
    }
    parse_pkcs1_rsa(fields[2].content)
}

/// Load a signing identity from PEM text: certificate chain (leaf
/// first, one or more `CERTIFICATE` blocks) and one unencrypted
/// `PRIVATE KEY` (PKCS#8) or `RSA PRIVATE KEY` (PKCS#1) block.
/// The key modulus must match the leaf certificate.
pub fn load_pem(certificate_pem: &str, key_pem: &str) -> Result<SigningKey, ApkError> {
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
            "PRIVATE KEY" => private_key = Some(parse_pkcs8_rsa(der)?),
            "RSA PRIVATE KEY" => private_key = Some(parse_pkcs1_rsa(der)?),
            "ENCRYPTED PRIVATE KEY" => {
                return Err(ApkError::UnsupportedKey {
                    reason: "encrypted PKCS#8 keys are not supported yet",
                })
            }
            _ => {}
        }
    }
    let private_key = private_key.ok_or(ApkError::BadKeystore {
        reason: "no PRIVATE KEY block in key PEM",
    })?;

    let public_key_spki = certificate_spki(&certificates[0])
        .map_err(|_| ApkError::BadKeystore {
            reason: "malformed leaf certificate",
        })?
        .to_vec();
    let (cert_modulus, cert_exponent) =
        rsa_public_key(&public_key_spki).map_err(|_| ApkError::UnsupportedKey {
            reason: "leaf certificate does not carry an RSA public key",
        })?;
    if cert_modulus != private_key.modulus || cert_exponent != private_key.public_exponent {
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

#[cfg(test)]
pub(crate) mod test_support {
    // Test-only RSA-2048 key and self-signed certificate generated for
    // these fixtures. Never use for real signing.
    pub const TEST_CERT_PEM: &str = include_str!("test_fixtures/cert.pem.txt");
    pub const TEST_KEY_PKCS8_PEM: &str = include_str!("test_fixtures/key_pkcs8.pem.txt");
    pub const TEST_KEY_PKCS1_PEM: &str = include_str!("test_fixtures/key_pkcs1.pem.txt");
    pub const TEST_KEY_ENCRYPTED_PEM: &str = include_str!("test_fixtures/key_enc.pem.txt");
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    #[test]
    fn loads_pkcs8_and_pkcs1_pem() {
        for key_pem in [TEST_KEY_PKCS8_PEM, TEST_KEY_PKCS1_PEM] {
            let key = load_pem(TEST_CERT_PEM, key_pem).unwrap();
            assert_eq!(key.private_key.modulus.len(), 256);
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
}
