//! Error type shared by the `shield-apk` modules.

use std::fmt;

/// Errors returned by APK parsing, alignment, audit, and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApkError {
    /// Input is too short to contain the structure being parsed.
    Truncated { offset: usize },
    /// No End of Central Directory record with a matching comment length.
    EocdNotFound,
    /// A ZIP structure carries an unexpected signature.
    BadSignature { offset: usize, found: u32 },
    /// Multi-disk ZIP archives are not valid APKs.
    MultiDisk,
    /// ZIP64 structures are rejected; APK entries must fit classic ZIP.
    Zip64Unsupported,
    /// An entry uses the encryption flag bit.
    EncryptedEntry { name: String },
    /// Central Directory extends past the End of Central Directory.
    CentralDirectoryOutOfBounds,
    /// Entry count in the EOCD disagrees with the Central Directory.
    EntryCountMismatch { eocd: u16, parsed: usize },
    /// A local file header disagrees with its Central Directory record.
    LocalHeaderMismatch { name: String },
    /// Entry data range extends past the Central Directory.
    EntryDataOutOfBounds { name: String },
    /// Entry name is not valid UTF-8.
    BadEntryName { offset: usize },
    /// Duplicate entry name in the Central Directory.
    DuplicateEntry { name: String },
    /// Local header `extra` field has a malformed non-zero tail.
    BadExtraField { name: String },
    /// Alignment padding would overflow the `u16` extra length.
    AlignmentOverflow { name: String },
    /// ELF input is not a 64-bit little-endian ELF object.
    BadElf { reason: &'static str },
    /// APK Signing Block is present but malformed.
    BadSigningBlock { reason: &'static str },
    /// A length-prefixed structure inside a signing block is malformed.
    BadSignerData { reason: &'static str },
    /// Signature algorithm is recognized but not verifiable in this build.
    UnsupportedSignatureAlgorithm(u32),
    /// Content digest in signed data does not match the recomputed digest.
    ContentDigestMismatch,
    /// Signature does not verify over the signed data.
    SignatureVerificationFailed,
    /// Signer public key does not match the leaf certificate public key.
    PublicKeyMismatch,
    /// v2 anti-rollback attribute is missing or wrong while v3 is present.
    AntiRollbackViolation,
    /// No v2 or v3 signer block was found.
    NoSignatureBlock,
    /// Keystore / PEM material is malformed or inconsistent.
    BadKeystore { reason: &'static str },
    /// Key type or container is recognized but not supported yet.
    UnsupportedKey { reason: &'static str },
    /// Password source (`env:` / `file:` / `pass:`) could not be read.
    PasswordSource { reason: &'static str },
    /// A DEFLATE stream is malformed or size-inconsistent.
    BadDeflate { reason: &'static str },
    /// Repacking input violates a workspace invariant (duplicate or
    /// missing entry, unsupported compression, size overflow).
    BadWorkspace { reason: String },
    /// Binary `AndroidManifest.xml` cannot be parsed or rewritten
    /// (manifest rewriting for DEX extraction).
    BadManifest { reason: String },
}

impl fmt::Display for ApkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApkError::Truncated { offset } => write!(f, "truncated APK at offset {offset}"),
            ApkError::EocdNotFound => write!(f, "ZIP end of central directory not found"),
            ApkError::BadSignature { offset, found } => {
                write!(f, "bad ZIP signature {found:#010x} at offset {offset}")
            }
            ApkError::MultiDisk => write!(f, "multi-disk ZIP archives are not supported"),
            ApkError::Zip64Unsupported => write!(f, "ZIP64 archives are not supported"),
            ApkError::EncryptedEntry { name } => write!(f, "entry {name} is encrypted"),
            ApkError::CentralDirectoryOutOfBounds => {
                write!(f, "central directory extends past end of central directory")
            }
            ApkError::EntryCountMismatch { eocd, parsed } => {
                write!(f, "EOCD entry count {eocd} != parsed {parsed}")
            }
            ApkError::LocalHeaderMismatch { name } => {
                write!(
                    f,
                    "local header disagrees with central directory for {name}"
                )
            }
            ApkError::EntryDataOutOfBounds { name } => {
                write!(f, "entry data for {name} extends past central directory")
            }
            ApkError::BadEntryName { offset } => {
                write!(f, "entry name at offset {offset} is not valid UTF-8")
            }
            ApkError::DuplicateEntry { name } => write!(f, "duplicate entry {name}"),
            ApkError::BadExtraField { name } => {
                write!(f, "malformed extra field tail for {name}")
            }
            ApkError::AlignmentOverflow { name } => {
                write!(f, "alignment padding overflows extra field for {name}")
            }
            ApkError::BadElf { reason } => write!(f, "bad ELF object: {reason}"),
            ApkError::BadSigningBlock { reason } => {
                write!(f, "bad APK signing block: {reason}")
            }
            ApkError::BadSignerData { reason } => write!(f, "bad signer data: {reason}"),
            ApkError::UnsupportedSignatureAlgorithm(id) => {
                write!(f, "unsupported signature algorithm {id:#010x}")
            }
            ApkError::ContentDigestMismatch => write!(f, "content digest mismatch"),
            ApkError::SignatureVerificationFailed => {
                write!(f, "signature verification failed")
            }
            ApkError::PublicKeyMismatch => {
                write!(f, "signer public key does not match leaf certificate")
            }
            ApkError::AntiRollbackViolation => {
                write!(f, "v2 anti-rollback attribute missing or invalid")
            }
            ApkError::NoSignatureBlock => write!(f, "no v2/v3 signature block found"),
            ApkError::BadKeystore { reason } => write!(f, "bad keystore: {reason}"),
            ApkError::UnsupportedKey { reason } => write!(f, "unsupported key: {reason}"),
            ApkError::PasswordSource { reason } => {
                write!(f, "password source error: {reason}")
            }
            ApkError::BadDeflate { reason } => {
                write!(f, "bad deflate stream: {reason}")
            }
            ApkError::BadWorkspace { reason } => {
                write!(f, "bad APK workspace: {reason}")
            }
            ApkError::BadManifest { reason } => {
                write!(f, "bad AndroidManifest.xml: {reason}")
            }
        }
    }
}

impl std::error::Error for ApkError {}

pub(crate) fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, ApkError> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or(ApkError::Truncated { offset })?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

pub(crate) fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, ApkError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(ApkError::Truncated { offset })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub(crate) fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, ApkError> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or(ApkError::Truncated { offset })?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(slice);
    Ok(u64::from_le_bytes(buf))
}
