//! SHLD TLV binary container serialization, AEAD encryption, and verified decryption.

use crate::crypto::{
    chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, derive_section_nonce, CryptoError,
    KEY_SIZE, NONCE_SIZE, TAG_SIZE,
};
use crate::shld::isa;
use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerError {
    Truncated,
    InvalidMagic,
    UnsupportedVersion(u16),
    UnsupportedCrypto(u8),
    MalformedHeader,
    MalformedDirectory,
    SizeMismatch { raw_size: u32, enc_size: u32 },
    TooManySections(usize),
    SectionTooLarge,
    Crypto(CryptoError),
}

impl fmt::Display for ContainerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "SHLD container is truncated"),
            Self::InvalidMagic => write!(f, "invalid SHLD magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SHLD version: {v}"),
            Self::UnsupportedCrypto(id) => write!(f, "unsupported SHLD crypto_id: {id}"),
            Self::MalformedHeader => write!(f, "malformed SHLD header"),
            Self::MalformedDirectory => write!(f, "malformed SHLD section directory"),
            Self::SizeMismatch { raw_size, enc_size } => {
                write!(f, "SHLD size mismatch: raw={raw_size}, enc={enc_size}")
            }
            Self::TooManySections(n) => write!(f, "too many SHLD sections: {n}"),
            Self::SectionTooLarge => write!(f, "SHLD section exceeds u32 limits"),
            Self::Crypto(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ContainerError {}

impl From<CryptoError> for ContainerError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShldHeader {
    pub version: u16,
    pub flags: u16,
    pub section_count: u16,
    pub reserved: u16,
    pub base_nonce: [u8; NONCE_SIZE],
    pub salt: [u8; 4],
    pub header_flags: u32,
}

impl ShldHeader {
    #[must_use]
    pub fn new(base_nonce: [u8; NONCE_SIZE], salt: [u8; 4], flags: u16, header_flags: u32) -> Self {
        Self {
            version: isa::container::FORMAT_VERSION,
            flags,
            section_count: 0,
            reserved: 0,
            base_nonce,
            salt,
            header_flags,
        }
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; isa::container::HEADER_SIZE] {
        let mut buf = [0u8; isa::container::HEADER_SIZE];
        buf[0..4].copy_from_slice(&isa::container::MAGIC);
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6..8].copy_from_slice(&self.flags.to_le_bytes());
        buf[8..10].copy_from_slice(&self.section_count.to_le_bytes());
        buf[10..12].copy_from_slice(&self.reserved.to_le_bytes());
        buf[12..24].copy_from_slice(&self.base_nonce);
        buf[24..28].copy_from_slice(&self.salt);
        buf[28..32].copy_from_slice(&self.header_flags.to_le_bytes());
        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContainerError> {
        if bytes.len() < isa::container::HEADER_SIZE {
            return Err(ContainerError::Truncated);
        }
        if bytes[0..4] != isa::container::MAGIC {
            return Err(ContainerError::InvalidMagic);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != isa::container::FORMAT_VERSION {
            return Err(ContainerError::UnsupportedVersion(version));
        }
        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        let section_count = u16::from_le_bytes([bytes[8], bytes[9]]);
        let reserved = u16::from_le_bytes([bytes[10], bytes[11]]);
        if reserved != 0 {
            return Err(ContainerError::MalformedHeader);
        }
        let mut base_nonce = [0u8; NONCE_SIZE];
        base_nonce.copy_from_slice(&bytes[12..24]);
        let mut salt = [0u8; 4];
        salt.copy_from_slice(&bytes[24..28]);
        let header_flags = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);

        Ok(Self {
            version,
            flags,
            section_count,
            reserved,
            base_nonce,
            salt,
            header_flags,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionDirectoryEntry {
    pub section_type: u16,
    pub crypto_id: u8,
    pub flags: u8,
    pub offset: u32,
    pub raw_size: u32,
    pub enc_size: u32,
    pub auth_tag: [u8; TAG_SIZE],
}

impl SectionDirectoryEntry {
    #[must_use]
    pub fn aad_prefix(&self) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[0..2].copy_from_slice(&self.section_type.to_le_bytes());
        buf[2] = self.crypto_id;
        buf[3] = self.flags;
        buf[4..8].copy_from_slice(&self.offset.to_le_bytes());
        buf[8..12].copy_from_slice(&self.raw_size.to_le_bytes());
        buf[12..16].copy_from_slice(&self.enc_size.to_le_bytes());
        buf
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; isa::container::SECTION_DIRECTORY_ENTRY_SIZE] {
        let mut buf = [0u8; isa::container::SECTION_DIRECTORY_ENTRY_SIZE];
        buf[0..16].copy_from_slice(&self.aad_prefix());
        buf[16..32].copy_from_slice(&self.auth_tag);
        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContainerError> {
        if bytes.len() < isa::container::SECTION_DIRECTORY_ENTRY_SIZE {
            return Err(ContainerError::Truncated);
        }
        let section_type = u16::from_le_bytes([bytes[0], bytes[1]]);
        let crypto_id = bytes[2];
        let flags = bytes[3];
        let offset = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let raw_size = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let enc_size = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mut auth_tag = [0u8; TAG_SIZE];
        auth_tag.copy_from_slice(&bytes[16..32]);

        Ok(Self {
            section_type,
            crypto_id,
            flags,
            offset,
            raw_size,
            enc_size,
            auth_tag,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionInput {
    pub section_type: u16,
    pub flags: u8,
    pub plaintext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedSection {
    pub section_type: u16,
    pub flags: u8,
    pub plaintext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedContainer {
    pub header: ShldHeader,
    pub sections: Vec<DecryptedSection>,
}

impl DecryptedContainer {
    #[must_use]
    pub fn find_section(&self, section_type: u16) -> Option<&DecryptedSection> {
        self.sections
            .iter()
            .find(|section| section.section_type == section_type)
    }
}

fn build_section_aad(
    header_bytes: &[u8; isa::container::HEADER_SIZE],
    entry_prefix: &[u8; 16],
) -> [u8; 48] {
    let mut aad = [0u8; 48];
    aad[0..32].copy_from_slice(header_bytes);
    aad[32..48].copy_from_slice(entry_prefix);
    aad
}

/// Serializes and encrypts a complete SHLD container using per-section derived
/// nonces and AAD (`header[0..32] || directory_entry[0..16]`).
pub fn encode_container(
    mut header: ShldHeader,
    sections: &[SectionInput],
    key: &[u8; KEY_SIZE],
) -> Result<Vec<u8>, ContainerError> {
    let section_count = u16::try_from(sections.len())
        .map_err(|_| ContainerError::TooManySections(sections.len()))?;
    header.version = isa::container::FORMAT_VERSION;
    header.section_count = section_count;
    header.reserved = 0;

    let header_bytes = header.to_bytes();
    let dir_size = sections.len() * isa::container::SECTION_DIRECTORY_ENTRY_SIZE;
    let total_prefix = isa::container::HEADER_SIZE
        .checked_add(dir_size)
        .ok_or(ContainerError::SectionTooLarge)?;

    let mut current_offset =
        u32::try_from(total_prefix).map_err(|_| ContainerError::SectionTooLarge)?;

    let mut total_payload_len = 0usize;
    for section in sections {
        total_payload_len = total_payload_len
            .checked_add(section.plaintext.len())
            .ok_or(ContainerError::SectionTooLarge)?;
    }

    let total_len = total_prefix
        .checked_add(total_payload_len)
        .ok_or(ContainerError::SectionTooLarge)?;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&header_bytes);

    let mut encrypted_payloads = Vec::with_capacity(total_payload_len);
    for (idx, section) in sections.iter().enumerate() {
        let raw_size =
            u32::try_from(section.plaintext.len()).map_err(|_| ContainerError::SectionTooLarge)?;
        let enc_size = raw_size;
        let mut entry = SectionDirectoryEntry {
            section_type: section.section_type,
            crypto_id: isa::crypto::ALGORITHM_ID,
            flags: section.flags,
            offset: current_offset,
            raw_size,
            enc_size,
            auth_tag: [0u8; TAG_SIZE],
        };
        let aad = build_section_aad(&header_bytes, &entry.aad_prefix());
        let nonce = derive_section_nonce(&header.base_nonce, idx as u32);
        let (ciphertext, tag) =
            chacha20_poly1305_encrypt(key, &nonce, &aad, &section.plaintext);
        debug_assert_eq!(ciphertext.len(), section.plaintext.len());
        entry.auth_tag = tag;

        out.extend_from_slice(&entry.to_bytes());
        encrypted_payloads.extend_from_slice(&ciphertext);

        current_offset = current_offset
            .checked_add(enc_size)
            .ok_or(ContainerError::SectionTooLarge)?;
    }

    out.extend_from_slice(&encrypted_payloads);
    Ok(out)
}

/// Parses, verifies AAD + Poly1305 tags, and decrypts all sections of a SHLD container.
pub fn decode_and_decrypt_container(
    data: &[u8],
    key: &[u8; KEY_SIZE],
) -> Result<DecryptedContainer, ContainerError> {
    let header = ShldHeader::from_bytes(data)?;
    let header_bytes: [u8; isa::container::HEADER_SIZE] = data[0..isa::container::HEADER_SIZE]
        .try_into()
        .expect("header length verified");

    let section_count = header.section_count as usize;
    let dir_size = section_count
        .checked_mul(isa::container::SECTION_DIRECTORY_ENTRY_SIZE)
        .ok_or(ContainerError::MalformedDirectory)?;
    let dir_end = isa::container::HEADER_SIZE
        .checked_add(dir_size)
        .ok_or(ContainerError::MalformedDirectory)?;
    if data.len() < dir_end {
        return Err(ContainerError::Truncated);
    }

    let mut sections = Vec::with_capacity(section_count);
    for idx in 0..section_count {
        let entry_start =
            isa::container::HEADER_SIZE + idx * isa::container::SECTION_DIRECTORY_ENTRY_SIZE;
        let entry_slice =
            &data[entry_start..entry_start + isa::container::SECTION_DIRECTORY_ENTRY_SIZE];
        let entry = SectionDirectoryEntry::from_bytes(entry_slice)?;

        if entry.crypto_id != isa::crypto::ALGORITHM_ID {
            return Err(ContainerError::UnsupportedCrypto(entry.crypto_id));
        }
        if entry.raw_size != entry.enc_size {
            return Err(ContainerError::SizeMismatch {
                raw_size: entry.raw_size,
                enc_size: entry.enc_size,
            });
        }

        let offset = entry.offset as usize;
        let enc_size = entry.enc_size as usize;
        let end = offset
            .checked_add(enc_size)
            .ok_or(ContainerError::MalformedDirectory)?;
        if offset < dir_end || end > data.len() {
            return Err(ContainerError::MalformedDirectory);
        }

        let entry_prefix: [u8; 16] = entry_slice[0..16].try_into().expect("16-byte prefix");
        let aad = build_section_aad(&header_bytes, &entry_prefix);
        let nonce = derive_section_nonce(&header.base_nonce, idx as u32);
        let plaintext = chacha20_poly1305_decrypt(
            key,
            &nonce,
            &aad,
            &data[offset..end],
            &entry.auth_tag,
        )?;

        sections.push(DecryptedSection {
            section_type: entry.section_type,
            flags: entry.flags,
            plaintext,
        });
    }

    Ok(DecryptedContainer { header, sections })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_aad_tamper_detection() {
        let key = [0x42u8; KEY_SIZE];
        let header = ShldHeader::new([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], *b"TEST", 0x0003, 7);
        let sections = vec![
            SectionInput {
                section_type: isa::section::VMP_ISA,
                flags: 0,
                plaintext: vec![0xAA; 256],
            },
            SectionInput {
                section_type: isa::section::VMP_POOLS,
                flags: 1,
                plaintext: vec![0xBB; 48],
            },
        ];

        let encoded = encode_container(header, &sections, &key).unwrap();
        let decoded = decode_and_decrypt_container(&encoded, &key).unwrap();
        assert_eq!(decoded.sections.len(), 2);
        assert_eq!(decoded.sections[0].plaintext, vec![0xAA; 256]);
        assert_eq!(decoded.sections[1].plaintext, vec![0xBB; 48]);

        // Tampering header flags (in AAD) must fail authentication.
        let mut tampered_header = encoded.clone();
        tampered_header[6] ^= 0x01;
        assert_eq!(
            decode_and_decrypt_container(&tampered_header, &key),
            Err(ContainerError::Crypto(CryptoError::AuthenticationFailed))
        );

        // Tampering directory flags (in AAD) must fail authentication.
        let mut tampered_dir = encoded.clone();
        tampered_dir[35] ^= 0x01;
        assert_eq!(
            decode_and_decrypt_container(&tampered_dir, &key),
            Err(ContainerError::Crypto(CryptoError::AuthenticationFailed))
        );
    }
    #[test]
    fn encrypted_dex_sections_roundtrip_in_order() {
        // One DEX_ENCRYPTED section per extracted secondary DEX:
        // type and flags survive the round trip, order is kept,
        // and the VMP sections coexist in the same container.
        let key = [0x24u8; KEY_SIZE];
        let header = ShldHeader::new([9u8; 12], *b"DEX1", 0, 0);
        let dex_plain = |index: u32, fill: u8| {
            let mut plain = Vec::new();
            plain.extend_from_slice(&index.to_le_bytes());
            plain.extend_from_slice(&64u32.to_le_bytes());
            plain.extend_from_slice(&32u32.to_le_bytes());
            plain.extend_from_slice(&0xdead_beefu32.to_le_bytes());
            plain.extend_from_slice(&[fill; 32]);
            plain
        };
        let sections = vec![
            SectionInput {
                section_type: isa::section::VMP_ISA,
                flags: 0,
                plaintext: vec![0xAA; 256],
            },
            SectionInput {
                section_type: isa::section::DEX_ENCRYPTED,
                flags: 1,
                plaintext: dex_plain(2, 0x11),
            },
            SectionInput {
                section_type: isa::section::DEX_ENCRYPTED,
                flags: 1,
                plaintext: dex_plain(3, 0x22),
            },
        ];
        let encoded = encode_container(header, &sections, &key).unwrap();
        let decoded = decode_and_decrypt_container(&encoded, &key).unwrap();
        assert_eq!(decoded.sections.len(), 3);
        let dex_sections: Vec<&DecryptedSection> = decoded
            .sections
            .iter()
            .filter(|s| s.section_type == isa::section::DEX_ENCRYPTED)
            .collect();
        assert_eq!(dex_sections.len(), 2);
        assert!(dex_sections.iter().all(|s| s.flags == 1));
        assert_eq!(dex_sections[0].plaintext, dex_plain(2, 0x11));
        assert_eq!(dex_sections[1].plaintext, dex_plain(3, 0x22));
        // A flipped ciphertext byte in a DEX section fails AEAD.
        let mut tampered = encoded.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            decode_and_decrypt_container(&tampered, &key),
            Err(ContainerError::Crypto(CryptoError::AuthenticationFailed))
        );
    }

}
