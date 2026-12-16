use super::*;

pub(super) fn random_u64() -> Result<u64, PipelineError> {
    use std::io::Read;
    let mut buf = [0u8; 8];
    let mut file = std::fs::File::open("/dev/urandom")
        .map_err(|e| message(format!("failed to open /dev/urandom for CSPRNG: {e}")))?;
    file.read_exact(&mut buf)
        .map_err(|e| message(format!("failed to read /dev/urandom for CSPRNG: {e}")))?;
    Ok(u64::from_le_bytes(buf))
}

/// Wrap one VMP section for the container. Bytecode, pool tables
/// and string blobs compress well, and the ciphertext that
/// follows is incompressible, so compression must happen before
/// encryption or the payload ships at plaintext size. The
/// envelope matches DEX_ENCRYPTED sections (flags = 1):
/// reserved u32 (0) | raw_size | compressed_size | crc32, then
/// the raw DEFLATE stream. Sections that do not shrink (tiny or
/// already-dense) stay plain with flags = 0.
pub(super) fn vmp_section(section_type: u16, raw: Vec<u8>) -> SectionInput {
    let compressed = deflate(&raw);
    if compressed.len() + 16 >= raw.len() {
        return SectionInput {
            section_type,
            flags: 0,
            plaintext: raw,
        };
    }
    let mut plaintext = Vec::with_capacity(16 + compressed.len());
    plaintext.extend_from_slice(&0u32.to_le_bytes());
    plaintext.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    plaintext.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    plaintext.extend_from_slice(&crc32(&raw).to_le_bytes());
    plaintext.extend_from_slice(&compressed);
    SectionInput {
        section_type,
        flags: 1,
        plaintext,
    }
}

/// SplitMix64 stream for deterministic derivation from one seed.
pub(super) fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Fast-mode root key, embedded identically in the precompiled
/// `libshield.so` (`runtime-native/include/shield/root_key.hpp`).
/// It is a generic per-product constant, not a per-package secret:
/// fast mode resists static decompilation and payload tampering,
/// and explicitly does not resist offline extraction against the
/// generic runtime library (see `docs/architecture.md` §3.2).
/// Hardened mode replaces it with a per-package key.
pub(crate) const FAST_MODE_ROOT_KEY: [u8; 32] = [
    0xe4, 0xbe, 0x6a, 0x80, 0xe8, 0x32, 0x97, 0xbd, 0xaf, 0x37, 0x6e, 0x49, 0xae, 0xa4, 0x2e, 0x9e,
    0x6a, 0x77, 0xc9, 0x09, 0x08, 0xda, 0x1e, 0x88, 0xa3, 0x19, 0x19, 0x0f, 0xfb, 0x8e, 0xba, 0x7b,
];

/// Payload session key: SHA-256(root_key || container_salt). The
/// device runtime derives the same key from its embedded root key
/// and the salt in the SHLD file header, so no key material is
/// stored in the APK. Certificate binding is a hardened-mode /
/// RASP concern and is not part of fast-mode derivation.
pub(super) fn derive_payload_key(salt: &[u8; 4]) -> [u8; 32] {
    let mut material = Vec::with_capacity(36);
    material.extend_from_slice(&FAST_MODE_ROOT_KEY);
    material.extend_from_slice(salt);
    sha256(&material)
}
