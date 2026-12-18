use super::*;

pub(super) fn random_bytes<const N: usize>() -> Result<[u8; N], PipelineError> {
    use std::io::Read;
    let mut buf = [0u8; N];
    let mut file = std::fs::File::open("/dev/urandom")
        .map_err(|e| message(format!("failed to open /dev/urandom for CSPRNG: {e}")))?;
    file.read_exact(&mut buf)
        .map_err(|e| message(format!("failed to read /dev/urandom for CSPRNG: {e}")))?;
    Ok(buf)
}

pub(super) fn random_u64() -> Result<u64, PipelineError> {
    Ok(u64::from_le_bytes(random_bytes::<8>()?))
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
pub(super) fn derive_payload_key_with_root(root_key: &[u8; 32], salt: &[u8; 4]) -> [u8; 32] {
    let mut material = Vec::with_capacity(36);
    material.extend_from_slice(root_key);
    material.extend_from_slice(salt);
    sha256(&material)
}

pub(super) fn derive_payload_key(salt: &[u8; 4]) -> [u8; 32] {
    derive_payload_key_with_root(&FAST_MODE_ROOT_KEY, salt)
}

pub(super) const KEY_SLOT_SIZE: usize = 112;
pub(super) const KEY_SLOT_SENTINEL: [u8; 16] = [
    b'S', b'H', b'L', b'D', b'_', b'K', b'S', b'L', b'O', b'T', b'_', b'V', b'1', 0, 0, 0,
];

pub(super) fn private_pepper_digest() -> [u8; 32] {
    match std::env::var("SHIELD_PRIVATE_PEPPER") {
        Ok(val) if !val.is_empty() => {
            let mut buf = Vec::with_capacity(14 + val.len());
            buf.extend_from_slice(b"SHLD_PEPPER_V1");
            buf.extend_from_slice(val.as_bytes());
            sha256(&buf)
        }
        _ => [0u8; 32],
    }
}

pub(super) fn build_obfuscated_key_slot(
    master_key: &[u8; 32],
    pepper_digest: &[u8; 32],
) -> Result<[u8; KEY_SLOT_SIZE], PipelineError> {
    let mut nonce = random_bytes::<16>()?;
    if nonce == KEY_SLOT_SENTINEL {
        nonce[0] ^= 0xff;
    }
    let share_a = random_bytes::<32>()?;
    let share_b = random_bytes::<32>()?;
    let mut slot = [0u8; KEY_SLOT_SIZE];
    slot[..16].copy_from_slice(&nonce);
    slot[16..48].copy_from_slice(&share_a);
    slot[48..80].copy_from_slice(&share_b);
    for i in 0..32 {
        let masked = master_key[i] ^ share_a[i] ^ pepper_digest[i];
        let rot = u32::from((nonce[i & 15] ^ share_b[i]) & 7);
        let rotated = masked.rotate_left(rot);
        let add_mask = share_b[i] ^ nonce[(i + 5) & 15];
        slot[80 + i] = rotated.wrapping_add(add_mask);
    }
    Ok(slot)
}

#[cfg(test)]
pub(super) fn reconstruct_key_from_slot(
    slot: &[u8; KEY_SLOT_SIZE],
    pepper_digest: &[u8; 32],
) -> [u8; 32] {
    let nonce = &slot[..16];
    let share_a = &slot[16..48];
    let share_b = &slot[48..80];
    let share_c = &slot[80..112];
    let mut key = [0u8; 32];
    for i in 0..32 {
        let add_mask = share_b[i] ^ nonce[(i + 5) & 15];
        let rotated = share_c[i].wrapping_sub(add_mask);
        let rot = u32::from((nonce[i & 15] ^ share_b[i]) & 7);
        let masked = rotated.rotate_right(rot);
        key[i] = masked ^ share_a[i] ^ pepper_digest[i];
    }
    key
}

fn find_key_slot(so_bytes: &[u8]) -> Option<usize> {
    // The unpatched slot is sentinel || 96 zero bytes. Requiring the zero
    // tail avoids matching a standalone sentinel constant elsewhere in
    // .rodata (e.g. the comparison copy in root_key.cpp), which would
    // patch the wrong bytes and leave the real slot unpatched.
    so_bytes
        .windows(KEY_SLOT_SIZE)
        .position(|w| w[..16] == KEY_SLOT_SENTINEL && w[16..].iter().all(|&b| b == 0))
}

pub(super) const PEPPER_FP_SIZE: usize = 24;
pub(super) const PEPPER_FP_SENTINEL: [u8; 16] = [
    b'S', b'H', b'L', b'D', b'_', b'P', b'F', b'P', b'_', b'V', b'1', 0, 0, 0, 0, 0,
];

pub(super) fn pepper_fingerprint(pepper_digest: &[u8; 32]) -> [u8; 8] {
    let mut buf = [0u8; 15 + 32];
    buf[..15].copy_from_slice(b"SHLD_PFP_TAG_V1");
    buf[15..].copy_from_slice(pepper_digest);
    let digest = sha256(&buf);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&digest[..8]);
    tag
}

pub(super) fn find_pepper_fingerprint(so_bytes: &[u8]) -> Option<[u8; 8]> {
    let offset = so_bytes
        .windows(PEPPER_FP_SIZE)
        .position(|w| w[..16] == PEPPER_FP_SENTINEL)?;
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&so_bytes[offset + 16..offset + PEPPER_FP_SIZE]);
    Some(tag)
}

/// Verify that `lib/<abi>/libshield.so` was built with the same
/// `SHIELD_PRIVATE_PEPPER` as the current CLI invocation. Returns:
/// - `Ok(true)` when the marker is present and matches,
/// - `Ok(false)` when a legacy static-key `.so` (no patchable key slot) has no
///   fingerprint marker,
/// - `Err(...)` when a patchable-key-slot `.so` lacks the fingerprint marker
///   (fail-closed), or when the marker is present and mismatches.
pub(super) fn verify_pepper_fingerprint(
    abi: &str,
    so_bytes: &[u8],
    expected_pepper_digest: &[u8; 32],
) -> Result<bool, PipelineError> {
    let Some(actual) = find_pepper_fingerprint(so_bytes) else {
        if has_patchable_key_slot(so_bytes) {
            return Err(message(format!(
                "lib/{abi}/libshield.so has a patchable key slot but is missing the SHLD_PFP_V1 pepper fingerprint marker; rebuild with the latest scripts/build-native.sh"
            )));
        }
        return Ok(false);
    };
    let expected = pepper_fingerprint(expected_pepper_digest);
    if actual != expected {
        return Err(message(format!(
            "SHIELD_PRIVATE_PEPPER mismatch for lib/{abi}/libshield.so: the native library              was built with a different pepper (or unset vs set) than this CLI run"
        )));
    }
    Ok(true)
}

pub(super) fn has_patchable_key_slot(so_bytes: &[u8]) -> bool {
    find_key_slot(so_bytes).is_some()
}

pub(super) fn patch_libshield_key_slot(
    so_bytes: &mut [u8],
    master_key: &[u8; 32],
    pepper_digest: &[u8; 32],
) -> Result<bool, PipelineError> {
    let Some(offset) = find_key_slot(so_bytes) else {
        return Ok(false);
    };
    let slot = build_obfuscated_key_slot(master_key, pepper_digest)?;
    so_bytes[offset..offset + KEY_SLOT_SIZE].copy_from_slice(&slot);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_apk_csprng_key_and_obfuscated_slot_roundtrip_and_uniqueness() {
        let key1 = random_bytes::<32>().unwrap();
        let key2 = random_bytes::<32>().unwrap();
        assert_ne!(key1, key2);
        assert_ne!(key1, FAST_MODE_ROOT_KEY);

        let pepper = sha256(b"SHLD_PEPPER_V1release-secret");
        let slot1 = build_obfuscated_key_slot(&key1, &pepper).unwrap();
        let slot2 = build_obfuscated_key_slot(&key1, &pepper).unwrap();
        // Same key produces distinct obfuscated shares each run.
        assert_ne!(slot1, slot2);
        assert_ne!(&slot1[..16], &KEY_SLOT_SENTINEL);
        assert_eq!(reconstruct_key_from_slot(&slot1, &pepper), key1);
        assert_eq!(reconstruct_key_from_slot(&slot2, &pepper), key1);
        // Wrong pepper cannot reconstruct the master key.
        assert_ne!(reconstruct_key_from_slot(&slot1, &[0u8; 32]), key1);

        let mut mock_elf = vec![0u8; 256];
        mock_elf[64..64 + 16].copy_from_slice(&KEY_SLOT_SENTINEL);
        assert!(has_patchable_key_slot(&mock_elf));
        assert!(patch_libshield_key_slot(&mut mock_elf, &key1, &pepper).unwrap());
        assert!(!has_patchable_key_slot(&mock_elf));
        let patched: [u8; KEY_SLOT_SIZE] = mock_elf[64..64 + KEY_SLOT_SIZE].try_into().unwrap();
        assert_eq!(reconstruct_key_from_slot(&patched, &pepper), key1);
    }

    #[test]
    fn pepper_fingerprint_verification_catches_mismatch() {
        let zero = [0u8; 32];
        let pepper = sha256(b"SHLD_PEPPER_V1test-pepper");
        let zero_tag = pepper_fingerprint(&zero);
        assert_eq!(
            zero_tag,
            [0x2b, 0xd6, 0x46, 0x0f, 0x07, 0x63, 0x4d, 0x3d]
        );
        let pepper_tag = pepper_fingerprint(&pepper);
        assert_ne!(zero_tag, pepper_tag);

        let mut so = vec![0u8; 128];
        // Older .so without marker passes as Ok(false).
        assert_eq!(verify_pepper_fingerprint("arm64-v8a", &so, &pepper).unwrap(), false);

        // Embed peppered marker.
        so[32..32 + 16].copy_from_slice(&PEPPER_FP_SENTINEL);
        so[32 + 16..32 + 24].copy_from_slice(&pepper_tag);
        assert_eq!(verify_pepper_fingerprint("arm64-v8a", &so, &pepper).unwrap(), true);
        // Mismatched pepper (including unset/zero vs peppered) fails fast.
        let err = verify_pepper_fingerprint("arm64-v8a", &so, &zero).unwrap_err();
        assert!(err.to_string().contains("arm64-v8a"));
        assert!(err.to_string().contains("SHIELD_PRIVATE_PEPPER"));

        // Embed zero-pepper marker and check set pepper fails fast.
        so[32 + 16..32 + 24].copy_from_slice(&zero_tag);
        assert_eq!(verify_pepper_fingerprint("armeabi-v7a", &so, &zero).unwrap(), true);
        let err2 = verify_pepper_fingerprint("armeabi-v7a", &so, &pepper).unwrap_err();
        assert!(err2.to_string().contains("armeabi-v7a"));
    }

    #[test]
    fn patchable_key_slot_requires_pepper_fingerprint_marker() {
        let zero = [0u8; 32];
        let pepper = sha256(b"SHLD_PEPPER_V1test-pepper");
        let pepper_tag = pepper_fingerprint(&pepper);

        let mut so = vec![0u8; 256];
        so[64..64 + 16].copy_from_slice(&KEY_SLOT_SENTINEL);
        assert!(has_patchable_key_slot(&so));

        // Patchable key slot + missing SHLD_PFP_V1 marker fails closed.
        let err = verify_pepper_fingerprint("arm64-v8a", &so, &pepper).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("arm64-v8a"));
        assert!(msg.contains("SHLD_PFP_V1"));
        assert!(msg.contains("scripts/build-native.sh"));

        // Patchable key slot + matching marker passes.
        so[192..192 + 16].copy_from_slice(&PEPPER_FP_SENTINEL);
        so[192 + 16..192 + 24].copy_from_slice(&pepper_tag);
        assert_eq!(
            verify_pepper_fingerprint("arm64-v8a", &so, &pepper).unwrap(),
            true
        );

        // Patchable key slot + mismatching marker fails closed.
        let err_mismatch = verify_pepper_fingerprint("arm64-v8a", &so, &zero).unwrap_err();
        assert!(err_mismatch.to_string().contains("SHIELD_PRIVATE_PEPPER"));
    }
}
