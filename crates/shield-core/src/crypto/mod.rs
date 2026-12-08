//! Pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD and SHLD nonce derivation.

use crate::shld::isa;
use core::fmt;

pub const KEY_SIZE: usize = 32;
pub const NONCE_SIZE: usize = isa::crypto::NONCE_SIZE;
pub const TAG_SIZE: usize = isa::crypto::AUTH_TAG_SIZE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    AuthenticationFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthenticationFailed => write!(f, "ChaCha20-Poly1305 authentication failed"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Derives the per-section 96-bit nonce by XORing `section_index` (LE u32)
/// into the first 4 bytes of `base_nonce` (`base_nonce XOR le_u96(section_index)`).
#[must_use]
pub fn derive_section_nonce(
    base_nonce: &[u8; NONCE_SIZE],
    section_index: u32,
) -> [u8; NONCE_SIZE] {
    let mut nonce = *base_nonce;
    let index_le = section_index.to_le_bytes();
    for i in 0..4 {
        nonce[i] ^= index_le[i];
    }
    nonce
}

#[inline]
fn read_u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; KEY_SIZE], counter: u32, nonce: &[u8; NONCE_SIZE]) -> [u8; 64] {
    let initial = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        read_u32_le(&key[0..4]),
        read_u32_le(&key[4..8]),
        read_u32_le(&key[8..12]),
        read_u32_le(&key[12..16]),
        read_u32_le(&key[16..20]),
        read_u32_le(&key[20..24]),
        read_u32_le(&key[24..28]),
        read_u32_le(&key[28..32]),
        counter,
        read_u32_le(&nonce[0..4]),
        read_u32_le(&nonce[4..8]),
        read_u32_le(&nonce[8..12]),
    ];

    let mut working = initial;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]).to_le_bytes();
        out[i * 4..(i + 1) * 4].copy_from_slice(&word);
    }
    out
}

fn chacha20_xor_stream(
    key: &[u8; KEY_SIZE],
    initial_counter: u32,
    nonce: &[u8; NONCE_SIZE],
    input: &[u8],
) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len());
    let mut counter = initial_counter;
    for chunk in input.chunks(64) {
        let block = chacha20_block(key, counter, nonce);
        for (idx, &byte) in chunk.iter().enumerate() {
            output.push(byte ^ block[idx]);
        }
        counter = counter.wrapping_add(1);
    }
    output
}

struct Poly1305 {
    r0: u64,
    r1: u64,
    r2: u64,
    r3: u64,
    r4: u64,
    s1: u64,
    s2: u64,
    s3: u64,
    s4: u64,
    h0: u64,
    h1: u64,
    h2: u64,
    h3: u64,
    h4: u64,
    pad: [u32; 4],
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let mut r = [0u8; 16];
        r.copy_from_slice(&key[0..16]);
        r[3] &= 15;
        r[7] &= 15;
        r[11] &= 15;
        r[15] &= 15;
        r[4] &= 252;
        r[8] &= 252;
        r[12] &= 252;

        let t0 = read_u32_le(&r[0..4]) as u64;
        let t1 = read_u32_le(&r[4..8]) as u64;
        let t2 = read_u32_le(&r[8..12]) as u64;
        let t3 = read_u32_le(&r[12..16]) as u64;

        let r0 = t0 & 0x03ff_ffff;
        let r1 = ((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff;
        let r2 = ((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff;
        let r3 = ((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff;
        let r4 = (t3 >> 8) & 0x03ff_ffff;

        Self {
            r0,
            r1,
            r2,
            r3,
            r4,
            s1: r1 * 5,
            s2: r2 * 5,
            s3: r3 * 5,
            s4: r4 * 5,
            h0: 0,
            h1: 0,
            h2: 0,
            h3: 0,
            h4: 0,
            pad: [
                read_u32_le(&key[16..20]),
                read_u32_le(&key[20..24]),
                read_u32_le(&key[24..28]),
                read_u32_le(&key[28..32]),
            ],
        }
    }

    fn update_block(&mut self, block: &[u8]) {
        debug_assert!(!block.is_empty() && block.len() <= 16);
        let mut buf = [0u8; 17];
        buf[..block.len()].copy_from_slice(block);
        buf[block.len()] = 1;

        let n0 = (read_u32_le(&buf[0..4]) as u64) & 0x03ff_ffff;
        let n1 = ((read_u32_le(&buf[3..7]) as u64) >> 2) & 0x03ff_ffff;
        let n2 = ((read_u32_le(&buf[6..10]) as u64) >> 4) & 0x03ff_ffff;
        let n3 = ((read_u32_le(&buf[9..13]) as u64) >> 6) & 0x03ff_ffff;
        let n4 = read_u32_le(&buf[13..17]) as u64;

        let h0 = self.h0 + n0;
        let h1 = self.h1 + n1;
        let h2 = self.h2 + n2;
        let h3 = self.h3 + n3;
        let h4 = self.h4 + n4;

        let d0 = h0 * self.r0 + h1 * self.s4 + h2 * self.s3 + h3 * self.s2 + h4 * self.s1;
        let mut d1 = h0 * self.r1 + h1 * self.r0 + h2 * self.s4 + h3 * self.s3 + h4 * self.s2;
        let mut d2 = h0 * self.r2 + h1 * self.r1 + h2 * self.r0 + h3 * self.s4 + h4 * self.s3;
        let mut d3 = h0 * self.r3 + h1 * self.r2 + h2 * self.r1 + h3 * self.r0 + h4 * self.s4;
        let mut d4 = h0 * self.r4 + h1 * self.r3 + h2 * self.r2 + h3 * self.r1 + h4 * self.r0;

        let mut c = d0 >> 26;
        let mut h0 = d0 & 0x03ff_ffff;
        d1 += c;
        c = d1 >> 26;
        let mut h1 = d1 & 0x03ff_ffff;
        d2 += c;
        c = d2 >> 26;
        let h2 = d2 & 0x03ff_ffff;
        d3 += c;
        c = d3 >> 26;
        let h3 = d3 & 0x03ff_ffff;
        d4 += c;
        c = d4 >> 26;
        let h4 = d4 & 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        self.h0 = h0;
        self.h1 = h1;
        self.h2 = h2;
        self.h3 = h3;
        self.h4 = h4;
    }

    fn update_padded(&mut self, data: &[u8]) {
        for chunk in data.chunks(16) {
            if chunk.len() == 16 {
                self.update_block(chunk);
            } else {
                let mut padded = [0u8; 16];
                padded[..chunk.len()].copy_from_slice(chunk);
                self.update_block(&padded);
            }
        }
    }

    fn finish(self) -> [u8; TAG_SIZE] {
        let mut h0 = self.h0;
        let mut h1 = self.h1;
        let mut h2 = self.h2;
        let mut h3 = self.h3;
        let mut h4 = self.h4;

        let mut c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g4 >> 63).wrapping_sub(1);
        let keep_mask = !mask;
        h0 = (h0 & keep_mask) | (g0 & mask);
        h1 = (h1 & keep_mask) | (g1 & mask);
        h2 = (h2 & keep_mask) | (g2 & mask);
        h3 = (h3 & keep_mask) | (g3 & mask);
        h4 = (h4 & keep_mask) | (g4 & mask);

        let f0 = ((h0) | (h1 << 26)) as u32;
        let f1 = ((h1 >> 6) | (h2 << 20)) as u32;
        let f2 = ((h2 >> 12) | (h3 << 14)) as u32;
        let f3 = ((h3 >> 18) | (h4 << 8)) as u32;

        let sum0 = (f0 as u64) + (self.pad[0] as u64);
        let sum1 = (f1 as u64) + (self.pad[1] as u64) + (sum0 >> 32);
        let sum2 = (f2 as u64) + (self.pad[2] as u64) + (sum1 >> 32);
        let sum3 = (f3 as u64) + (self.pad[3] as u64) + (sum2 >> 32);

        let mut tag = [0u8; TAG_SIZE];
        tag[0..4].copy_from_slice(&(sum0 as u32).to_le_bytes());
        tag[4..8].copy_from_slice(&(sum1 as u32).to_le_bytes());
        tag[8..12].copy_from_slice(&(sum2 as u32).to_le_bytes());
        tag[12..16].copy_from_slice(&(sum3 as u32).to_le_bytes());
        tag
    }
}

fn compute_aead_tag(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; TAG_SIZE] {
    let poly_block = chacha20_block(key, 0, nonce);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&poly_block[0..32]);

    let mut mac = Poly1305::new(&poly_key);
    mac.update_padded(aad);
    mac.update_padded(ciphertext);

    let mut lengths = [0u8; 16];
    lengths[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.update_block(&lengths);
    mac.finish()
}

fn constant_time_eq_16(a: &[u8; TAG_SIZE], b: &[u8; TAG_SIZE]) -> bool {
    let mut diff = 0u8;
    for i in 0..TAG_SIZE {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[must_use]
pub fn chacha20_poly1305_encrypt(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; TAG_SIZE]) {
    let ciphertext = chacha20_xor_stream(key, 1, nonce, plaintext);
    let tag = compute_aead_tag(key, nonce, aad, &ciphertext);
    (ciphertext, tag)
}

pub fn chacha20_poly1305_decrypt(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_SIZE],
) -> Result<Vec<u8>, CryptoError> {
    let expected = compute_aead_tag(key, nonce, aad, ciphertext);
    if !constant_time_eq_16(&expected, tag) {
        return Err(CryptoError::AuthenticationFailed);
    }
    Ok(chacha20_xor_stream(key, 1, nonce, ciphertext))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(hex: &str) -> Vec<u8> {
        let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc8439_section_2_8_2_aead_vector() {
        let key: [u8; 32] = decode_hex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        )
        .try_into()
        .unwrap();
        let nonce: [u8; 12] = decode_hex("070000004041424344454647")
            .try_into()
            .unwrap();
        let aad = decode_hex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = decode_hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        );
        let expected_tag: [u8; 16] = decode_hex("1ae10b594f09e26a7e902ecbd0600691")
            .try_into()
            .unwrap();

        let (ct, tag) = chacha20_poly1305_encrypt(&key, &nonce, &aad, plaintext);
        assert_eq!(ct, expected_ct);
        assert_eq!(tag, expected_tag);

        let pt = chacha20_poly1305_decrypt(&key, &nonce, &aad, &ct, &tag).unwrap();
        assert_eq!(pt, plaintext);

        let mut bad_aad = aad.clone();
        bad_aad[0] ^= 1;
        assert_eq!(
            chacha20_poly1305_decrypt(&key, &nonce, &bad_aad, &ct, &tag),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut bad_tag = tag;
        bad_tag[15] ^= 0x80;
        assert_eq!(
            chacha20_poly1305_decrypt(&key, &nonce, &aad, &ct, &bad_tag),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn section_nonce_derivation_xors_le_u32() {
        let base = [0x10, 0x20, 0x30, 0x40, 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4];
        assert_eq!(derive_section_nonce(&base, 0), base);
        assert_eq!(
            derive_section_nonce(&base, 1),
            [0x11, 0x20, 0x30, 0x40, 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4]
        );
        assert_eq!(
            derive_section_nonce(&base, 0x0102_0304),
            [0x14, 0x23, 0x32, 0x41, 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4]
        );
    }
}
