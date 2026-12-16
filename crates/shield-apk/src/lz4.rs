//! Pure Rust, zero-dependency LZ4 block codec (`#![forbid(unsafe_code)]`).
//!
//! Produces standard raw LZ4 block streams (no frame header) for
//! `DEX_ENCRYPTED` sections (`flags = 2`), where `raw_size` is stored
//! in the 16-byte section plaintext header.

const MIN_MATCH: usize = 4;
const LAST_LITERALS: usize = 5;
const MF_LIMIT: usize = 12;
const MAX_DISTANCE: usize = 65_535;
const HASH_LOG: usize = 14;
const HASH_SIZE: usize = 1 << HASH_LOG;
const HASH_MASK: usize = HASH_SIZE - 1;

#[inline]
fn read_u32_le(src: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]])
}

#[inline]
fn hash4(val: u32) -> usize {
    ((val.wrapping_mul(2_654_435_761)) >> (32 - HASH_LOG)) as usize & HASH_MASK
}

fn push_len_bytes(out: &mut Vec<u8>, mut extra: usize) {
    while extra >= 255 {
        out.push(255);
        extra -= 255;
    }
    out.push(extra as u8);
}

/// Compress `input` into a standard raw LZ4 block.
pub fn compress(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(input.len() + input.len() / 255 + 16);
    if input.len() < MF_LIMIT + 1 {
        let lit_len = input.len();
        let token = (lit_len.min(15) as u8) << 4;
        out.push(token);
        if lit_len >= 15 {
            push_len_bytes(&mut out, lit_len - 15);
        }
        out.extend_from_slice(input);
        return out;
    }

    let mut table = vec![u32::MAX; HASH_SIZE];
    let limit = input.len() - MF_LIMIT;
    let match_limit = input.len() - LAST_LITERALS;
    let mut anchor = 0usize;
    let mut pos = 0usize;

    while pos <= limit {
        let h = hash4(read_u32_le(input, pos));
        let candidate = table[h];
        table[h] = pos as u32;

        if candidate == u32::MAX {
            pos += 1;
            continue;
        }
        let cand = candidate as usize;
        let dist = pos - cand;
        if dist == 0 || dist > MAX_DISTANCE || read_u32_le(input, cand) != read_u32_le(input, pos) {
            pos += 1;
            continue;
        }

        // Extend match forward up to `match_limit`.
        let mut match_len = MIN_MATCH;
        while pos + match_len < match_limit && input[cand + match_len] == input[pos + match_len] {
            match_len += 1;
        }

        let lit_len = pos - anchor;
        let ml_code = match_len - MIN_MATCH;
        let token = ((lit_len.min(15) as u8) << 4) | (ml_code.min(15) as u8);
        out.push(token);
        if lit_len >= 15 {
            push_len_bytes(&mut out, lit_len - 15);
        }
        out.extend_from_slice(&input[anchor..pos]);
        out.extend_from_slice(&(dist as u16).to_le_bytes());
        if ml_code >= 15 {
            push_len_bytes(&mut out, ml_code - 15);
        }

        pos += match_len;
        anchor = pos;

        // Seed hash table near match end to catch adjacent matches.
        if pos <= limit && pos >= 2 {
            let prev = pos - 2;
            table[hash4(read_u32_le(input, prev))] = prev as u32;
        }
    }

    // Trailing literals (final sequence has no offset/match).
    let last_lit = input.len() - anchor;
    let token = (last_lit.min(15) as u8) << 4;
    out.push(token);
    if last_lit >= 15 {
        push_len_bytes(&mut out, last_lit - 15);
    }
    out.extend_from_slice(&input[anchor..]);
    out
}

/// Decompress a standard raw LZ4 block into an exact `expected_size` buffer.
pub fn decompress(input: &[u8], expected_size: usize) -> Result<Vec<u8>, String> {
    if expected_size == 0 {
        return if input.is_empty() {
            Ok(Vec::new())
        } else {
            Err("lz4: non-empty input for zero expected_size".to_string())
        };
    }

    let mut out = Vec::with_capacity(expected_size);
    let mut in_pos = 0usize;

    while in_pos < input.len() {
        let token = input[in_pos];
        in_pos += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                if in_pos >= input.len() {
                    return Err("lz4: truncated literal length".to_string());
                }
                let b = input[in_pos];
                in_pos += 1;
                lit_len = lit_len
                    .checked_add(b as usize)
                    .ok_or_else(|| "lz4: literal length overflow".to_string())?;
                if b != 255 {
                    break;
                }
            }
        }

        if lit_len > input.len() - in_pos {
            return Err("lz4: truncated literals".to_string());
        }
        if lit_len > expected_size - out.len() {
            return Err("lz4: literal output overflow".to_string());
        }
        out.extend_from_slice(&input[in_pos..in_pos + lit_len]);
        in_pos += lit_len;

        if in_pos == input.len() {
            break;
        }
        if input.len() - in_pos < 2 {
            return Err("lz4: truncated match offset".to_string());
        }
        let offset = u16::from_le_bytes([input[in_pos], input[in_pos + 1]]) as usize;
        in_pos += 2;
        if offset == 0 || offset > out.len() {
            return Err("lz4: invalid match offset".to_string());
        }

        let mut match_len = ((token & 0x0f) as usize) + MIN_MATCH;
        if (token & 0x0f) == 15 {
            loop {
                if in_pos >= input.len() {
                    return Err("lz4: truncated match length".to_string());
                }
                let b = input[in_pos];
                in_pos += 1;
                match_len = match_len
                    .checked_add(b as usize)
                    .ok_or_else(|| "lz4: match length overflow".to_string())?;
                if b != 255 {
                    break;
                }
            }
        }
        if match_len > expected_size - out.len() {
            return Err("lz4: match output overflow".to_string());
        }
        for _ in 0..match_len {
            let byte = out[out.len() - offset];
            out.push(byte);
        }
    }

    if out.len() != expected_size || in_pos != input.len() {
        return Err(format!(
            "lz4: output size mismatch (got {}, expected {})",
            out.len(),
            expected_size
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lz4_round_trip_varied_payloads() {
        let mut payloads: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"abc".to_vec(),
            vec![0x41u8; 4096],
            (0..2048u32).map(|i| ((i * 37) % 251) as u8).collect(),
        ];
        // Repeated structured blocks resembling DEX sections.
        let mut dex_like = Vec::with_capacity(64 * 1024);
        for i in 0..2048u32 {
            dex_like.extend_from_slice(b"dex\n039\0");
            dex_like.extend_from_slice(&(i % 64).to_le_bytes());
            dex_like.extend_from_slice(b"Lcom/example/Class;");
        }
        payloads.push(dex_like);

        for raw in payloads {
            let compressed = compress(&raw);
            let restored = decompress(&compressed, raw.len()).unwrap();
            assert_eq!(restored, raw);
        }
    }

    #[test]
    fn lz4_rejects_malformed_streams() {
        // Zero offset in match sequence.
        assert!(decompress(&[0x10, 0x41, 0x00, 0x00], 5).is_err());
        // Offset past current output length.
        assert!(decompress(&[0x10, 0x41, 0x05, 0x00], 5).is_err());
        // Truncated literal length.
        assert!(decompress(&[0xf0], 20).is_err());
        // Output size mismatch.
        let c = compress(b"hello hello hello hello");
        assert!(decompress(&c, 5).is_err());
    }
}
