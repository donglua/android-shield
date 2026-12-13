//! DEFLATE (RFC 1951) codec and CRC-32 for ZIP entries.
//!
//! The repacker must read `DEFLATED` `classes*.dex` entries and write
//! replaced entries back with the same compression method
//! (`docs/shield-apk.md` section 3.1), and the workspace has no
//! external dependencies, so both directions are implemented here:
//!
//! - [`inflate`] decodes stored, fixed-Huffman, and dynamic-Huffman
//!   blocks with explicit bounds checking; malformed streams are
//!   rejected, never partially returned.
//! - [`deflate`] emits a single fixed-Huffman block with greedy
//!   hash-chain LZ77 matching. Output is deterministic for identical
//!   input, which the deterministic repacker relies on.
//! - [`crc32`] is the ZIP/PNG CRC-32 (reflected polynomial
//!   `0xEDB88320`), table-driven.

use crate::error::ApkError;

const CRC_TABLE: [u32; 256] = build_crc_table();

const fn build_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

/// ZIP CRC-32 of `data`.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc = CRC_TABLE[((crc ^ u32::from(byte)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

fn bad(reason: &'static str) -> ApkError {
    ApkError::BadDeflate { reason }
}

/// LSB-first bit reader over a byte slice.
struct BitReader<'a> {
    data: &'a [u8],
    /// Bit position from the start of `data`.
    pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader { data, pos: 0 }
    }

    fn bits(&mut self, count: u32) -> Result<u32, ApkError> {
        let mut value = 0u32;
        for i in 0..count {
            let byte = *self
                .data
                .get(self.pos / 8)
                .ok_or(bad("truncated deflate stream"))?;
            let bit = (byte >> (self.pos % 8)) & 1;
            value |= u32::from(bit) << i;
            self.pos += 1;
        }
        Ok(value)
    }

    fn align_to_byte(&mut self) {
        self.pos = self.pos.div_ceil(8) * 8;
    }

    fn bytes(&mut self, count: usize) -> Result<&'a [u8], ApkError> {
        debug_assert_eq!(self.pos % 8, 0);
        let start = self.pos / 8;
        let slice = self
            .data
            .get(start..start + count)
            .ok_or(bad("truncated stored block"))?;
        self.pos += count * 8;
        Ok(slice)
    }
}

/// Canonical Huffman decoder built from per-symbol code lengths.
/// Decoding walks the code bit by bit (MSB-first within the code, as
/// RFC 1951 requires); code lengths are at most 15.
struct Huffman {
    /// `(code, length, symbol)` sorted by `(length, code)`.
    entries: Vec<(u32, u8, u16)>,
    max_len: u8,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self, ApkError> {
        let max_len = lengths.iter().copied().max().unwrap_or(0);
        if max_len > 15 {
            return Err(bad("huffman code length exceeds 15"));
        }
        // Kraft check: the code must not be over-subscribed. A single
        // 1-bit code is the one legal incomplete case (RFC 1951
        // distance codes); an all-zero table is rejected by callers
        // that need symbols.
        let mut kraft = 0u32;
        for &len in lengths {
            if len > 0 {
                kraft += 1u32 << (15 - len);
            }
        }
        if kraft > (1 << 15) {
            return Err(bad("over-subscribed huffman code"));
        }
        let mut next_code = [0u32; 16];
        let mut count = [0u32; 16];
        for &len in lengths {
            if len > 0 {
                count[len as usize] += 1;
            }
        }
        let mut code = 0u32;
        for len in 1..16 {
            code = (code + count[len - 1]) << 1;
            next_code[len] = code;
        }
        let mut entries = Vec::new();
        for (symbol, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let code = next_code[len as usize];
                next_code[len as usize] += 1;
                entries.push((code, len, symbol as u16));
            }
        }
        entries.sort_unstable_by_key(|&(code, len, _)| (len, code));
        Ok(Huffman { entries, max_len })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, ApkError> {
        if self.entries.is_empty() {
            return Err(bad("empty huffman table"));
        }
        let mut code = 0u32;
        for len in 1..=self.max_len {
            code = (code << 1) | reader.bits(1)?;
            if let Ok(index) = self
                .entries
                .binary_search_by_key(&(len, code), |&(c, l, _)| (l, c))
            {
                return Ok(self.entries[index].2);
            }
        }
        Err(bad("invalid huffman code"))
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
/// Order in which code-length-code lengths are stored (RFC 1951 §3.2.7).
const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn fixed_tables() -> Result<(Huffman, Huffman), ApkError> {
    let mut lit_lengths = [0u8; 288];
    lit_lengths[0..144].fill(8);
    lit_lengths[144..256].fill(9);
    lit_lengths[256..280].fill(7);
    lit_lengths[280..288].fill(8);
    let dist_lengths = [5u8; 30];
    Ok((Huffman::new(&lit_lengths)?, Huffman::new(&dist_lengths)?))
}

fn dynamic_tables(reader: &mut BitReader<'_>) -> Result<(Huffman, Huffman), ApkError> {
    let hlit = reader.bits(5)? as usize + 257;
    let hdist = reader.bits(5)? as usize + 1;
    let hclen = reader.bits(4)? as usize + 4;
    if hlit > 288 || hdist > 32 {
        return Err(bad("dynamic table size out of range"));
    }
    let mut clen_lengths = [0u8; 19];
    for &index in CLEN_ORDER.iter().take(hclen) {
        clen_lengths[index] = reader.bits(3)? as u8;
    }
    let clen = Huffman::new(&clen_lengths)?;
    let total = hlit + hdist;
    let mut lengths = vec![0u8; total];
    let mut i = 0;
    while i < total {
        let symbol = clen.decode(reader)?;
        match symbol {
            0..=15 => {
                lengths[i] = symbol as u8;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return Err(bad("repeat with no previous length"));
                }
                let previous = lengths[i - 1];
                let repeat = 3 + reader.bits(2)? as usize;
                if i + repeat > total {
                    return Err(bad("code length repeat overflows table"));
                }
                lengths[i..i + repeat].fill(previous);
                i += repeat;
            }
            17 => {
                let repeat = 3 + reader.bits(3)? as usize;
                if i + repeat > total {
                    return Err(bad("code length repeat overflows table"));
                }
                i += repeat;
            }
            18 => {
                let repeat = 11 + reader.bits(7)? as usize;
                if i + repeat > total {
                    return Err(bad("code length repeat overflows table"));
                }
                i += repeat;
            }
            _ => return Err(bad("invalid code length symbol")),
        }
    }
    if lengths[256] == 0 {
        return Err(bad("missing end-of-block code"));
    }
    let lit = Huffman::new(&lengths[..hlit])?;
    // Distance table may legally carry a single code; two unused
    // 30/31 codes in fixed tables are handled by symbol range checks.
    let dist = Huffman::new(&lengths[hlit..])?;
    Ok((lit, dist))
}

fn inflate_block(
    reader: &mut BitReader<'_>,
    lit: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
    expected_len: usize,
) -> Result<(), ApkError> {
    loop {
        let symbol = lit.decode(reader)?;
        match symbol {
            0..=255 => {
                out.push(symbol as u8);
            }
            256 => return Ok(()),
            257..=285 => {
                let index = (symbol - 257) as usize;
                let length =
                    usize::from(LENGTH_BASE[index]) + reader.bits(LENGTH_EXTRA[index])? as usize;
                let dist_symbol = dist.decode(reader)? as usize;
                if dist_symbol >= 30 {
                    return Err(bad("invalid distance symbol"));
                }
                let distance = usize::from(DIST_BASE[dist_symbol])
                    + reader.bits(DIST_EXTRA[dist_symbol])? as usize;
                if distance > out.len() {
                    return Err(bad("distance reaches before output start"));
                }
                let start = out.len() - distance;
                for offset in 0..length {
                    let byte = out[start + offset];
                    out.push(byte);
                }
            }
            _ => return Err(bad("invalid literal/length symbol")),
        }
        if out.len() > expected_len {
            return Err(bad("inflated size exceeds declared size"));
        }
    }
}

/// Inflate a raw DEFLATE stream (no zlib/gzip wrapper), expecting
/// exactly `expected_len` output bytes. The declared ZIP
/// uncompressed size bounds allocation and catches corrupt streams.
pub fn inflate(data: &[u8], expected_len: usize) -> Result<Vec<u8>, ApkError> {
    let mut reader = BitReader::new(data);
    let mut out = Vec::with_capacity(expected_len.min(1 << 20));
    loop {
        let is_final = reader.bits(1)? == 1;
        match reader.bits(2)? {
            0 => {
                reader.align_to_byte();
                let header = reader.bytes(4)?;
                let len = u16::from_le_bytes([header[0], header[1]]);
                let nlen = u16::from_le_bytes([header[2], header[3]]);
                if len != !nlen {
                    return Err(bad("stored block length check failed"));
                }
                let payload = reader.bytes(len as usize)?;
                out.extend_from_slice(payload);
                if out.len() > expected_len {
                    return Err(bad("inflated size exceeds declared size"));
                }
            }
            1 => {
                let (lit, dist) = fixed_tables()?;
                inflate_block(&mut reader, &lit, &dist, &mut out, expected_len)?;
            }
            2 => {
                let (lit, dist) = dynamic_tables(&mut reader)?;
                inflate_block(&mut reader, &lit, &dist, &mut out, expected_len)?;
            }
            _ => return Err(bad("reserved deflate block type")),
        }
        if is_final {
            break;
        }
    }
    if out.len() != expected_len {
        return Err(bad("inflated size does not match declared size"));
    }
    Ok(out)
}

/// LSB-first bit writer; Huffman codes are written MSB-first by
/// reversing each code before emission.
struct BitWriter {
    out: Vec<u8>,
    accumulator: u32,
    bit_count: u32,
}

impl BitWriter {
    fn new() -> Self {
        BitWriter {
            out: Vec::new(),
            accumulator: 0,
            bit_count: 0,
        }
    }

    fn bits(&mut self, value: u32, count: u32) {
        self.accumulator |= value << self.bit_count;
        self.bit_count += count;
        while self.bit_count >= 8 {
            self.out.push((self.accumulator & 0xFF) as u8);
            self.accumulator >>= 8;
            self.bit_count -= 8;
        }
    }

    fn huffman(&mut self, code: u32, length: u32) {
        let reversed = code.reverse_bits() >> (32 - length);
        self.bits(reversed, length);
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bit_count > 0 {
            self.out.push((self.accumulator & 0xFF) as u8);
        }
        self.out
    }
}

/// Fixed-Huffman literal/length code for `symbol` (RFC 1951 §3.2.6).
fn fixed_lit_code(symbol: u16) -> (u32, u32) {
    match symbol {
        0..=143 => (0x30 + u32::from(symbol), 8),
        144..=255 => (0x190 + u32::from(symbol - 144), 9),
        256..=279 => (u32::from(symbol - 256), 7),
        _ => (0xC0 + u32::from(symbol - 280), 8),
    }
}

fn write_literal(writer: &mut BitWriter, byte: u8) {
    let (code, length) = fixed_lit_code(u16::from(byte));
    writer.huffman(code, length);
}

fn write_match(writer: &mut BitWriter, length: usize, distance: usize) {
    debug_assert!((3..=258).contains(&length));
    debug_assert!((1..=32768).contains(&distance));
    // Length symbol: largest base not exceeding the length; 258 maps
    // to symbol 285 with no extra bits.
    let mut symbol = 285u16;
    let mut extra_value = 0u32;
    let mut extra_bits = 0u32;
    if length < 258 {
        for index in 0..28 {
            let base = usize::from(LENGTH_BASE[index]);
            let next = usize::from(LENGTH_BASE[index + 1]);
            if length >= base && length < next {
                symbol = 257 + index as u16;
                extra_value = (length - base) as u32;
                extra_bits = LENGTH_EXTRA[index];
                break;
            }
        }
    }
    let (code, code_len) = fixed_lit_code(symbol);
    writer.huffman(code, code_len);
    if extra_bits > 0 {
        writer.bits(extra_value, extra_bits);
    }
    let mut dist_symbol = 0usize;
    for index in 0..30 {
        if distance >= usize::from(DIST_BASE[index]) {
            dist_symbol = index;
        }
    }
    writer.huffman(dist_symbol as u32, 5);
    let extra_bits = DIST_EXTRA[dist_symbol];
    if extra_bits > 0 {
        writer.bits(
            (distance - usize::from(DIST_BASE[dist_symbol])) as u32,
            extra_bits,
        );
    }
}

const HASH_BITS: u32 = 15;
const HASH_SIZE: usize = 1 << HASH_BITS;
const MAX_CHAIN: usize = 64;
const MAX_MATCH: usize = 258;
const MIN_MATCH: usize = 3;
const WINDOW: usize = 32768;

fn hash3(data: &[u8], pos: usize) -> usize {
    let value =
        u32::from(data[pos]) | (u32::from(data[pos + 1]) << 8) | (u32::from(data[pos + 2]) << 16);
    ((value.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize) & (HASH_SIZE - 1)
}

/// Deflate `data` as one fixed-Huffman block with greedy hash-chain
/// LZ77 matching. Deterministic: identical input yields identical
/// output bytes.
pub fn deflate(data: &[u8]) -> Vec<u8> {
    let mut writer = BitWriter::new();
    writer.bits(1, 1); // BFINAL
    writer.bits(0b01, 2); // BTYPE = fixed Huffman
    if data.len() < MIN_MATCH {
        for &byte in data {
            write_literal(&mut writer, byte);
        }
    } else {
        // head[hash] = most recent position with that hash;
        // prev[pos % WINDOW] = previous position in the chain.
        let mut head = vec![usize::MAX; HASH_SIZE];
        let mut prev = vec![usize::MAX; WINDOW];
        let mut pos = 0usize;
        while pos < data.len() {
            let mut best_len = 0usize;
            let mut best_dist = 0usize;
            if pos + MIN_MATCH <= data.len() {
                let hash = hash3(data, pos);
                let mut candidate = head[hash];
                let mut chain = 0;
                while candidate != usize::MAX && chain < MAX_CHAIN {
                    let distance = pos - candidate;
                    if distance > WINDOW {
                        break;
                    }
                    let max_len = MAX_MATCH.min(data.len() - pos);
                    let mut len = 0;
                    while len < max_len && data[candidate + len] == data[pos + len] {
                        len += 1;
                    }
                    if len >= MIN_MATCH && len > best_len {
                        best_len = len;
                        best_dist = distance;
                        if len >= MAX_MATCH {
                            break;
                        }
                    }
                    candidate = prev[candidate % WINDOW];
                    chain += 1;
                }
            }
            if best_len >= MIN_MATCH {
                write_match(&mut writer, best_len, best_dist);
                // Index every position covered by the match so later
                // matches can start inside it.
                let end = pos + best_len;
                while pos < end {
                    if pos + MIN_MATCH <= data.len() {
                        let hash = hash3(data, pos);
                        prev[pos % WINDOW] = head[hash];
                        head[hash] = pos;
                    }
                    pos += 1;
                }
            } else {
                write_literal(&mut writer, data[pos]);
                if pos + MIN_MATCH <= data.len() {
                    let hash = hash3(data, pos);
                    prev[pos % WINDOW] = head[hash];
                    head[hash] = pos;
                }
                pos += 1;
            }
        }
    }
    let (code, length) = fixed_lit_code(256);
    writer.huffman(code, length);
    writer.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_known_vectors() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414F_A339
        );
    }

    fn roundtrip(data: &[u8]) {
        let compressed = deflate(data);
        let restored = inflate(&compressed, data.len()).unwrap();
        assert_eq!(restored, data);
        // Deterministic output.
        assert_eq!(deflate(data), compressed);
    }

    #[test]
    fn deflate_inflate_roundtrip() {
        roundtrip(b"");
        roundtrip(b"a");
        roundtrip(b"ab");
        roundtrip(b"hello hello hello hello");
        // Repetitive data compresses well below stored size.
        let repetitive = vec![b'x'; 100_000];
        assert!(deflate(&repetitive).len() < repetitive.len() / 10);
        roundtrip(&repetitive);
        // Incompressible-ish data (deterministic LCG) still roundtrips.
        let mut state = 0x1234_5678u32;
        let random: Vec<u8> = (0..70_000)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect();
        roundtrip(&random);
        // Long-range match beyond one window position reuse.
        let mut long = random[..40_000].to_vec();
        long.extend_from_slice(&random[..1000]);
        roundtrip(&long);
    }

    #[test]
    fn inflate_stored_block() {
        // BFINAL=1, BTYPE=00, padding, LEN=3, NLEN, payload.
        let mut stream = vec![0b0000_0001u8];
        stream.extend_from_slice(&3u16.to_le_bytes());
        stream.extend_from_slice(&(!3u16).to_le_bytes());
        stream.extend_from_slice(b"abc");
        assert_eq!(inflate(&stream, 3).unwrap(), b"abc");
    }

    #[test]
    fn inflate_rejects_malformed_streams() {
        // Reserved block type.
        assert!(inflate(&[0b0000_0111], 0).is_err());
        // Truncated fixed block.
        assert!(inflate(&[0b0000_0011], 10).is_err());
        // Declared size mismatch.
        let compressed = deflate(b"hello");
        assert!(inflate(&compressed, 4).is_err());
        assert!(inflate(&compressed, 6).is_err());
        // Stored block with bad NLEN.
        let mut stream = vec![0b0000_0001u8];
        stream.extend_from_slice(&3u16.to_le_bytes());
        stream.extend_from_slice(&0u16.to_le_bytes());
        stream.extend_from_slice(b"abc");
        assert!(inflate(&stream, 3).is_err());
    }

    #[test]
    fn inflate_dynamic_block() {
        // Hand-built dynamic-Huffman stream for "aba":
        // literal lengths: 'a'=1, 'b'=2, end-of-block=2
        // (codes a=0, b=10, eob=11); one distance code of length 1.
        // Code-length alphabet: symbols 0,1,2,18 all length 2
        // (codes 00,01,10,11).
        let mut w = BitWriter::new();
        w.bits(1, 1); // BFINAL
        w.bits(0b10, 2); // BTYPE = dynamic
        w.bits(0, 5); // HLIT = 257
        w.bits(0, 5); // HDIST = 1
        w.bits(14, 4); // HCLEN = 18
                       // CLEN lengths in CLEN_ORDER: 16,17,18,0,8,7,9,6,10,5,11,4,
                       // 12,3,13,2,14,1 -> only 18,0,2,1 are non-zero (length 2).
        for len in [0, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 2] {
            w.bits(len, 3);
        }
        let zero_run = |w: &mut BitWriter, count: u32| {
            // Symbol 18 (code 11) + 7 extra bits, count in 11..=138.
            w.huffman(0b11, 2);
            w.bits(count - 11, 7);
        };
        zero_run(&mut w, 97); // lengths[0..97] = 0
        w.huffman(0b01, 2); // length 1 for 'a' (97)
        w.huffman(0b10, 2); // length 2 for 'b' (98)
        zero_run(&mut w, 138); // lengths[99..237] = 0
        zero_run(&mut w, 19); // lengths[237..256] = 0
        w.huffman(0b10, 2); // length 2 for end-of-block (256)
        w.huffman(0b01, 2); // distance length 1
        w.huffman(0, 1); // 'a'
        w.huffman(0b10, 2); // 'b'
        w.huffman(0, 1); // 'a'
        w.huffman(0b11, 2); // end of block
        let stream = w.finish();
        assert_eq!(inflate(&stream, 3).unwrap(), b"aba");
    }

    #[test]
    fn inflate_fixed_reference_stream() {
        // Raw DEFLATE stream from a reference encoder (zlib, level 9)
        // for the pangram repeated eight times.
        let text = "The quick brown fox jumps over the lazy dog. ".repeat(8);
        let compressed: [u8; 51] = [
            0x0b, 0xc9, 0x48, 0x55, 0x28, 0x2c, 0xcd, 0x4c, 0xce, 0x56, 0x48, 0x2a, 0xca, 0x2f,
            0xcf, 0x53, 0x48, 0xcb, 0xaf, 0x50, 0xc8, 0x2a, 0xcd, 0x2d, 0x28, 0x56, 0xc8, 0x2f,
            0x4b, 0x2d, 0x52, 0x28, 0x01, 0x4a, 0xe7, 0x24, 0x56, 0x55, 0x2a, 0xa4, 0xe4, 0xa7,
            0xeb, 0x29, 0x84, 0x8c, 0x2a, 0x26, 0x57, 0x31, 0x00,
        ];
        assert_eq!(inflate(&compressed, text.len()).unwrap(), text.as_bytes());
        // Our deflate output must also be readable by construction:
        // cross-checked here only against inflate; reference-decoder
        // verification is part of the compatibility gate.
    }
}
