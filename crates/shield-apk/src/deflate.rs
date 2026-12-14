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
//! - [`deflate`] tokenizes with hash-chain LZ77 matching (one-step
//!   lazy evaluation) and emits stored, fixed-Huffman, or
//!   dynamic-Huffman blocks, whichever is smallest per block.
//!   Output is deterministic for identical input, which the
//!   deterministic repacker relies on.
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

    fn align_to_byte(&mut self) {
        if !self.bit_count.is_multiple_of(8) {
            self.bits(0, 8 - self.bit_count % 8);
        }
    }

    fn bytes(&mut self, data: &[u8]) {
        debug_assert_eq!(self.bit_count % 8, 0);
        // Flush whole bytes held in the accumulator first.
        while self.bit_count >= 8 {
            self.out.push((self.accumulator & 0xFF) as u8);
            self.accumulator >>= 8;
            self.bit_count -= 8;
        }
        debug_assert_eq!(self.bit_count, 0);
        self.out.extend_from_slice(data);
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bit_count > 0 {
            self.out.push((self.accumulator & 0xFF) as u8);
        }
        self.out
    }
}

/// One LZ77 token: a literal byte or a length/distance match.
#[derive(Debug, Clone, Copy)]
enum Token {
    Literal(u8),
    Match { length: usize, distance: usize },
}

impl Token {
    fn input_len(self) -> usize {
        match self {
            Token::Literal(_) => 1,
            Token::Match { length, .. } => length,
        }
    }

    /// Literal/length symbol for frequency counting and emission.
    fn lit_symbol(self) -> u16 {
        match self {
            Token::Literal(byte) => u16::from(byte),
            Token::Match { length, .. } => length_symbol(length).0,
        }
    }
}

/// Length symbol plus extra-bits value/count for a match length.
fn length_symbol(length: usize) -> (u16, u32, u32) {
    if length == 258 {
        return (285, 0, 0);
    }
    for index in 0..28 {
        let base = usize::from(LENGTH_BASE[index]);
        let next = usize::from(LENGTH_BASE[index + 1]);
        if length >= base && length < next {
            return (
                257 + index as u16,
                (length - base) as u32,
                LENGTH_EXTRA[index],
            );
        }
    }
    unreachable!("match length {length} out of range")
}

/// Distance symbol plus extra-bits value/count for a match distance.
fn distance_symbol(distance: usize) -> (usize, u32, u32) {
    let mut symbol = 0usize;
    for (index, &base) in DIST_BASE.iter().enumerate() {
        if distance >= usize::from(base) {
            symbol = index;
        }
    }
    (
        symbol,
        (distance - usize::from(DIST_BASE[symbol])) as u32,
        DIST_EXTRA[symbol],
    )
}

const HASH_BITS: u32 = 15;
const HASH_SIZE: usize = 1 << HASH_BITS;
const MAX_CHAIN: usize = 64;
const MAX_MATCH: usize = 258;
const MIN_MATCH: usize = 3;
const WINDOW: usize = 32768;
/// Input bytes per DEFLATE block. Dynamic Huffman tables adapt to
/// local statistics (DEX string pools vs. bytecode vs. resources
/// have very different byte distributions); 256 KiB blocks keep the
/// table overhead negligible while tracking those shifts.
const BLOCK_INPUT: usize = 256 * 1024;

fn hash3(data: &[u8], pos: usize) -> usize {
    let value =
        u32::from(data[pos]) | (u32::from(data[pos + 1]) << 8) | (u32::from(data[pos + 2]) << 16);
    ((value.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize) & (HASH_SIZE - 1)
}

/// Hash-chain LZ77 tokenizer with one-step lazy matching: a match is
/// deferred by one literal when the next position matches longer.
fn tokenize(data: &[u8]) -> Vec<Token> {
    let mut tokens = Vec::new();
    if data.len() < MIN_MATCH {
        tokens.extend(data.iter().map(|&byte| Token::Literal(byte)));
        return tokens;
    }
    // head[hash] = most recent indexed position with that hash;
    // prev[pos % WINDOW] = previous position in the chain. Chain
    // links for positions a window apart share a slot, so a link may
    // point at a newer position than the one being followed; the
    // search guards against candidates at or after `pos`.
    let mut head = vec![usize::MAX; HASH_SIZE];
    let mut prev = vec![usize::MAX; WINDOW];
    let mut indexed = 0usize;
    let index_up_to = |head: &mut [usize], prev: &mut [usize], indexed: &mut usize, upto: usize| {
        while *indexed < upto {
            let pos = *indexed;
            if pos + MIN_MATCH <= data.len() {
                let hash = hash3(data, pos);
                prev[pos % WINDOW] = head[hash];
                head[hash] = pos;
            }
            *indexed += 1;
        }
    };
    let find_match = |head: &[usize], prev: &[usize], pos: usize| -> (usize, usize) {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if pos + MIN_MATCH > data.len() {
            return (0, 0);
        }
        let mut candidate = head[hash3(data, pos)];
        let mut chain = 0;
        while candidate != usize::MAX && chain < MAX_CHAIN {
            if candidate >= pos {
                break;
            }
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
        (best_len, best_dist)
    };

    let mut pos = 0usize;
    while pos < data.len() {
        index_up_to(&mut head, &mut prev, &mut indexed, pos);
        let (len, dist) = find_match(&head, &prev, pos);
        if (MIN_MATCH..MAX_MATCH).contains(&len) && pos + 1 < data.len() {
            // Lazy evaluation: defer to a longer match one byte on.
            index_up_to(&mut head, &mut prev, &mut indexed, pos + 1);
            let (next_len, _) = find_match(&head, &prev, pos + 1);
            if next_len > len {
                tokens.push(Token::Literal(data[pos]));
                pos += 1;
                continue;
            }
        }
        if len >= MIN_MATCH {
            tokens.push(Token::Match {
                length: len,
                distance: dist,
            });
            pos += len;
        } else {
            tokens.push(Token::Literal(data[pos]));
            pos += 1;
        }
    }
    tokens
}

/// Length-limited Huffman code lengths for `freq` (package-merge).
/// Symbols with zero frequency get length 0; a single used symbol
/// gets length 1. Deterministic for identical input.
fn huffman_lengths(freq: &[u32], max_len: u8) -> Vec<u8> {
    let used: Vec<usize> = (0..freq.len()).filter(|&i| freq[i] > 0).collect();
    let mut lengths = vec![0u8; freq.len()];
    match used.len() {
        0 => return lengths,
        1 => {
            lengths[used[0]] = 1;
            return lengths;
        }
        _ => {}
    }
    // Leaves sorted by (frequency, symbol) for determinism.
    let mut leaves: Vec<(u64, Vec<usize>)> = used
        .iter()
        .map(|&symbol| (u64::from(freq[symbol]), vec![symbol]))
        .collect();
    leaves.sort_by_key(|&(weight, ref symbols)| (weight, symbols[0]));
    let mut packages = leaves.clone();
    for _ in 1..max_len {
        let mut merged: Vec<(u64, Vec<usize>)> =
            Vec::with_capacity(leaves.len() + packages.len() / 2);
        let mut leaf_iter = leaves.iter().peekable();
        let mut pair_iter = packages.as_chunks::<2>().0.iter().peekable();
        loop {
            let next_pair_weight = pair_iter.peek().map(|pair| pair[0].0 + pair[1].0);
            match (leaf_iter.peek(), next_pair_weight) {
                (Some(leaf), Some(pair_weight)) if leaf.0 <= pair_weight => {
                    merged.push(leaf_iter.next().expect("peeked").clone());
                }
                (_, Some(_)) => {
                    let pair = pair_iter.next().expect("peeked");
                    let mut symbols = pair[0].1.clone();
                    symbols.extend_from_slice(&pair[1].1);
                    merged.push((pair[0].0 + pair[1].0, symbols));
                }
                (Some(_), None) => {
                    merged.push(leaf_iter.next().expect("peeked").clone());
                }
                (None, None) => break,
            }
        }
        packages = merged;
    }
    // The first 2n-2 packages define the optimal length-limited code:
    // a symbol's code length is its occurrence count among them.
    for (_, symbols) in packages.iter().take(2 * used.len() - 2) {
        for &symbol in symbols {
            lengths[symbol] += 1;
        }
    }
    lengths
}

/// Canonical Huffman codes `(code, length)` from code lengths.
fn canonical_codes(lengths: &[u8]) -> Vec<(u32, u8)> {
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
    lengths
        .iter()
        .map(|&len| {
            if len == 0 {
                (0, 0)
            } else {
                let code = next_code[len as usize];
                next_code[len as usize] += 1;
                (code, len)
            }
        })
        .collect()
}

fn fixed_lit_lengths() -> [u8; 288] {
    let mut lengths = [0u8; 288];
    lengths[0..144].fill(8);
    lengths[144..256].fill(9);
    lengths[256..280].fill(7);
    lengths[280..288].fill(8);
    lengths
}

/// One run-length-encoded code-length symbol for the dynamic header.
#[derive(Clone, Copy)]
struct ClenSymbol {
    symbol: u8,
    extra_value: u32,
    extra_bits: u32,
}

/// RLE-encode a code-length sequence with symbols 16/17/18.
fn rle_code_lengths(lengths: &[u8]) -> Vec<ClenSymbol> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < lengths.len() {
        let value = lengths[i];
        let mut run = 1;
        while i + run < lengths.len() && lengths[i + run] == value {
            run += 1;
        }
        if value == 0 {
            let mut remaining = run;
            while remaining >= 11 {
                let take = remaining.min(138);
                out.push(ClenSymbol {
                    symbol: 18,
                    extra_value: (take - 11) as u32,
                    extra_bits: 7,
                });
                remaining -= take;
            }
            if remaining >= 3 {
                out.push(ClenSymbol {
                    symbol: 17,
                    extra_value: (remaining - 3) as u32,
                    extra_bits: 3,
                });
                remaining = 0;
            }
            for _ in 0..remaining {
                out.push(ClenSymbol {
                    symbol: 0,
                    extra_value: 0,
                    extra_bits: 0,
                });
            }
        } else {
            out.push(ClenSymbol {
                symbol: value,
                extra_value: 0,
                extra_bits: 0,
            });
            let mut remaining = run - 1;
            while remaining >= 3 {
                let take = remaining.min(6);
                out.push(ClenSymbol {
                    symbol: 16,
                    extra_value: (take - 3) as u32,
                    extra_bits: 2,
                });
                remaining -= take;
            }
            for _ in 0..remaining {
                out.push(ClenSymbol {
                    symbol: value,
                    extra_value: 0,
                    extra_bits: 0,
                });
            }
        }
        i += run;
    }
    out
}

/// Estimated payload bits for `tokens` under the given code lengths
/// (excluding block header and end-of-block).
fn token_bits(tokens: &[Token], lit_lengths: &[u8], dist_lengths: &[u8]) -> u64 {
    let mut bits = 0u64;
    for token in tokens {
        bits += u64::from(lit_lengths[token.lit_symbol() as usize]);
        if let Token::Match { length, distance } = token {
            bits += u64::from(length_symbol(*length).2);
            let (dist_symbol, _, extra) = distance_symbol(*distance);
            bits += u64::from(dist_lengths[dist_symbol]) + u64::from(extra);
        }
    }
    bits
}

fn write_tokens(
    writer: &mut BitWriter,
    tokens: &[Token],
    lit_codes: &[(u32, u8)],
    dist_codes: &[(u32, u8)],
) {
    for token in tokens {
        match *token {
            Token::Literal(byte) => {
                let (code, len) = lit_codes[usize::from(byte)];
                writer.huffman(code, u32::from(len));
            }
            Token::Match { length, distance } => {
                let (symbol, extra_value, extra_bits) = length_symbol(length);
                let (code, len) = lit_codes[symbol as usize];
                writer.huffman(code, u32::from(len));
                if extra_bits > 0 {
                    writer.bits(extra_value, extra_bits);
                }
                let (dist_symbol, dist_extra_value, dist_extra_bits) = distance_symbol(distance);
                let (code, len) = dist_codes[dist_symbol];
                writer.huffman(code, u32::from(len));
                if dist_extra_bits > 0 {
                    writer.bits(dist_extra_value, dist_extra_bits);
                }
            }
        }
    }
    let (code, len) = lit_codes[256];
    writer.huffman(code, u32::from(len));
}

/// Deflate `data`: LZ77 tokens are grouped into blocks of about
/// [`BLOCK_INPUT`] input bytes, and each block is emitted as a
/// stored, fixed-Huffman, or dynamic-Huffman block, whichever is
/// smallest. Dynamic tables matter for DEX-sized entries: a fixed
/// table spends 8-9 bits on every literal, while DEX byte
/// distributions are skewed enough that dynamic codes save roughly
/// a sixth of the compressed size. Deterministic: identical input
/// yields identical output bytes.
pub fn deflate(data: &[u8]) -> Vec<u8> {
    let tokens = tokenize(data);
    // Split into blocks by covered input bytes.
    let mut blocks: Vec<(&[Token], usize, usize)> = Vec::new(); // tokens, input start, input end
    let mut start = 0usize;
    let mut input_pos = 0usize;
    let mut block_input = 0usize;
    for (index, token) in tokens.iter().enumerate() {
        block_input += token.input_len();
        input_pos += token.input_len();
        if block_input >= BLOCK_INPUT && index + 1 < tokens.len() {
            blocks.push((&tokens[start..=index], input_pos - block_input, input_pos));
            start = index + 1;
            block_input = 0;
        }
    }
    blocks.push((&tokens[start..], input_pos - block_input, input_pos));

    let fixed_lit = fixed_lit_lengths();
    let fixed_dist = [5u8; 30];
    let fixed_lit_codes = canonical_codes(&fixed_lit);
    let fixed_dist_codes = canonical_codes(&fixed_dist);

    let mut writer = BitWriter::new();
    let block_count = blocks.len();
    for (block_index, (block_tokens, input_start, input_end)) in blocks.into_iter().enumerate() {
        let is_final = block_index + 1 == block_count;
        let input_len = input_end - input_start;

        // Dynamic table candidate.
        let mut lit_freq = [0u32; 288];
        let mut dist_freq = [0u32; 30];
        lit_freq[256] = 1;
        for token in block_tokens {
            lit_freq[token.lit_symbol() as usize] += 1;
            if let Token::Match { distance, .. } = token {
                dist_freq[distance_symbol(*distance).0] += 1;
            }
        }
        let lit_lengths = huffman_lengths(&lit_freq, 15);
        let mut dist_lengths = huffman_lengths(&dist_freq, 15);
        if dist_lengths.iter().all(|&len| len == 0) {
            // No matches: one 1-bit distance code keeps the table
            // well-formed (RFC 1951 permits a single distance code).
            dist_lengths[0] = 1;
        }
        // Trim trailing zero lengths from the transmitted tables.
        let hlit = (257..=288)
            .rev()
            .find(|&n| lit_lengths[n - 1] > 0)
            .unwrap_or(257);
        let hdist = (1..=30)
            .rev()
            .find(|&n| dist_lengths[n - 1] > 0)
            .unwrap_or(1);
        let mut length_sequence: Vec<u8> = lit_lengths[..hlit].to_vec();
        length_sequence.extend_from_slice(&dist_lengths[..hdist]);
        let rle = rle_code_lengths(&length_sequence);
        let mut clen_freq = [0u32; 19];
        for symbol in &rle {
            clen_freq[symbol.symbol as usize] += 1;
        }
        let mut clen_lengths = huffman_lengths(&clen_freq, 7);
        if clen_lengths.iter().filter(|&&len| len > 0).count() == 1 {
            // A one-symbol code-length code is legal but some decoders
            // reject it; give an unused symbol a 1-bit code too.
            if let Some(unused) = (0..19).find(|&i| clen_lengths[i] == 0) {
                clen_lengths[unused] = 1;
            }
        }
        let hclen = (4..=19)
            .rev()
            .find(|&n| clen_lengths[CLEN_ORDER[n - 1]] > 0)
            .unwrap_or(4);
        let dynamic_header_bits = 3
            + 5
            + 5
            + 4
            + 3 * hclen as u64
            + rle
                .iter()
                .map(|symbol| {
                    u64::from(clen_lengths[symbol.symbol as usize]) + u64::from(symbol.extra_bits)
                })
                .sum::<u64>();
        let dynamic_bits = dynamic_header_bits
            + token_bits(block_tokens, &lit_lengths, &dist_lengths)
            + u64::from(lit_lengths[256]);
        let fixed_bits =
            3 + token_bits(block_tokens, &fixed_lit, &fixed_dist) + u64::from(fixed_lit[256]);
        // Stored: byte-align, then 4-byte headers per 65535 bytes.
        let stored_chunks = input_len.div_ceil(65535).max(1) as u64;
        let stored_bits = 3 + 7 + (input_len as u64 + 4 * stored_chunks) * 8;

        if stored_bits <= dynamic_bits && stored_bits <= fixed_bits {
            // Emit stored sub-blocks; only the last carries BFINAL
            // when this is the final token block.
            let mut offset = input_start;
            loop {
                let take = (input_end - offset).min(65535);
                let last = offset + take >= input_end;
                writer.bits(u32::from(is_final && last), 1);
                writer.bits(0b00, 2);
                writer.align_to_byte();
                writer.bytes(&take.to_le_bytes()[..2]);
                writer.bytes(&(!(take as u16)).to_le_bytes());
                writer.bytes(&data[offset..offset + take]);
                offset += take;
                if last {
                    break;
                }
            }
        } else if dynamic_bits <= fixed_bits {
            writer.bits(u32::from(is_final), 1);
            writer.bits(0b10, 2); // BTYPE = dynamic Huffman
            writer.bits((hlit - 257) as u32, 5);
            writer.bits((hdist - 1) as u32, 5);
            writer.bits((hclen - 4) as u32, 4);
            for &index in CLEN_ORDER.iter().take(hclen) {
                writer.bits(u32::from(clen_lengths[index]), 3);
            }
            let clen_codes = canonical_codes(&clen_lengths);
            for symbol in &rle {
                let (code, len) = clen_codes[symbol.symbol as usize];
                writer.huffman(code, u32::from(len));
                if symbol.extra_bits > 0 {
                    writer.bits(symbol.extra_value, symbol.extra_bits);
                }
            }
            write_tokens(
                &mut writer,
                block_tokens,
                &canonical_codes(&lit_lengths),
                &canonical_codes(&dist_lengths),
            );
        } else {
            writer.bits(u32::from(is_final), 1);
            writer.bits(0b01, 2); // BTYPE = fixed Huffman
            write_tokens(
                &mut writer,
                block_tokens,
                &fixed_lit_codes,
                &fixed_dist_codes,
            );
        }
    }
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
    fn deflate_dynamic_huffman_beats_fixed_on_skewed_data() {
        // DEX-like skewed byte distribution: a small alphabet with
        // geometric frequencies. A fixed table spends 8-9 bits per
        // literal; dynamic codes must land well below that.
        let mut state = 0x2545_F491u32;
        let mut next = move || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            state >> 24
        };
        let alphabet: [u8; 16] = [
            0x00, 0x01, 0x07, 0x0e, 0x12, 0x1a, 0x22, 0x28, 0x38, 0x52, 0x54, 0x6e, 0x71, 0x61,
            0x2f, 0x3b,
        ];
        let data: Vec<u8> = (0..300_000)
            .map(|_| {
                // Geometric-ish pick: mostly low indices.
                let r = next();
                let index = (r.trailing_zeros() as usize).min(15);
                alphabet[index]
            })
            .collect();
        let compressed = deflate(&data);
        assert_eq!(inflate(&compressed, data.len()).unwrap(), data);
        // Fixed-Huffman literal floor is ~1 byte/symbol before
        // matches; dynamic must beat 55% of input on this corpus.
        assert!(
            compressed.len() * 100 < data.len() * 55,
            "compressed {} of {}",
            compressed.len(),
            data.len()
        );
    }

    #[test]
    fn deflate_incompressible_stays_near_stored_size() {
        let mut state = 0x9E37_79B9u32;
        let data: Vec<u8> = (0..200_000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                (state >> 24) as u8
            })
            .collect();
        let compressed = deflate(&data);
        assert_eq!(inflate(&compressed, data.len()).unwrap(), data);
        // Stored-block overhead only: a few bytes per 64 KiB chunk.
        assert!(compressed.len() < data.len() + data.len() / 1000 + 64);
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

    /// Emit a fixed-Huffman literal/length symbol (RFC 1951 §3.2.6).
    fn fixed_lit(writer: &mut BitWriter, symbol: u32) {
        match symbol {
            0..=143 => writer.huffman(0x30 + symbol, 8),
            144..=255 => writer.huffman(0x190 + (symbol - 144), 9),
            256..=279 => writer.huffman(symbol - 256, 7),
            _ => writer.huffman(0xc0 + (symbol - 280), 8),
        }
    }

    fn fixed_block(build: impl Fn(&mut BitWriter)) -> Vec<u8> {
        let mut writer = BitWriter::new();
        writer.bits(1, 1); // BFINAL
        writer.bits(1, 2); // BTYPE = fixed Huffman
        build(&mut writer);
        writer.finish()
    }

    #[test]
    fn inflate_distance_and_symbol_boundaries() {
        // Distance reaching before the start of the output.
        let stream = fixed_block(|w| {
            fixed_lit(w, u32::from(b'A'));
            fixed_lit(w, 257); // length 3
            w.huffman(1, 5); // distance 2, only 1 byte emitted
        });
        assert!(inflate(&stream, 10).is_err());
        // Invalid distance symbols 30 and 31.
        for dist_symbol in [30, 31] {
            let stream = fixed_block(|w| {
                fixed_lit(w, u32::from(b'A'));
                fixed_lit(w, 257);
                w.huffman(dist_symbol, 5);
            });
            assert!(inflate(&stream, 10).is_err(), "dist {dist_symbol}");
        }
        // Invalid literal/length symbols 286 and 287.
        for symbol in [286, 287] {
            let stream = fixed_block(|w| fixed_lit(w, symbol));
            assert!(inflate(&stream, 10).is_err(), "symbol {symbol}");
        }
        // Distance exactly equal to the output length is legal.
        let stream = fixed_block(|w| {
            fixed_lit(w, u32::from(b'a'));
            fixed_lit(w, u32::from(b'b'));
            fixed_lit(w, 257); // length 3
            w.huffman(1, 5); // distance 2
            fixed_lit(w, 256);
        });
        assert_eq!(inflate(&stream, 5).unwrap(), b"ababa");
        // Maximum length symbol 285 (258 bytes) at distance 1.
        let stream = fixed_block(|w| {
            fixed_lit(w, u32::from(b'A'));
            fixed_lit(w, 285);
            w.huffman(0, 5);
            fixed_lit(w, 256);
        });
        assert_eq!(inflate(&stream, 259).unwrap(), vec![b'A'; 259]);
    }

    #[test]
    fn inflate_dynamic_table_malformed() {
        // Header: BFINAL=1, BTYPE=10, HLIT=257, HDIST=1, HCLEN=4.
        // The four code-length-code lengths cover symbols
        // [16, 17, 18, 0] in CLEN_ORDER.
        let dynamic = |clen: [u32; 4], body: &dyn Fn(&mut BitWriter)| {
            let mut writer = BitWriter::new();
            writer.bits(1, 1);
            writer.bits(2, 2);
            writer.bits(0, 5); // HLIT
            writer.bits(0, 5); // HDIST
            writer.bits(0, 4); // HCLEN
            for len in clen {
                writer.bits(len, 3);
            }
            body(&mut writer);
            writer.finish()
        };
        // Over-subscribed code-length code (four 1-bit codes).
        assert!(inflate(&dynamic([1, 1, 1, 1], &|_| {}), 0).is_err());
        // Repeat-previous (16) as the very first length symbol.
        // Symbols 0 and 16 get 1-bit codes 0 and 1 respectively.
        let stream = dynamic([1, 0, 0, 1], &|w| w.bits(1, 1));
        assert!(inflate(&stream, 0).is_err());
        // All-zero lengths via symbol 18 repeats: the end-of-block
        // code (256) ends up missing. Symbols 0 and 18 get 1-bit
        // codes 0 and 1; repeats of 138 + 120 fill all 258 lengths.
        let stream = dynamic([0, 0, 1, 1], &|w| {
            w.bits(1, 1);
            w.bits(127, 7); // repeat 138
            w.bits(1, 1);
            w.bits(109, 7); // repeat 120
        });
        assert!(inflate(&stream, 0).is_err());
        // A repeat that overflows the declared table size.
        let stream = dynamic([0, 0, 1, 1], &|w| {
            w.bits(1, 1);
            w.bits(127, 7);
            w.bits(1, 1);
            w.bits(127, 7); // 138 + 138 > 258
        });
        assert!(inflate(&stream, 0).is_err());
        // Truncated dynamic header.
        assert!(inflate(&[0b0000_0101], 0).is_err());
        assert!(inflate(&[], 0).is_err());
    }

    #[test]
    fn inflate_stored_block_boundaries() {
        // Empty final stored block.
        assert_eq!(
            inflate(&[0x01, 0x00, 0x00, 0xff, 0xff], 0).unwrap(),
            Vec::<u8>::new()
        );
        // Non-final stored block followed by a final one.
        let mut stream = vec![0x00, 0x02, 0x00, 0xfd, 0xff];
        stream.extend_from_slice(b"ab");
        stream.extend_from_slice(&[0x01, 0x01, 0x00, 0xfe, 0xff]);
        stream.extend_from_slice(b"c");
        assert_eq!(inflate(&stream, 3).unwrap(), b"abc");
        // Declared LEN longer than the remaining payload.
        let mut stream = vec![0x01, 0x05, 0x00, 0xfa, 0xff];
        stream.extend_from_slice(b"ab");
        assert!(inflate(&stream, 5).is_err());
        // Stored payload exceeding the declared uncompressed size.
        let mut stream = vec![0x01, 0x03, 0x00, 0xfc, 0xff];
        stream.extend_from_slice(b"abc");
        assert!(inflate(&stream, 2).is_err());
        // Non-final block with nothing after it.
        let mut stream = vec![0x00, 0x01, 0x00, 0xfe, 0xff];
        stream.extend_from_slice(b"a");
        assert!(inflate(&stream, 1).is_err());
    }

    #[test]
    fn deflate_roundtrip_max_distance_and_long_runs() {
        // A repeat at the maximum DEFLATE distance (32768).
        let mut state = 0x8765_4321u32;
        let mut data: Vec<u8> = (0..32_768)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect();
        let head = data[..200].to_vec();
        data.extend_from_slice(&head);
        roundtrip(&data);
        // Long periodic run crossing many maximum-length matches.
        roundtrip(&b"abc".repeat(30_000));
        // Exactly one maximum match plus a trailing literal.
        let mut data = vec![b'z'; 259];
        data.push(b'y');
        roundtrip(&data);
    }
}
