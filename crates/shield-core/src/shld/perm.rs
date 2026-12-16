//! Bijective 256-entry opcode permutation (`SEC_VMP_ISA`).

use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermutationError {
    DuplicateByte(u8),
}

impl fmt::Display for PermutationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateByte(value) => {
                write!(f, "opcode table is not a bijection; duplicate byte 0x{value:02x}")
            }
        }
    }
}

impl std::error::Error for PermutationError {}

/// Bijective mapping between canonical VMP opcodes and per-build wire opcodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpcodePermutation {
    encode_table: [u8; 256],
    decode_table: [u8; 256],
}

impl OpcodePermutation {
    /// Identity permutation (`wire_op == canonical_op`).
    #[must_use]
    pub fn identity() -> Self {
        let mut table = [0u8; 256];
        for (idx, slot) in table.iter_mut().enumerate() {
            *slot = idx as u8;
        }
        Self {
            encode_table: table,
            decode_table: table,
        }
    }

    /// Deterministically generates a pseudorandom bijection from a 64-bit seed
    /// via SplitMix64 + Fisher-Yates shuffle.
    #[must_use]
    pub fn from_seed(seed: u64) -> Self {
        let mut decode_table = [0u8; 256];
        for (idx, slot) in decode_table.iter_mut().enumerate() {
            *slot = idx as u8;
        }

        let mut state = seed;
        for i in (1..256).rev() {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let j = (z as usize) % (i + 1);
            decode_table.swap(i, j);
        }

        Self::from_decode_table(decode_table).expect("Fisher-Yates produces a valid bijection")
    }

    /// Generates a bijective opcode permutation from 510 bytes (255 `u16`
    /// words) of CSPRNG entropy via Fisher-Yates shuffle.
    #[must_use]
    pub fn from_random_bytes(entropy: &[u8; 510]) -> Self {
        let mut decode_table = [0u8; 256];
        for (idx, slot) in decode_table.iter_mut().enumerate() {
            *slot = idx as u8;
        }
        for (step, i) in (1..256).rev().enumerate() {
            let word = u16::from_le_bytes([entropy[step * 2], entropy[step * 2 + 1]]) as usize;
            let j = word % (i + 1);
            decode_table.swap(i, j);
        }
        Self::from_decode_table(decode_table).expect("Fisher-Yates produces a valid bijection")
    }

    /// Constructs a permutation from a `decode_table` (`decode_table[wire_op] = canonical_op`)
    /// after verifying that every byte `0..=255` appears exactly once.
    pub fn from_decode_table(decode_table: [u8; 256]) -> Result<Self, PermutationError> {
        let mut seen = [false; 256];
        let mut encode_table = [0u8; 256];
        for (wire_op, &canonical_op) in decode_table.iter().enumerate() {
            let canonical_idx = canonical_op as usize;
            if seen[canonical_idx] {
                return Err(PermutationError::DuplicateByte(canonical_op));
            }
            seen[canonical_idx] = true;
            encode_table[canonical_idx] = wire_op as u8;
        }
        Ok(Self {
            encode_table,
            decode_table,
        })
    }

    #[inline]
    #[must_use]
    pub fn encode(&self, canonical_op: u8) -> u8 {
        self.encode_table[canonical_op as usize]
    }

    #[inline]
    #[must_use]
    pub fn decode(&self, wire_op: u8) -> u8 {
        self.decode_table[wire_op as usize]
    }

    #[must_use]
    pub fn encode_table(&self) -> &[u8; 256] {
        &self.encode_table
    }

    #[must_use]
    pub fn decode_table(&self) -> &[u8; 256] {
        &self.decode_table
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_permutation_is_bijective_and_invertible() {
        let perm = OpcodePermutation::from_seed(0x5348_4c44_0001_0001);
        assert_ne!(perm.decode_table(), OpcodePermutation::identity().decode_table());
        for op in 0u8..=255 {
            let wire = perm.encode(op);
            assert_eq!(perm.decode(wire), op);
        }
    }

    #[test]
    fn duplicate_decode_entry_is_rejected() {
        let mut bad = [0u8; 256];
        for (i, slot) in bad.iter_mut().enumerate() {
            *slot = i as u8;
        }
        bad[255] = 0;
        assert_eq!(
            OpcodePermutation::from_decode_table(bad),
            Err(PermutationError::DuplicateByte(0))
        );
    }

    #[test]
    fn random_bytes_permutation_is_bijective_and_distinct() {
        let mut e1 = [0u8; 510];
        let mut e2 = [0u8; 510];
        for (idx, b) in e1.iter_mut().enumerate() {
            *b = (idx.wrapping_mul(37) ^ 0x5a) as u8;
        }
        for (idx, b) in e2.iter_mut().enumerate() {
            *b = (idx.wrapping_mul(73) ^ 0xa5) as u8;
        }
        let p1 = OpcodePermutation::from_random_bytes(&e1);
        let p2 = OpcodePermutation::from_random_bytes(&e2);
        assert_ne!(p1.decode_table(), p2.decode_table());
        assert_ne!(
            p1.decode_table(),
            OpcodePermutation::identity().decode_table()
        );
        for op in 0u8..=255 {
            assert_eq!(p1.decode(p1.encode(op)), op);
            assert_eq!(p2.decode(p2.encode(op)), op);
        }
    }
}
