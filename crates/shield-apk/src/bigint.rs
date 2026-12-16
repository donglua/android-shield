//! Big unsigned arithmetic for RSA verification and signing.
//!
//! Values are little-endian `u32` limb vectors with no trailing zero
//! limbs (zero is the empty vector). Modular exponentiation uses
//! Montgomery multiplication: the earlier binary-long-division
//! reduction was adequate for verification with a small public
//! exponent but far too slow for private-exponent signing.

pub(crate) type BigUint = Vec<u32>;

pub(crate) fn big_from_bytes_be(bytes: &[u8]) -> BigUint {
    let mut limbs = vec![0u32; bytes.len().div_ceil(4)];
    for (i, &byte) in bytes.iter().rev().enumerate() {
        limbs[i / 4] |= (byte as u32) << (8 * (i % 4));
    }
    trim(&mut limbs);
    limbs
}

pub(crate) fn big_to_bytes_be(value: &BigUint, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (i, byte) in out.iter_mut().rev().enumerate() {
        let limb = value.get(i / 4).copied().unwrap_or(0);
        *byte = (limb >> (8 * (i % 4))) as u8;
    }
    out
}

pub(crate) fn trim(value: &mut BigUint) {
    while value.last() == Some(&0) {
        value.pop();
    }
}

pub(crate) fn big_cmp(a: &BigUint, b: &BigUint) -> std::cmp::Ordering {
    if a.len() != b.len() {
        return a.len().cmp(&b.len());
    }
    for i in (0..a.len()).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    std::cmp::Ordering::Equal
}

/// `a -= b`; requires `a >= b`.
pub(crate) fn big_sub_assign(a: &mut BigUint, b: &BigUint) {
    let mut borrow = 0i64;
    for (i, limb) in a.iter_mut().enumerate() {
        let subtrahend = b.get(i).copied().unwrap_or(0) as i64 + borrow;
        let diff = *limb as i64 - subtrahend;
        if diff < 0 {
            *limb = (diff + (1i64 << 32)) as u32;
            borrow = 1;
        } else {
            *limb = diff as u32;
            borrow = 0;
        }
    }
    trim(a);
}

pub(crate) fn big_add(a: &BigUint, b: &BigUint) -> BigUint {
    let mut out = vec![0u32; a.len().max(b.len()) + 1];
    let mut carry = 0u64;
    for (i, limb) in out.iter_mut().enumerate() {
        let acc =
            a.get(i).copied().unwrap_or(0) as u64 + b.get(i).copied().unwrap_or(0) as u64 + carry;
        *limb = acc as u32;
        carry = acc >> 32;
    }
    trim(&mut out);
    out
}

pub(crate) fn big_mul(a: &BigUint, b: &BigUint) -> BigUint {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut out = vec![0u32; a.len() + b.len()];
    for (i, &x) in a.iter().enumerate() {
        let mut carry = 0u64;
        for (j, &y) in b.iter().enumerate() {
            let acc = out[i + j] as u64 + x as u64 * y as u64 + carry;
            out[i + j] = acc as u32;
            carry = acc >> 32;
        }
        let mut at = i + b.len();
        while carry > 0 {
            let acc = out[at] as u64 + carry;
            out[at] = acc as u32;
            carry = acc >> 32;
            at += 1;
        }
    }
    trim(&mut out);
    out
}

/// `value % modulus` by binary long division. Used for one-off
/// reductions (Montgomery setup, CRT recombination), not in the
/// exponentiation loop.
pub(crate) fn big_mod(mut value: BigUint, modulus: &BigUint) -> BigUint {
    if modulus.is_empty() {
        return Vec::new();
    }
    if big_cmp(&value, modulus) == std::cmp::Ordering::Less {
        return value;
    }
    let value_bits = value.len() * 32 - value.last().unwrap().leading_zeros() as usize;
    let modulus_bits = modulus.len() * 32 - modulus.last().unwrap().leading_zeros() as usize;
    let mut shift = value_bits - modulus_bits;
    loop {
        let limb_shift = shift / 32;
        let bit_shift = shift % 32;
        let mut shifted = vec![0u32; limb_shift];
        let mut carry = 0u32;
        for &limb in modulus {
            shifted.push((limb << bit_shift) | carry);
            carry = if bit_shift == 0 {
                0
            } else {
                limb >> (32 - bit_shift)
            };
        }
        if carry != 0 {
            shifted.push(carry);
        }
        trim(&mut shifted);
        if big_cmp(&value, &shifted) != std::cmp::Ordering::Less {
            big_sub_assign(&mut value, &shifted);
        }
        if shift == 0 {
            break;
        }
        shift -= 1;
    }
    value
}

fn bit_len(value: &BigUint) -> usize {
    if value.is_empty() {
        0
    } else {
        value.len() * 32 - value.last().unwrap().leading_zeros() as usize
    }
}

/// Montgomery context for an odd modulus with `n` limbs,
/// `R = 2^(32n)`.
struct Montgomery {
    modulus: BigUint,
    n: usize,
    /// `-modulus^{-1} mod 2^32`.
    n_prime: u32,
}

impl Montgomery {
    fn new(modulus: &BigUint) -> Self {
        debug_assert!(modulus.first().is_some_and(|limb| limb & 1 == 1));
        // Newton iteration for the inverse modulo 2^32.
        let m0 = modulus[0] as u64;
        let mut inv = 1u64;
        for _ in 0..5 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
        }
        Montgomery {
            modulus: modulus.clone(),
            n: modulus.len(),
            n_prime: (inv as u32).wrapping_neg(),
        }
    }

    /// REDC: `value * R^{-1} mod modulus`, for `value < R * modulus`.
    fn reduce(&self, mut value: BigUint) -> BigUint {
        value.resize(2 * self.n + 1, 0);
        for i in 0..self.n {
            let m = value[i].wrapping_mul(self.n_prime) as u64;
            let mut carry = 0u64;
            for j in 0..self.n {
                let acc = value[i + j] as u64 + m * self.modulus[j] as u64 + carry;
                value[i + j] = acc as u32;
                carry = acc >> 32;
            }
            let mut at = i + self.n;
            while carry > 0 {
                let acc = value[at] as u64 + carry;
                value[at] = acc as u32;
                carry = acc >> 32;
                at += 1;
            }
        }
        let mut result: BigUint = value[self.n..].to_vec();
        trim(&mut result);
        if big_cmp(&result, &self.modulus) != std::cmp::Ordering::Less {
            big_sub_assign(&mut result, &self.modulus);
        }
        result
    }

    fn mul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        self.reduce(big_mul(a, b))
    }

    /// `value * R mod modulus`.
    fn to_montgomery(&self, value: &BigUint) -> BigUint {
        let mut shifted = vec![0u32; self.n];
        shifted.extend_from_slice(value);
        big_mod(shifted, &self.modulus)
    }

    fn leave_montgomery(&self, value: &BigUint) -> BigUint {
        self.reduce(value.clone())
    }
}

/// `base^exponent mod modulus` for odd `modulus` (always true for RSA
/// moduli and primes). Square-and-multiply; not constant-time, which
/// matches the host-side signing threat model here (no shared-machine
/// timing adversary in scope for this work package).
pub(crate) fn big_modpow(base: &BigUint, exponent: &BigUint, modulus: &BigUint) -> BigUint {
    // Modulus 0 (malformed key material) and 1 both collapse to
    // zero; returning keeps the function total instead of panicking
    // in the reduction below.
    if modulus.is_empty() || (modulus.len() == 1 && modulus[0] == 1) {
        return Vec::new();
    }
    if modulus.first().is_none_or(|limb| limb & 1 == 0) {
        // Even modulus: Montgomery does not apply. RSA moduli are
        // odd; this path only keeps the function total.
        let mut result = vec![1u32];
        let mut base = big_mod(base.clone(), modulus);
        let exponent_bits = bit_len(exponent);
        for bit in 0..exponent_bits {
            if (exponent[bit / 32] >> (bit % 32)) & 1 == 1 {
                result = big_mod(big_mul(&result, &base), modulus);
            }
            if bit + 1 < exponent_bits {
                base = big_mod(big_mul(&base, &base), modulus);
            }
        }
        return result;
    }
    let mont = Montgomery::new(modulus);
    let mut result = mont.to_montgomery(&vec![1u32]);
    let mut base = mont.to_montgomery(&big_mod(base.clone(), modulus));
    let exponent_bits = bit_len(exponent);
    for bit in 0..exponent_bits {
        if (exponent[bit / 32] >> (bit % 32)) & 1 == 1 {
            result = mont.mul(&result, &base);
        }
        if bit + 1 < exponent_bits {
            base = mont.mul(&base, &base);
        }
    }
    mont.leave_montgomery(&result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modpow_known_values() {
        let b = |v: u32| vec![v];
        assert_eq!(big_modpow(&b(2), &b(10), &b(1000)), b(24));
        assert_eq!(big_modpow(&b(7), &b(0), &b(13)), b(1));
        assert_eq!(big_modpow(&b(123), &b(456), &b(1)), Vec::<u32>::new());
        // Fermat: a^(p-1) = 1 mod p for prime p = 2^31 - 1.
        let p = vec![0x7fff_ffff];
        assert_eq!(big_modpow(&b(42), &vec![0x7fff_fffe], &p), b(1));
    }

    #[test]
    fn modpow_matches_naive_for_random_small() {
        // Deterministic LCG sweep against u128 arithmetic.
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 32) as u32
        };
        for _ in 0..200 {
            let modulus = next() | 1; // odd
            let base = next();
            let exponent = next() % 64;
            let mut expected = 1u128;
            for _ in 0..exponent {
                expected = expected * base as u128 % modulus as u128;
            }
            let got = big_modpow(&vec![base], &vec![exponent], &vec![modulus]);
            assert_eq!(got.first().copied().unwrap_or(0) as u128, expected);
            assert!(got.len() <= 1);
        }
    }

    #[test]
    fn modpow_zero_even_and_oversized_base_boundaries() {
        let b = |v: u32| vec![v];
        // Zero modulus: the function is documented as total, so it
        // must return (empty, like modulus 1) instead of panicking
        // on a malformed key/certificate modulus.
        assert_eq!(big_modpow(&b(2), &b(3), &Vec::new()), Vec::<u32>::new());
        assert_eq!(
            big_modpow(&Vec::new(), &Vec::new(), &Vec::new()),
            Vec::<u32>::new()
        );
        // Zero base and zero exponent.
        assert_eq!(big_modpow(&Vec::new(), &b(5), &b(7)), Vec::<u32>::new());
        assert_eq!(big_modpow(&Vec::new(), &Vec::new(), &b(7)), b(1));
        assert_eq!(big_modpow(&b(5), &Vec::new(), &b(6)), b(1));
        // Base at or above the modulus is reduced first.
        assert_eq!(big_modpow(&b(13), &b(2), &b(13)), Vec::<u32>::new());
        assert_eq!(big_modpow(&b(100), &b(2), &b(7)), b(4));
        // Even moduli take the non-Montgomery path; sweep against
        // u128 arithmetic like the odd-modulus test.
        let mut state = 0x0fed_cba9_8765_4321u64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 32) as u32
        };
        for _ in 0..200 {
            let modulus = (next() & !1).max(2); // even, at least 2
            let base = next();
            let exponent = next() % 64;
            let mut expected = 1u128 % modulus as u128;
            for _ in 0..exponent {
                expected = expected * base as u128 % modulus as u128;
            }
            let got = big_modpow(&vec![base], &vec![exponent], &vec![modulus]);
            assert_eq!(got.first().copied().unwrap_or(0) as u128, expected);
            assert!(got.len() <= 1);
        }
    }

    #[test]
    fn big_arithmetic_limb_boundaries() {
        use std::cmp::Ordering;
        // Byte conversion: leading zeros, empty, exact limb edges.
        assert_eq!(big_from_bytes_be(&[]), Vec::<u32>::new());
        assert_eq!(big_from_bytes_be(&[0, 0, 0]), Vec::<u32>::new());
        assert_eq!(big_from_bytes_be(&[1, 0, 0, 0, 0]), vec![0, 1]);
        assert_eq!(big_from_bytes_be(&[0xff; 4]), vec![u32::MAX]);
        assert_eq!(big_to_bytes_be(&vec![0, 1], 5), vec![1, 0, 0, 0, 0]);
        assert_eq!(big_to_bytes_be(&Vec::new(), 3), vec![0, 0, 0]);
        assert_eq!(big_to_bytes_be(&vec![u32::MAX], 2), vec![0xff, 0xff]);
        // Comparison across limb counts and within a limb.
        assert_eq!(big_cmp(&vec![0, 1], &vec![u32::MAX]), Ordering::Greater);
        assert_eq!(big_cmp(&vec![5], &vec![5]), Ordering::Equal);
        assert_eq!(big_cmp(&Vec::new(), &vec![1]), Ordering::Less);
        // Addition carry across limbs; multiplication by zero and
        // across limbs; subtraction borrow.
        assert_eq!(big_add(&vec![u32::MAX], &vec![1]), vec![0, 1]);
        assert_eq!(big_add(&vec![u32::MAX, u32::MAX], &vec![1]), vec![0, 0, 1]);
        assert_eq!(big_mul(&vec![u32::MAX], &Vec::new()), Vec::<u32>::new());
        assert_eq!(
            big_mul(&vec![u32::MAX], &vec![u32::MAX]),
            vec![1, u32::MAX - 1]
        );
        let mut value = vec![0, 1];
        big_sub_assign(&mut value, &vec![1]);
        assert_eq!(value, vec![u32::MAX]);
        // Remainder: exact multiple, equal, and smaller dividend.
        assert_eq!(big_mod(vec![100], &vec![10]), Vec::<u32>::new());
        assert_eq!(big_mod(vec![10], &vec![10]), Vec::<u32>::new());
        assert_eq!(big_mod(vec![9], &vec![10]), vec![9]);
        assert_eq!(big_mod(vec![0, 1], &vec![3]), vec![1]); // 2^32 mod 3
    }

    #[test]
    fn big_mod_zero_modulus_does_not_panic() {
        assert_eq!(big_mod(vec![], &vec![]), Vec::<u32>::new());
        assert_eq!(big_mod(vec![42], &vec![]), Vec::<u32>::new());
    }
}
