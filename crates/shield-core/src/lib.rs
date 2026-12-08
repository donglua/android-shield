//! Shared contracts for the android-shield host toolchain.
//!
//! Provides the single-source `SHLD` container format, RFC 8439 ChaCha20-Poly1305
//! AEAD cryptography, opcode permutation tables, and VMP section builders.

#![forbid(unsafe_code)]

pub mod crypto;
pub mod shld;
