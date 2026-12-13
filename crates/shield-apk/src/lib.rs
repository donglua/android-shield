//! Pure Rust APK processing for android-shield.
//!
//! Implemented so far, per `docs/shield-apk.md`: read-only ZIP parsing
//! with APK Signing Block detection ([`ZipArchive::parse`]), entry
//! alignment policy and padding math, 16 KB ELF64 audit, SHA-256/512
//! chunked content digests, v2/v3 signing-block parsing and encoding,
//! v2/v3 signature verification ([`verify_apk`]), PEM and JKS
//! keystore loading ([`keystore::load_pem`],
//! [`keystore::load_jks`]), private-key signing
//! ([`signer::sign_apk`]), and a zero-dependency DEFLATE codec with
//! CRC-32 ([`deflate`]). Workspace injection and aligned repacking
//! land in later work packages.

#![forbid(unsafe_code)]

pub mod align;
pub(crate) mod bigint;
pub mod deflate;
pub(crate) mod der;
pub mod digest;
pub mod elf_audit;
pub mod error;
pub mod keystore;
pub mod signer;
pub mod signing_block;
pub mod verify;
pub mod zip_reader;

pub use error::ApkError;
pub use verify::{verify_apk, VerifyReport};
pub use zip_reader::{CompressionMethod, ZipArchive, ZipEntry};
