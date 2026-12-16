//! Pure Rust APK processing for android-shield.
//!
//! Implemented so far, per `docs/shield-apk.md`: read-only ZIP parsing
//! with APK Signing Block detection ([`ZipArchive::parse`]), entry
//! alignment policy and padding math, 16 KB ELF64 audit, SHA-256/512
//! chunked content digests, v2/v3 signing-block parsing and encoding,
//! v2/v3 signature verification ([`verify_apk`]), PEM, JKS, and
//! PKCS#12 keystore loading ([`keystore::load_pem`],
//! [`keystore::load_jks`], [`keystore::load_pkcs12`]),
//! private-key signing
//! ([`signer::sign_apk`]), a zero-dependency DEFLATE codec with
//! CRC-32 ([`deflate`]), and the workspace model with deterministic
//! aligned repacking and runtime injection points
//! ([`workspace::ApkWorkspace`], [`zip_writer::write_zip`]).

#![forbid(unsafe_code)]

pub mod align;
pub mod axml;
pub(crate) mod bigint;
pub mod deflate;
pub(crate) mod der;
pub mod digest;
pub mod elf_audit;
pub mod error;
pub mod keystore;
pub mod lz4;
pub(crate) mod pbe;
pub mod pkcs12;
pub mod signer;
pub mod signing_block;
pub mod verify;
pub mod workspace;
pub mod zip_reader;
pub mod zip_writer;

pub use error::ApkError;
pub use verify::{verify_apk, VerifyReport};
pub use workspace::{AbiFilter, ApkWorkspace, WorkspaceEntry};
pub use zip_reader::{CompressionMethod, ZipArchive, ZipEntry};
