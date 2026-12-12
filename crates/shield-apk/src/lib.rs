//! Pure Rust APK processing for android-shield.
//!
//! Implemented so far, per `docs/shield-apk.md`: read-only ZIP parsing
//! with APK Signing Block detection ([`ZipArchive::parse`]). Alignment,
//! ELF audit, content digests, and v2/v3 signing-block parsing and
//! verification land in the following modules of this work package;
//! workspace injection, repacking, and keystore loading come later.

#![forbid(unsafe_code)]

pub mod align;
pub mod digest;
pub mod elf_audit;
pub mod error;
pub mod zip_reader;

pub use error::ApkError;
pub use zip_reader::{CompressionMethod, ZipArchive, ZipEntry};
