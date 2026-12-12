//! Pure Rust DEX parsing and rewriting for android-shield.
//!
//! Implemented so far, per `docs/shield-dex.md`: the LEB128 codec.
//! MUTF-8, header validation, ID-table parsing, rule matching, VMP
//! extraction, remapping, and the writer land in later work packages.

#![forbid(unsafe_code)]

pub mod leb128;
