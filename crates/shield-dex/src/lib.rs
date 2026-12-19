//! Pure Rust DEX parsing and rewriting for android-shield.
//!
//! Implemented so far, per `docs/shield-dex.md`: LEB128 and MUTF-8
//! codecs, header/map-list validation, and read-only parsing of the ID
//! tables, `class_defs`, `class_data_item`, `code_item` (try table and
//! catch handlers), annotations, and `debug_info_item`
//! ([`DexFile::parse`]), the Dalvik opcode format table with
//! pseudo-instruction payload skipping ([`opcode`]), and Pass 1
//! rule matching with eligibility checks and the 64K index-capacity
//! precheck ([`rules`]), and Pass 2 extraction: CFG construction,
//! lightweight type inference, and canonical VMP IR lowering
//! ([`extractor`]), and SHLD VMP section/container emission
//! ([`shld_emit`]), and extracted-method stub generation
//! ([`stub`]), unified index remapping ([`remap`]), and deterministic
//! DEX serialization ([`writer`]).

#![forbid(unsafe_code)]

pub mod call_site;
pub mod dispatch;
pub mod extractor;
pub mod header;
pub mod leb128;
pub mod model;
pub mod mutf8;
pub mod opcode;
pub mod parser;
pub mod remap;
pub mod rules;
pub mod shld_emit;
pub mod stub;
pub mod vmp_ref;
pub mod writer;

pub use model::DexFile;
pub use parser::DexError;
