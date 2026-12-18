//! The `protect` pipeline and the `inspect` / `verify` reports
//! (`docs/architecture.md` sections 3-5, `docs/shield-apk.md`
//! section 7).
//!
//! `protect` runs, in order: workspace load, per-DEX rule matching
//! and eligibility, VMP lowering, SHLD container emission, stub
//! replacement through index remapping, DEX serialization, payload
//! injection, aligned repacking, v2/v3 signing, and self-verification
//! of the signed output.
//!
//! Runtime injection points are explicit options: the precompiled
//! bridge DEX and per-ABI `libshield.so` are supplied by the caller
//! (`--bridge-dex`, `--native-lib-dir`). When they are absent the
//! pipeline still produces a signed APK with stubs and payload, and
//! the report records that the runtime pieces were not injected;
//! such an APK is a pipeline artifact, not a runnable product.

use std::fmt;

use crate::config::DexEntryMode;
use shield_apk::align::audit_alignment;
use shield_apk::axml::{
    inject_content_provider, manifest_info, manifest_strings, rewrite_application_entry,
};
use shield_apk::deflate::{crc32, deflate};
use shield_apk::digest::{sha256, to_hex};
use shield_apk::elf_audit::{audit_elf64, ElfViolation};
use shield_apk::keystore::SigningKey;
use shield_apk::signer::{sign_apk, SignOptions};
use shield_apk::signing_block::{parse_signing_block, V2_BLOCK_ID, V3_BLOCK_ID, VERITY_PADDING_ID};
use shield_apk::verify::verify_apk;
use shield_apk::workspace::SHIELD_DAT_PATH;
use shield_apk::zip_reader::dex_index;
use shield_apk::{ApkError, ApkWorkspace, CompressionMethod, ZipArchive};
use shield_core::shld::container::{encode_container, SectionInput, ShldHeader};
use shield_core::shld::isa;
use shield_core::shld::perm::OpcodePermutation;
use shield_dex::dispatch::ClosedWorldIndex;
use shield_dex::extractor::{
    lower_method, ExtractError, ExtractedMethod, FieldSig, IrOp, MethodSig, Signature, Symbols,
};
use shield_dex::model::DexFile;
use shield_dex::remap::{
    bridge_symbol_additions_for_signatures, bridge_symbols_for_signatures, remap_dex,
    remap_dex_dropping_strings, remap_dex_reclaiming_strings, RemapError, RemapOutcome,
    SymbolAdditions,
};
use shield_dex::rules::{
    check_caller_classloader_sensitive, check_dex_features, check_eligibility,
    check_hot_ui_method_with_r8, check_invoke_super_interface, check_third_party_library_with_r8,
    check_trivial_method, estimate_stub_additions_for_signatures, method_match_candidates,
    select_methods_with_indexes, AutoExcludeIndex, FlutterExcludeIndex, HotPathExcludeIndex,
    IndexCapacity, R8Mapping, SelectedMethod, SkipReason,
};
use shield_dex::shld_emit::emit_sections_with_dispatch;
use shield_dex::stub::{generate_stub, StubSpec};
use shield_dex::writer::write_dex;
use shield_optimize::OptimizeLevel;

use crate::config::{Config, Scope};

mod crypto;
mod dex_encrypt;
mod inspect;
mod protect;
mod report;
#[cfg(test)]
mod tests;

pub use inspect::{inspect, verify};
pub use protect::protect;
pub use report::{
    coverage_summary, mapping_text, optimize_summary, report_json, rules_summary, size_summary,
};

pub(super) const ACC_STATIC: u32 = 0x0008;
pub(super) const ACC_SYNCHRONIZED: u32 = 0x0020;

/// Marker embedded in libshield.so (`kNativeAbiMarker` in
/// `runtime-native/include/shield/vmp_interpreter.hpp`); bump
/// both together when the payload/interpreter contract changes.
pub(super) const NATIVE_ABI_MARKER: &[u8] = b"shield-native-abi-10";

/// Pipeline failure. Messages never contain passwords or key material.
#[derive(Debug)]
pub enum PipelineError {
    Apk(ApkError),
    Message(String),
}

impl fmt::Display for PipelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PipelineError::Apk(e) => write!(f, "{e}"),
            PipelineError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for PipelineError {}

impl From<ApkError> for PipelineError {
    fn from(e: ApkError) -> Self {
        PipelineError::Apk(e)
    }
}

pub(super) fn message(text: impl Into<String>) -> PipelineError {
    PipelineError::Message(text.into())
}

/// One protected method, as recorded in `report.json` and
/// `vmp-mapping.txt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedMethod {
    /// Global VMP method identifier (stub argument, method table index).
    pub method_id: u32,
    pub dex_entry: String,
    pub class_name: String,
    pub method_name: String,
    pub params: String,
    pub return_type: String,
}

/// One rule-matched method that was not virtualized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedMethod {
    pub dex_entry: String,
    pub class_name: String,
    pub method_name: String,
    pub params: String,
    pub return_type: String,
    pub reason: SkipReason,
}

/// Virtualization coverage for one DEX entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DexCoverage {
    pub dex_entry: String,
    /// Defined methods (direct + virtual) in this DEX.
    pub total_methods: usize,
    /// Methods matched by the effective rules.
    pub selected_methods: usize,
    pub protected_methods: usize,
    pub skipped_methods: usize,
    /// Defined methods no rule selected (rule-excluded or
    /// outside the include scope); they stay plain DEX.
    pub not_selected_methods: usize,
    /// Rule-matched methods kept plain by the built-in AndroidX
    /// exclusion (subset of `not_selected_methods`).
    pub androidx_excluded_methods: usize,
    /// Rule-matched methods kept plain by the built-in Compose
    /// exclusion (subset of `not_selected_methods`); AndroidX
    /// packages count under `androidx_excluded_methods` instead.
    pub compose_excluded_methods: usize,
    /// Rule-matched methods kept plain by the built-in Flutter
    /// exclusion (`io.flutter.*` plus Flutter plugin-interface
    /// implementers; subset of `not_selected_methods`).
    pub flutter_excluded_methods: usize,
    /// Rule-matched methods kept plain by the built-in hot-path
    /// exclusion (ConstraintLayout solver reference closure,
    /// adapter classes, View / Fragment / Activity entry-point
    /// signatures; subset of `not_selected_methods`).
    pub hotpath_excluded_methods: usize,
    /// Methods kept plain by `scope: core` UI-inheritance and
    /// generated-code auto-exclusion (subset of `not_selected_methods`).
    pub auto_excluded_methods: usize,
    /// Whether this DEX was extracted into an encrypted SHLD
    /// section and removed from the APK (`dexEncrypt`).
    pub extracted_dex: bool,
    /// Whether this secondary DEX was exempted from extraction
    /// because it defines a startup class (Application /
    /// AppComponentFactory or their hierarchy); it stays in the
    /// APK in plaintext.
    pub exempted_dex: bool,
    /// Non-virtualized methods carried inside the encrypted DEX
    /// section. Zero for DEX files that stay in the APK.
    pub extracted_methods: usize,
    /// Non-virtualized methods that remain readable in a plain
    /// DEX entry. `protected + extracted + plaintext` partitions
    /// `total_methods`.
    pub plaintext_methods: usize,
    /// All defined methods classified as built-in framework code
    /// (runtime bridge, AndroidX, Compose, Flutter/plugin glue,
    /// ConstraintLayout solver reference closure),
    /// matched by rules or not: the framework bucket. Framework
    /// volume is kept out of the own-code denominator below.
    pub framework_methods: usize,
    /// Non-framework defined methods (`total - framework`).
    pub own_methods: usize,
    /// Own methods actually virtualized (framework code is never
    /// virtualized, so this equals `protected_methods`).
    pub own_virtualized_methods: usize,
    /// Own non-virtualized methods inside extracted encrypted DEX
    /// sections.
    pub own_extracted_methods: usize,
    /// Own non-virtualized methods remaining in plain DEX
    /// entries. `framework + own_virtualized + own_extracted +
    /// own_plaintext = total`.
    pub own_plaintext_methods: usize,
}

/// Skip-reason tally with locating examples (signatures stay in
/// `report.json`; the console prints counts only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkipReasonCount {
    pub reason: String,
    pub count: usize,
    /// Up to five `class#method(params)return` examples.
    pub examples: Vec<String>,
}

/// Virtualization coverage for a `protect` run: how much of the
/// defined code actually moved into the payload, and why the
/// rest did not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoverageReport {
    pub total_methods: usize,
    pub selected_methods: usize,
    pub protected_methods: usize,
    pub skipped_methods: usize,
    pub not_selected_methods: usize,
    /// Rule-matched methods kept plain by the built-in AndroidX
    /// exclusion (subset of `not_selected_methods`).
    pub androidx_excluded_methods: usize,
    /// Rule-matched methods kept plain by the built-in Compose
    /// exclusion (subset of `not_selected_methods`); AndroidX
    /// packages count under `androidx_excluded_methods` instead.
    pub compose_excluded_methods: usize,
    /// Rule-matched methods kept plain by the built-in Flutter
    /// exclusion (`io.flutter.*` plus Flutter plugin-interface
    /// implementers; subset of `not_selected_methods`).
    pub flutter_excluded_methods: usize,
    /// Rule-matched methods kept plain by the built-in hot-path
    /// exclusion (see [`DexCoverage::hotpath_excluded_methods`];
    /// subset of `not_selected_methods`).
    pub hotpath_excluded_methods: usize,
    /// Up to 20 `class#method(params)return` examples of
    /// hot-path exclusions across all DEX files, for audit.
    pub hotpath_examples: Vec<String>,
    /// Methods kept plain by `scope: core` UI-inheritance and
    /// generated-code auto-exclusion (subset of `not_selected_methods`).
    pub auto_excluded_methods: usize,
    /// Non-virtualized methods inside extracted encrypted DEX
    /// sections (see [`DexCoverage::extracted_methods`]).
    pub extracted_methods: usize,
    /// Non-virtualized methods remaining in plain DEX entries.
    pub plaintext_methods: usize,
    /// Framework bucket: all defined built-in framework methods
    /// (see [`DexCoverage::framework_methods`]).
    pub framework_methods: usize,
    /// Own-code denominator: `total - framework`.
    pub own_methods: usize,
    /// Own methods actually virtualized.
    pub own_virtualized_methods: usize,
    /// Own non-virtualized methods in extracted encrypted DEX.
    pub own_extracted_methods: usize,
    /// Own non-virtualized methods remaining plaintext. This,
    /// not the whole-package plaintext share, is the residual
    /// exposure of the application's own code.
    pub own_plaintext_methods: usize,
    /// Skip reasons sorted by count descending, then name.
    pub skip_reasons: Vec<SkipReasonCount>,
    pub per_dex: Vec<DexCoverage>,
}

impl CoverageReport {
    /// Protected share of all defined methods, in percent.
    pub fn protected_percent_of_total(&self) -> f64 {
        percent(self.protected_methods, self.total_methods)
    }
    /// Protected share of rule-selected methods, in percent.
    pub fn protected_percent_of_selected(&self) -> f64 {
        percent(self.protected_methods, self.selected_methods)
    }
    /// Extracted (encrypted DEX, not virtualized) share of all
    /// defined methods, in percent.
    pub fn extracted_percent_of_total(&self) -> f64 {
        percent(self.extracted_methods, self.total_methods)
    }
    /// Plaintext DEX share of all defined methods, in percent.
    pub fn plaintext_percent_of_total(&self) -> f64 {
        percent(self.plaintext_methods, self.total_methods)
    }
    /// Own virtualized share of own (non-framework) methods.
    pub fn own_virtualized_percent_of_own(&self) -> f64 {
        percent(self.own_virtualized_methods, self.own_methods)
    }
    /// Own plaintext share of own (non-framework) methods.
    pub fn own_plaintext_percent_of_own(&self) -> f64 {
        percent(self.own_plaintext_methods, self.own_methods)
    }
}

pub(super) fn percent(part: usize, whole: usize) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 * 100.0 / whole as f64
    }
}

/// APK size accounting for a `protect` run, in compressed (as
/// stored in the archive) bytes per category. `overhead` is
/// everything that is not entry payload: local/central headers,
/// alignment padding, and the signing block. The categories sum
/// with overhead to the archive size, so the growth over the input
/// is fully attributed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SizeBreakdown {
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub input_dex_bytes: u64,
    pub output_dex_bytes: u64,
    /// `assets/shield.dat` in the output (0 when not injected).
    pub payload_bytes: u64,
    /// Injected `libshield.so` entries in the output.
    pub injected_native_bytes: u64,
    /// Encrypted DEX section bytes inside `payload_bytes`
    /// (section plaintext: 16-byte header + DEFLATE stream per
    /// extracted DEX; 0 when `dexEncrypt` extracted nothing).
    pub extracted_payload_bytes: u64,
    pub input_other_bytes: u64,
    pub output_other_bytes: u64,
    pub input_overhead_bytes: u64,
    pub output_overhead_bytes: u64,
    /// Pre-existing 64-bit libraries that are not 16 KB compliant.
    /// They are preserved byte-for-byte; the APK-level 16 KB
    /// warning comes from these, not from the injected runtime.
    pub preexisting_non_16kb_libraries: Vec<String>,
    /// Whether every injected 64-bit `libshield.so` passed the
    /// 16 KB ELF audit (vacuously true when none was injected).
    pub shield_16kb_ok: bool,
}

impl SizeBreakdown {
    /// Signed output-minus-input growth in bytes.
    pub fn growth_bytes(&self) -> i64 {
        self.output_bytes as i64 - self.input_bytes as i64
    }
}

/// One method removed by optimization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedMethod {
    pub dex_entry: String,
    pub class_name: String,
    pub method_name: String,
    pub params: String,
    pub return_type: String,
    pub code_bytes: usize,
}

/// Optimization accounting for a `protect` run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OptimizeReport {
    /// `strict` | `conservative` | `off`.
    pub level: String,
    pub removed_methods: Vec<RemovedMethod>,
    pub removed_code_bytes: usize,
    pub dropped_strings: usize,
    pub dropped_string_bytes: usize,
    /// String values present in more than one DEX (accounting
    /// only; tables are already deduplicated within a DEX).
    pub duplicate_string_values: usize,
    pub hierarchy_classes: usize,
    /// Private methods kept, by guard reason.
    pub kept_reasons: Vec<(String, usize)>,
}

/// One secondary DEX extracted into an encrypted SHLD section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedDex {
    /// Original entry name (`classes2.dex`, ...).
    pub dex_entry: String,
    /// Defined methods in the extracted DEX (post-optimization).
    pub method_count: usize,
    /// Uncompressed DEX size in bytes.
    pub raw_bytes: u64,
    /// DEFLATE stream size inside the encrypted section.
    pub compressed_bytes: u64,
}

/// One secondary DEX exempted from extraction because it defines
/// a startup class the system instantiates before the decrypting
/// provider runs. It remains in the APK in plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExemptedDex {
    /// Original entry name (`classes2.dex`, ...).
    pub dex_entry: String,
    /// Why it was exempted (startup role and class).
    pub reason: String,
    /// Shortest causal path from a startup root to a class in
    /// this DEX (`Root -> ... -> Class (classesN.dex)`).
    pub path: String,
}

/// DEX extraction (`dexEncrypt`) accounting for a `protect` run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DexEncryptReport {
    pub enabled: bool,
    /// Effective `dexEncrypt` entry mode (`standalone-shell` | `provider`)
    /// when enabled.
    pub entry_mode: Option<String>,
    /// Total number of original `classes*.dex` entries in the input APK
    /// (including `classes.dex`).
    pub total_dex_count: usize,
    pub extracted: Vec<ExtractedDex>,
    /// Secondary DEX files kept in the APK because they define
    /// startup classes (see [`ExemptedDex`]).
    pub exempted: Vec<ExemptedDex>,
    /// Authority of the injected provider, when extraction ran.
    pub provider_authority: Option<String>,
    /// Startup-closure classes not expanded because a depth or
    /// total cap truncated the scan (audit boundary).
    pub truncated_frontier: Vec<String>,
}

/// Outcome of a `protect` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectReport {
    pub protected: Vec<ProtectedMethod>,
    pub skipped: Vec<SkippedMethod>,
    /// Entry name the bridge DEX was appended as, when supplied.
    pub bridge_dex_entry: Option<String>,
    /// Injected `libshield.so` entry names (empty when no native
    /// library directory was supplied).
    pub injected_native_libraries: Vec<String>,
    /// Whether `assets/shield.dat` was written (only when at least
    /// one method was virtualized).
    pub payload_injected: bool,
    /// Leaf certificate SHA-256 of the signing identity.
    pub signer_certificate_sha256: String,
    /// Where the effective VMP rules came from:
    /// `default` | `config` | `cli`.
    pub rules_source: String,
    /// Effective protection scope: `core` | `app` | `all` | `none`.
    pub scope: String,
    /// Effective include rules, rendered `class#method(params)`.
    pub include_rules: Vec<String>,
    /// Effective exclude rules, rendered `class#method(params)`.
    pub exclude_rules: Vec<String>,
    /// Effective annotation rule type names.
    pub annotation_rules: Vec<String>,
    /// Candidate-method hit count per effective include rule,
    /// parallel to `include_rules` (baseline rule first when
    /// synthesized from `scope`).
    pub include_rule_hits: Vec<usize>,
    /// Candidate-method hit count per effective exclude rule,
    /// parallel to `exclude_rules`.
    pub exclude_rule_hits: Vec<usize>,
    /// Claimed-method count per annotation rule, parallel to
    /// `annotation_rules`.
    pub annotation_rule_hits: Vec<usize>,
    /// Non-fatal observations (missing runtime pieces, ELF audit
    /// findings on pre-existing libraries, ...).
    pub warnings: Vec<String>,
    /// Size accounting: input/output totals and per-category
    /// compressed bytes (see [`SizeBreakdown`]).
    pub sizes: SizeBreakdown,
    /// Virtualization coverage accounting (see [`CoverageReport`]).
    pub coverage: CoverageReport,
    /// Optimization accounting (see [`OptimizeReport`]).
    pub optimize: OptimizeReport,
    /// DEX extraction accounting (see [`DexEncryptReport`]).
    pub dex_encrypt: DexEncryptReport,
}

/// Inputs to [`protect`].
pub struct ProtectOptions<'a> {
    pub config: &'a Config,
    pub r8_mapping: Option<&'a R8Mapping>,
    pub signing_key: &'a SigningKey,
    /// Precompiled `vmp-bridge.dex` bytes, when available.
    pub bridge_dex: Option<Vec<u8>>,
    /// Precompiled `libshield.so` bytes by ABI name.
    pub native_libraries: Vec<(String, Vec<u8>)>,
    /// Deterministic seed for the opcode permutation, container
    /// nonce/salt, and payload key derivation. `None` draws from the
    /// operating system; tests pin a seed for reproducibility.
    pub seed: Option<u64>,
}

/// A method that survived eligibility and lowering, awaiting stub
/// replacement in its DEX.
pub(super) struct PendingMethod {
    selected: SelectedMethod,
    extracted: ExtractedMethod,
    method_id: u32,
}

/// Symbol view over several DEX files with per-DEX index offsets, so
/// methods from every DEX emit into one SHLD container. IR indices
/// are shifted by the owning DEX offset before emission.
pub(super) struct MergedSymbols<'a> {
    dexes: Vec<&'a DexFile>,
    string_offsets: Vec<u32>,
    type_offsets: Vec<u32>,
    field_offsets: Vec<u32>,
    method_offsets: Vec<u32>,
}

impl<'a> MergedSymbols<'a> {
    fn new(dexes: Vec<&'a DexFile>) -> Self {
        let offsets = |sizes: Vec<usize>| {
            let mut out = Vec::with_capacity(sizes.len());
            let mut total = 0u32;
            for size in sizes {
                out.push(total);
                total += size as u32;
            }
            out
        };
        MergedSymbols {
            string_offsets: offsets(dexes.iter().map(|d| d.strings.len()).collect()),
            type_offsets: offsets(dexes.iter().map(|d| d.types.len()).collect()),
            field_offsets: offsets(dexes.iter().map(|d| d.fields.len()).collect()),
            method_offsets: offsets(dexes.iter().map(|d| d.methods.len()).collect()),
            dexes,
        }
    }

    fn locate<'b, T>(
        &'b self,
        offsets: &[u32],
        index: u32,
        pick: impl Fn(&'a DexFile, u32) -> Option<T>,
    ) -> Option<T> {
        // The owning DEX is the last one whose offset is <= index and
        // whose table actually contains the shifted index.
        for (i, dex) in self.dexes.iter().enumerate().rev() {
            if index >= offsets[i] {
                if let Some(value) = pick(dex, index - offsets[i]) {
                    return Some(value);
                }
            }
        }
        None
    }
}

impl Symbols for MergedSymbols<'_> {
    fn method(&self, method_idx: u32) -> Option<MethodSig> {
        self.locate(&self.method_offsets, method_idx, |dex, idx| {
            Symbols::method(dex, idx)
        })
    }
    fn type_descriptor(&self, type_idx: u32) -> Option<String> {
        self.locate(&self.type_offsets, type_idx, |dex, idx| {
            Symbols::type_descriptor(dex, idx)
        })
    }
    fn field_descriptor(&self, field_idx: u32) -> Option<String> {
        self.locate(&self.field_offsets, field_idx, |dex, idx| {
            Symbols::field_descriptor(dex, idx)
        })
    }
    fn field(&self, field_idx: u32) -> Option<FieldSig> {
        self.locate(&self.field_offsets, field_idx, |dex, idx| {
            Symbols::field(dex, idx)
        })
    }
    fn string_value(&self, string_idx: u32) -> Option<String> {
        self.locate(&self.string_offsets, string_idx, |dex, idx| {
            Symbols::string_value(dex, idx)
        })
    }
    fn string_mutf8(&self, string_idx: u32) -> Option<Vec<u8>> {
        self.locate(&self.string_offsets, string_idx, |dex, idx| {
            Symbols::string_mutf8(dex, idx)
        })
    }
}

/// Shift every DEX index inside a lowered method by its DEX offsets.
pub(super) fn shift_indices(
    method: &mut ExtractedMethod,
    symbols: &MergedSymbols,
    dex_index: usize,
) {
    let (s, t, f, m) = (
        symbols.string_offsets[dex_index],
        symbols.type_offsets[dex_index],
        symbols.field_offsets[dex_index],
        symbols.method_offsets[dex_index],
    );
    for instr in &mut method.instrs {
        match &mut instr.op {
            IrOp::ConstString { string_idx, .. } => *string_idx += s,
            IrOp::ConstClass { type_idx, .. }
            | IrOp::NewInstance { type_idx, .. }
            | IrOp::CheckCast { type_idx, .. }
            | IrOp::InstanceOf { type_idx, .. }
            | IrOp::NewArray { type_idx, .. }
            | IrOp::FilledNewArray { type_idx, .. } => *type_idx += t,
            IrOp::NewObject {
                type_idx,
                method_idx,
                ..
            } => {
                *type_idx += t;
                *method_idx += m;
            }
            IrOp::FieldGet { field_idx, .. } | IrOp::FieldPut { field_idx, .. } => {
                *field_idx += f;
            }
            IrOp::Invoke { method_idx, .. } => *method_idx += m,
            _ => {}
        }
    }
    for try_item in &mut method.tries {
        if let Some(type_idx) = &mut try_item.catch_type_idx {
            *type_idx += t;
        }
    }
}

/// Split a parameter descriptor list `(ILjava/lang/String;[B)` into
/// individual descriptors.
pub(super) fn split_params(params: &str) -> Vec<String> {
    let inner = params.trim_start_matches('(').trim_end_matches(')');
    let mut out = Vec::new();
    let mut rest = inner;
    while !rest.is_empty() {
        let mut end = 0;
        let bytes = rest.as_bytes();
        while end < bytes.len() && bytes[end] == b'[' {
            end += 1;
        }
        if end < bytes.len() && bytes[end] == b'L' {
            match rest[end..].find(';') {
                Some(semi) => end += semi + 1,
                None => break,
            }
        } else {
            end += 1;
        }
        out.push(rest[..end].to_string());
        rest = &rest[end..];
    }
    out
}

/// Per-method signatures of a set of selected methods, for bridge
/// symbol selection: return descriptors paired with each method's
/// own parameter descriptors (the stub tier depends on each
/// method's scalar/reference counts, so the pairing matters).
pub(super) fn stub_bridge_needs<'a>(
    methods: impl Iterator<Item = (&'a str, &'a str)>,
) -> (Vec<String>, Vec<Vec<String>>) {
    let mut returns: Vec<String> = Vec::new();
    let mut params: Vec<Vec<String>> = Vec::new();
    for (return_type, params_descriptor) in methods {
        returns.push(return_type.to_string());
        params.push(split_params(params_descriptor));
    }
    (returns, params)
}
