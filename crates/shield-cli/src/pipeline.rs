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

use shield_apk::align::audit_alignment;
use shield_apk::axml::{inject_content_provider, manifest_info, manifest_strings};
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
    check_dex_features, check_eligibility, check_invoke_super_interface,
    estimate_stub_additions_for_signatures, select_methods_with_indexes, AutoExcludeIndex,
    FlutterExcludeIndex, HotPathExcludeIndex, IndexCapacity, R8Mapping, SelectedMethod, SkipReason,
};
use shield_dex::shld_emit::emit_sections_with_dispatch;
use shield_dex::stub::{generate_stub, StubSpec};
use shield_dex::writer::write_dex;
use shield_optimize::OptimizeLevel;

use crate::config::{Config, Scope};

const ACC_STATIC: u32 = 0x0008;
const ACC_SYNCHRONIZED: u32 = 0x0020;

/// Marker embedded in libshield.so (`kNativeAbiMarker` in
/// `runtime-native/include/shield/vmp_interpreter.hpp`); bump
/// both together when the payload/interpreter contract changes.
const NATIVE_ABI_MARKER: &[u8] = b"shield-native-abi-10";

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

fn message(text: impl Into<String>) -> PipelineError {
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

fn percent(part: usize, whole: usize) -> f64 {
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
struct PendingMethod {
    selected: SelectedMethod,
    extracted: ExtractedMethod,
    method_id: u32,
}

/// Symbol view over several DEX files with per-DEX index offsets, so
/// methods from every DEX emit into one SHLD container. IR indices
/// are shifted by the owning DEX offset before emission.
struct MergedSymbols<'a> {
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
fn shift_indices(method: &mut ExtractedMethod, symbols: &MergedSymbols, dex_index: usize) {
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
fn split_params(params: &str) -> Vec<String> {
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

/// Seed from the OS entropy source. No weak fallback: a
/// time/pid-derived seed would make the opcode permutation and
/// container nonce predictable, so failure is a hard error.
fn random_u64() -> Result<u64, PipelineError> {
    use std::io::Read;
    let mut buf = [0u8; 8];
    let mut file = std::fs::File::open("/dev/urandom")
        .map_err(|e| message(format!("cannot open /dev/urandom for seed: {e}")))?;
    file.read_exact(&mut buf)
        .map_err(|e| message(format!("cannot read /dev/urandom for seed: {e}")))?;
    Ok(u64::from_le_bytes(buf))
}

/// Wrap one VMP section for the container. Bytecode, pool tables
/// and string blobs compress well, and the ciphertext that
/// follows is incompressible, so compression must happen before
/// encryption or the payload ships at plaintext size. The
/// envelope matches DEX_ENCRYPTED sections (flags = 1):
/// reserved u32 (0) | raw_size | compressed_size | crc32, then
/// the raw DEFLATE stream. Sections that do not shrink (tiny or
/// already-dense) stay plain with flags = 0.
fn vmp_section(section_type: u16, raw: Vec<u8>) -> SectionInput {
    let compressed = deflate(&raw);
    if compressed.len() + 16 >= raw.len() {
        return SectionInput {
            section_type,
            flags: 0,
            plaintext: raw,
        };
    }
    let mut plaintext = Vec::with_capacity(16 + compressed.len());
    plaintext.extend_from_slice(&0u32.to_le_bytes());
    plaintext.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    plaintext.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    plaintext.extend_from_slice(&crc32(&raw).to_le_bytes());
    plaintext.extend_from_slice(&compressed);
    SectionInput {
        section_type,
        flags: 1,
        plaintext,
    }
}

/// SplitMix64 stream for deterministic derivation from one seed.
fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Fast-mode root key, embedded identically in the precompiled
/// `libshield.so` (`runtime-native/include/shield/root_key.hpp`).
/// It is a generic per-product constant, not a per-package secret:
/// fast mode resists static decompilation and payload tampering,
/// and explicitly does not resist offline extraction against the
/// generic runtime library (see `docs/architecture.md` §3.2).
/// Hardened mode replaces it with a per-package key.
pub(crate) const FAST_MODE_ROOT_KEY: [u8; 32] = [
    0xe4, 0xbe, 0x6a, 0x80, 0xe8, 0x32, 0x97, 0xbd, 0xaf, 0x37, 0x6e, 0x49, 0xae, 0xa4, 0x2e, 0x9e,
    0x6a, 0x77, 0xc9, 0x09, 0x08, 0xda, 0x1e, 0x88, 0xa3, 0x19, 0x19, 0x0f, 0xfb, 0x8e, 0xba, 0x7b,
];

/// Payload session key: SHA-256(root_key || container_salt). The
/// device runtime derives the same key from its embedded root key
/// and the salt in the SHLD file header, so no key material is
/// stored in the APK. Certificate binding is a hardened-mode /
/// RASP concern and is not part of fast-mode derivation.
fn derive_payload_key(salt: &[u8; 4]) -> [u8; 32] {
    let mut material = Vec::with_capacity(36);
    material.extend_from_slice(&FAST_MODE_ROOT_KEY);
    material.extend_from_slice(salt);
    sha256(&material)
}

/// Per-method signatures of a set of selected methods, for bridge
/// symbol selection: return descriptors paired with each method's
/// own parameter descriptors (the stub tier depends on each
/// method's scalar/reference counts, so the pairing matters).
fn stub_bridge_needs<'a>(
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

/// Run the full protection pipeline over `input` APK bytes and
/// return the signed output plus its report.
/// Resolve a manifest class name (`android:name` form: fully
/// qualified, `.Relative`, or bare) to a DEX type descriptor.
fn manifest_class_descriptor(package: Option<&str>, name: &str) -> String {
    let qualified = if let Some(rest) = name.strip_prefix('.') {
        match package {
            Some(package) => format!("{package}.{rest}"),
            None => rest.to_string(),
        }
    } else if name.contains('.') {
        name.to_string()
    } else {
        match package {
            Some(package) => format!("{package}.{name}"),
            None => name.to_string(),
        }
    };
    format!("L{};", qualified.replace('.', "/"))
}

/// Startup exemption for `dexEncrypt`: extraction removes
/// secondary DEX files from the APK, and the injected provider
/// only decrypts them when it is instantiated. The system
/// creates the `AppComponentFactory` and the `Application`
/// subclass *before* any provider runs, and class loading /
/// verification of those classes touches far more than the
/// superclass chain: field and method-signature types,
/// annotations, inner classes, and types referenced from
/// `<init>`/`<clinit>`/`attachBaseContext` code. (`onCreate`
/// runs after content providers are installed, so the
/// decrypting provider has already restored extracted DEX
/// files by then; it is not a startup edge. A provider tying
/// the decryptor at `initOrder == i32::MAX` is the exception:
/// it may install first, so its `attachInfo`/`onCreate` are
/// startup edges.)
/// Every DEX defining a class in that transitive startup
/// reference closure is exempted (stays in the APK in
/// plaintext, with a warning) while the remaining secondary
/// DEX files are still encrypted. The closure is bounded
/// (depth and total-class caps); exceeding a cap exempts every
/// secondary DEX rather than guessing, which the zero-
/// encryption guard then refuses. A startup class defined in
/// no DEX at all is still a hard error. Declared providers are
/// instantiated after the injected highest-`initOrder`
/// provider, so secondary-DEX providers only earn a warning —
/// except one declaring `initOrder >= i32::MAX`, which ties
/// with the decryptor and gets the same closure exemption.
/// Known gap: classes reached only reflectively (e.g.
/// `Class.forName` in `attachBaseContext`) are invisible to
/// static closure scanning.
fn check_dex_encrypt_startup_classes(
    manifest: &shield_apk::axml::ManifestInfo,
    workspace: &ApkWorkspace,
    dex_names: &[String],
    warnings: &mut Vec<String>,
) -> Result<(Vec<ExemptedDex>, Vec<String>), PipelineError> {
    use shield_dex::model::EncodedValue;
    use shield_dex::opcode::{index_operands, scan, IndexKind};

    const MAX_CLOSURE_DEPTH: usize = 6;
    const MAX_CLOSURE_CLASSES: usize = 8192;

    let mut dexes: Vec<(String, DexFile)> = Vec::new();
    // descriptor -> (dex position, class_def position)
    let mut defined: std::collections::HashMap<String, (usize, usize)> =
        std::collections::HashMap::new();
    for name in dex_names {
        let entry = workspace
            .entry(name)
            .ok_or_else(|| message(format!("{name}: DEX entry missing from workspace")))?;
        let dex = DexFile::parse(&entry.data)
            .map_err(|e| message(format!("{name}: cannot parse DEX: {e}")))?;
        for (position, class_def) in dex.class_defs.iter().enumerate() {
            if let Some(descriptor) = dex.type_descriptor(class_def.class_idx) {
                defined
                    .entry(descriptor.to_string())
                    .or_insert((dexes.len(), position));
            }
        }
        dexes.push((name.clone(), dex));
    }

    fn normalize(descriptor: &str) -> Option<String> {
        let inner = descriptor.trim_start_matches('[');
        inner.starts_with('L').then(|| inner.to_string())
    }
    fn push_type(dex: &DexFile, type_idx: u32, out: &mut Vec<String>) {
        if let Some(descriptor) = dex.type_descriptor(type_idx) {
            if let Some(normalized) = normalize(descriptor) {
                out.push(normalized);
            }
        }
    }
    fn push_proto(dex: &DexFile, proto_idx: u32, out: &mut Vec<String>) {
        if let Some(proto) = dex.protos.get(proto_idx as usize) {
            push_type(dex, proto.return_type_idx, out);
            for parameter in &proto.parameters {
                push_type(dex, u32::from(*parameter), out);
            }
        }
    }
    fn push_field(dex: &DexFile, field_idx: u32, out: &mut Vec<String>) {
        if let Some(field) = dex.fields.get(field_idx as usize) {
            push_type(dex, u32::from(field.class_idx), out);
            push_type(dex, u32::from(field.type_idx), out);
        }
    }
    fn push_method(dex: &DexFile, method_idx: u32, out: &mut Vec<String>) {
        if let Some(method) = dex.methods.get(method_idx as usize) {
            push_type(dex, u32::from(method.class_idx), out);
            push_proto(dex, u32::from(method.proto_idx), out);
        }
    }
    // Initialization edges from code operands: only the
    // declaring class of an accessed field/invoked method is
    // loaded and initialized by the access itself. The field
    // type and method prototype types are verification
    // references, not initialization edges; treating them as
    // initialization let the closure fan out through every
    // signature type of every touched class.
    fn push_field_declaring(dex: &DexFile, field_idx: u32, out: &mut Vec<String>) {
        if let Some(field) = dex.fields.get(field_idx as usize) {
            push_type(dex, u32::from(field.class_idx), out);
        }
    }
    fn push_method_declaring(dex: &DexFile, method_idx: u32, out: &mut Vec<String>) {
        if let Some(method) = dex.methods.get(method_idx as usize) {
            push_type(dex, u32::from(method.class_idx), out);
        }
    }
    fn push_value(dex: &DexFile, value: &EncodedValue, out: &mut Vec<String>) {
        match value {
            EncodedValue::Type(idx) => push_type(dex, *idx, out),
            EncodedValue::Field(idx) | EncodedValue::Enum(idx) => push_field(dex, *idx, out),
            EncodedValue::Method(idx) => push_method(dex, *idx, out),
            EncodedValue::MethodType(idx) => push_proto(dex, *idx, out),
            EncodedValue::Array(values) => {
                for value in values {
                    push_value(dex, value, out);
                }
            }
            EncodedValue::Annotation(annotation) => {
                push_type(dex, annotation.type_idx, out);
                for (_, value) in &annotation.elements {
                    push_value(dex, value, out);
                }
            }
            _ => {}
        }
    }

    // Direct references of one defined class. `seed` classes
    // (Application/factory/early provider) also contribute code
    // references from startup methods; closure classes only
    // from `<init>`/`<clinit>`, which bounds fan-out.
    // Layered edges: hierarchy (superclass/interfaces),
    // verification references (fields, signatures, annotations,
    // inner classes), and initialization code references
    // (startup method bodies). Verification-reached classes only
    // expand their hierarchy as verification; initialization-
    // reached classes expand every edge, and their hierarchy
    // inherits initialization reach (superclass <clinit> runs
    // before the subclass initializes). BootClassPath types (java/javax/
    // android/dalvik) are a black hole only when not defined in
    // the APK; androidx/kotlin defined in a DEX always track.
    let references = |descriptor: &str,
                      seed: bool,
                      provider_seed: bool|
     -> (Vec<String>, Vec<String>, Vec<String>) {
        let mut hierarchy: Vec<String> = Vec::new();
        let mut out: Vec<String> = Vec::new();
        let mut init_code: Vec<String> = Vec::new();
        let Some(&(dex_position, class_position)) = defined.get(descriptor) else {
            return (hierarchy, out, init_code);
        };
        let dex = &dexes[dex_position].1;
        let class_def = &dex.class_defs[class_position];
        if class_def.superclass_idx != u32::MAX {
            push_type(dex, class_def.superclass_idx, &mut hierarchy);
        }
        for interface in &class_def.interfaces {
            push_type(dex, u32::from(*interface), &mut hierarchy);
        }
        // Verification references (static values, field and
        // method signatures, annotations, inner classes) are
        // only expanded for seed classes: the system verifies
        // the seed class itself before the decryptor runs.
        // Expanding them for every initialization-reached
        // class exempted every DEX holding any signature type
        // of any touched class (zero-encryption on real apps
        // where libraries and business code share DEX files).
        if seed {
            if let Some(values) = &class_def.static_values {
                for value in values {
                    push_value(dex, value, &mut out);
                }
            }
        }
        if let Some(Some(data)) = dex.class_data.get(class_position) {
            if seed {
                for field in data.static_fields.iter().chain(&data.instance_fields) {
                    push_field(dex, field.field_idx, &mut out);
                }
            }
            for method in data.direct_methods.iter().chain(&data.virtual_methods) {
                if seed {
                    push_method(dex, method.method_idx, &mut out);
                }
                let name = dex
                    .methods
                    .get(method.method_idx as usize)
                    .and_then(|id| dex.string(id.name_idx))
                    .unwrap_or_default();
                let startup_code = matches!(name, "<init>" | "<clinit>")
                    || (seed
                        && (matches!(name, "attachBaseContext")
                            || name.starts_with("instantiate")
                            // Only a provider tying the decryptor
                            // runs attachInfo/onCreate before
                            // extracted DEX files are restored;
                            // Application.onCreate runs after
                            // providers and stays excluded.
                            || (provider_seed
                                && matches!(name, "attachInfo" | "onCreate"))));
                if startup_code {
                    if let Some(code) = &method.code {
                        for handler in &code.handlers {
                            for (type_idx, _) in &handler.pairs {
                                // Exception types are verification
                                // references, not initialization.
                                push_type(dex, *type_idx, &mut out);
                            }
                        }
                        if let Ok(instructions) = scan(&code.insns) {
                            for instruction in instructions {
                                if let Ok(operands) = index_operands(&code.insns, instruction.pc) {
                                    for (kind, index) in operands {
                                        match kind {
                                            IndexKind::Type => {
                                                push_type(dex, index, &mut init_code)
                                            }
                                            IndexKind::Field => {
                                                push_field_declaring(dex, index, &mut init_code);
                                                push_field(dex, index, &mut out);
                                            }
                                            IndexKind::Method => {
                                                push_method_declaring(dex, index, &mut init_code);
                                                push_method(dex, index, &mut out);
                                            }
                                            IndexKind::Proto => push_proto(dex, index, &mut out),
                                            _ => {}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if seed {
            if let Some(Some(directory)) = dex.annotations.get(class_position) {
                let mut sets: Vec<&shield_dex::model::AnnotationSet> = Vec::new();
                if let Some(set) = &directory.class_annotations {
                    sets.push(set);
                }
                sets.extend(directory.field_annotations.iter().map(|(_, set)| set));
                sets.extend(directory.method_annotations.iter().map(|(_, set)| set));
                for (_, parameter_sets) in &directory.parameter_annotations {
                    sets.extend(parameter_sets.iter().flatten());
                }
                for set in sets {
                    for item in &set.entries {
                        push_type(dex, item.annotation.type_idx, &mut out);
                        for (_, value) in &item.annotation.elements {
                            push_value(dex, value, &mut out);
                        }
                    }
                }
            }
        }
        // Inner classes and the enclosing class load together
        // (seed classes only, like other verification edges).
        if seed {
            let base = descriptor.trim_end_matches(';');
            for candidate in defined.keys() {
                if candidate.starts_with(&format!("{base}$"))
                    || base.starts_with(&format!("{}$", candidate.trim_end_matches(';')))
                {
                    out.push(candidate.clone());
                }
            }
        }
        for list in [&mut hierarchy, &mut out, &mut init_code] {
            list.sort();
            list.dedup();
            list.retain(|reference| {
                defined.contains_key(reference)
                    || !["Ljava/", "Ljavax/", "Landroid/", "Ldalvik/"]
                        .iter()
                        .any(|prefix| reference.starts_with(prefix))
            });
        }
        (hierarchy, out, init_code)
    };

    let package = manifest.package.as_deref();
    let mut exempted: Vec<ExemptedDex> = Vec::new();
    fn exempt_dex(
        exempted: &mut Vec<ExemptedDex>,
        dex_entry: &str,
        reason: String,
        path: &str,
        warnings: &mut Vec<String>,
    ) {
        if dex_entry == "classes.dex" {
            return;
        }
        if let Some(existing) = exempted.iter_mut().find(|e| e.dex_entry == dex_entry) {
            if !existing.reason.contains(&reason) {
                existing.reason.push_str("; ");
                existing.reason.push_str(&reason);
            }
            return;
        }
        warnings.push(format!(
            "dexEncrypt: {dex_entry} is exempted from extraction and stays \
             in the APK in plaintext ({reason}); the system instantiates \
             startup classes before the decrypting provider runs"
        ));
        exempted.push(ExemptedDex {
            dex_entry: dex_entry.to_string(),
            reason,
            path: path.to_string(),
        });
    }

    // Exempt every DEX defining a class in the bounded,
    // layered startup reference closure of `descriptor`.
    // Breadth-first so the recorded causal path is shortest.
    let mut truncated_frontier: Vec<String> = Vec::new();
    let exempt_closure = |descriptor: &str,
                          role: &str,
                          class_name: &str,
                          provider_seed: bool,
                          exempted: &mut Vec<ExemptedDex>,
                          warnings: &mut Vec<String>,
                          frontier: &mut Vec<String>| {
        // (descriptor, depth, reached-via-initialization, path)
        let mut queue: std::collections::VecDeque<(String, usize, bool, String)> =
            std::collections::VecDeque::new();
        queue.push_back((descriptor.to_string(), 0, true, descriptor.to_string()));
        // descriptor -> expanded with initialization edges
        let mut expanded: std::collections::HashMap<String, bool> =
            std::collections::HashMap::new();
        let mut capped = false;
        while let Some((current, depth, init_reached, path)) = queue.pop_front() {
            if expanded
                .get(&current)
                .is_some_and(|was_init| *was_init || !init_reached)
            {
                continue;
            }
            expanded.insert(current.clone(), init_reached);
            if expanded.len() >= MAX_CLOSURE_CLASSES {
                capped = true;
                frontier.push(current.clone());
                frontier.extend(queue.iter().map(|(d, _, _, _)| d.clone()));
                break;
            }
            if let Some(&(dex_position, _)) = defined.get(&current) {
                let dex_entry = dexes[dex_position].0.clone();
                let reason = if current == descriptor {
                    format!("defines manifest {role} class {class_name}")
                } else {
                    format!(
                        "defines {current}, in the startup reference closure of \
                         manifest {role} class {class_name}"
                    )
                };
                exempt_dex(
                    exempted,
                    &dex_entry,
                    reason,
                    &format!("{path} ({dex_entry})"),
                    warnings,
                );
            }
            let (hierarchy, verification, init_code) =
                references(&current, depth == 0, provider_seed && depth == 0);
            if depth >= MAX_CLOSURE_DEPTH {
                if !hierarchy.is_empty()
                    || (init_reached && (!verification.is_empty() || !init_code.is_empty()))
                {
                    frontier.push(current.clone());
                }
                continue;
            }
            // Hierarchy edges inherit initialization reach:
            // initializing a class initializes its superclass
            // chain first (and, conservatively, its
            // interfaces), so a parent reached this way runs
            // its <clinit> before the decrypting provider and
            // its initialization code references must expand.
            // A merely verified class only loads its hierarchy.
            let mut edges: Vec<(String, bool)> = hierarchy
                .into_iter()
                .map(|reference| (reference, init_reached))
                .collect();
            if init_reached {
                edges.extend(verification.into_iter().map(|reference| (reference, false)));
                edges.extend(init_code.into_iter().map(|reference| (reference, true)));
            }
            for (reference, via_init) in edges {
                if defined.contains_key(&reference) {
                    queue.push_back((
                        reference.clone(),
                        depth + 1,
                        via_init,
                        format!("{path} -> {reference}"),
                    ));
                }
            }
        }
        if capped {
            warnings.push(format!(
                "dexEncrypt: startup reference closure of {role} class \
                 {class_name} exceeded {MAX_CLOSURE_CLASSES} classes; \
                 exempting every secondary DEX instead of guessing"
            ));
            for name in dex_names {
                exempt_dex(
                    exempted,
                    name,
                    format!("startup closure cap exceeded for {role} class {class_name}"),
                    descriptor,
                    warnings,
                );
            }
        } else {
            warnings.push(format!(
                "dexEncrypt: startup reference closure of {role} class \
                 {class_name} covers {} defined classes (depth <= \
                 {MAX_CLOSURE_DEPTH})",
                expanded.len()
            ));
        }
    };

    let startup = [
        ("Application", manifest.application_name.as_deref()),
        (
            "AppComponentFactory",
            manifest.app_component_factory.as_deref(),
        ),
    ];
    for (role, class_name) in startup {
        let Some(class_name) = class_name else {
            continue;
        };
        let descriptor = manifest_class_descriptor(package, class_name);
        if descriptor.starts_with("Landroid/") || descriptor.starts_with("Ljava/") {
            continue;
        }
        if !defined.contains_key(&descriptor) {
            return Err(message(format!(
                "dexEncrypt: manifest {role} class {class_name} is not \
                 defined in any DEX of the APK; the protected APK would \
                 fail to launch with ClassNotFoundException"
            )));
        }
        exempt_closure(
            &descriptor,
            role,
            class_name,
            false,
            &mut exempted,
            warnings,
            &mut truncated_frontier,
        );
    }
    for provider in &manifest.providers {
        let descriptor = manifest_class_descriptor(package, &provider.name);
        let Some(&(dex_position, _)) = defined.get(&descriptor) else {
            continue;
        };
        let dex_entry = dexes[dex_position].0.clone();
        if provider.init_order.is_some_and(|order| order == i32::MAX) {
            exempt_closure(
                &descriptor,
                "provider",
                &provider.name,
                true,
                &mut exempted,
                warnings,
                &mut truncated_frontier,
            );
        } else if dex_entry != "classes.dex" && !exempted.iter().any(|e| e.dex_entry == dex_entry) {
            warnings.push(format!(
                "dexEncrypt: declared provider {} is defined in \
                 {dex_entry}; it is instantiated after the decrypting \
                 provider, but verify startup order on device",
                provider.name
            ));
        }
    }
    exempted.sort_by(|a, b| a.dex_entry.cmp(&b.dex_entry));
    truncated_frontier.sort();
    truncated_frontier.dedup();
    Ok((exempted, truncated_frontier))
}
pub fn protect(
    input: &[u8],
    options: &ProtectOptions,
) -> Result<(Vec<u8>, ProtectReport), PipelineError> {
    let config = options.config;
    // Input-form gate: refuse shapes this pipeline cannot protect
    // correctly instead of silently emitting an uninstallable APK.
    let input_archive = ZipArchive::parse(input)?;
    let mut input_warnings: Vec<String> = Vec::new();
    if let Some(range) = &input_archive.signing_block {
        if let Ok(pairs) = parse_signing_block(&input[range.clone()]) {
            for pair in pairs {
                if !matches!(pair.id, V2_BLOCK_ID | V3_BLOCK_ID | VERITY_PADDING_ID) {
                    input_warnings.push(format!(
                        "input signing block pair {:#010x} ({} bytes) is not preserved \
                         by re-signing; channel/source-stamp/dependency-info data \
                         must be rewritten after protection",
                        pair.id,
                        pair.value.len()
                    ));
                }
            }
        }
    }
    let mut workspace = ApkWorkspace::load(input)?;
    if workspace.entry("assets/shield.dat").is_some() {
        return Err(message(
            "input APK is already protected (contains assets/shield.dat); \
             protect the original APK instead"
                .to_string(),
        ));
    }
    let manifest = workspace.entry("AndroidManifest.xml").ok_or_else(|| {
        message(
            "input has no AndroidManifest.xml; not a standalone APK \
             (split bundles such as .apks/.xapk must be unpacked first)"
                .to_string(),
        )
    })?;
    let manifest = manifest_info(&manifest.data);
    if manifest.is_split() {
        return Err(message(format!(
            "input is a split APK (split={:?}, configForSplit={:?}); \
             protect the base APK and re-sign splits with the same key, \
             split inputs are not supported yet",
            manifest.split, manifest.config_for_split
        )));
    }
    if let Some(min_sdk) = manifest.min_sdk_version {
        if min_sdk < 24 {
            return Err(message(format!(
                "minSdkVersion {min_sdk} is below the supported floor 24; \
                 output carries v2/v3 signatures only and would not \
                 install on older devices"
            )));
        }
    }
    if manifest.use_embedded_dex == Some(true) {
        input_warnings.push(
            "useEmbeddedDex is set; stored DEX entries are 4-byte aligned, \
             page-aligned embedded DEX loading may fall back to extraction"
                .to_string(),
        );
    }
    if manifest.extract_native_libs == Some(false) {
        let deflated_so: Vec<&str> = workspace
            .entries()
            .iter()
            .filter(|entry| {
                entry.name.starts_with("lib/")
                    && entry.name.ends_with(".so")
                    && entry.method == CompressionMethod::Deflated
            })
            .map(|entry| entry.name.as_str())
            .collect();
        if !deflated_so.is_empty() {
            input_warnings.push(format!(
                "extractNativeLibs=false but {} native libraries are DEFLATED \
                 ({}); they keep their original compression",
                deflated_so.len(),
                deflated_so.join(", ")
            ));
        }
    }
    let dex_names = workspace.dex_entry_names();
    let secondary_dex_names: Vec<String> = dex_names
        .iter()
        .filter(|name| dex_index(name).is_some_and(|index| index >= 2))
        .cloned()
        .collect();
    let mut dex_encrypt_exempted: Vec<ExemptedDex> = Vec::new();
    let mut dex_encrypt_frontier: Vec<String> = Vec::new();
    if config.dex_encrypt_enabled {
        if secondary_dex_names.is_empty() {
            input_warnings.push(
                "dexEncrypt is enabled but the APK has no secondary DEX \
                 (classes2.dex or higher); nothing was extracted"
                    .to_string(),
            );
        } else {
            // Extraction removes code from the APK, so the pieces
            // that bring it back at startup are hard requirements,
            // not the usual warn-and-continue runtime injection.
            if !dex_names.iter().any(|name| dex_index(name) == Some(1)) {
                return Err(message(
                    "dexEncrypt requires a primary classes.dex; the APK \
                     only carries secondary DEX entries"
                        .to_string(),
                ));
            }
            if manifest
                .package
                .as_deref()
                .is_none_or(|package| package.trim().is_empty())
            {
                return Err(message(
                    "dexEncrypt requires a readable manifest package \
                     (provider authority is derived from it)"
                        .to_string(),
                ));
            }
            let bridge_dex = options.bridge_dex.as_deref().ok_or_else(|| {
                message(
                    "dexEncrypt requires --bridge-dex (the bridge DEX \
                     carries the provider that decrypts the extracted DEX)"
                        .to_string(),
                )
            })?;
            let bridge = DexFile::parse(bridge_dex)
                .map_err(|e| message(format!("--bridge-dex is not a parseable DEX: {e}")))?;
            let has_provider = bridge.class_defs.iter().any(|class_def| {
                bridge.type_descriptor(class_def.class_idx)
                    == Some(isa::bridge::PROVIDER_CLASS_DESCRIPTOR)
            });
            if !has_provider {
                return Err(message(format!(
                    "--bridge-dex does not declare {}; rebuild it with \
                     scripts/build-bridge-dex.sh",
                    isa::bridge::PROVIDER_CLASS_NAME
                )));
            }
            if options.native_libraries.is_empty() {
                return Err(message(
                    "dexEncrypt requires --native-lib-dir (libshield.so \
                     decrypts the extracted DEX at startup)"
                        .to_string(),
                ));
            }
            let (exempted, frontier) = check_dex_encrypt_startup_classes(
                &manifest,
                &workspace,
                &dex_names,
                &mut input_warnings,
            )?;
            dex_encrypt_exempted = exempted;
            dex_encrypt_frontier = frontier;
            // Zero-encryption guard: every secondary DEX exempted
            // means dexEncrypt would ship all-plaintext while
            // looking enabled. Refuse instead of faking it.
            if secondary_dex_names.iter().all(|name| {
                dex_encrypt_exempted
                    .iter()
                    .any(|exempted| &exempted.dex_entry == name)
            }) {
                // Audit before refusing: warnings only reach the
                // report on success, so without this the user
                // gets a bare error and cannot tell which causal
                // path exempted which DEX.
                let mut audit = String::from(
                    "dexEncrypt: every secondary DEX defines startup \
                     classes and would be exempted, so no DEX would \
                     be encrypted; disable dexEncrypt or move startup \
                     classes out of the secondary DEX files\n\
                     dexEncrypt audit (encryption_rate_percent: 0.00):",
                );
                for warning in input_warnings
                    .iter()
                    .filter(|warning| warning.starts_with("dexEncrypt:"))
                {
                    audit.push_str(&format!("\n  {warning}"));
                }
                for exempted in &dex_encrypt_exempted {
                    audit.push_str(&format!(
                        "\n  exempted {} path: {}",
                        exempted.dex_entry, exempted.path
                    ));
                }
                audit.push_str(&format!(
                    "\n  truncated_frontier: [{}]",
                    dex_encrypt_frontier.join(", ")
                ));
                return Err(message(audit));
            }
        }
    }
    let effective = config.resolve_effective_rules(manifest.package.as_deref());
    let scope_label = match effective.scope {
        Some(scope) => scope.as_str(),
        None if effective.rules.include.is_empty() && effective.rules.annotations.is_empty() => {
            "none"
        }
        None => "all",
    };
    let mut report = ProtectReport {
        protected: Vec::new(),
        skipped: Vec::new(),
        bridge_dex_entry: None,
        injected_native_libraries: Vec::new(),
        payload_injected: false,
        signer_certificate_sha256: options
            .signing_key
            .certificates
            .first()
            .map(|cert| to_hex(&sha256(cert)))
            .unwrap_or_default(),
        rules_source: config.rules_source.as_str().to_string(),
        scope: scope_label.to_string(),
        include_rules: effective.rules.include.iter().map(render_rule).collect(),
        exclude_rules: effective.rules.exclude.iter().map(render_rule).collect(),
        annotation_rules: effective.rules.annotations.clone(),
        include_rule_hits: Vec::new(),
        exclude_rule_hits: Vec::new(),
        annotation_rule_hits: Vec::new(),
        warnings: input_warnings,
        sizes: SizeBreakdown {
            shield_16kb_ok: true,
            ..SizeBreakdown::default()
        },
        coverage: CoverageReport::default(),
        optimize: OptimizeReport {
            level: config.optimize.as_str().to_string(),
            ..OptimizeReport::default()
        },
        dex_encrypt: DexEncryptReport {
            enabled: config.dex_encrypt_enabled,
            exempted: dex_encrypt_exempted,
            truncated_frontier: dex_encrypt_frontier,
            ..DexEncryptReport::default()
        },
    };
    if config.vmp_enabled
        && effective.missing_manifest_package
        && effective.rules.include.is_empty()
        && effective.rules.annotations.is_empty()
    {
        report
            .warnings
            .push("manifest package could not be read; no methods selected".to_string());
    }

    // Pass 1+2 per DEX: select, check eligibility, lower.
    let mut dex_files: Vec<DexFile> = Vec::new();
    for name in &dex_names {
        let entry = workspace
            .entry(name)
            .ok_or_else(|| message(format!("{name}: DEX entry missing from workspace")))?;
        let dex = DexFile::parse(&entry.data)
            .map_err(|e| message(format!("{name}: cannot parse DEX: {e}")))?;
        dex_files.push(dex);
    }

    // Optimization before selection/virtualization:
    // dead private methods and unreferenced strings are removed
    // from the model; a DEX whose optimized form cannot be
    // rewritten safely keeps its original bytes and plan entries
    // for it are discarded with a warning.
    let mut optimized_dex_bytes: Vec<Option<Vec<u8>>> = vec![None; dex_files.len()];
    if config.optimize != OptimizeLevel::Off && !dex_files.is_empty() {
        let native_blobs: Vec<&[u8]> = workspace
            .entries()
            .iter()
            .filter(|entry| entry.name.starts_with("lib/") && entry.name.ends_with(".so"))
            .map(|entry| entry.data.as_slice())
            .collect();
        let manifest_pool = workspace
            .entry("AndroidManifest.xml")
            .and_then(|entry| manifest_strings(&entry.data));
        if config.optimize == OptimizeLevel::Strict && manifest_pool.is_none() {
            report.warnings.push(
                "optimize: strict kept every private method; the binary manifest \
                 string pool could not be scanned"
                    .to_string(),
            );
        }
        if config.optimize == OptimizeLevel::Conservative && !native_blobs.is_empty() {
            report.warnings.push(
                "optimize: conservative ran on an APK containing pre-existing .so native \
                 libraries; native JNI (FindClass/GetMethodID/GetStaticMethodID) may invoke \
                 private methods without DEX call sites — verify optimize.removed_methods in \
                 report.json or pass --optimize off"
                    .to_string(),
            );
        }
        let plan = shield_optimize::analyze_with(
            &dex_files,
            &shield_optimize::AnalyzeContext {
                level: config.optimize,
                manifest_strings: manifest_pool.as_deref(),
                native_blobs: &native_blobs,
            },
        );
        report.optimize.duplicate_string_values = plan.duplicate_string_values;
        report.optimize.hierarchy_classes = plan.hierarchy_classes;
        report.optimize.kept_reasons = plan
            .kept_reasons
            .iter()
            .map(|(reason, count)| (reason.to_string(), *count))
            .collect();
        for (dex_index, dex_plan) in plan.per_dex.iter().enumerate() {
            if dex_plan.removals.is_empty() && dex_plan.unreferenced_strings.is_empty() {
                continue;
            }
            let dex_entry = &dex_names[dex_index];
            if check_dex_features(&dex_files[dex_index]).is_err() {
                report.warnings.push(format!(
                    "{dex_entry}: skipped optimization, unsupported DEX feature"
                ));
                continue;
            }
            let mut candidate = dex_files[dex_index].clone();
            shield_optimize::apply_removals(&mut candidate, &dex_plan.removals);
            let drop: std::collections::BTreeSet<u32> =
                dex_plan.unreferenced_strings.iter().copied().collect();
            let candidate = if drop.is_empty() {
                candidate
            } else {
                match remap_dex_dropping_strings(&candidate, &SymbolAdditions::default(), &drop) {
                    Ok(outcome) => outcome.dex,
                    Err(error) => {
                        report.warnings.push(format!(
                            "{dex_entry}: skipped optimization, string cleanup failed: {error}"
                        ));
                        continue;
                    }
                }
            };
            match write_dex(&candidate) {
                Ok(bytes) => {
                    optimized_dex_bytes[dex_index] = Some(bytes);
                    dex_files[dex_index] = candidate;
                    for removal in &dex_plan.removals {
                        report.optimize.removed_code_bytes += removal.code_bytes;
                        report.optimize.removed_methods.push(RemovedMethod {
                            dex_entry: dex_entry.clone(),
                            class_name: removal.class_name.clone(),
                            method_name: removal.method_name.clone(),
                            params: removal.params.clone(),
                            return_type: removal.return_type.clone(),
                            code_bytes: removal.code_bytes,
                        });
                    }
                    report.optimize.dropped_strings += dex_plan.unreferenced_strings.len();
                    report.optimize.dropped_string_bytes += dex_plan.unreferenced_string_bytes;
                }
                Err(error) => {
                    report.warnings.push(format!(
                        "{dex_entry}: skipped optimization, DEX serialization failed: {error}"
                    ));
                }
            }
        }
    }

    // Coverage accounting inputs: defined/selected counts per DEX.
    // Protected/skipped are tallied at the end from the final
    // report lists, so wholesale DEX skips are included.
    let dex_totals: Vec<usize> = dex_files
        .iter()
        .map(|dex| {
            dex.class_data
                .iter()
                .flatten()
                .map(|data| data.direct_methods.len() + data.virtual_methods.len())
                .sum()
        })
        .collect();
    let mut dex_selected: Vec<usize> = vec![0; dex_files.len()];
    let mut dex_androidx_excluded: Vec<usize> = vec![0; dex_files.len()];
    let mut dex_compose_excluded: Vec<usize> = vec![0; dex_files.len()];
    let mut dex_flutter_excluded: Vec<usize> = vec![0; dex_files.len()];
    let mut dex_hotpath_excluded: Vec<usize> = vec![0; dex_files.len()];
    let mut hotpath_examples: Vec<String> = Vec::new();
    let mut dex_auto_excluded: Vec<usize> = vec![0; dex_files.len()];
    let mut dex_framework: Vec<usize> = vec![0; dex_files.len()];
    let mut total_include_hits = vec![0usize; effective.rules.include.len()];
    let mut total_exclude_hits = vec![0usize; effective.rules.exclude.len()];
    let mut total_annotation_hits = vec![0usize; effective.rules.annotations.len()];

    let mut pending: Vec<Vec<PendingMethod>> = Vec::new();
    let mut next_method_id: u32 = 0;
    if config.vmp_enabled {
        let dex_refs: Vec<&DexFile> = dex_files.iter().collect();
        let auto_exclude = effective
            .use_core_auto_exclude
            .then(|| AutoExcludeIndex::build(&dex_refs, options.r8_mapping));
        // Built-in Flutter exclusion is unconditional (like
        // AndroidX/Compose), so its plugin-interface closure is
        // built for every scope, across all DEX files.
        let flutter_exclude = FlutterExcludeIndex::build(&dex_refs, options.r8_mapping);
        // Built-in hot-path exclusion is likewise unconditional:
        // solver reference closure and UI entry points are
        // identified across all DEX files for every scope.
        let hotpath_exclude = HotPathExcludeIndex::build(&dex_refs, options.r8_mapping);
        for (dex_index, dex) in dex_files.iter().enumerate() {
            let dex_entry = &dex_names[dex_index];
            let outcome = select_methods_with_indexes(
                dex,
                &effective.rules,
                options.r8_mapping,
                auto_exclude.as_ref(),
                Some(&flutter_exclude),
                Some(&hotpath_exclude),
            );
            dex_androidx_excluded[dex_index] = outcome.androidx_excluded;
            dex_compose_excluded[dex_index] = outcome.compose_excluded;
            dex_flutter_excluded[dex_index] = outcome.flutter_excluded;
            dex_hotpath_excluded[dex_index] = outcome.hotpath_excluded;
            for example in &outcome.hotpath_examples {
                if hotpath_examples.len() < 20 {
                    hotpath_examples.push(example.clone());
                }
            }
            dex_auto_excluded[dex_index] = outcome.auto_excluded;
            dex_framework[dex_index] = outcome.framework_methods;
            for (slot, count) in total_include_hits
                .iter_mut()
                .zip(outcome.include_hits.iter())
            {
                *slot += *count;
            }
            for (slot, count) in total_exclude_hits
                .iter_mut()
                .zip(outcome.exclude_hits.iter())
            {
                *slot += *count;
            }
            for (slot, count) in total_annotation_hits
                .iter_mut()
                .zip(outcome.annotation_rule_hits.iter())
            {
                *slot += *count;
            }
            let selected = outcome.selected;
            dex_selected[dex_index] = selected.len();
            let mut dex_pending = Vec::new();
            // Whole-DEX gates: unsupported features and 64K capacity
            // skip every selected method in this DEX (§4.3).
            let dex_gate = check_dex_features(dex).and_then(|()| {
                if selected.is_empty() {
                    Ok(())
                } else {
                    let (returns, params) = stub_bridge_needs(
                        selected
                            .iter()
                            .map(|m| (m.return_type.as_str(), m.params.as_str())),
                    );
                    let return_refs: Vec<&str> = returns.iter().map(String::as_str).collect();
                    let param_refs: Vec<Vec<&str>> = params
                        .iter()
                        .map(|ps| ps.iter().map(String::as_str).collect())
                        .collect();
                    let param_slices: Vec<&[&str]> =
                        param_refs.iter().map(Vec::as_slice).collect();
                    let capacity = IndexCapacity::of(
                        dex,
                        estimate_stub_additions_for_signatures(
                            dex,
                            &return_refs,
                            &param_slices,
                        ),
                    );
                    if let Some(detail) = capacity.overflow_detail() {
                        report.warnings.push(format!(
                            "{dex_entry}: skipped virtualization, DEX index capacity exceeded: {detail}"
                        ));
                    }
                    capacity.check()
                }
            });
            for method in selected {
                let skip = |report: &mut ProtectReport, reason: SkipReason| {
                    report.skipped.push(SkippedMethod {
                        dex_entry: dex_entry.clone(),
                        class_name: method.class_name.clone(),
                        method_name: method.method_name.clone(),
                        params: method.params.clone(),
                        return_type: method.return_type.clone(),
                        reason,
                    });
                };
                if let Err(reason) = dex_gate {
                    skip(&mut report, reason);
                    continue;
                }
                let code = dex
                    .class_data
                    .get(method.class_def_index)
                    .and_then(|data| data.as_ref())
                    .and_then(|data| {
                        let list = if method.is_direct {
                            &data.direct_methods
                        } else {
                            &data.virtual_methods
                        };
                        list.iter().find(|m| m.method_idx == method.method_idx)
                    })
                    .and_then(|m| m.code.as_ref());
                let eligibility = check_eligibility(&method.method_name, method.access_flags, code)
                    .and_then(|()| {
                        code.map(|code| check_invoke_super_interface(dex, code))
                            .unwrap_or(Ok(()))
                    });
                if let Err(reason) = eligibility {
                    skip(&mut report, reason);
                    continue;
                }
                let code = code.ok_or_else(|| {
                    message(format!(
                        "{}#{}: eligible method has no code",
                        method.class_name, method.method_name
                    ))
                })?;
                let signature = Signature {
                    is_static: method.access_flags & ACC_STATIC != 0,
                    // Only ACC_SYNCHRONIZED (0x0020) causes ART to lock
                    // on entry; ACC_DECLARED_SYNCHRONIZED (0x0002_0000)
                    // is reflection metadata emitted alongside explicit
                    // monitor-enter/exit instructions in the body.
                    is_synchronized: method.access_flags & ACC_SYNCHRONIZED != 0,
                    this_descriptor: Some(format!("L{};", method.class_name.replace('.', "/"))),
                    params: split_params(&method.params),
                    return_descriptor: method.return_type.clone(),
                };
                match lower_method(code, &signature, dex) {
                    Ok(mut extracted) => {
                        extracted.declaring_class_descriptor =
                            Some(format!("L{};", method.class_name.replace('.', "/")));
                        let method_id = next_method_id;
                        next_method_id += 1;
                        report.protected.push(ProtectedMethod {
                            method_id,
                            dex_entry: dex_entry.clone(),
                            class_name: method.class_name.clone(),
                            method_name: method.method_name.clone(),
                            params: method.params.clone(),
                            return_type: method.return_type.clone(),
                        });
                        dex_pending.push(PendingMethod {
                            selected: method,
                            extracted,
                            method_id,
                        });
                    }
                    Err(ExtractError::Skip(reason)) => {
                        if config.skip_unsupported {
                            skip(&mut report, reason);
                        } else {
                            return Err(message(format!(
                                "{dex_entry}: {}.{}{} cannot be virtualized: {}",
                                method.class_name,
                                method.method_name,
                                method.params,
                                reason.as_str()
                            )));
                        }
                    }
                    Err(e) => {
                        if config.skip_unsupported {
                            skip(&mut report, SkipReason::UnsupportedOpcode);
                            report.warnings.push(format!(
                                "{dex_entry}: {}.{}{} skipped after extraction failure: {e}",
                                method.class_name, method.method_name, method.params
                            ));
                        } else {
                            return Err(message(format!(
                                "{dex_entry}: extraction failed for {}.{}{}: {e}",
                                method.class_name, method.method_name, method.params
                            )));
                        }
                    }
                }
            }
            pending.push(dex_pending);
        }

        report.include_rule_hits = total_include_hits.clone();
        report.exclude_rule_hits = total_exclude_hits.clone();
        report.annotation_rule_hits = total_annotation_hits.clone();
        if effective.baseline_include_len == 1
            && matches!(effective.scope, Some(Scope::Core | Scope::App))
            && total_include_hits[0] == 0
            && dex_totals.iter().sum::<usize>() > 0
        {
            let pkg = manifest.package.as_deref().unwrap_or("");
            let top = top_dex_packages(&dex_files);
            let hint = if top.is_empty() {
                String::new()
            } else {
                format!(" (top DEX packages: {})", top.join(", "))
            };
            report.warnings.push(format!(
                "manifest package \"{pkg}\" matched 0 methods{hint}; pass --include or --scope all"
            ));
        }
        for (i, rule) in effective
            .rules
            .include
            .iter()
            .enumerate()
            .skip(effective.baseline_include_len)
        {
            if total_include_hits[i] == 0 {
                report.warnings.push(format!(
                    "include rule \"{}\" matched 0 methods",
                    render_rule(rule)
                ));
            }
        }
        for (i, rule) in effective.rules.exclude.iter().enumerate() {
            if total_exclude_hits[i] == 0 {
                report.warnings.push(format!(
                    "exclude rule \"{}\" matched 0 methods",
                    render_rule(rule)
                ));
            }
        }
        for (i, ann) in effective.rules.annotations.iter().enumerate() {
            if total_annotation_hits[i] == 0 {
                report
                    .warnings
                    .push(format!("annotation rule \"{ann}\" matched 0 methods"));
            }
        }
    } else {
        pending = dex_files.iter().map(|_| Vec::new()).collect();
        report
            .warnings
            .push("vmp.enabled is false; no methods were virtualized".to_string());
    }

    // Preflight index remapping per DEX before emitting anything:
    // a DEX whose ID tables (or `const-string` operands) would
    // overflow after stub-symbol injection is skipped wholesale —
    // its methods stay unvirtualized and are reported as skipped
    // with the overflowing table counts — instead of failing the
    // whole APK. Other DEX files continue. The Pass 1 capacity
    // gate estimates the same additions, but only remapping sees
    // the exact post-reorder indices (notably `21c` const-string).
    let mut remap_outcomes: Vec<Option<RemapOutcome>> = Vec::new();
    if config.vmp_enabled {
        for (dex_index, dex_pending) in pending.iter_mut().enumerate() {
            if dex_pending.is_empty() {
                remap_outcomes.push(None);
                continue;
            }
            let dex_entry = &dex_names[dex_index];
            let (returns, params) = stub_bridge_needs(dex_pending.iter().map(|item| {
                (
                    item.selected.return_type.as_str(),
                    item.selected.params.as_str(),
                )
            }));
            let return_refs: Vec<&str> = returns.iter().map(String::as_str).collect();
            let param_refs: Vec<Vec<&str>> = params
                .iter()
                .map(|ps| ps.iter().map(String::as_str).collect())
                .collect();
            let param_slices: Vec<&[&str]> = param_refs.iter().map(Vec::as_slice).collect();
            let additions = bridge_symbol_additions_for_signatures(
                isa::bridge::CLASS_DESCRIPTOR,
                &return_refs,
                &param_slices,
            );
            // On index overflow, retry once reclaiming the strings
            // only virtualized code references: stub replacement
            // discards that code (the payload carries its strings),
            // so those entries can leave the table and pull
            // retained `const-string` operands back under the 21c
            // limit. A DEX that still overflows is skipped whole,
            // exactly as without the retry.
            let remapped = remap_dex(&dex_files[dex_index], &additions).or_else(|error| {
                if !matches!(error, RemapError::DexIndexOverflow { .. }) {
                    return Err(error);
                }
                let discard: std::collections::BTreeSet<(usize, u32)> = dex_pending
                    .iter()
                    .map(|item| (item.selected.class_def_index, item.selected.method_idx))
                    .collect();
                let method_indices: std::collections::HashSet<u32> =
                    discard.iter().map(|&(_, method_idx)| method_idx).collect();
                let drop: std::collections::BTreeSet<u32> =
                    shield_optimize::strings_unreferenced_without_code(
                        &dex_files[dex_index],
                        &method_indices,
                    )
                    .into_iter()
                    .collect();
                if drop.is_empty() {
                    return Err(error);
                }
                match remap_dex_reclaiming_strings(
                    &dex_files[dex_index],
                    &additions,
                    &drop,
                    &discard,
                ) {
                    Ok(outcome) => {
                        report.warnings.push(format!(
                            "{dex_entry}: index overflow recovered by reclaiming {} strings unreferenced after virtualization ({} -> {} string_ids)",
                            drop.len(),
                            dex_files[dex_index].strings.len(),
                            outcome.dex.strings.len()
                        ));
                        Ok(outcome)
                    }
                    Err(_) => Err(error),
                }
            });
            match remapped {
                Ok(outcome) => remap_outcomes.push(Some(outcome)),
                Err(error @ RemapError::DexIndexOverflow { .. }) => {
                    report.warnings.push(format!(
                        "{dex_entry}: skipped virtualization, index remapping failed: {error}"
                    ));
                    for item in dex_pending.drain(..) {
                        report.skipped.push(SkippedMethod {
                            dex_entry: dex_entry.clone(),
                            class_name: item.selected.class_name,
                            method_name: item.selected.method_name,
                            params: item.selected.params,
                            return_type: item.selected.return_type,
                            reason: SkipReason::DexIndexOverflow,
                        });
                    }
                    remap_outcomes.push(None);
                }
                Err(error) => {
                    return Err(message(format!(
                        "{dex_entry}: index remapping failed: {error}"
                    )));
                }
            }
        }
        // Rebuild the protected list and method ids from what
        // survived preflight, so ids stay dense and match the
        // SHLD container method table order.
        report.protected.clear();
        let mut next_id: u32 = 0;
        for (dex_index, dex_pending) in pending.iter_mut().enumerate() {
            for item in dex_pending.iter_mut() {
                item.method_id = next_id;
                next_id += 1;
                report.protected.push(ProtectedMethod {
                    method_id: item.method_id,
                    dex_entry: dex_names[dex_index].clone(),
                    class_name: item.selected.class_name.clone(),
                    method_name: item.selected.method_name.clone(),
                    params: item.selected.params.clone(),
                    return_type: item.selected.return_type.clone(),
                });
            }
        }
    }

    // Stub-replace each DEX that contributed methods. Container
    // emission happens after this (and after optimization
    // rewrites) so extracted DEX sections carry the final bytes.
    if !report.protected.is_empty() {
        for (dex_index, dex_pending) in pending.iter().enumerate() {
            if dex_pending.is_empty() {
                continue;
            }
            let dex_entry = &dex_names[dex_index];
            let outcome = remap_outcomes[dex_index].take().ok_or_else(|| {
                message(format!(
                    "{dex_entry}: preflight remap outcome missing"
                ))
            })?;
            let mut dex = outcome.dex;
            let (returns, params) = stub_bridge_needs(dex_pending.iter().map(|item| {
                (
                    item.selected.return_type.as_str(),
                    item.selected.params.as_str(),
                )
            }));
            let return_refs: Vec<&str> = returns.iter().map(String::as_str).collect();
            let param_refs: Vec<Vec<&str>> = params
                .iter()
                .map(|ps| ps.iter().map(String::as_str).collect())
                .collect();
            let param_slices: Vec<&[&str]> = param_refs.iter().map(Vec::as_slice).collect();
            let symbols = bridge_symbols_for_signatures(
                &dex,
                isa::bridge::CLASS_DESCRIPTOR,
                &return_refs,
                &param_slices,
            )
            .ok_or_else(|| {
                message(format!(
                    "{dex_entry}: bridge symbols missing after remapping"
                ))
            })?;
            for item in dex_pending {
                let mapped_method_idx = outcome.table.methods[item.selected.method_idx as usize];
                let return_type_idx = dex
                    .types
                    .iter()
                    .position(|t| {
                        dex.string(t.descriptor_idx) == Some(item.selected.return_type.as_str())
                    })
                    .map(|i| i as u32);
                let stub = generate_stub(
                    &StubSpec {
                        method_id: item.method_id,
                        is_static: item.selected.access_flags & ACC_STATIC != 0,
                        parameters: split_params(&item.selected.params),
                        return_descriptor: item.selected.return_type.clone(),
                        return_type_idx,
                    },
                    &symbols,
                )
                .map_err(|e| {
                    message(format!(
                        "{dex_entry}: stub generation failed for {}.{}: {e}",
                        item.selected.class_name, item.selected.method_name
                    ))
                })?;
                let class_data = dex
                    .class_data
                    .get_mut(item.selected.class_def_index)
                    .and_then(|data| data.as_mut())
                    .ok_or_else(|| message(format!("{dex_entry}: class data missing")))?;
                let list = if item.selected.is_direct {
                    &mut class_data.direct_methods
                } else {
                    &mut class_data.virtual_methods
                };
                let encoded = list
                    .iter_mut()
                    .find(|m| m.method_idx == mapped_method_idx)
                    .ok_or_else(|| {
                        message(format!(
                            "{dex_entry}: method {}.{} missing after remapping",
                            item.selected.class_name, item.selected.method_name
                        ))
                    })?;
                encoded.code = Some(stub);
            }
            let rewritten = write_dex(&dex)
                .map_err(|e| message(format!("{dex_entry}: DEX serialization failed: {e}")))?;
            workspace.replace_entry(dex_entry, rewritten)?;
        }
    }

    // DEX files optimization rewrote but virtualization did not
    // touch still ship in optimized form.
    for (dex_index, bytes) in optimized_dex_bytes.iter().enumerate() {
        let Some(bytes) = bytes else { continue };
        let rewritten_by_stubs = report
            .protected
            .iter()
            .any(|m| m.dex_entry == dex_names[dex_index]);
        if !rewritten_by_stubs {
            workspace.replace_entry(&dex_names[dex_index], bytes.clone())?;
        }
    }

    // DEX extraction (`dexEncrypt`): secondary DEX files, in
    // their final stub-rewritten form, are compressed into
    // encrypted SHLD sections and removed from the archive; the
    // bridge DEX appended below then lands in the freed
    // `classes2.dex` slot and the injected provider decrypts the
    // sections back into the class loader at startup. The
    // primary DEX always stays in place.
    let extracted_names: Vec<String> = if config.dex_encrypt_enabled {
        secondary_dex_names
            .iter()
            .filter(|name| {
                !report
                    .dex_encrypt
                    .exempted
                    .iter()
                    .any(|e| &e.dex_entry == *name)
            })
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let mut extracted_dex_bytes: Vec<(String, u32, Vec<u8>)> = Vec::new();
    for name in &extracted_names {
        let bytes = workspace
            .entry(name)
            .ok_or_else(|| message(format!("{name}: secondary DEX missing from workspace")))?
            .data
            .clone();
        extracted_dex_bytes.push((name.clone(), dex_index(name).unwrap_or(0), bytes));
    }

    // Emit one SHLD container: VMP sections when methods were
    // virtualized, one DEX_ENCRYPTED section per extracted DEX.
    if !report.protected.is_empty() || !extracted_dex_bytes.is_empty() {
        let seed = match options.seed {
            Some(seed) => seed,
            None => random_u64()?,
        };
        let mut stream = seed;
        let perm = OpcodePermutation::from_seed(splitmix(&mut stream));
        let mut base_nonce = [0u8; 12];
        base_nonce[..8].copy_from_slice(&splitmix(&mut stream).to_le_bytes());
        base_nonce[8..].copy_from_slice(&splitmix(&mut stream).to_le_bytes()[..4]);
        let salt_bytes = splitmix(&mut stream).to_le_bytes();
        let salt = [salt_bytes[0], salt_bytes[1], salt_bytes[2], salt_bytes[3]];
        let key = derive_payload_key(&salt);
        let header = ShldHeader::new(base_nonce, salt, 0, 0);
        let mut sections: Vec<SectionInput> = Vec::new();
        if !report.protected.is_empty() {
            let symbols = MergedSymbols::new(dex_files.iter().collect());
            let mut extracted_all: Vec<ExtractedMethod> = Vec::new();
            for (dex_index, dex_pending) in pending.iter().enumerate() {
                for item in dex_pending {
                    let mut extracted = item.extracted.clone();
                    shift_indices(&mut extracted, &symbols, dex_index);
                    extracted_all.push(extracted);
                }
            }
            // Closed-world dispatch over every DEX in the APK:
            // pool references to protected methods (or their
            // overrides) enter the interpreter directly instead
            // of round-tripping through JNI and the stub.
            let dex_refs: Vec<&DexFile> = dex_files.iter().collect();
            let mut world = ClosedWorldIndex::new(&dex_refs);
            for dex_pending in pending.iter() {
                for item in dex_pending {
                    world.register_protected(
                        &format!("L{};", item.selected.class_name.replace('.', "/")),
                        &item.selected.method_name,
                        &format!("{}{}", item.selected.params, item.selected.return_type),
                        item.method_id,
                    );
                }
            }
            let emitted =
                emit_sections_with_dispatch(&extracted_all, &symbols, &perm, Some(&world))
                    .map_err(|e| message(format!("SHLD emission failed: {e}")))?;
            sections.push(vmp_section(isa::section::VMP_ISA, emitted.isa));
            sections.push(vmp_section(isa::section::VMP_POOLS, emitted.pools));
            sections.push(vmp_section(isa::section::VMP_METHODS, emitted.methods));
            if let Some(dispatch) = emitted.dispatch {
                sections.push(vmp_section(isa::section::VMP_DISPATCH, dispatch));
            }
        }
        for (name, index, bytes) in &extracted_dex_bytes {
            let compressed = deflate(bytes);
            // Section plaintext: dex_index | raw_size |
            // compressed_size | crc32, then the DEFLATE stream
            // (protocol/shld_spec.toml, DEX_ENCRYPTED).
            let mut plaintext = Vec::with_capacity(16 + compressed.len());
            plaintext.extend_from_slice(&index.to_le_bytes());
            plaintext.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            plaintext.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            plaintext.extend_from_slice(&crc32(bytes).to_le_bytes());
            plaintext.extend_from_slice(&compressed);
            report.dex_encrypt.extracted.push(ExtractedDex {
                dex_entry: name.clone(),
                method_count: dex_totals
                    .get(dex_names.iter().position(|n| n == name).unwrap_or(0))
                    .copied()
                    .unwrap_or(0),
                raw_bytes: bytes.len() as u64,
                compressed_bytes: compressed.len() as u64,
            });
            sections.push(SectionInput {
                section_type: isa::section::DEX_ENCRYPTED,
                flags: 1,
                plaintext,
            });
        }
        let container = encode_container(header, &sections, &key)
            .map_err(|e| message(format!("SHLD emission failed: {e}")))?;
        workspace.inject_payload(container);
        report.payload_injected = true;
        report.warnings.push(
            "fast mode: payload key derives from the generic runtime root key \
             and container salt; it does not resist offline extraction"
                .to_string(),
        );
    }

    if !extracted_names.is_empty() {
        for name in &extracted_names {
            workspace.remove_entry(name)?;
        }
        let package = manifest.package.as_deref().unwrap_or_default();
        let authority = format!("{package}.shield.provider");
        let manifest_bytes = workspace
            .entry("AndroidManifest.xml")
            .ok_or_else(|| message("AndroidManifest.xml missing from workspace".to_string()))?
            .data
            .clone();
        let rewritten = inject_content_provider(
            &manifest_bytes,
            isa::bridge::PROVIDER_CLASS_NAME,
            &authority,
        )
        .map_err(|e| message(format!("dexEncrypt provider injection failed: {e}")))?;
        workspace.replace_entry("AndroidManifest.xml", rewritten)?;
        report.dex_encrypt.provider_authority = Some(authority);
        // Renumber retained DEX entries contiguously: exempting
        // classes3.dex while extracting classes2.dex must not
        // leave a numbering gap (native multidex loading stops
        // at the first missing index). Order is preserved; the
        // bridge DEX appended below then takes the next slot.
        // Extracted DEX files are already out of the archive and
        // out of the payload list above, so nothing is mounted
        // twice.
        for (position, name) in workspace.dex_entry_names().iter().enumerate() {
            let target = if position == 0 {
                "classes.dex".to_string()
            } else {
                format!("classes{}.dex", position + 1)
            };
            workspace.rename_entry(name, &target)?;
        }
    }

    // Runtime injection points. Absent pieces are reported, never
    // silently assumed.
    if let Some(bridge_dex) = &options.bridge_dex {
        report.bridge_dex_entry = Some(workspace.append_bridge_dex(bridge_dex.clone()));
    } else if report.payload_injected {
        report.warnings.push(
            "bridge DEX not supplied (--bridge-dex); stubs reference a runtime class \
             that is not in the APK yet"
                .to_string(),
        );
    }
    if !options.native_libraries.is_empty() {
        let libraries = &options.native_libraries;
        report.injected_native_libraries =
            workspace.inject_native_libraries(config.abi_filter, &|abi| {
                libraries
                    .iter()
                    .find(|(name, _)| name == abi)
                    .map(|(_, bytes)| bytes.clone())
            })?;
    } else if report.payload_injected {
        report.warnings.push(
            "libshield.so not supplied (--native-lib-dir); no native runtime was injected"
                .to_string(),
        );
    }

    // ELF audit of 64-bit libraries, per the graded gate in
    // docs/shield-apk.md section 6.2: pre-existing libraries are
    // preserved byte-for-byte and only warned about, while the
    // injected libshield.so must be 16 KB compliant or packaging
    // stops (a non-compliant runtime library would make the whole
    // APK fail 16 KB devices for a fixable build reason).
    for entry in workspace.entries() {
        if let Some(abi) = shield_apk::zip_reader::native_lib_abi(&entry.name) {
            // Stale-native guard: the payload wire format and the
            // interpreter ship together; a prebuilt libshield.so
            // from an older build faults on device with misleading
            // opcode/register errors. The runtime embeds this
            // marker (kNativeAbiMarker) in its fault messages.
            if entry.name.ends_with("/libshield.so")
                && !entry
                    .data
                    .windows(NATIVE_ABI_MARKER.len())
                    .any(|w| w == NATIVE_ABI_MARKER)
            {
                return Err(message(format!(
                    "{}: injected libshield.so is stale (missing {} marker); \
                     rebuild it with scripts/build-native.sh and re-run protect",
                    entry.name,
                    String::from_utf8_lossy(NATIVE_ABI_MARKER)
                )));
            }
            if shield_apk::align::is_64bit_abi(abi) {
                let is_shield = entry.name.ends_with("/libshield.so");
                match audit_elf64(&entry.data, is_shield) {
                    Ok(violations) if !violations.is_empty() => {
                        let page_violations: Vec<&ElfViolation> = violations
                            .iter()
                            .filter(|v| {
                                !matches!(
                                    v,
                                    ElfViolation::UnexpectedExport { .. }
                                        | ElfViolation::MissingDynamicSymbols
                                )
                            })
                            .collect();
                        if is_shield && !page_violations.is_empty() {
                            report.sizes.shield_16kb_ok = false;
                            return Err(message(format!(
                                "{}: injected libshield.so is not 16 KB compliant: {:?}; \
                                 rebuild it with scripts/build-native.sh \
                                 (-Wl,-z,max-page-size=16384) and re-run protect",
                                entry.name, page_violations
                            )));
                        }
                        if !is_shield && !page_violations.is_empty() {
                            report
                                .sizes
                                .preexisting_non_16kb_libraries
                                .push(entry.name.clone());
                        }
                        report.warnings.push(format!(
                            "{}: {} ELF 16 KB audit finding(s): {:?}{}",
                            entry.name,
                            violations.len(),
                            violations,
                            if is_shield {
                                ""
                            } else {
                                " (pre-existing library, preserved as-is)"
                            }
                        ));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        if is_shield {
                            report.sizes.shield_16kb_ok = false;
                            return Err(message(format!(
                                "{}: ELF audit could not run on injected libshield.so: {e}",
                                entry.name
                            )));
                        }
                        report
                            .warnings
                            .push(format!("{}: ELF audit could not run: {e}", entry.name));
                    }
                }
            }
        }
    }

    let unsigned = workspace.repack()?;
    let signed = sign_apk(&unsigned, options.signing_key, &SignOptions::default())?;
    // Self-verify before handing the artifact back.
    let verification = verify_apk(&signed, Some(&report.signer_certificate_sha256))?;
    if !verification.alignment_violations.is_empty() {
        return Err(PipelineError::Apk(ApkError::BadWorkspace {
            reason: format!(
                "repacked APK has {} alignment violation(s)",
                verification.alignment_violations.len()
            ),
        }));
    }
    report.sizes = size_breakdown(
        input,
        &input_archive,
        &signed,
        &report.injected_native_libraries,
        std::mem::take(&mut report.sizes.preexisting_non_16kb_libraries),
        report.sizes.shield_16kb_ok,
    )?;
    report.sizes.extracted_payload_bytes = report
        .dex_encrypt
        .extracted
        .iter()
        .map(|dex| 16 + dex.compressed_bytes)
        .sum();
    report.coverage = build_coverage(
        &DexCounts {
            names: &dex_names,
            totals: &dex_totals,
            selected: &dex_selected,
            androidx_excluded: &dex_androidx_excluded,
            compose_excluded: &dex_compose_excluded,
            flutter_excluded: &dex_flutter_excluded,
            hotpath_excluded: &dex_hotpath_excluded,
            hotpath_examples: &hotpath_examples,
            auto_excluded: &dex_auto_excluded,
            framework: &dex_framework,
        },
        &report,
    );
    Ok((signed, report))
}

fn top_dex_packages(dex_files: &[DexFile]) -> Vec<String> {
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for dex in dex_files {
        for class_def in &dex.class_defs {
            let Some(desc) = dex.type_descriptor(class_def.class_idx) else {
                continue;
            };
            let name = shield_dex::rules::normalize_class_name(desc);
            if name.starts_with('[') {
                continue;
            }
            let mut parts = name.split('.');
            let prefix = match (parts.next(), parts.next()) {
                (Some(a), Some(b)) => format!("{a}.{b}"),
                (Some(a), None) => a.to_string(),
                _ => continue,
            };
            *counts.entry(prefix).or_default() += 1;
        }
    }
    let mut items: Vec<(String, usize)> = counts.into_iter().collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items
        .into_iter()
        .take(3)
        .map(|(pkg, count)| format!("{pkg} ({count})"))
        .collect()
}

/// Per-DEX selection tallies feeding [`build_coverage`], all
/// indexed by DEX position.
struct DexCounts<'a> {
    names: &'a [String],
    totals: &'a [usize],
    selected: &'a [usize],
    androidx_excluded: &'a [usize],
    compose_excluded: &'a [usize],
    flutter_excluded: &'a [usize],
    hotpath_excluded: &'a [usize],
    hotpath_examples: &'a [String],
    auto_excluded: &'a [usize],
    framework: &'a [usize],
}

/// Tally final protected/skipped lists into coverage accounting.
fn build_coverage(counts: &DexCounts<'_>, report: &ProtectReport) -> CoverageReport {
    let mut per_dex: Vec<DexCoverage> = counts
        .names
        .iter()
        .enumerate()
        .map(|(i, name)| DexCoverage {
            dex_entry: name.clone(),
            total_methods: counts.totals.get(i).copied().unwrap_or(0),
            selected_methods: counts.selected.get(i).copied().unwrap_or(0),
            protected_methods: report
                .protected
                .iter()
                .filter(|m| &m.dex_entry == name)
                .count(),
            skipped_methods: report
                .skipped
                .iter()
                .filter(|m| &m.dex_entry == name)
                .count(),
            not_selected_methods: 0,
            androidx_excluded_methods: counts.androidx_excluded.get(i).copied().unwrap_or(0),
            compose_excluded_methods: counts.compose_excluded.get(i).copied().unwrap_or(0),
            flutter_excluded_methods: counts.flutter_excluded.get(i).copied().unwrap_or(0),
            hotpath_excluded_methods: counts.hotpath_excluded.get(i).copied().unwrap_or(0),
            auto_excluded_methods: counts.auto_excluded.get(i).copied().unwrap_or(0),
            extracted_dex: report
                .dex_encrypt
                .extracted
                .iter()
                .any(|extracted| &extracted.dex_entry == name),
            exempted_dex: report
                .dex_encrypt
                .exempted
                .iter()
                .any(|exempted| &exempted.dex_entry == name),
            extracted_methods: 0,
            plaintext_methods: 0,
            framework_methods: counts.framework.get(i).copied().unwrap_or(0),
            own_methods: 0,
            own_virtualized_methods: 0,
            own_extracted_methods: 0,
            own_plaintext_methods: 0,
        })
        .collect();
    for dex in &mut per_dex {
        dex.not_selected_methods = dex.total_methods.saturating_sub(dex.selected_methods);
        // Partition: virtualized + extracted + plaintext = total.
        // Skipped and unselected methods of an extracted DEX are
        // encrypted with it; the same methods of a retained DEX
        // stay plaintext.
        let non_virtualized = dex.total_methods.saturating_sub(dex.protected_methods);
        if dex.extracted_dex {
            dex.extracted_methods = non_virtualized;
        } else {
            dex.plaintext_methods = non_virtualized;
        }
        // Three-bucket accounting: framework excluded / own
        // virtualized / own plaintext (own extracted reported
        // alongside when dexEncrypt is on).
        dex.framework_methods = dex.framework_methods.min(dex.total_methods);
        dex.own_methods = dex.total_methods - dex.framework_methods;
        dex.own_virtualized_methods = dex.protected_methods.min(dex.own_methods);
        dex.own_extracted_methods = if dex.extracted_dex {
            dex.extracted_methods
                .saturating_sub(dex.framework_methods)
                .min(dex.own_methods - dex.own_virtualized_methods)
        } else {
            0
        };
        dex.own_plaintext_methods = dex
            .own_methods
            .saturating_sub(dex.own_virtualized_methods + dex.own_extracted_methods);
    }
    let mut reasons: Vec<SkipReasonCount> = Vec::new();
    for method in &report.skipped {
        let reason = method.reason.as_str();
        let entry = match reasons.iter_mut().find(|r| r.reason == reason) {
            Some(entry) => entry,
            None => {
                reasons.push(SkipReasonCount {
                    reason: reason.to_string(),
                    count: 0,
                    examples: Vec::new(),
                });
                match reasons.last_mut() {
                    Some(entry) => entry,
                    None => continue,
                }
            }
        };
        entry.count += 1;
        if entry.examples.len() < 5 {
            entry.examples.push(format!(
                "{}#{}{}{}",
                method.class_name, method.method_name, method.params, method.return_type
            ));
        }
    }
    reasons.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.reason.cmp(&b.reason)));
    CoverageReport {
        total_methods: per_dex.iter().map(|d| d.total_methods).sum(),
        selected_methods: per_dex.iter().map(|d| d.selected_methods).sum(),
        protected_methods: report.protected.len(),
        skipped_methods: report.skipped.len(),
        not_selected_methods: per_dex.iter().map(|d| d.not_selected_methods).sum(),
        androidx_excluded_methods: per_dex.iter().map(|d| d.androidx_excluded_methods).sum(),
        compose_excluded_methods: per_dex.iter().map(|d| d.compose_excluded_methods).sum(),
        flutter_excluded_methods: per_dex.iter().map(|d| d.flutter_excluded_methods).sum(),
        hotpath_excluded_methods: per_dex.iter().map(|d| d.hotpath_excluded_methods).sum(),
        hotpath_examples: counts.hotpath_examples.to_vec(),
        auto_excluded_methods: per_dex.iter().map(|d| d.auto_excluded_methods).sum(),
        extracted_methods: per_dex.iter().map(|d| d.extracted_methods).sum(),
        plaintext_methods: per_dex.iter().map(|d| d.plaintext_methods).sum(),
        framework_methods: per_dex.iter().map(|d| d.framework_methods).sum(),
        own_methods: per_dex.iter().map(|d| d.own_methods).sum(),
        own_virtualized_methods: per_dex.iter().map(|d| d.own_virtualized_methods).sum(),
        own_extracted_methods: per_dex.iter().map(|d| d.own_extracted_methods).sum(),
        own_plaintext_methods: per_dex.iter().map(|d| d.own_plaintext_methods).sum(),
        skip_reasons: reasons,
        per_dex,
    }
}

/// Effective-rule listing for the protect console output: rule
/// source, scope, and effective include/exclude lists, so the
/// selection scope is explainable without opening `report.json`.
pub fn rules_summary(report: &ProtectReport) -> String {
    let builtin = if report.scope == "core" {
        " (built-in: runtime, androidx, compose, flutter, hotpath, UI inheritance, generated)"
    } else {
        " (built-in: runtime, androidx, compose, flutter, hotpath)"
    };
    format!(
        "rules ({}, scope={}): include [{}]\nrules ({}, scope={}): exclude [{}]{}\n",
        report.rules_source,
        report.scope,
        report.include_rules.join(", "),
        report.rules_source,
        report.scope,
        report.exclude_rules.join(", "),
        builtin,
    )
}

/// One-line coverage summary for the protect console output.
/// Counts only; skipped signatures live in `report.json`.
pub fn coverage_summary(report: &ProtectReport) -> String {
    let cov = &report.coverage;
    let top: Vec<String> = cov
        .skip_reasons
        .iter()
        .take(3)
        .map(|r| format!("{} {}", r.reason, r.count))
        .collect();
    format!(
        "coverage: framework excluded {}, own virtualized {}/{} ({:.1}% of own), own plaintext {} ({:.1}% of own), own extracted {}; virtualized {}/{} methods ({:.1}% of total, {:.1}% of {} selected), extracted {} ({:.1}%), plaintext {} ({:.1}%), skipped {}, not selected {} (androidx excluded {}, compose excluded {}, flutter excluded {}, hotpath excluded {}, auto excluded {}){}\n",
        cov.framework_methods,
        cov.own_virtualized_methods,
        cov.own_methods,
        cov.own_virtualized_percent_of_own(),
        cov.own_plaintext_methods,
        cov.own_plaintext_percent_of_own(),
        cov.own_extracted_methods,
        cov.protected_methods,
        cov.total_methods,
        cov.protected_percent_of_total(),
        cov.protected_percent_of_selected(),
        cov.selected_methods,
        cov.extracted_methods,
        cov.extracted_percent_of_total(),
        cov.plaintext_methods,
        cov.plaintext_percent_of_total(),
        cov.skipped_methods,
        cov.not_selected_methods,
        cov.androidx_excluded_methods,
        cov.compose_excluded_methods,
        cov.flutter_excluded_methods,
        cov.hotpath_excluded_methods,
        cov.auto_excluded_methods,
        if top.is_empty() {
            String::new()
        } else {
            format!("; top skip reasons: {}", top.join(", "))
        },
    )
}

/// One-line optimization summary for the console.
pub fn optimize_summary(report: &ProtectReport) -> String {
    let opt = &report.optimize;
    if opt.level == "off" {
        return "optimize: off\n".to_string();
    }
    format!(
        "optimize: {} removed {} dead private method(s) ({} code), dropped {} unreferenced string(s) ({})\n",
        opt.level,
        opt.removed_methods.len(),
        format_bytes(opt.removed_code_bytes as u64),
        opt.dropped_strings,
        format_bytes(opt.dropped_string_bytes as u64),
    )
}

/// Attribute archive bytes to categories by compressed entry size.
/// Overhead is the remainder (headers, alignment padding, signing
/// block), so input and output growth is fully explained.
fn size_breakdown(
    input: &[u8],
    input_archive: &ZipArchive,
    signed: &[u8],
    injected_native_libraries: &[String],
    preexisting_non_16kb_libraries: Vec<String>,
    shield_16kb_ok: bool,
) -> Result<SizeBreakdown, PipelineError> {
    fn categorize(
        archive: &ZipArchive,
        total: u64,
        injected: &[String],
    ) -> (u64, u64, u64, u64, u64) {
        let (mut dex, mut payload, mut native, mut other) = (0u64, 0u64, 0u64, 0u64);
        for entry in &archive.entries {
            let size = u64::from(entry.compressed_size);
            if dex_index(&entry.name).is_some() {
                dex += size;
            } else if entry.name == SHIELD_DAT_PATH {
                payload += size;
            } else if injected.iter().any(|name| name == &entry.name) {
                native += size;
            } else {
                other += size;
            }
        }
        let overhead = total.saturating_sub(dex + payload + native + other);
        (dex, payload, native, other, overhead)
    }
    let input_total = input.len() as u64;
    let output_total = signed.len() as u64;
    let (input_dex, _, _, input_other, input_overhead) =
        categorize(input_archive, input_total, &[]);
    let output_archive = ZipArchive::parse(signed)?;
    let (output_dex, payload, native, output_other, output_overhead) =
        categorize(&output_archive, output_total, injected_native_libraries);
    Ok(SizeBreakdown {
        input_bytes: input_total,
        output_bytes: output_total,
        input_dex_bytes: input_dex,
        output_dex_bytes: output_dex,
        payload_bytes: payload,
        injected_native_bytes: native,
        extracted_payload_bytes: 0,
        input_other_bytes: input_other,
        output_other_bytes: output_other,
        input_overhead_bytes: input_overhead,
        output_overhead_bytes: output_overhead,
        preexisting_non_16kb_libraries,
        shield_16kb_ok,
    })
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn format_delta(after: u64, before: u64) -> String {
    let delta = after as i64 - before as i64;
    if delta >= 0 {
        format!("+{}", format_bytes(delta as u64))
    } else {
        format!("-{}", format_bytes(delta.unsigned_abs()))
    }
}

/// Human-readable size summary for the protect console output: the
/// total growth and which category it came from.
pub fn size_summary(report: &ProtectReport) -> String {
    let sizes = &report.sizes;
    let percent = if sizes.input_bytes > 0 {
        sizes.growth_bytes() as f64 * 100.0 / sizes.input_bytes as f64
    } else {
        0.0
    };
    let mut out = format!(
        "size: {} -> {} ({} {:+.1}%)\n  dex {} -> {} ({}), payload {}, libshield {}, other {} -> {} ({}), overhead {} -> {} ({})\n",
        format_bytes(sizes.input_bytes),
        format_bytes(sizes.output_bytes),
        format_delta(sizes.output_bytes, sizes.input_bytes),
        percent,
        format_bytes(sizes.input_dex_bytes),
        format_bytes(sizes.output_dex_bytes),
        format_delta(sizes.output_dex_bytes, sizes.input_dex_bytes),
        format_bytes(sizes.payload_bytes),
        format_bytes(sizes.injected_native_bytes),
        format_bytes(sizes.input_other_bytes),
        format_bytes(sizes.output_other_bytes),
        format_delta(sizes.output_other_bytes, sizes.input_other_bytes),
        format_bytes(sizes.input_overhead_bytes),
        format_bytes(sizes.output_overhead_bytes),
        format_delta(sizes.output_overhead_bytes, sizes.input_overhead_bytes),
    );
    if !sizes.preexisting_non_16kb_libraries.is_empty() {
        out.push_str(&format!(
            "  16 KB: libshield.so {}, {} pre-existing librar{} not 16 KB compliant (preserved as-is): {}\n",
            if sizes.shield_16kb_ok { "OK" } else { "NOT compliant" },
            sizes.preexisting_non_16kb_libraries.len(),
            if sizes.preexisting_non_16kb_libraries.len() == 1 {
                "y"
            } else {
                "ies"
            },
            sizes.preexisting_non_16kb_libraries.join(", "),
        ));
    }
    out
}

/// JSON string escaping for report generation.
fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Render one rule pattern as `class#method(params)`.
fn render_rule(rule: &shield_dex::rules::MethodPattern) -> String {
    format!(
        "{}#{}{}",
        rule.class_pattern,
        rule.method_pattern,
        rule.params.as_deref().unwrap_or("(*)")
    )
}

/// Render the `coverage` object of `report.json`.
fn coverage_json(cov: &CoverageReport) -> String {
    let reasons: Vec<String> = cov
        .skip_reasons
        .iter()
        .map(|r| {
            format!(
                "{{\"reason\": \"{}\", \"count\": {}, \"examples\": [{}]}}",
                json_escape(&r.reason),
                r.count,
                r.examples
                    .iter()
                    .map(|e| format!("\"{}\"", json_escape(e)))
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        })
        .collect();
    let per_dex: Vec<String> = cov
        .per_dex
        .iter()
        .map(|d| {
            format!(
                "{{\"dex\": \"{}\", \"total_methods\": {}, \"selected_methods\": {}, \"protected_methods\": {}, \"skipped_methods\": {}, \"not_selected_methods\": {}, \"androidx_excluded_methods\": {}, \"compose_excluded_methods\": {}, \"flutter_excluded_methods\": {}, \"hotpath_excluded_methods\": {}, \"auto_excluded_methods\": {}, \"extracted_dex\": {}, \"exempted_dex\": {}, \"extracted_methods\": {}, \"plaintext_methods\": {}, \"framework_methods\": {}, \"own_methods\": {}, \"own_virtualized_methods\": {}, \"own_extracted_methods\": {}, \"own_plaintext_methods\": {}, \"own_virtualized_percent_of_own\": {:.2}, \"own_plaintext_percent_of_own\": {:.2}, \"protected_percent_of_total\": {:.2}, \"extracted_percent_of_total\": {:.2}, \"plaintext_percent_of_total\": {:.2}}}",
                json_escape(&d.dex_entry),
                d.total_methods,
                d.selected_methods,
                d.protected_methods,
                d.skipped_methods,
                d.not_selected_methods,
                d.androidx_excluded_methods,
                d.compose_excluded_methods,
                d.flutter_excluded_methods,
                d.hotpath_excluded_methods,
                d.auto_excluded_methods,
                d.extracted_dex,
                d.exempted_dex,
                d.extracted_methods,
                d.plaintext_methods,
                d.framework_methods,
                d.own_methods,
                d.own_virtualized_methods,
                d.own_extracted_methods,
                d.own_plaintext_methods,
                percent(d.own_virtualized_methods, d.own_methods),
                percent(d.own_plaintext_methods, d.own_methods),
                percent(d.protected_methods, d.total_methods),
                percent(d.extracted_methods, d.total_methods),
                percent(d.plaintext_methods, d.total_methods),
            )
        })
        .collect();
    format!(
        "  \"coverage\": {{\"total_methods\": {}, \"selected_methods\": {}, \"protected_methods\": {}, \"skipped_methods\": {}, \"not_selected_methods\": {}, \"androidx_excluded_methods\": {}, \"compose_excluded_methods\": {}, \"flutter_excluded_methods\": {}, \"hotpath_excluded_methods\": {}, \"hotpath_examples\": [{}], \"auto_excluded_methods\": {}, \"extracted_methods\": {}, \"plaintext_methods\": {}, \"framework_methods\": {}, \"own_methods\": {}, \"own_virtualized_methods\": {}, \"own_extracted_methods\": {}, \"own_plaintext_methods\": {}, \"own_virtualized_percent_of_own\": {:.2}, \"own_plaintext_percent_of_own\": {:.2}, \"protected_percent_of_total\": {:.2}, \"protected_percent_of_selected\": {:.2}, \"extracted_percent_of_total\": {:.2}, \"plaintext_percent_of_total\": {:.2}, \"skip_reasons\": [{}], \"per_dex\": [{}]}},\n",
        cov.total_methods,
        cov.selected_methods,
        cov.protected_methods,
        cov.skipped_methods,
        cov.not_selected_methods,
        cov.androidx_excluded_methods,
        cov.compose_excluded_methods,
        cov.flutter_excluded_methods,
        cov.hotpath_excluded_methods,
        cov.hotpath_examples
            .iter()
            .map(|e| format!("\"{}\"", json_escape(e)))
            .collect::<Vec<_>>()
            .join(", "),
        cov.auto_excluded_methods,
        cov.extracted_methods,
        cov.plaintext_methods,
        cov.framework_methods,
        cov.own_methods,
        cov.own_virtualized_methods,
        cov.own_extracted_methods,
        cov.own_plaintext_methods,
        cov.own_virtualized_percent_of_own(),
        cov.own_plaintext_percent_of_own(),
        cov.protected_percent_of_total(),
        cov.protected_percent_of_selected(),
        cov.extracted_percent_of_total(),
        cov.plaintext_percent_of_total(),
        reasons.join(", "),
        per_dex.join(", "),
    )
}

/// Render `report.json` for a protect run.
fn optimize_json(opt: &OptimizeReport) -> String {
    let removed: Vec<String> = opt
        .removed_methods
        .iter()
        .map(|m| {
            format!(
                "{{\"dex\": \"{}\", \"class\": \"{}\", \"method\": \"{}\", \"params\": \"{}\", \"return\": \"{}\", \"code_bytes\": {}}}",
                json_escape(&m.dex_entry),
                json_escape(&m.class_name),
                json_escape(&m.method_name),
                json_escape(&m.params),
                json_escape(&m.return_type),
                m.code_bytes,
            )
        })
        .collect();
    let kept: Vec<String> = opt
        .kept_reasons
        .iter()
        .map(|(reason, count)| format!("\"{}\": {}", json_escape(reason), count))
        .collect();
    format!(
        "  \"optimize\": {{\"level\": \"{}\", \"removed_methods\": [{}], \"removed_code_bytes\": {}, \"dropped_strings\": {}, \"dropped_string_bytes\": {}, \"duplicate_string_values\": {}, \"hierarchy_classes\": {}, \"kept_reasons\": {{{}}}}},\n",
        json_escape(&opt.level),
        removed.join(", "),
        opt.removed_code_bytes,
        opt.dropped_strings,
        opt.dropped_string_bytes,
        opt.duplicate_string_values,
        opt.hierarchy_classes,
        kept.join(", "),
    )
}

/// Render the `dex_encrypt` object of `report.json`.
fn dex_encrypt_json(report: &ProtectReport) -> String {
    let dex = &report.dex_encrypt;
    let extracted: Vec<String> = dex
        .extracted
        .iter()
        .map(|entry| {
            format!(
                "{{\"dex\": \"{}\", \"methods\": {}, \"raw_bytes\": {}, \"compressed_bytes\": {}}}",
                json_escape(&entry.dex_entry),
                entry.method_count,
                entry.raw_bytes,
                entry.compressed_bytes
            )
        })
        .collect();
    let exempted: Vec<String> = dex
        .exempted
        .iter()
        .map(|entry| {
            format!(
                "{{\"dex\": \"{}\", \"reason\": \"{}\", \"path\": \"{}\"}}",
                json_escape(&entry.dex_entry),
                json_escape(&entry.reason),
                json_escape(&entry.path)
            )
        })
        .collect();
    let frontier: Vec<String> = dex
        .truncated_frontier
        .iter()
        .map(|entry| format!("\"{}\"", json_escape(entry)))
        .collect();
    let secondary = dex.extracted.len() + dex.exempted.len();
    let rate = if secondary == 0 {
        0.0
    } else {
        dex.extracted.len() as f64 * 100.0 / secondary as f64
    };
    format!(
        "  \"dex_encrypt\": {{\"enabled\": {}, \"extracted\": [{}], \"exempted\": [{}], \"truncated_frontier\": [{}], \"secondary_dex_count\": {}, \"extracted_dex_count\": {}, \"exempted_dex_count\": {}, \"encryption_rate_percent\": {:.2}, \"provider_authority\": {}}},\n",
        dex.enabled,
        extracted.join(", "),
        exempted.join(", "),
        frontier.join(", "),
        secondary,
        dex.extracted.len(),
        dex.exempted.len(),
        rate,
        dex.provider_authority
            .as_deref()
            .map(|authority| format!("\"{}\"", json_escape(authority)))
            .unwrap_or_else(|| "null".to_string())
    )
}

pub fn report_json(report: &ProtectReport) -> String {
    let mut out = String::from("{\n  \"protected\": [");
    for (i, method) in report.protected.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "\n    {{\"method_id\": {}, \"dex\": \"{}\", \"class\": \"{}\", \"method\": \"{}\", \"params\": \"{}\", \"return\": \"{}\"}}",
            method.method_id,
            json_escape(&method.dex_entry),
            json_escape(&method.class_name),
            json_escape(&method.method_name),
            json_escape(&method.params),
            json_escape(&method.return_type),
        ));
    }
    out.push_str("\n  ],\n  \"skipped\": [");
    for (i, method) in report.skipped.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "\n    {{\"dex\": \"{}\", \"class\": \"{}\", \"method\": \"{}\", \"params\": \"{}\", \"return\": \"{}\", \"skip_reason\": \"{}\"}}",
            json_escape(&method.dex_entry),
            json_escape(&method.class_name),
            json_escape(&method.method_name),
            json_escape(&method.params),
            json_escape(&method.return_type),
            method.reason.as_str(),
        ));
    }
    out.push_str("\n  ],\n");
    out.push_str(&coverage_json(&report.coverage));
    out.push_str(&optimize_json(&report.optimize));
    out.push_str(&dex_encrypt_json(report));
    out.push_str(&format!(
        "  \"rules_source\": \"{}\",\n  \"scope\": \"{}\",\n  \"include_rules\": [{}],\n  \"exclude_rules\": [{}],\n  \"annotation_rules\": [{}],\n  \"rule_hits\": {{\"include\": [{}], \"exclude\": [{}], \"annotations\": [{}]}},\n  \"payload_injected\": {},\n  \"bridge_dex_entry\": {},\n  \"injected_native_libraries\": [{}],\n  \"signer_certificate_sha256\": \"{}\",\n  \"sizes\": {{\"input_bytes\": {}, \"output_bytes\": {}, \"growth_bytes\": {}, \"input_dex_bytes\": {}, \"output_dex_bytes\": {}, \"payload_bytes\": {}, \"extracted_payload_bytes\": {}, \"injected_native_bytes\": {}, \"input_other_bytes\": {}, \"output_other_bytes\": {}, \"input_overhead_bytes\": {}, \"output_overhead_bytes\": {}, \"shield_16kb_ok\": {}, \"preexisting_non_16kb_libraries\": [{}]}},\n  \"warnings\": [{}]\n}}\n",
        json_escape(&report.rules_source),
        json_escape(&report.scope),
        report
            .include_rules
            .iter()
            .map(|rule| format!("\"{}\"", json_escape(rule)))
            .collect::<Vec<_>>()
            .join(", "),
        report
            .exclude_rules
            .iter()
            .map(|rule| format!("\"{}\"", json_escape(rule)))
            .collect::<Vec<_>>()
            .join(", "),
        report
            .annotation_rules
            .iter()
            .map(|rule| format!("\"{}\"", json_escape(rule)))
            .collect::<Vec<_>>()
            .join(", "),
        report
            .include_rule_hits
            .iter()
            .map(|hits| hits.to_string())
            .collect::<Vec<_>>()
            .join(", "),
        report
            .exclude_rule_hits
            .iter()
            .map(|hits| hits.to_string())
            .collect::<Vec<_>>()
            .join(", "),
        report
            .annotation_rule_hits
            .iter()
            .map(|hits| hits.to_string())
            .collect::<Vec<_>>()
            .join(", "),
        report.payload_injected,
        report
            .bridge_dex_entry
            .as_ref()
            .map(|name| format!("\"{}\"", json_escape(name)))
            .unwrap_or_else(|| "null".to_string()),
        report
            .injected_native_libraries
            .iter()
            .map(|name| format!("\"{}\"", json_escape(name)))
            .collect::<Vec<_>>()
            .join(", "),
        json_escape(&report.signer_certificate_sha256),
        report.sizes.input_bytes,
        report.sizes.output_bytes,
        report.sizes.growth_bytes(),
        report.sizes.input_dex_bytes,
        report.sizes.output_dex_bytes,
        report.sizes.payload_bytes,
        report.sizes.extracted_payload_bytes,
        report.sizes.injected_native_bytes,
        report.sizes.input_other_bytes,
        report.sizes.output_other_bytes,
        report.sizes.input_overhead_bytes,
        report.sizes.output_overhead_bytes,
        report.sizes.shield_16kb_ok,
        report
            .sizes
            .preexisting_non_16kb_libraries
            .iter()
            .map(|name| format!("\"{}\"", json_escape(name)))
            .collect::<Vec<_>>()
            .join(", "),
        report
            .warnings
            .iter()
            .map(|warning| format!("\"{}\"", json_escape(warning)))
            .collect::<Vec<_>>()
            .join(", "),
    ));
    out
}

/// Render `vmp-mapping.txt`: one `method_id class#method(params)return`
/// line per protected method.
pub fn mapping_text(report: &ProtectReport) -> String {
    let mut out = String::new();
    for method in &report.protected {
        out.push_str(&format!(
            "{} {}#{}{}{}\n",
            method.method_id,
            method.class_name,
            method.method_name,
            method.params,
            method.return_type
        ));
    }
    out
}

/// `inspect` output for an APK (section 7): structure, alignment,
/// payload, and signing summary as plain text.
pub fn inspect(bytes: &[u8]) -> Result<String, PipelineError> {
    let archive = ZipArchive::parse(bytes)?;
    let mut out = String::new();
    out.push_str(&format!("entries: {}\n", archive.entries.len()));
    let dex: Vec<&str> = archive
        .dex_entries()
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    out.push_str(&format!("dex: {}\n", dex.join(", ")));
    let abis = archive.native_abis();
    out.push_str(&format!(
        "abis: {}\n",
        if abis.is_empty() {
            "(none)".to_string()
        } else {
            abis.join(", ")
        }
    ));
    out.push_str(&format!(
        "signing_block: {}\n",
        if archive.signing_block.is_some() {
            "present"
        } else {
            "absent"
        }
    ));
    let violations = audit_alignment(&archive.entries);
    if violations.is_empty() {
        out.push_str("alignment: ok\n");
    } else {
        for violation in &violations {
            out.push_str(&format!(
                "alignment: {} data offset {} is not {}-byte aligned\n",
                violation.name, violation.data_offset, violation.required_alignment
            ));
        }
    }
    match archive.entry(SHIELD_DAT_PATH) {
        Some(entry) => {
            out.push_str(&format!(
                "payload: {} ({} bytes, {:?})\n",
                SHIELD_DAT_PATH, entry.uncompressed_size, entry.method
            ));
            if entry.method != CompressionMethod::Stored {
                out.push_str("warning: payload is not STORED; native mmap loading will fail\n");
            }
            let raw = &bytes[entry.data_range()];
            if entry.method == CompressionMethod::Stored {
                out.push_str(&inspect_shld_header(raw));
            }
        }
        None => out.push_str("payload: absent\n"),
    }
    for entry in &archive.entries {
        if let Some(abi) = shield_apk::zip_reader::native_lib_abi(&entry.name) {
            if shield_apk::align::is_64bit_abi(abi) && entry.method == CompressionMethod::Stored {
                let raw = &bytes[entry.data_range()];
                match audit_elf64(raw, entry.name.ends_with("/libshield.so")) {
                    Ok(findings) if findings.is_empty() => {
                        out.push_str(&format!("elf: {} ok\n", entry.name));
                    }
                    Ok(findings) => {
                        out.push_str(&format!(
                            "elf: {} {} finding(s): {:?}\n",
                            entry.name,
                            findings.len(),
                            findings
                        ));
                    }
                    Err(e) => out.push_str(&format!("elf: {} audit failed: {e}\n", entry.name)),
                }
            }
        }
    }
    Ok(out)
}

/// Summarize the plaintext SHLD header and section directory without
/// decrypting (inspect contract, section 7).
fn inspect_shld_header(raw: &[u8]) -> String {
    let mut out = String::new();
    if raw.len() < 32 || &raw[..4] != b"SHLD" {
        out.push_str("payload: not a SHLD container\n");
        return out;
    }
    let u16_at = |offset: usize| u16::from_le_bytes([raw[offset], raw[offset + 1]]);
    let u32_at = |offset: usize| {
        u32::from_le_bytes([
            raw[offset],
            raw[offset + 1],
            raw[offset + 2],
            raw[offset + 3],
        ])
    };
    let version = u16_at(4);
    let section_count = u16_at(8) as usize;
    out.push_str(&format!(
        "shld: version {version}, {section_count} section(s)\n"
    ));
    let mut encrypted_dex_sections = 0usize;
    for i in 0..section_count {
        let offset = 32 + i * 32;
        if offset + 32 > raw.len() {
            out.push_str("shld: section directory truncated\n");
            break;
        }
        if u16_at(offset) == isa::section::DEX_ENCRYPTED {
            encrypted_dex_sections += 1;
        }
        out.push_str(&format!(
            "shld: section type {:#06x} crypto {} offset {} raw_size {} enc_size {}\n",
            u16_at(offset),
            raw[offset + 2],
            u32_at(offset + 4),
            u32_at(offset + 8),
            u32_at(offset + 12),
        ));
    }
    if encrypted_dex_sections > 0 {
        out.push_str(&format!(
            "shld: encrypted dex section(s): {encrypted_dex_sections}\n"
        ));
    }
    out
}

/// `verify` output: signature and alignment verification summary.
pub fn verify(
    bytes: &[u8],
    expect_certificate_sha256: Option<&str>,
    strict_16kb: bool,
) -> Result<String, PipelineError> {
    let report = verify_apk(bytes, expect_certificate_sha256)?;
    let mut out = String::new();
    out.push_str(&format!("v2 signers: {}\n", report.v2_signers));
    out.push_str(&format!("v3 signers: {}\n", report.v3_signers));
    for digest in &report.leaf_certificate_sha256 {
        out.push_str(&format!("leaf certificate sha256: {digest}\n"));
    }
    if report.alignment_violations.is_empty() {
        out.push_str("alignment: ok\n");
    } else {
        for violation in &report.alignment_violations {
            out.push_str(&format!(
                "alignment: {} data offset {} is not {}-byte aligned\n",
                violation.name, violation.data_offset, violation.required_alignment
            ));
        }
        if strict_16kb {
            return Err(message(format!(
                "{} alignment violation(s) under --strict-16kb",
                report.alignment_violations.len()
            )));
        }
    }
    if strict_16kb {
        let archive = ZipArchive::parse(bytes)?;
        for entry in &archive.entries {
            if let Some(abi) = shield_apk::zip_reader::native_lib_abi(&entry.name) {
                if shield_apk::align::is_64bit_abi(abi) && entry.method == CompressionMethod::Stored
                {
                    let findings = audit_elf64(
                        &bytes[entry.data_range()],
                        entry.name.ends_with("/libshield.so"),
                    )?;
                    if !findings.is_empty() {
                        return Err(message(format!(
                            "{}: {} ELF 16 KB finding(s) under --strict-16kb: {:?}",
                            entry.name,
                            findings.len(),
                            findings
                        )));
                    }
                }
            }
        }
    }
    out.push_str("verify: ok\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_apk::keystore::load_pem;
    use shield_apk::zip_writer::{write_zip, WriteEntry};

    // Test-only signing fixtures shared with shield-apk. Never use
    // for real signing.
    const TEST_CERT_PEM: &str = include_str!("../../shield-apk/src/test_fixtures/cert.pem.txt");
    const TEST_KEY_PEM: &str = include_str!("../../shield-apk/src/test_fixtures/key_pkcs8.pem.txt");

    fn uleb(out: &mut Vec<u8>, mut value: u32) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }

    /// Hand-built minimal DEX: `com.example.Calc` with static
    /// `add(II)I` and instance `twice(I)I`. Constructed byte-wise
    /// because the model constructor is crate-private to shield-dex;
    /// the pipeline parses it exactly like a real input.
    fn fixture_dex() -> Vec<u8> {
        fixture_dex_with_descriptor("Lcom/example/Calc;")
    }

    fn fixture_dex_with_descriptor(descriptor: &str) -> Vec<u8> {
        fixture_dex_with_superclass(descriptor, None)
    }

    fn fixture_dex_with_superclass(descriptor: &str, superclass: Option<&str>) -> Vec<u8> {
        // DEX requires string_ids sorted; sort explicitly and
        // resolve every index by lookup so arbitrary test
        // descriptors cannot produce an illegal DEX.
        let mut strings: Vec<&str> = vec!["I", "II", "III", descriptor, "add", "twice"];
        if let Some(superclass) = superclass {
            strings.push(superclass);
        }
        strings.sort_unstable();
        strings.dedup();
        let string_idx = |value: &str| strings.iter().position(|s| *s == value).unwrap() as u32;
        // type_ids sorted by descriptor.
        let mut types: Vec<&str> = vec!["I", descriptor];
        if let Some(superclass) = superclass {
            types.push(superclass);
        }
        types.sort_unstable();
        types.dedup();
        let type_idx = |value: &str| types.iter().position(|t| *t == value).unwrap() as u32;
        let header_size = 0x70usize;
        let string_ids_off = header_size;
        let type_ids_off = string_ids_off + strings.len() * 4;
        let type_count = types.len();
        let proto_ids_off = type_ids_off + type_count * 4;
        let method_ids_off = proto_ids_off + 2 * 12;
        let class_defs_off = method_ids_off + 2 * 8;
        let data_off = class_defs_off + 32;

        let mut data: Vec<u8> = Vec::new();
        let mut string_data_offsets = Vec::new();
        for value in &strings {
            string_data_offsets.push(data_off + data.len());
            uleb(&mut data, value.len() as u32);
            data.extend_from_slice(value.as_bytes());
            data.push(0);
        }
        let align4 = |data: &mut Vec<u8>| {
            while !(data_off + data.len()).is_multiple_of(4) {
                data.push(0);
            }
        };
        align4(&mut data);
        let params_i_off = data_off + data.len();
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&(type_idx("I") as u16).to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        let params_ii_off = data_off + data.len();
        data.extend_from_slice(&2u32.to_le_bytes());
        data.extend_from_slice(&(type_idx("I") as u16).to_le_bytes());
        data.extend_from_slice(&(type_idx("I") as u16).to_le_bytes());

        let code_item = |registers: u16, ins: u16, insns: &[u16]| {
            let mut out = Vec::new();
            out.extend_from_slice(&registers.to_le_bytes());
            out.extend_from_slice(&ins.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(insns.len() as u32).to_le_bytes());
            for unit in insns {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            out
        };
        align4(&mut data);
        let add_code_off = data_off + data.len();
        data.extend_from_slice(&code_item(4, 2, &[0x0090, 0x0302, 0x000f]));
        align4(&mut data);
        let twice_code_off = data_off + data.len();
        data.extend_from_slice(&code_item(2, 2, &[0x0090, 0x0101, 0x000f]));

        // class_data: 1 direct (add), 1 virtual (twice);
        // method_ids sorted by name, so add=0, twice=1.
        let class_data_off = data_off + data.len();
        uleb(&mut data, 0);
        uleb(&mut data, 0);
        uleb(&mut data, 1);
        uleb(&mut data, 1);
        uleb(&mut data, 0);
        uleb(&mut data, 0x9);
        uleb(&mut data, add_code_off as u32);
        uleb(&mut data, 1);
        uleb(&mut data, 0x1);
        uleb(&mut data, twice_code_off as u32);

        align4(&mut data);
        let map_off = data_off + data.len();
        let map_entries: [(u16, u32, u32); 8] = [
            (0x0000, 1, 0),
            (0x0001, strings.len() as u32, string_ids_off as u32),
            (0x0002, type_count as u32, type_ids_off as u32),
            (0x0003, 2, proto_ids_off as u32),
            (0x0005, 2, method_ids_off as u32),
            (0x0006, 1, class_defs_off as u32),
            (0x1001, 2, params_i_off as u32),
            (0x2002, strings.len() as u32, string_data_offsets[0] as u32),
        ];
        data.extend_from_slice(&(map_entries.len() as u32).to_le_bytes());
        for (type_code, size, offset) in map_entries {
            data.extend_from_slice(&type_code.to_le_bytes());
            data.extend_from_slice(&0u16.to_le_bytes());
            data.extend_from_slice(&size.to_le_bytes());
            data.extend_from_slice(&offset.to_le_bytes());
        }

        let file_size = data_off + data.len();
        let mut out = vec![0u8; header_size];
        out[..8].copy_from_slice(b"dex\n035\0");
        let put_u32 = |out: &mut Vec<u8>, offset: usize, value: u32| {
            out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        };
        put_u32(&mut out, 32, file_size as u32);
        put_u32(&mut out, 36, header_size as u32);
        put_u32(&mut out, 40, 0x1234_5678);
        put_u32(&mut out, 52, map_off as u32);
        put_u32(&mut out, 56, strings.len() as u32);
        put_u32(&mut out, 60, string_ids_off as u32);
        put_u32(&mut out, 64, type_count as u32);
        put_u32(&mut out, 68, type_ids_off as u32);
        put_u32(&mut out, 72, 2);
        put_u32(&mut out, 76, proto_ids_off as u32);
        put_u32(&mut out, 80, 0);
        put_u32(&mut out, 84, 0);
        put_u32(&mut out, 88, 2);
        put_u32(&mut out, 92, method_ids_off as u32);
        put_u32(&mut out, 96, 1);
        put_u32(&mut out, 100, class_defs_off as u32);
        put_u32(&mut out, 104, data.len() as u32);
        put_u32(&mut out, 108, data_off as u32);

        for offset in &string_data_offsets {
            out.extend_from_slice(&(*offset as u32).to_le_bytes());
        }
        for ty in &types {
            out.extend_from_slice(&string_idx(ty).to_le_bytes());
        }
        // proto_ids sorted: (I)I shorty II, then (II)I shorty III.
        out.extend_from_slice(&string_idx("II").to_le_bytes());
        out.extend_from_slice(&type_idx("I").to_le_bytes());
        out.extend_from_slice(&(params_i_off as u32).to_le_bytes());
        out.extend_from_slice(&string_idx("III").to_le_bytes());
        out.extend_from_slice(&type_idx("I").to_le_bytes());
        out.extend_from_slice(&(params_ii_off as u32).to_le_bytes());
        // method_ids sorted by name: add (proto 1), twice (proto 0).
        out.extend_from_slice(&(type_idx(descriptor) as u16).to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&string_idx("add").to_le_bytes());
        out.extend_from_slice(&(type_idx(descriptor) as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&string_idx("twice").to_le_bytes());
        // class_def: public, optional superclass, no interfaces.
        out.extend_from_slice(&type_idx(descriptor).to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(
            &superclass
                .map_or(0xffff_ffff, type_idx)
                .to_le_bytes(),
        );
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(class_data_off as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&data);
        assert_eq!(out.len(), file_size);

        let signature = shield_dex::header::sha1(&out[32..]);
        out[12..32].copy_from_slice(&signature);
        let checksum = shield_dex::header::adler32(&out[12..]);
        out[8..12].copy_from_slice(&checksum.to_le_bytes());
        out
    }

    /// Minimal DEX: one class whose methods each body is
    /// `const-class` referencing a given type, then
    /// return-void. Strings and type_ids are explicitly
    /// sorted with indices resolved by lookup, so arbitrary
    /// descriptor/method combinations stay legal DEX.
    fn fixture_dex_with_method_refs(
        descriptor: &str,
        methods: &[(&str, &str)],
        direct: bool,
    ) -> Vec<u8> {
        let mut strings: Vec<&str> = vec![descriptor, "V"];
        for (name, reference) in methods {
            strings.push(name);
            strings.push(reference);
        }
        strings.sort_unstable();
        strings.dedup();
        let string_idx = |value: &str| strings.iter().position(|s| *s == value).unwrap() as u32;
        let mut types: Vec<&str> = vec![descriptor, "V"];
        for (_, reference) in methods {
            types.push(reference);
        }
        types.sort_unstable();
        types.dedup();
        let type_idx = |value: &str| types.iter().position(|t| *t == value).unwrap() as u32;
        // method_ids sorted by name (same class and proto).
        let mut sorted_methods: Vec<(&str, &str)> = methods.to_vec();
        sorted_methods.sort_unstable();

        let header_size = 0x70usize;
        let string_ids_off = header_size;
        let type_ids_off = string_ids_off + strings.len() * 4;
        let proto_ids_off = type_ids_off + types.len() * 4;
        let method_ids_off = proto_ids_off + 12;
        let class_defs_off = method_ids_off + sorted_methods.len() * 8;
        let data_off = class_defs_off + 32;
        let mut data: Vec<u8> = Vec::new();
        let mut string_data_offsets = Vec::new();
        for value in &strings {
            string_data_offsets.push(data_off + data.len());
            uleb(&mut data, value.len() as u32);
            data.extend_from_slice(value.as_bytes());
            data.push(0);
        }
        let mut code_offsets = Vec::new();
        for (_, reference) in &sorted_methods {
            while !(data_off + data.len()).is_multiple_of(4) {
                data.push(0);
            }
            code_offsets.push(data_off + data.len());
            // code_item: registers=1, ins=0, outs=0, tries=0,
            // debug=0, insns: const-class v0, ref ; return-void
            for unit in [1u16, 0, 0, 0] {
                data.extend_from_slice(&unit.to_le_bytes());
            }
            data.extend_from_slice(&0u32.to_le_bytes());
            data.extend_from_slice(&3u32.to_le_bytes());
            for unit in [0x001cu16, type_idx(reference) as u16, 0x000e] {
                data.extend_from_slice(&unit.to_le_bytes());
            }
        }
        let class_data_off = data_off + data.len();
        uleb(&mut data, 0);
        uleb(&mut data, 0);
        uleb(
            &mut data,
            if direct {
                sorted_methods.len() as u32
            } else {
                0
            },
        );
        uleb(
            &mut data,
            if direct {
                0
            } else {
                sorted_methods.len() as u32
            },
        );
        let mut previous = 0u32;
        for (index, code_off) in code_offsets.iter().enumerate() {
            uleb(&mut data, index as u32 - previous);
            previous = index as u32;
            // Direct fixtures are <clinit>: public static
            // constructor; virtual fixtures are public.
            uleb(&mut data, if direct { 0x10009 } else { 0x1 });
            uleb(&mut data, *code_off as u32);
        }
        while !(data_off + data.len()).is_multiple_of(4) {
            data.push(0);
        }
        let map_off = data_off + data.len();
        let map_entries: [(u16, u32, u32); 7] = [
            (0x0000, 1, 0),
            (0x0001, strings.len() as u32, string_ids_off as u32),
            (0x0002, types.len() as u32, type_ids_off as u32),
            (0x0003, 1, proto_ids_off as u32),
            (0x0005, sorted_methods.len() as u32, method_ids_off as u32),
            (0x0006, 1, class_defs_off as u32),
            (0x2002, strings.len() as u32, string_data_offsets[0] as u32),
        ];
        data.extend_from_slice(&(map_entries.len() as u32).to_le_bytes());
        for (type_code, size, offset) in map_entries {
            data.extend_from_slice(&type_code.to_le_bytes());
            data.extend_from_slice(&0u16.to_le_bytes());
            data.extend_from_slice(&size.to_le_bytes());
            data.extend_from_slice(&offset.to_le_bytes());
        }
        let file_size = data_off + data.len();
        let mut out = vec![0u8; header_size];
        out[..8].copy_from_slice(b"dex\n035\0");
        let put_u32 = |out: &mut Vec<u8>, offset: usize, value: u32| {
            out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        };
        put_u32(&mut out, 32, file_size as u32);
        put_u32(&mut out, 36, header_size as u32);
        put_u32(&mut out, 40, 0x1234_5678);
        put_u32(&mut out, 52, map_off as u32);
        put_u32(&mut out, 56, strings.len() as u32);
        put_u32(&mut out, 60, string_ids_off as u32);
        put_u32(&mut out, 64, types.len() as u32);
        put_u32(&mut out, 68, type_ids_off as u32);
        put_u32(&mut out, 72, 1);
        put_u32(&mut out, 76, proto_ids_off as u32);
        put_u32(&mut out, 88, sorted_methods.len() as u32);
        put_u32(&mut out, 92, method_ids_off as u32);
        put_u32(&mut out, 96, 1);
        put_u32(&mut out, 100, class_defs_off as u32);
        put_u32(&mut out, 104, data.len() as u32);
        put_u32(&mut out, 108, data_off as u32);
        for offset in &string_data_offsets {
            out.extend_from_slice(&(*offset as u32).to_le_bytes());
        }
        for ty in &types {
            out.extend_from_slice(&string_idx(ty).to_le_bytes());
        }
        // proto ()V: shorty string, return type, no params.
        out.extend_from_slice(&string_idx("V").to_le_bytes());
        out.extend_from_slice(&type_idx("V").to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        for (name, _) in &sorted_methods {
            out.extend_from_slice(&(type_idx(descriptor) as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&string_idx(name).to_le_bytes());
        }
        // class_def: public, no superclass.
        out.extend_from_slice(&type_idx(descriptor).to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(class_data_off as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&data);
        assert_eq!(out.len(), file_size);
        let signature = shield_dex::header::sha1(&out[32..]);
        out[12..32].copy_from_slice(&signature);
        let checksum = shield_dex::header::adler32(&out[12..]);
        out[8..12].copy_from_slice(&checksum.to_le_bytes());
        out
    }

    fn fixture_dex_with_startup_ref(method_name: &str) -> Vec<u8> {
        fixture_dex_with_method_refs(
            "Lcom/example/App;",
            &[(method_name, "Lcom/example/Feature;")],
            false,
        )
    }

    fn fixture_dex_parent_clinit_ref() -> Vec<u8> {
        fixture_dex_with_method_refs(
            "Lcom/example/BaseApp;",
            &[("<clinit>", "Lcom/example/Util;")],
            true,
        )
    }

    fn fixture_apk() -> Vec<u8> {
        write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                [3, 0, 8, 0].repeat(16),
            ),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
            WriteEntry::new(
                "resources.arsc",
                CompressionMethod::Stored,
                [2, 0, 12, 0].repeat(16),
            ),
        ])
        .unwrap()
    }

    #[test]
    fn protect_end_to_end() {
        let config = Config::parse(
            "version: 1\nmode: fast\nvmp:\n  rules:\n    include:\n      - com.example.Calc#*\n",
        )
        .unwrap();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let options = ProtectOptions {
            config: &config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: None,
            native_libraries: Vec::new(),
            seed: Some(42),
        };
        let (signed, report) = protect(&fixture_apk(), &options).unwrap();
        assert_eq!(report.protected.len(), 2);
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
        assert!(report.payload_injected);
        assert_eq!(report.protected[0].method_name, "add");
        assert_eq!(report.protected[1].method_name, "twice");

        // Signed output verifies and inspects with a payload.
        let verify_text = verify(&signed, Some(&report.signer_certificate_sha256), false).unwrap();
        assert!(verify_text.contains("verify: ok"));
        let inspect_text = inspect(&signed).unwrap();
        assert!(
            inspect_text.contains("payload: assets/shield.dat"),
            "{inspect_text}"
        );
        assert!(inspect_text.contains("shld: version"), "{inspect_text}");

        // The rewritten DEX parses and both methods now carry stubs
        // (longer than the original 3-unit bodies).
        let workspace = ApkWorkspace::load(&signed).unwrap();
        let dex = DexFile::parse(&workspace.entry("classes.dex").unwrap().data).unwrap();
        let class_data = dex.class_data[0].as_ref().unwrap();
        for method in class_data
            .direct_methods
            .iter()
            .chain(class_data.virtual_methods.iter())
        {
            let code = method.code.as_ref().unwrap();
            assert!(code.insns.len() > 3, "stub expected, got {:?}", code.insns);
        }

        // Size accounting attributes every output byte.
        let sizes = &report.sizes;
        assert_eq!(sizes.output_bytes, signed.len() as u64);
        assert_eq!(
            sizes.output_dex_bytes
                + sizes.payload_bytes
                + sizes.injected_native_bytes
                + sizes.output_other_bytes
                + sizes.output_overhead_bytes,
            sizes.output_bytes
        );
        assert!(sizes.payload_bytes > 0);
        assert!(size_summary(&report).contains("size:"));
        assert!(report_json(&report).contains("\"sizes\""));

        // Coverage accounting: both defined methods selected and
        // virtualized, nothing skipped or left unselected.
        let cov = &report.coverage;
        assert_eq!(cov.total_methods, 2);
        assert_eq!(cov.selected_methods, 2);
        assert_eq!(cov.protected_methods, 2);
        assert_eq!(cov.skipped_methods, 0);
        assert_eq!(cov.not_selected_methods, 0);
        assert_eq!(cov.protected_percent_of_total(), 100.0);
        // Three buckets: no framework code in the fixture, both
        // own methods virtualized, none left plaintext.
        assert_eq!(cov.framework_methods, 0);
        assert_eq!(cov.own_methods, 2);
        assert_eq!(cov.own_virtualized_methods, 2);
        assert_eq!(cov.own_plaintext_methods, 0);
        assert_eq!(cov.own_virtualized_percent_of_own(), 100.0);
        assert!(coverage_summary(&report).contains("own virtualized 2/2"));
        assert!(report_json(&report).contains("\"own_plaintext_methods\": 0"));
        assert_eq!(cov.hotpath_excluded_methods, 0);
        assert!(coverage_summary(&report).contains("hotpath excluded 0"));
        assert!(report_json(&report).contains("\"hotpath_excluded_methods\": 0"));
        // Effective rules and per-rule hit counts are auditable.
        assert_eq!(report.include_rule_hits, vec![2]);
        assert!(report_json(&report).contains("\"rule_hits\": {\"include\": [2]"));
        assert_eq!(cov.per_dex.len(), 1);
        assert_eq!(cov.per_dex[0].dex_entry, "classes.dex");
        assert!(coverage_summary(&report).contains("virtualized 2/2"));
        assert!(rules_summary(&report).contains("rules ("));
        assert!(rules_summary(&report).contains("include ["));
        assert!(rules_summary(&report).contains("exclude ["));
        let json = report_json(&report);
        assert!(json.contains("\"coverage\""));
        assert!(json.contains("\"per_dex\""));

        // Report and mapping render the protected methods.
        assert!(report_json(&report).contains("\"method_id\": 0"));
        assert!(mapping_text(&report).contains("com.example.Calc#add(II)I"));

        // Same seed, same input: byte-identical output.
        let (signed_again, _) = protect(&fixture_apk(), &options).unwrap();
        assert_eq!(signed, signed_again);
    }

    /// DEX whose `method_ids` table is already at the 65535 limit:
    /// same `Calc` class as [`fixture_dex`], plus filler method
    /// references so stub injection cannot add bridge symbols.
    fn overflow_dex() -> Vec<u8> {
        let filler = 65_535 - 2;
        let mut strings: Vec<String> = vec![
            "I".into(),
            "II".into(),
            "III".into(),
            "Lcom/example/Calc;".into(),
            "add".into(),
            "twice".into(),
        ];
        for i in 0..filler {
            strings.push(format!("f{i:05}"));
        }
        strings.sort();
        let string_positions: std::collections::HashMap<&str, u32> = strings
            .iter()
            .enumerate()
            .map(|(i, s)| (s.as_str(), i as u32))
            .collect();
        let string_idx = |value: &str| string_positions[value];
        // Method names in table order: add, f00000.., twice.
        let mut method_names: Vec<String> = vec!["add".into()];
        for i in 0..filler {
            method_names.push(format!("f{i:05}"));
        }
        method_names.push("twice".into());
        let method_count = method_names.len();

        let header_size = 0x70usize;
        let string_ids_off = header_size;
        let type_ids_off = string_ids_off + strings.len() * 4;
        let proto_ids_off = type_ids_off + 2 * 4;
        let method_ids_off = proto_ids_off + 2 * 12;
        let class_defs_off = method_ids_off + method_count * 8;
        let data_off = class_defs_off + 32;

        let mut data: Vec<u8> = Vec::new();
        let mut string_data_offsets = Vec::new();
        for value in &strings {
            string_data_offsets.push(data_off + data.len());
            uleb(&mut data, value.len() as u32);
            data.extend_from_slice(value.as_bytes());
            data.push(0);
        }
        let align4 = |data: &mut Vec<u8>| {
            while !(data_off + data.len()).is_multiple_of(4) {
                data.push(0);
            }
        };
        align4(&mut data);
        let params_i_off = data_off + data.len();
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        let params_ii_off = data_off + data.len();
        data.extend_from_slice(&2u32.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        let code_item = |registers: u16, ins: u16, insns: &[u16]| {
            let mut out = Vec::new();
            out.extend_from_slice(&registers.to_le_bytes());
            out.extend_from_slice(&ins.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(insns.len() as u32).to_le_bytes());
            for unit in insns {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            out
        };
        align4(&mut data);
        let add_code_off = data_off + data.len();
        data.extend_from_slice(&code_item(4, 2, &[0x0090, 0x0302, 0x000f]));
        align4(&mut data);
        let twice_code_off = data_off + data.len();
        data.extend_from_slice(&code_item(2, 2, &[0x0090, 0x0101, 0x000f]));
        let class_data_off = data_off + data.len();
        uleb(&mut data, 0);
        uleb(&mut data, 0);
        uleb(&mut data, 1);
        uleb(&mut data, 1);
        uleb(&mut data, 0); // add = method 0
        uleb(&mut data, 0x9);
        uleb(&mut data, add_code_off as u32);
        uleb(&mut data, (method_count - 1) as u32); // twice = last method
        uleb(&mut data, 0x1);
        uleb(&mut data, twice_code_off as u32);
        align4(&mut data);
        let map_off = data_off + data.len();
        let map_entries: [(u16, u32, u32); 8] = [
            (0x0000, 1, 0),
            (0x0001, strings.len() as u32, string_ids_off as u32),
            (0x0002, 2, type_ids_off as u32),
            (0x0003, 2, proto_ids_off as u32),
            (0x0005, method_count as u32, method_ids_off as u32),
            (0x0006, 1, class_defs_off as u32),
            (0x1001, 2, params_i_off as u32),
            (0x2002, strings.len() as u32, string_data_offsets[0] as u32),
        ];
        data.extend_from_slice(&(map_entries.len() as u32).to_le_bytes());
        for (type_code, size, offset) in map_entries {
            data.extend_from_slice(&type_code.to_le_bytes());
            data.extend_from_slice(&0u16.to_le_bytes());
            data.extend_from_slice(&size.to_le_bytes());
            data.extend_from_slice(&offset.to_le_bytes());
        }
        let file_size = data_off + data.len();
        let mut out = vec![0u8; header_size];
        out[..8].copy_from_slice(b"dex\n035\0");
        let put_u32 = |out: &mut Vec<u8>, offset: usize, value: u32| {
            out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        };
        put_u32(&mut out, 32, file_size as u32);
        put_u32(&mut out, 36, header_size as u32);
        put_u32(&mut out, 40, 0x1234_5678);
        put_u32(&mut out, 52, map_off as u32);
        put_u32(&mut out, 56, strings.len() as u32);
        put_u32(&mut out, 60, string_ids_off as u32);
        put_u32(&mut out, 64, 2);
        put_u32(&mut out, 68, type_ids_off as u32);
        put_u32(&mut out, 72, 2);
        put_u32(&mut out, 76, proto_ids_off as u32);
        put_u32(&mut out, 88, method_count as u32);
        put_u32(&mut out, 92, method_ids_off as u32);
        put_u32(&mut out, 96, 1);
        put_u32(&mut out, 100, class_defs_off as u32);
        put_u32(&mut out, 104, data.len() as u32);
        put_u32(&mut out, 108, data_off as u32);
        for offset in &string_data_offsets {
            out.extend_from_slice(&(*offset as u32).to_le_bytes());
        }
        out.extend_from_slice(&string_idx("I").to_le_bytes());
        out.extend_from_slice(&string_idx("Lcom/example/Calc;").to_le_bytes());
        out.extend_from_slice(&string_idx("II").to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(params_i_off as u32).to_le_bytes());
        out.extend_from_slice(&string_idx("III").to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(params_ii_off as u32).to_le_bytes());
        for (i, name) in method_names.iter().enumerate() {
            out.extend_from_slice(&1u16.to_le_bytes()); // class Calc
            let proto_idx: u16 = if name == "add" { 1 } else { 0 };
            out.extend_from_slice(&proto_idx.to_le_bytes());
            out.extend_from_slice(&string_idx(name).to_le_bytes());
            let _ = i;
        }
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(class_data_off as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&data);
        assert_eq!(out.len(), file_size);
        let signature = shield_dex::header::sha1(&out[32..]);
        out[12..32].copy_from_slice(&signature);
        let checksum = shield_dex::header::adler32(&out[12..]);
        out[8..12].copy_from_slice(&checksum.to_le_bytes());
        out
    }

    #[test]
    fn protect_skips_overflow_dex_and_continues() {
        // classes2.dex is at the method_ids limit: it is skipped
        // wholesale with counts in the report, classes.dex is still
        // protected, and the APK is produced and verifies.
        let apk = write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                [3, 0, 8, 0].repeat(16),
            ),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
            WriteEntry::new("classes2.dex", CompressionMethod::Deflated, overflow_dex()),
            WriteEntry::new(
                "resources.arsc",
                CompressionMethod::Stored,
                [2, 0, 12, 0].repeat(16),
            ),
        ])
        .unwrap();
        let config = Config::parse(
            "version: 1\nmode: fast\nvmp:\n  rules:\n    include:\n      - com.example.Calc#*\n",
        )
        .unwrap();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let options = ProtectOptions {
            config: &config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: None,
            native_libraries: Vec::new(),
            seed: Some(42),
        };
        let (signed, report) = protect(&apk, &options).unwrap();
        assert_eq!(report.protected.len(), 2);
        assert!(report
            .protected
            .iter()
            .all(|m| m.dex_entry == "classes.dex"));
        assert_eq!(report.skipped.len(), 2);
        assert!(report
            .skipped
            .iter()
            .all(|m| m.dex_entry == "classes2.dex" && m.reason == SkipReason::DexIndexOverflow));
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("classes2.dex") && w.contains("method_ids has 65535 entries")),
            "{:?}",
            report.warnings
        );
        assert!(report_json(&report).contains("DEX_INDEX_OVERFLOW"));
        // Coverage: 4 defined, 4 selected, 2 virtualized, 2
        // skipped for index overflow in classes2.dex only.
        let cov = &report.coverage;
        assert_eq!(cov.total_methods, 4);
        assert_eq!(cov.selected_methods, 4);
        assert_eq!(cov.protected_methods, 2);
        assert_eq!(cov.skipped_methods, 2);
        assert_eq!(cov.protected_percent_of_total(), 50.0);
        assert_eq!(cov.skip_reasons.len(), 1);
        assert_eq!(cov.skip_reasons[0].reason, "DEX_INDEX_OVERFLOW");
        assert_eq!(cov.skip_reasons[0].count, 2);
        assert_eq!(cov.skip_reasons[0].examples.len(), 2);
        assert_eq!(cov.per_dex.len(), 2);
        assert_eq!(cov.per_dex[1].dex_entry, "classes2.dex");
        assert_eq!(cov.per_dex[1].skipped_methods, 2);
        assert!(coverage_summary(&report).contains("DEX_INDEX_OVERFLOW 2"));
        assert!(verify(&signed, None, false).unwrap().contains("verify: ok"));
    }

    /// DEX whose string table exceeds 64K entries: a retained
    /// constructor const-strings the entry at index 65535, and a
    /// virtualizable method const-strings 200 early entries.
    /// Bridge-symbol injection alone pushes the retained operand
    /// past the 21c limit; reclaiming the strings only the
    /// virtualized code references pulls it back under.
    fn string_overflow_dex() -> Vec<u8> {
        use shield_dex::header::{DexHeader, ENDIAN_TAG, HEADER_SIZE, NO_INDEX};
        use shield_dex::model::{
            ClassData, ClassDef, CodeItem, EncodedMethod, MethodId, ProtoId, StringId, TypeId,
        };
        let mut values: Vec<String> = [
            "<init>",
            "I",
            "Lcom/example/Calc;",
            "Ljava/lang/Object;",
            "V",
            "add",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        values.extend((0..65_540).map(|i| format!("s{i:06}")));
        let strings: Vec<StringId> = values
            .iter()
            .map(|value| StringId {
                data_offset: 0,
                utf16_size: value.len() as u32,
                mutf8: value.as_bytes().to_vec(),
                value: value.clone(),
            })
            .collect();
        // Fillers start at index 6; the retained operand is 65535.
        let target = 65_535u16;
        let mut add_insns: Vec<u16> = Vec::new();
        for i in 0..200u16 {
            add_insns.extend_from_slice(&[0x001a, 6 + i]); // const-string v0, filler
        }
        add_insns.extend_from_slice(&[0x1012, 0x000f]); // const/4 v0, 1; return v0
        let code = |registers_size, ins_size, insns| CodeItem {
            registers_size,
            ins_size,
            outs_size: 0,
            debug_info_off: 0,
            debug_info: None,
            insns,
            tries: vec![],
            handlers: vec![],
        };
        let dex = DexFile::new(
            DexHeader {
                version: 35,
                checksum: 0,
                signature: [0; 20],
                file_size: 0,
                header_size: HEADER_SIZE as u32,
                endian_tag: ENDIAN_TAG,
                link_size: 0,
                link_off: 0,
                map_off: 0,
                string_ids_size: 0,
                string_ids_off: 0,
                type_ids_size: 0,
                type_ids_off: 0,
                proto_ids_size: 0,
                proto_ids_off: 0,
                field_ids_size: 0,
                field_ids_off: 0,
                method_ids_size: 0,
                method_ids_off: 0,
                class_defs_size: 0,
                class_defs_off: 0,
                data_size: 0,
                data_off: 0,
            },
            vec![],
            strings,
            vec![
                TypeId { descriptor_idx: 1 },
                TypeId { descriptor_idx: 2 },
                TypeId { descriptor_idx: 3 },
                TypeId { descriptor_idx: 4 },
            ],
            vec![
                ProtoId {
                    shorty_idx: 1,
                    return_type_idx: 0,
                    parameters_off: 0,
                    parameters: vec![],
                },
                ProtoId {
                    shorty_idx: 4,
                    return_type_idx: 3,
                    parameters_off: 0,
                    parameters: vec![],
                },
            ],
            vec![],
            vec![
                MethodId {
                    class_idx: 1,
                    proto_idx: 1,
                    name_idx: 0,
                },
                MethodId {
                    class_idx: 1,
                    proto_idx: 0,
                    name_idx: 5,
                },
            ],
            vec![ClassDef {
                class_idx: 1,
                access_flags: 0x1,
                superclass_idx: 2,
                interfaces_off: 0,
                interfaces: vec![],
                source_file_idx: NO_INDEX,
                annotations_off: 0,
                class_data_off: 1,
                static_values_off: 0,
                static_values: None,
            }],
            vec![Some(ClassData {
                static_fields: vec![],
                instance_fields: vec![],
                direct_methods: vec![
                    EncodedMethod {
                        method_idx: 0,
                        access_flags: 0x1_0001,
                        code_off: 1,
                        code: Some(code(1, 1, vec![0x001a, target, 0x000e])),
                    },
                    EncodedMethod {
                        method_idx: 1,
                        access_flags: 0x9,
                        code_off: 1,
                        code: Some(code(1, 0, add_insns)),
                    },
                ],
                virtual_methods: vec![],
            })],
            vec![None],
            vec![],
            vec![],
            vec![],
        );
        write_dex(&dex).unwrap()
    }

    #[test]
    fn protect_recovers_string_overflow_dex_by_reclaiming_strings() {
        // classes2.dex has >64K strings and a retained const-string
        // operand at the 21c boundary: bridge injection alone
        // overflows it, reclaiming strings only virtualized code
        // references recovers the DEX instead of skipping it whole.
        let apk = write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                [3, 0, 8, 0].repeat(16),
            ),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
            WriteEntry::new(
                "classes2.dex",
                CompressionMethod::Deflated,
                string_overflow_dex(),
            ),
        ])
        .unwrap();
        let config = Config::parse(
            "version: 1\nmode: fast\nvmp:\n  rules:\n    include:\n      - com.example.Calc#*\n",
        )
        .unwrap();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let options = ProtectOptions {
            config: &config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: None,
            native_libraries: Vec::new(),
            seed: Some(42),
        };
        let (signed, report) = protect(&apk, &options).unwrap();
        assert!(
            report
                .protected
                .iter()
                .any(|m| m.dex_entry == "classes2.dex" && m.method_name == "add"),
            "protected: {:?}, warnings: {:?}",
            report.protected,
            report.warnings
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("classes2.dex") && w.contains("index overflow recovered")),
            "{:?}",
            report.warnings
        );
        assert!(verify(&signed, None, false).unwrap().contains("verify: ok"));
    }

    fn manifest_with_package(package: &str) -> Vec<u8> {
        let strings = ["manifest", "package", package];
        let mut pool_data = Vec::new();
        let mut offsets = Vec::new();
        for s in &strings {
            offsets.push(pool_data.len() as u32);
            pool_data.push(s.chars().count() as u8);
            pool_data.push(s.len() as u8);
            pool_data.extend_from_slice(s.as_bytes());
            pool_data.push(0);
        }
        while !pool_data.len().is_multiple_of(4) {
            pool_data.push(0);
        }
        let strings_start = 28 + offsets.len() * 4;
        let pool_size = strings_start + pool_data.len();
        let mut pool = Vec::new();
        pool.extend_from_slice(&0x0001u16.to_le_bytes()); // CHUNK_STRING_POOL
        pool.extend_from_slice(&28u16.to_le_bytes());
        pool.extend_from_slice(&(pool_size as u32).to_le_bytes());
        pool.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());
        pool.extend_from_slice(&(1u32 << 8).to_le_bytes()); // UTF8
        pool.extend_from_slice(&(strings_start as u32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());
        for offset in &offsets {
            pool.extend_from_slice(&offset.to_le_bytes());
        }
        pool.extend_from_slice(&pool_data);

        let mut element = Vec::new();
        element.extend_from_slice(&0x0102u16.to_le_bytes()); // CHUNK_START_ELEMENT
        element.extend_from_slice(&16u16.to_le_bytes());
        element.extend_from_slice(&(16u32 + 20 + 20).to_le_bytes());
        element.extend_from_slice(&0u32.to_le_bytes());
        element.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        element.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        element.extend_from_slice(&0u32.to_le_bytes());
        element.extend_from_slice(&20u16.to_le_bytes());
        element.extend_from_slice(&20u16.to_le_bytes());
        element.extend_from_slice(&1u16.to_le_bytes());
        element.extend_from_slice(&0u16.to_le_bytes());
        element.extend_from_slice(&0u16.to_le_bytes());
        element.extend_from_slice(&0u16.to_le_bytes());
        element.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        element.extend_from_slice(&1u32.to_le_bytes());
        element.extend_from_slice(&2u32.to_le_bytes());
        element.extend_from_slice(&8u16.to_le_bytes());
        element.push(0);
        element.push(0x03); // TYPE_STRING
        element.extend_from_slice(&2u32.to_le_bytes());

        let total = 8 + pool.len() + element.len();
        let mut out = Vec::new();
        out.extend_from_slice(&0x0003u16.to_le_bytes()); // CHUNK_XML
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(&pool);
        out.extend_from_slice(&element);
        out
    }

    fn fixture_apk_with_package(package: &str) -> Vec<u8> {
        write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                manifest_with_package(package),
            ),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
            WriteEntry::new(
                "resources.arsc",
                CompressionMethod::Stored,
                [2, 0, 12, 0].repeat(16),
            ),
        ])
        .unwrap()
    }

    #[test]
    fn protect_with_default_rules_from_package() {
        // No config file: default `core` scope derives from the
        // manifest package (fixture classes live in com.example).
        let config = Config::default();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let options = ProtectOptions {
            config: &config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: None,
            native_libraries: Vec::new(),
            seed: Some(42),
        };
        let (_signed, report) =
            protect(&fixture_apk_with_package("com.example"), &options).unwrap();
        assert_eq!(report.protected.len(), 2);
        assert_eq!(report.rules_source, "default");
        assert_eq!(report.scope, "core");
        assert_eq!(report.include_rules, vec!["com.example.*#*(*)"]);
        assert!(report.exclude_rules.is_empty());
        assert!(rules_summary(&report)
            .contains("rules (default, scope=core): include [com.example.*#*(*)]"));
        assert!(report_json(&report).contains("\"rules_source\": \"default\""));
        assert!(report_json(&report).contains("\"scope\": \"core\""));
    }

    #[test]
    fn scope_auto_excludes_generated_and_reports_zero_hit_and_package_drift() {
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let make_opts = |config| ProtectOptions {
            config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: None,
            native_libraries: Vec::new(),
            seed: Some(9),
        };

        // Package drift warning when manifest package doesn't match com.example.Calc
        let default_cfg = Config::default();
        let (_signed, drift_report) = protect(
            &fixture_apk_with_package("com.other.pkg"),
            &make_opts(&default_cfg),
        )
        .unwrap();
        assert!(drift_report.protected.is_empty());
        assert!(drift_report.warnings.iter().any(|w| w
            .contains("manifest package \"com.other.pkg\" matched 0 methods")
            && w.contains("com.example (1)")));

        // scope=all with no rules selects com.example.Calc even with com.other.pkg manifest
        let mut all_cfg = Config::default();
        all_cfg
            .apply_cli_overrides(None, Some(Scope::All), &[], &[])
            .unwrap();
        let (_signed, all_report) = protect(
            &fixture_apk_with_package("com.other.pkg"),
            &make_opts(&all_cfg),
        )
        .unwrap();
        assert_eq!(all_report.scope, "all");
        assert_eq!(all_report.protected.len(), 2);

        // Zero-hit user include and exclude rules produce warnings
        let zero_cfg = Config::parse(
            "version: 1\nvmp:\n  scope: all\n  rules:\n    include:\n      - com.example.Calc#*\n      - com.example.Ghost#*\n    exclude:\n      - com.example.MissingExclude#*\n",
        )
        .unwrap();
        let (_signed, zero_report) = protect(
            &fixture_apk_with_package("com.example"),
            &make_opts(&zero_cfg),
        )
        .unwrap();
        assert_eq!(zero_report.protected.len(), 2);
        assert!(zero_report
            .warnings
            .iter()
            .any(|w| w.contains("include rule \"com.example.Ghost#*(*)\" matched 0 methods")));
        assert!(zero_report
            .warnings
            .iter()
            .any(|w| w
                .contains("exclude rule \"com.example.MissingExclude#*(*)\" matched 0 methods")));
    }

    #[test]
    fn scope_core_auto_excludes_activity_subclass_and_generated_glue_while_app_keeps_them() {
        // Build a 1-class DEX with `com.example.MainActivity` extending `android.app.Activity`
        // (using a minimal hand-assembled DEX derived from fixture_dex layout) -> actually let's
        // rename `Lcom/example/Calc;` in a clean DEX builder or test with `BuildConfig`:
        // `overflow_dex` / `fixture_dex` puts `Lcom/example/Calc;` (len 18); `Lcom/example/R;`
        // has a different length so we build a small 2-type DEX with `BuildConfig` or `Activity`
        // superclass directly.
        let mut strings: Vec<String> = vec![
            "I".into(),
            "II".into(),
            "III".into(),
            "Landroid/app/Activity;".into(),
            "Lcom/example/MainActivity;".into(),
            "add".into(),
            "twice".into(),
        ];
        strings.sort();
        let pos: std::collections::HashMap<&str, u32> = strings
            .iter()
            .enumerate()
            .map(|(i, s)| (s.as_str(), i as u32))
            .collect();
        let sid = |s: &str| pos[s];
        let header_size = 0x70usize;
        let string_ids_off = header_size;
        let type_ids_off = string_ids_off + strings.len() * 4;
        let proto_ids_off = type_ids_off + 3 * 4;
        let method_ids_off = proto_ids_off + 2 * 12;
        let class_defs_off = method_ids_off + 2 * 8;
        let data_off = class_defs_off + 32;

        let mut data: Vec<u8> = Vec::new();
        let mut string_offs = Vec::new();
        for s in &strings {
            string_offs.push(data_off + data.len());
            uleb(&mut data, s.len() as u32);
            data.extend_from_slice(s.as_bytes());
            data.push(0);
        }
        let align4 = |d: &mut Vec<u8>| {
            while !(data_off + d.len()).is_multiple_of(4) {
                d.push(0);
            }
        };
        align4(&mut data);
        let params_i_off = data_off + data.len();
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes()); // type 0 = I
        align4(&mut data);
        let params_ii_off = data_off + data.len();
        data.extend_from_slice(&2u32.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());

        let write_code = |d: &mut Vec<u8>, regs: u16, ins: u16, insns: &[u16]| {
            align4(d);
            let off = data_off + d.len();
            d.extend_from_slice(&regs.to_le_bytes());
            d.extend_from_slice(&ins.to_le_bytes());
            d.extend_from_slice(&0u16.to_le_bytes());
            d.extend_from_slice(&0u16.to_le_bytes());
            d.extend_from_slice(&0u32.to_le_bytes());
            d.extend_from_slice(&(insns.len() as u32).to_le_bytes());
            for u in insns {
                d.extend_from_slice(&u.to_le_bytes());
            }
            off
        };
        let add_code_off = write_code(&mut data, 3, 2, &[0x0190, 0x0200, 0x000f]);
        let twice_code_off = write_code(&mut data, 2, 2, &[0x11b0, 0x010f]);

        let class_data_off = data_off + data.len();
        uleb(&mut data, 0);
        uleb(&mut data, 0);
        uleb(&mut data, 1);
        uleb(&mut data, 1);
        uleb(&mut data, 0);
        uleb(&mut data, 0x9);
        uleb(&mut data, add_code_off as u32);
        uleb(&mut data, 1);
        uleb(&mut data, 0x1);
        uleb(&mut data, twice_code_off as u32);

        align4(&mut data);
        let map_off = data_off + data.len();
        let map_entries: [(u16, u32, u32); 8] = [
            (0x0000, 1, 0),
            (0x0001, strings.len() as u32, string_ids_off as u32),
            (0x0002, 3, type_ids_off as u32),
            (0x0003, 2, proto_ids_off as u32),
            (0x0005, 2, method_ids_off as u32),
            (0x0006, 1, class_defs_off as u32),
            (0x1001, 2, params_i_off as u32),
            (0x2002, strings.len() as u32, string_offs[0] as u32),
        ];
        data.extend_from_slice(&(map_entries.len() as u32).to_le_bytes());
        for (tc, sz, off) in map_entries {
            data.extend_from_slice(&tc.to_le_bytes());
            data.extend_from_slice(&0u16.to_le_bytes());
            data.extend_from_slice(&sz.to_le_bytes());
            data.extend_from_slice(&off.to_le_bytes());
        }

        let file_size = data_off + data.len();
        let mut dex_bytes = vec![0u8; header_size];
        dex_bytes[..8].copy_from_slice(b"dex\n035\0");
        let put_u32 =
            |b: &mut Vec<u8>, o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
        put_u32(&mut dex_bytes, 32, file_size as u32);
        put_u32(&mut dex_bytes, 36, header_size as u32);
        put_u32(&mut dex_bytes, 40, 0x1234_5678);
        put_u32(&mut dex_bytes, 52, map_off as u32);
        put_u32(&mut dex_bytes, 56, strings.len() as u32);
        put_u32(&mut dex_bytes, 60, string_ids_off as u32);
        put_u32(&mut dex_bytes, 64, 3);
        put_u32(&mut dex_bytes, 68, type_ids_off as u32);
        put_u32(&mut dex_bytes, 72, 2);
        put_u32(&mut dex_bytes, 76, proto_ids_off as u32);
        put_u32(&mut dex_bytes, 88, 2);
        put_u32(&mut dex_bytes, 92, method_ids_off as u32);
        put_u32(&mut dex_bytes, 96, 1);
        put_u32(&mut dex_bytes, 100, class_defs_off as u32);
        put_u32(&mut dex_bytes, 104, data.len() as u32);
        put_u32(&mut dex_bytes, 108, data_off as u32);
        for off in &string_offs {
            dex_bytes.extend_from_slice(&(*off as u32).to_le_bytes());
        }
        // type_ids: 0=I, 1=Landroid/app/Activity;, 2=Lcom/example/MainActivity;
        // Ensure ascending string_idx order (`I` < `Landroid/app/Activity;` < `Lcom/example/MainActivity;`).
        for t in [
            sid("I"),
            sid("Landroid/app/Activity;"),
            sid("Lcom/example/MainActivity;"),
        ] {
            dex_bytes.extend_from_slice(&t.to_le_bytes());
        }
        // proto_ids: (I)I then (II)I
        dex_bytes.extend_from_slice(&sid("II").to_le_bytes());
        dex_bytes.extend_from_slice(&0u32.to_le_bytes());
        dex_bytes.extend_from_slice(&(params_i_off as u32).to_le_bytes());
        dex_bytes.extend_from_slice(&sid("III").to_le_bytes());
        dex_bytes.extend_from_slice(&0u32.to_le_bytes());
        dex_bytes.extend_from_slice(&(params_ii_off as u32).to_le_bytes());
        // method_ids: add (proto 1), twice (proto 0) on type 2
        dex_bytes.extend_from_slice(&2u16.to_le_bytes());
        dex_bytes.extend_from_slice(&1u16.to_le_bytes());
        dex_bytes.extend_from_slice(&sid("add").to_le_bytes());
        dex_bytes.extend_from_slice(&2u16.to_le_bytes());
        dex_bytes.extend_from_slice(&0u16.to_le_bytes());
        dex_bytes.extend_from_slice(&sid("twice").to_le_bytes());
        // class_def: type 2, superclass type 1 (android.app.Activity)
        dex_bytes.extend_from_slice(&2u32.to_le_bytes());
        dex_bytes.extend_from_slice(&1u32.to_le_bytes());
        dex_bytes.extend_from_slice(&1u32.to_le_bytes());
        dex_bytes.extend_from_slice(&0u32.to_le_bytes());
        dex_bytes.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        dex_bytes.extend_from_slice(&0u32.to_le_bytes());
        dex_bytes.extend_from_slice(&(class_data_off as u32).to_le_bytes());
        dex_bytes.extend_from_slice(&0u32.to_le_bytes());
        dex_bytes.extend_from_slice(&data);
        let sig = shield_dex::header::sha1(&dex_bytes[32..]);
        dex_bytes[12..32].copy_from_slice(&sig);
        let csum = shield_dex::header::adler32(&dex_bytes[12..]);
        dex_bytes[8..12].copy_from_slice(&csum.to_le_bytes());

        let apk = write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                manifest_with_package("com.example"),
            ),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, dex_bytes),
        ])
        .unwrap();

        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let core_cfg = Config::default();
        let (_signed, core_rep) = protect(
            &apk,
            &ProtectOptions {
                config: &core_cfg,
                r8_mapping: None,
                signing_key: &key,
                bridge_dex: None,
                native_libraries: Vec::new(),
                seed: Some(11),
            },
        )
        .unwrap();
        assert!(core_rep.protected.is_empty());
        assert_eq!(core_rep.coverage.auto_excluded_methods, 2);
        assert!(report_json(&core_rep).contains("\"auto_excluded_methods\": 2"));

        let mut app_cfg = Config::default();
        app_cfg
            .apply_cli_overrides(None, Some(Scope::App), &[], &[])
            .unwrap();
        let (_signed, app_rep) = protect(
            &apk,
            &ProtectOptions {
                config: &app_cfg,
                r8_mapping: None,
                signing_key: &key,
                bridge_dex: None,
                native_libraries: Vec::new(),
                seed: Some(11),
            },
        )
        .unwrap();
        assert_eq!(app_rep.protected.len(), 2);
        assert_eq!(app_rep.coverage.auto_excluded_methods, 0);
    }

    #[test]
    fn optimize_removes_dead_private_method_and_off_keeps_it() {
        // Fixture DEX with `twice` turned into an unreferenced
        // private static method; `add` stays public and selected.
        let mut dex = DexFile::parse(&fixture_dex()).unwrap();
        let data = dex.class_data[0].as_mut().unwrap();
        let mut twice = data.virtual_methods.remove(0);
        twice.access_flags = 0x0002 | 0x0008; // private static
        data.direct_methods.push(twice);
        data.direct_methods.sort_by_key(|m| m.method_idx);
        let dex_bytes = write_dex(&dex).unwrap();
        let apk = write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                manifest_with_package("com.example"),
            ),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, dex_bytes),
        ])
        .unwrap();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();

        for (cfg_text, expected_level, expect_removed) in [
            ("version: 1\noptimize: conservative\nvmp:\n  rules:\n    include:\n      - com.example.Calc#add(*)I\n", "conservative", 1usize),
            ("version: 1\noptimize: strict\nvmp:\n  rules:\n    include:\n      - com.example.Calc#add(*)I\n", "strict", 1usize),
            ("version: 1\noptimize: off\nvmp:\n  rules:\n    include:\n      - com.example.Calc#add(*)I\n", "off", 0usize),
            ("version: 1\nvmp:\n  rules:\n    include:\n      - com.example.Calc#add(*)I\n", "off", 0usize),
        ] {
            let config = Config::parse(cfg_text).unwrap();
            let options = ProtectOptions {
                config: &config,
                r8_mapping: None,
                signing_key: &key,
                bridge_dex: None,
                native_libraries: Vec::new(),
                seed: Some(7),
            };
            let (signed, report) = protect(&apk, &options).unwrap();
            assert_eq!(report.optimize.level, expected_level);
            assert_eq!(report.optimize.removed_methods.len(), expect_removed, "kept: {:?}", report.optimize.kept_reasons);
            assert!(report_json(&report).contains("\"optimize\""));
            assert!(optimize_summary(&report).contains("optimize:"));
            let workspace = ApkWorkspace::load(&signed).unwrap();
            let out_dex = DexFile::parse(&workspace.entry("classes.dex").unwrap().data).unwrap();
            let defined: usize = out_dex
                .class_data
                .iter()
                .flatten()
                .map(|d| d.direct_methods.len() + d.virtual_methods.len())
                .sum();
            assert_eq!(defined, 2 - expect_removed);
            if expect_removed == 1 {
                assert_eq!(report.optimize.removed_methods[0].method_name, "twice");
            }
        }
    }

    #[test]
    fn protect_without_matches_still_signs() {
        let config =
            Config::parse("vmp:\n  rules:\n    include:\n      - com.example.Missing#*\n").unwrap();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let options = ProtectOptions {
            config: &config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: None,
            native_libraries: Vec::new(),
            seed: Some(7),
        };
        let (signed, report) = protect(&fixture_apk(), &options).unwrap();
        assert!(report.protected.is_empty());
        assert!(!report.payload_injected);
        assert!(verify(&signed, None, false).unwrap().contains("verify: ok"));
    }

    #[test]
    fn payload_key_derivation_matches_device_vector() {
        // Cross-language vector: runtime-native derives the same key
        // from the embedded root key and header salt (see
        // runtime-native/tests/root_key_test.cpp).
        let key = derive_payload_key(&[1, 2, 3, 4]);
        assert_eq!(
            to_hex(&key),
            "782308c97b659e47b176faeeaeb2d84a92fe657826fc68b7c094cac1fd505fa1"
        );
    }

    fn decode_base64_fixture(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut acc: u32 = 0;
        let mut bits = 0;
        for byte in text.bytes() {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => continue,
            } as u32;
            acc = (acc << 6) | value;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        out
    }

    #[test]
    fn protect_rejects_split_and_missing_manifest() {
        let config = Config::parse("version: 1\nmode: fast\n").unwrap();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let options = ProtectOptions {
            config: &config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: None,
            native_libraries: Vec::new(),
            seed: Some(42),
        };
        // Real aapt2 binary manifest of a split config APK
        // (split="config.arm64_v8a", minSdkVersion 21).
        let manifest = decode_base64_fixture(include_str!(
            "../../shield-apk/src/test_fixtures/aapt2-split-manifest.b64.txt"
        ));
        let split_apk = write_zip(&[
            WriteEntry::new("AndroidManifest.xml", CompressionMethod::Deflated, manifest),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
        ])
        .unwrap();
        let error = protect(&split_apk, &options).unwrap_err().to_string();
        assert!(error.contains("split APK"), "{error}");

        let no_manifest = write_zip(&[WriteEntry::new(
            "classes.dex",
            CompressionMethod::Deflated,
            fixture_dex(),
        )])
        .unwrap();
        let error = protect(&no_manifest, &options).unwrap_err().to_string();
        assert!(error.contains("no AndroidManifest.xml"), "{error}");
    }

    #[test]
    fn split_params_handles_references_and_arrays() {
        assert_eq!(split_params("()"), Vec::<String>::new());
        assert_eq!(split_params("(II)"), vec!["I", "I"]);
        assert_eq!(
            split_params("(ILjava/lang/String;[B[[I)"),
            vec!["I", "Ljava/lang/String;", "[B", "[[I"]
        );
    }

    /// Binary manifest for `com.example` with an `<application>`
    /// element and an Android namespace declaration, so provider
    /// injection has somewhere to anchor.
    fn fixture_manifest_with_application() -> Vec<u8> {
        fixture_manifest_with_application_name(None)
    }

    fn fixture_manifest_with_application_name(application_name: Option<&str>) -> Vec<u8> {
        let mut strings = vec![
            "manifest",
            "package",
            "com.example",
            "application",
            "android",
            "http://schemas.android.com/apk/res/android",
            "name",
        ];
        if let Some(application_name) = application_name {
            strings.push(application_name);
        }
        let mut pool_data = Vec::new();
        let mut offsets = Vec::new();
        for s in &strings {
            offsets.push(pool_data.len() as u32);
            pool_data.push(s.len() as u8); // char length
            pool_data.push(s.len() as u8); // byte length
            pool_data.extend_from_slice(s.as_bytes());
            pool_data.push(0);
        }
        while pool_data.len() % 4 != 0 {
            pool_data.push(0);
        }
        let strings_start = 28 + strings.len() * 4;
        let mut body = Vec::new();
        let push16 = |out: &mut Vec<u8>, v: u16| out.extend_from_slice(&v.to_le_bytes());
        let push32 = |out: &mut Vec<u8>, v: u32| out.extend_from_slice(&v.to_le_bytes());
        push16(&mut body, 0x0001);
        push16(&mut body, 28);
        push32(&mut body, (strings_start + pool_data.len()) as u32);
        push32(&mut body, strings.len() as u32);
        push32(&mut body, 0);
        push32(&mut body, 1 << 8); // UTF-8 pool
        push32(&mut body, strings_start as u32);
        push32(&mut body, 0);
        for offset in &offsets {
            push32(&mut body, *offset);
        }
        body.extend_from_slice(&pool_data);
        // Start namespace (android -> uri).
        let ns_chunk = |chunk_type: u16| {
            let mut out = Vec::new();
            push16(&mut out, chunk_type);
            push16(&mut out, 16);
            push32(&mut out, 24);
            push32(&mut out, 0);
            push32(&mut out, 0xffff_ffff);
            push32(&mut out, 4);
            push32(&mut out, 5);
            out
        };
        let start_element = |name: u32, attrs: &[(u32, u32)]| {
            let mut out = Vec::new();
            push16(&mut out, 0x0102);
            push16(&mut out, 16);
            push32(&mut out, (36 + attrs.len() * 20) as u32);
            push32(&mut out, 0);
            push32(&mut out, 0xffff_ffff);
            push32(&mut out, 0xffff_ffff);
            push32(&mut out, name);
            push16(&mut out, 20);
            push16(&mut out, 20);
            push16(&mut out, attrs.len() as u16);
            push16(&mut out, 0);
            push16(&mut out, 0);
            push16(&mut out, 0);
            for (attr_name, value) in attrs {
                push32(&mut out, 0xffff_ffff);
                push32(&mut out, *attr_name);
                push32(&mut out, *value);
                push16(&mut out, 8);
                out.push(0);
                out.push(0x03); // TYPE_STRING
                push32(&mut out, *value);
            }
            out
        };
        let end_element = |name: u32| {
            let mut out = Vec::new();
            push16(&mut out, 0x0103);
            push16(&mut out, 16);
            push32(&mut out, 24);
            push32(&mut out, 0);
            push32(&mut out, 0xffff_ffff);
            push32(&mut out, 0xffff_ffff);
            push32(&mut out, name);
            out
        };
        body.extend_from_slice(&ns_chunk(0x0100));
        body.extend_from_slice(&start_element(0, &[(1, 2)]));
        if application_name.is_some() {
            body.extend_from_slice(&start_element(3, &[(6, 7)]));
        } else {
            body.extend_from_slice(&start_element(3, &[]));
        }
        body.extend_from_slice(&end_element(3));
        body.extend_from_slice(&end_element(0));
        body.extend_from_slice(&ns_chunk(0x0101));

        let mut out = Vec::new();
        push16(&mut out, 0x0003);
        push16(&mut out, 8);
        push32(&mut out, (8 + body.len()) as u32);
        out.extend_from_slice(&body);
        out
    }

    /// Minimal DEX declaring only `com.shield.rt.ShieldProvider`
    /// (no methods), standing in for the precompiled bridge DEX.
    fn fixture_bridge_dex() -> Vec<u8> {
        let descriptor = "Lcom/shield/rt/ShieldProvider;";
        let header_size = 0x70usize;
        let string_ids_off = header_size;
        let type_ids_off = string_ids_off + 4;
        let class_defs_off = type_ids_off + 4;
        let data_off = class_defs_off + 32;
        let mut data = Vec::new();
        uleb(&mut data, descriptor.len() as u32);
        data.extend_from_slice(descriptor.as_bytes());
        data.push(0);
        let file_size = data_off + data.len();
        let mut out = vec![0u8; header_size];
        out[..8].copy_from_slice(b"dex\n035\0");
        let put_u32 = |out: &mut Vec<u8>, offset: usize, value: u32| {
            out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        };
        put_u32(&mut out, 32, file_size as u32);
        put_u32(&mut out, 36, header_size as u32);
        put_u32(&mut out, 40, 0x1234_5678);
        put_u32(&mut out, 56, 1);
        put_u32(&mut out, 60, string_ids_off as u32);
        put_u32(&mut out, 64, 1);
        put_u32(&mut out, 68, type_ids_off as u32);
        put_u32(&mut out, 96, 1);
        put_u32(&mut out, 100, class_defs_off as u32);
        put_u32(&mut out, 104, data.len() as u32);
        put_u32(&mut out, 108, data_off as u32);
        out.extend_from_slice(&(data_off as u32).to_le_bytes()); // string id
        out.extend_from_slice(&0u32.to_le_bytes()); // type id -> string 0
                                                    // class_def: ShieldProvider, public, no superclass/data.
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&data);
        assert_eq!(out.len(), file_size);
        let signature = shield_dex::header::sha1(&out[32..]);
        out[12..32].copy_from_slice(&signature);
        let checksum = shield_dex::header::adler32(&out[12..]);
        out[8..12].copy_from_slice(&checksum.to_le_bytes());
        out
    }

    /// Minimal 16 KB-aligned ELF64 carrying the native ABI marker,
    /// standing in for a precompiled `libshield.so`.
    fn fixture_native_lib() -> Vec<u8> {
        let mut out = vec![0u8; 64 + 56];
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 2; // ELFCLASS64
        out[5] = 1; // little-endian
        out[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        out[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        out[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum
        out[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize
        let at = 64;
        out[at..at + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        out[at + 4..at + 8].copy_from_slice(&5u32.to_le_bytes()); // R+X
        out[at + 32..at + 40].copy_from_slice(&4096u64.to_le_bytes()); // filesz
        out[at + 40..at + 48].copy_from_slice(&4096u64.to_le_bytes()); // memsz
        out[at + 48..at + 56].copy_from_slice(&16384u64.to_le_bytes()); // align
        out.extend_from_slice(NATIVE_ABI_MARKER);
        out
    }

    fn fixture_multi_dex_apk() -> Vec<u8> {
        write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                fixture_manifest_with_application(),
            ),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
            WriteEntry::new("classes2.dex", CompressionMethod::Deflated, fixture_dex()),
            WriteEntry::new(
                "classes3.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_descriptor("Lcom/example/Other;"),
            ),
            WriteEntry::new(
                "resources.arsc",
                CompressionMethod::Stored,
                [2, 0, 12, 0].repeat(16),
            ),
        ])
        .unwrap()
    }

    fn dex_encrypt_config() -> Config {
        Config::parse(
            "version: 1\nabiFilter: arm64-only\ndexEncrypt:\n  enabled: true\nvmp:\n  rules:\n    include:\n      - com.example.Calc#*\n",
        )
        .unwrap()
    }

    #[test]
    fn dex_encrypt_extracts_secondary_dex_and_injects_provider() {
        let config = dex_encrypt_config();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let bridge = fixture_bridge_dex();
        let options = ProtectOptions {
            config: &config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: Some(bridge.clone()),
            native_libraries: vec![("arm64-v8a".to_string(), fixture_native_lib())],
            seed: Some(0x5eed),
        };
        let (signed, report) = protect(&fixture_multi_dex_apk(), &options).unwrap();

        // Entry layout: primary DEX stays, extracted entries are
        // gone, the bridge DEX takes the freed classes2 slot.
        let workspace = ApkWorkspace::load(&signed).unwrap();
        assert!(workspace.entry("classes.dex").is_some());
        assert_eq!(workspace.entry("classes2.dex").unwrap().data, bridge);
        assert!(workspace.entry("classes3.dex").is_none());
        assert!(workspace.entry("assets/shield.dat").is_some());
        assert_eq!(report.bridge_dex_entry.as_deref(), Some("classes2.dex"));

        // Manifest: provider declared with derived authority.
        let manifest = &workspace.entry("AndroidManifest.xml").unwrap().data;
        assert_eq!(
            shield_apk::axml::manifest_package_name(manifest).as_deref(),
            Some("com.example")
        );
        let manifest_text = String::from_utf8_lossy(manifest);
        assert!(manifest_text.contains("com.shield.rt.ShieldProvider"));
        assert!(manifest_text.contains("com.example.shield.provider"));
        assert_eq!(
            report.dex_encrypt.provider_authority.as_deref(),
            Some("com.example.shield.provider")
        );
        assert_eq!(report.dex_encrypt.extracted.len(), 2);
        assert_eq!(report.dex_encrypt.extracted[0].dex_entry, "classes2.dex");
        assert_eq!(report.dex_encrypt.extracted[1].dex_entry, "classes3.dex");

        // Coverage partition: 6 total = 4 virtualized (Calc in
        // classes/classes2) + 2 extracted (Other in classes3)
        // + 0 plaintext.
        let cov = &report.coverage;
        assert_eq!(cov.total_methods, 6);
        assert_eq!(cov.protected_methods, 4);
        assert_eq!(cov.extracted_methods, 2);
        assert_eq!(cov.plaintext_methods, 0);
        assert_eq!(cov.per_dex.len(), 3);
        assert!(!cov.per_dex[0].extracted_dex);
        assert!(cov.per_dex[1].extracted_dex);
        assert_eq!(cov.per_dex[1].extracted_methods, 0);
        assert!(cov.per_dex[2].extracted_dex);
        assert_eq!(cov.per_dex[2].extracted_methods, 2);
        assert!(coverage_summary(&report).contains("extracted 2 (33.3%)"));
        let json = report_json(&report);
        assert!(json.contains("\"dex_encrypt\": {\"enabled\": true"));
        assert!(json.contains("\"extracted_methods\": 2"));
        assert!(report.sizes.extracted_payload_bytes > 0);
        assert!(report.sizes.extracted_payload_bytes <= report.sizes.payload_bytes);
        assert!(inspect(&signed)
            .unwrap()
            .contains("encrypted dex section(s): 2"));

        // Payload: two DEX_ENCRYPTED sections in index order,
        // each inflating to a parseable DEX with matching CRC.
        let payload = &workspace.entry("assets/shield.dat").unwrap().data;
        let salt: [u8; 4] = payload[24..28].try_into().unwrap();
        let decoded = shield_core::shld::container::decode_and_decrypt_container(
            payload,
            &derive_payload_key(&salt),
        )
        .unwrap();
        let dex_sections: Vec<_> = decoded
            .sections
            .iter()
            .filter(|s| s.section_type == isa::section::DEX_ENCRYPTED)
            .collect();
        assert_eq!(dex_sections.len(), 2);
        for (section, expect_index) in dex_sections.iter().zip([2u32, 3]) {
            assert_eq!(section.flags, 1);
            let plain = &section.plaintext;
            let read_u32 = |at: usize| u32::from_le_bytes(plain[at..at + 4].try_into().unwrap());
            assert_eq!(read_u32(0), expect_index);
            let raw_size = read_u32(4) as usize;
            let compressed_size = read_u32(8) as usize;
            assert_eq!(compressed_size, plain.len() - 16);
            let inflated = shield_apk::deflate::inflate(&plain[16..], raw_size).unwrap();
            assert_eq!(inflated.len(), raw_size);
            assert_eq!(crc32(&inflated), read_u32(12));
            DexFile::parse(&inflated).unwrap();
        }
        // VMP sections coexist with the DEX sections.
        assert!(decoded.find_section(isa::section::VMP_METHODS).is_some());
    }

    #[test]
    fn dex_encrypt_without_virtualization_still_extracts() {
        let config = Config::parse(
            "version: 1\nabiFilter: arm64-only\ndexEncrypt:\n  enabled: true\nvmp:\n  enabled: false\n",
        )
        .unwrap();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let options = ProtectOptions {
            config: &config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: Some(fixture_bridge_dex()),
            native_libraries: vec![("arm64-v8a".to_string(), fixture_native_lib())],
            seed: Some(7),
        };
        let (signed, report) = protect(&fixture_multi_dex_apk(), &options).unwrap();
        assert!(report.protected.is_empty());
        assert!(report.payload_injected);
        assert_eq!(report.dex_encrypt.extracted.len(), 2);
        // 6 total = 0 virtualized + 4 extracted + 2 plaintext.
        assert_eq!(report.coverage.extracted_methods, 4);
        assert_eq!(report.coverage.plaintext_methods, 2);
        let workspace = ApkWorkspace::load(&signed).unwrap();
        assert!(workspace.entry("classes3.dex").is_none());
        let payload = &workspace.entry("assets/shield.dat").unwrap().data;
        let salt: [u8; 4] = payload[24..28].try_into().unwrap();
        let decoded = shield_core::shld::container::decode_and_decrypt_container(
            payload,
            &derive_payload_key(&salt),
        )
        .unwrap();
        assert_eq!(decoded.sections.len(), 2);
        assert!(decoded
            .sections
            .iter()
            .all(|s| s.section_type == isa::section::DEX_ENCRYPTED));
    }

    #[test]
    fn dex_encrypt_requires_bridge_provider_and_native() {
        let config = dex_encrypt_config();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let base = |bridge_dex: Option<Vec<u8>>, native: Vec<(String, Vec<u8>)>| ProtectOptions {
            config: &config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex,
            native_libraries: native,
            seed: Some(1),
        };
        let apk = fixture_multi_dex_apk();
        let error = protect(&apk, &base(None, vec![])).unwrap_err();
        assert!(error.to_string().contains("--bridge-dex"), "{error}");
        // Bridge DEX without the provider class: stale prebuilt.
        let error = protect(
            &apk,
            &base(
                Some(fixture_dex()),
                vec![("arm64-v8a".to_string(), fixture_native_lib())],
            ),
        )
        .unwrap_err();
        assert!(error.to_string().contains("ShieldProvider"), "{error}");
        let error = protect(&apk, &base(Some(fixture_bridge_dex()), vec![])).unwrap_err();
        assert!(error.to_string().contains("--native-lib-dir"), "{error}");
    }

    #[test]
    fn dex_encrypt_exempts_startup_dex_and_extracts_the_rest() {
        let config = dex_encrypt_config();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let options = ProtectOptions {
            config: &config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: Some(fixture_bridge_dex()),
            native_libraries: vec![("arm64-v8a".to_string(), fixture_native_lib())],
            seed: Some(11),
        };
        // Application class only in classes2.dex: that DEX is
        // exempted (stays in the APK in plaintext) while
        // classes3.dex is still extracted and encrypted.
        let apk = write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                fixture_manifest_with_application_name(Some(".App")),
            ),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
            WriteEntry::new(
                "classes2.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_descriptor("Lcom/example/App;"),
            ),
            WriteEntry::new("classes3.dex", CompressionMethod::Deflated, fixture_dex()),
        ])
        .unwrap();
        let (signed, report) = protect(&apk, &options).unwrap();
        assert_eq!(report.dex_encrypt.exempted.len(), 1);
        assert_eq!(report.dex_encrypt.exempted[0].dex_entry, "classes2.dex");
        assert!(report.dex_encrypt.exempted[0]
            .reason
            .contains("Application"));
        assert_eq!(report.dex_encrypt.extracted.len(), 1);
        assert_eq!(report.dex_encrypt.extracted[0].dex_entry, "classes3.dex");
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("classes2.dex") && w.contains("exempted")));
        let workspace = ApkWorkspace::load(&signed).unwrap();
        assert!(workspace.entry("classes2.dex").is_some());
        assert!(workspace.entry("classes3.dex").is_some()); // bridge DEX
        assert_eq!(report.bridge_dex_entry.as_deref(), Some("classes3.dex"));
        assert!(report.coverage.per_dex[1].exempted_dex);
        assert!(!report.coverage.per_dex[1].extracted_dex);
        assert!(report.coverage.per_dex[2].extracted_dex);
        let json = report_json(&report);
        assert!(json.contains("\"exempted\": [{\"dex\": \"classes2.dex\""));
        assert!(json.contains("\"exempted_dex\": true"));

        // Application class in classes.dex: every secondary DEX
        // is extracted, nothing exempted.
        let apk = write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                fixture_manifest_with_application_name(Some("com.example.App")),
            ),
            WriteEntry::new(
                "classes.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_descriptor("Lcom/example/App;"),
            ),
            WriteEntry::new("classes2.dex", CompressionMethod::Deflated, fixture_dex()),
        ])
        .unwrap();
        let (_signed, report) = protect(&apk, &options).unwrap();
        assert!(report.dex_encrypt.exempted.is_empty());
        assert_eq!(report.dex_encrypt.extracted.len(), 1);

        // Application class defined nowhere: still a hard error,
        // with no misleading main-dex keep advice.
        let apk = write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                fixture_manifest_with_application_name(Some(".Missing")),
            ),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
            WriteEntry::new("classes2.dex", CompressionMethod::Deflated, fixture_dex()),
        ])
        .unwrap();
        let error = protect(&apk, &options).unwrap_err();
        assert!(error.to_string().contains("not defined"), "{error}");
        assert!(
            !error.to_string().contains("multiDexKeepProguard"),
            "{error}"
        );
    }

    #[test]
    fn dex_encrypt_exempts_parent_chain_and_renumbers_contiguously() {
        let config = dex_encrypt_config();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let options = ProtectOptions {
            config: &config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: Some(fixture_bridge_dex()),
            native_libraries: vec![("arm64-v8a".to_string(), fixture_native_lib())],
            seed: Some(12),
        };
        // App in classes3 with superclass in classes2; classes4
        // extracted. Exempting classes3 while extracting
        // classes2 must renumber retained DEX contiguously
        // (classes, classes2=exempt, classes3=bridge), and the
        // payload must not contain the exempt DEX.
        let apk = write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                fixture_manifest_with_application_name(Some(".App")),
            ),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
            WriteEntry::new(
                "classes2.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_descriptor("Lcom/example/BaseApp;"),
            ),
            WriteEntry::new(
                "classes3.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_superclass("Lcom/example/App;", Some("Lcom/example/BaseApp;")),
            ),
            WriteEntry::new(
                "classes4.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_descriptor("Lcom/example/Other;"),
            ),
        ])
        .unwrap();
        let (signed, report) = protect(&apk, &options).unwrap();
        let exempted: Vec<&str> = report
            .dex_encrypt
            .exempted
            .iter()
            .map(|e| e.dex_entry.as_str())
            .collect();
        assert_eq!(exempted, ["classes2.dex", "classes3.dex"]);
        assert_eq!(report.dex_encrypt.extracted.len(), 1);
        assert_eq!(report.dex_encrypt.extracted[0].dex_entry, "classes4.dex");
        let workspace = ApkWorkspace::load(&signed).unwrap();
        assert_eq!(
            workspace.dex_entry_names(),
            [
                "classes.dex",
                "classes2.dex",
                "classes3.dex",
                "classes4.dex"
            ]
        );
        assert_eq!(report.bridge_dex_entry.as_deref(), Some("classes4.dex"));

        // App in classes3 only (no parent in classes2): classes2
        // extracted, exempt classes3 renumbered to classes2.
        let apk = write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                fixture_manifest_with_application_name(Some(".App")),
            ),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
            WriteEntry::new("classes2.dex", CompressionMethod::Deflated, fixture_dex()),
            WriteEntry::new(
                "classes3.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_descriptor("Lcom/example/App;"),
            ),
        ])
        .unwrap();
        let (signed, report) = protect(&apk, &options).unwrap();
        assert_eq!(report.dex_encrypt.exempted[0].dex_entry, "classes3.dex");
        assert_eq!(report.dex_encrypt.extracted[0].dex_entry, "classes2.dex");
        let workspace = ApkWorkspace::load(&signed).unwrap();
        assert_eq!(
            workspace.dex_entry_names(),
            ["classes.dex", "classes2.dex", "classes3.dex"]
        );
        assert_eq!(report.bridge_dex_entry.as_deref(), Some("classes3.dex"));
    }

    #[test]
    fn dex_encrypt_startup_closure_is_transitive() {
        // App (classes2) -> BaseApp (classes3) -> Other
        // (classes4): the whole closure is exempt, classes5 is
        // extracted. Regression for launch-time
        // NoClassDefFoundError on referenced startup types.
        let config = dex_encrypt_config();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let options = ProtectOptions {
            config: &config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: Some(fixture_bridge_dex()),
            native_libraries: vec![("arm64-v8a".to_string(), fixture_native_lib())],
            seed: Some(14),
        };
        let apk = write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                fixture_manifest_with_application_name(Some(".App")),
            ),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
            WriteEntry::new(
                "classes2.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_superclass("Lcom/example/App;", Some("Lcom/example/BaseApp;")),
            ),
            WriteEntry::new(
                "classes3.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_superclass("Lcom/example/BaseApp;", Some("Lcom/example/Other;")),
            ),
            WriteEntry::new(
                "classes4.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_descriptor("Lcom/example/Other;"),
            ),
            WriteEntry::new(
                "classes5.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_descriptor("Lcom/example/Feature;"),
            ),
        ])
        .unwrap();
        let (_signed, report) = protect(&apk, &options).unwrap();
        let exempted: Vec<&str> = report
            .dex_encrypt
            .exempted
            .iter()
            .map(|e| e.dex_entry.as_str())
            .collect();
        assert_eq!(exempted, ["classes2.dex", "classes3.dex", "classes4.dex"]);
        assert_eq!(report.dex_encrypt.extracted.len(), 1);
        assert_eq!(report.dex_encrypt.extracted[0].dex_entry, "classes5.dex");
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("startup reference closure")));
        assert!(report.dex_encrypt.exempted[2]
            .path
            .contains("Lcom/example/App; -> Lcom/example/BaseApp; -> Lcom/example/Other;"));
        let json = report_json(&report);
        assert!(
            json.contains("\"encryption_rate_percent\": 25.00"),
            "{json}"
        );
        assert!(json.contains("\"truncated_frontier\": []"), "{json}");
        assert!(json.contains("\"path\":"), "{json}");
    }

    #[test]
    fn dex_encrypt_parent_clinit_refs_exempt() {
        // App (classes2) extends BaseApp (classes3), whose
        // <clinit> references Util (classes4). Initializing
        // App initializes its superclass chain first, so
        // BaseApp.<clinit> runs before the decrypting
        // provider: Util's DEX must be exempt, while an
        // unrelated DEX (classes5) is still extracted.
        let config = dex_encrypt_config();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let options = ProtectOptions {
            config: &config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: Some(fixture_bridge_dex()),
            native_libraries: vec![("arm64-v8a".to_string(), fixture_native_lib())],
            seed: Some(16),
        };
        let apk = write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                fixture_manifest_with_application_name(Some(".App")),
            ),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
            WriteEntry::new(
                "classes2.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_superclass("Lcom/example/App;", Some("Lcom/example/BaseApp;")),
            ),
            WriteEntry::new(
                "classes3.dex",
                CompressionMethod::Deflated,
                fixture_dex_parent_clinit_ref(),
            ),
            WriteEntry::new(
                "classes4.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_descriptor("Lcom/example/Util;"),
            ),
            WriteEntry::new(
                "classes5.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_descriptor("Lcom/example/Feature;"),
            ),
        ])
        .unwrap();
        let (_signed, report) = protect(&apk, &options).unwrap();
        let exempted: Vec<&str> = report
            .dex_encrypt
            .exempted
            .iter()
            .map(|e| e.dex_entry.as_str())
            .collect();
        assert_eq!(exempted, ["classes2.dex", "classes3.dex", "classes4.dex"]);
        assert_eq!(report.dex_encrypt.extracted.len(), 1);
        assert_eq!(report.dex_encrypt.extracted[0].dex_entry, "classes5.dex");
        assert!(report.dex_encrypt.exempted[2]
            .path
            .contains("Lcom/example/App; -> Lcom/example/BaseApp; -> Lcom/example/Util;"));
    }

    #[test]
    fn dex_encrypt_all_exempted_is_hard_error() {
        let config = dex_encrypt_config();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let options = ProtectOptions {
            config: &config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: Some(fixture_bridge_dex()),
            native_libraries: vec![("arm64-v8a".to_string(), fixture_native_lib())],
            seed: Some(13),
        };
        // Only secondary DEX defines the Application: exempting
        // it would encrypt nothing while looking enabled.
        let apk = write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                fixture_manifest_with_application_name(Some(".App")),
            ),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
            WriteEntry::new(
                "classes2.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_descriptor("Lcom/example/App;"),
            ),
        ])
        .unwrap();
        let error = protect(&apk, &options).unwrap_err();
        assert!(
            error.to_string().contains("no DEX would be encrypted"),
            "{error}"
        );
        // The refusal carries the audit: closure size, exempted
        // DEX causal path, frontier and encryption rate.
        let text = error.to_string();
        assert!(text.contains("startup reference closure"), "{text}");
        assert!(text.contains("exempted classes2.dex path:"), "{text}");
        assert!(text.contains("Lcom/example/App;"), "{text}");
        assert!(text.contains("truncated_frontier:"), "{text}");
        assert!(text.contains("encryption_rate_percent: 0.00"), "{text}");
    }

    #[test]
    fn dex_encrypt_on_create_refs_do_not_exempt() {
        // Application.onCreate runs after content providers are
        // installed, so types only referenced from onCreate must
        // not exempt their DEX; attachBaseContext references
        // still do. Regression for closure diffusion exempting
        // every secondary DEX on real apps.
        let config = dex_encrypt_config();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let options = ProtectOptions {
            config: &config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: Some(fixture_bridge_dex()),
            native_libraries: vec![("arm64-v8a".to_string(), fixture_native_lib())],
            seed: Some(15),
        };
        let apk_with = |method: &str| {
            write_zip(&[
                WriteEntry::new(
                    "AndroidManifest.xml",
                    CompressionMethod::Deflated,
                    fixture_manifest_with_application_name(Some(".App")),
                ),
                WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
                WriteEntry::new(
                    "classes2.dex",
                    CompressionMethod::Deflated,
                    fixture_dex_with_startup_ref(method),
                ),
                WriteEntry::new(
                    "classes3.dex",
                    CompressionMethod::Deflated,
                    fixture_dex_with_descriptor("Lcom/example/Feature;"),
                ),
                WriteEntry::new(
                    "classes4.dex",
                    CompressionMethod::Deflated,
                    fixture_dex_with_descriptor("Lcom/example/Other;"),
                ),
            ])
            .unwrap()
        };
        let (_signed, report) = protect(&apk_with("onCreate"), &options).unwrap();
        let exempted: Vec<&str> = report
            .dex_encrypt
            .exempted
            .iter()
            .map(|e| e.dex_entry.as_str())
            .collect();
        assert_eq!(exempted, ["classes2.dex"]);
        assert_eq!(report.dex_encrypt.extracted.len(), 2);

        let (_signed, report) = protect(&apk_with("attachBaseContext"), &options).unwrap();
        let exempted: Vec<&str> = report
            .dex_encrypt
            .exempted
            .iter()
            .map(|e| e.dex_entry.as_str())
            .collect();
        assert_eq!(exempted, ["classes2.dex", "classes3.dex"]);
        assert_eq!(report.dex_encrypt.extracted.len(), 1);
    }

    #[test]
    fn dex_encrypt_provider_init_order_tie_exempts() {
        // Provider declaring initOrder == i32::MAX ties with the
        // decryptor: its DEX is exempted. A lower initOrder only
        // warns.
        let apk = write_zip(&[
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
            WriteEntry::new(
                "classes2.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_descriptor("Lcom/example/Early;"),
            ),
            WriteEntry::new(
                "classes3.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_descriptor("Lcom/example/Late;"),
            ),
        ])
        .unwrap();
        let workspace = ApkWorkspace::load(&apk).unwrap();
        let manifest = shield_apk::axml::ManifestInfo {
            package: Some("com.example".to_string()),
            providers: vec![
                shield_apk::axml::ProviderInfo {
                    name: ".Early".to_string(),
                    init_order: Some(i32::MAX),
                },
                shield_apk::axml::ProviderInfo {
                    name: ".Late".to_string(),
                    init_order: Some(100),
                },
            ],
            ..Default::default()
        };
        let mut warnings = Vec::new();
        let (exempted, _frontier) = check_dex_encrypt_startup_classes(
            &manifest,
            &workspace,
            &workspace.dex_entry_names(),
            &mut warnings,
        )
        .unwrap();
        assert_eq!(exempted.len(), 1);
        assert_eq!(exempted[0].dex_entry, "classes2.dex");
        assert!(warnings.iter().any(|w| w.contains("Late")));
    }

    #[test]
    fn dex_encrypt_tied_provider_on_create_and_attach_info_refs_exempt() {
        // A provider tying the decryptor at initOrder ==
        // i32::MAX may be installed before it, so its
        // attachInfo/onCreate run before extracted DEX files
        // are restored: types they reference must be exempt.
        // (Application.onCreate is different: it runs after
        // providers, and stays excluded.)
        let apk = write_zip(&[
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
            WriteEntry::new(
                "classes2.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_method_refs(
                    "Lcom/example/Early;",
                    &[
                        ("onCreate", "Lcom/example/Feature;"),
                        ("attachInfo", "Lcom/example/Other;"),
                    ],
                    false,
                ),
            ),
            WriteEntry::new(
                "classes3.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_descriptor("Lcom/example/Feature;"),
            ),
            WriteEntry::new(
                "classes4.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_descriptor("Lcom/example/Other;"),
            ),
            WriteEntry::new(
                "classes5.dex",
                CompressionMethod::Deflated,
                fixture_dex_with_descriptor("Lcom/example/Late;"),
            ),
        ])
        .unwrap();
        let workspace = ApkWorkspace::load(&apk).unwrap();
        let manifest = shield_apk::axml::ManifestInfo {
            package: Some("com.example".to_string()),
            providers: vec![
                shield_apk::axml::ProviderInfo {
                    name: ".Early".to_string(),
                    init_order: Some(i32::MAX),
                },
                shield_apk::axml::ProviderInfo {
                    name: ".Late".to_string(),
                    init_order: Some(100),
                },
            ],
            ..Default::default()
        };
        let mut warnings = Vec::new();
        let (exempted, _frontier) = check_dex_encrypt_startup_classes(
            &manifest,
            &workspace,
            &workspace.dex_entry_names(),
            &mut warnings,
        )
        .unwrap();
        let exempted: Vec<&str> = exempted.iter().map(|e| e.dex_entry.as_str()).collect();
        assert_eq!(exempted, ["classes2.dex", "classes3.dex", "classes4.dex"]);
    }

    #[test]
    fn dex_encrypt_single_dex_warns_and_extracts_nothing() {
        let config = dex_encrypt_config();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let apk = write_zip(&[
            WriteEntry::new(
                "AndroidManifest.xml",
                CompressionMethod::Deflated,
                fixture_manifest_with_application(),
            ),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
        ])
        .unwrap();
        let options = ProtectOptions {
            config: &config,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: None,
            native_libraries: Vec::new(),
            seed: Some(3),
        };
        let (_signed, report) = protect(&apk, &options).unwrap();
        assert!(report.dex_encrypt.enabled);
        assert!(report.dex_encrypt.extracted.is_empty());
        assert!(report.dex_encrypt.provider_authority.is_none());
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("nothing was extracted")));
        assert_eq!(report.coverage.extracted_methods, 0);
        assert_eq!(report.coverage.plaintext_methods, 0);
        assert_eq!(report.coverage.protected_methods, 2);
    }

    #[test]
    fn vmp_section_compresses_repetitive_payload() {
        // Pool/bytecode-like content: repeated descriptors and
        // instruction patterns must shrink well under half.
        let mut raw = Vec::new();
        for i in 0..2000u32 {
            raw.extend_from_slice(b"Lcom/example/Feature;");
            raw.extend_from_slice(&i.to_le_bytes());
            raw.extend_from_slice(&[0x64, 0x01, 0x02, 0x03]);
        }
        let section = vmp_section(isa::section::VMP_POOLS, raw.clone());
        assert_eq!(section.flags, 1);
        assert!(
            section.plaintext.len() * 2 < raw.len(),
            "compressed {} vs raw {}",
            section.plaintext.len(),
            raw.len()
        );
        let plain = &section.plaintext;
        let read_u32 = |at: usize| u32::from_le_bytes(plain[at..at + 4].try_into().unwrap());
        assert_eq!(read_u32(0), 0);
        assert_eq!(read_u32(4) as usize, raw.len());
        assert_eq!(read_u32(8) as usize, plain.len() - 16);
        let inflated = shield_apk::deflate::inflate(&plain[16..], raw.len()).unwrap();
        assert_eq!(inflated, raw);
        assert_eq!(crc32(&inflated), read_u32(12));
    }

    #[test]
    fn vmp_section_keeps_tiny_payload_plain() {
        let raw: Vec<u8> = (0..32u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect();
        let section = vmp_section(isa::section::VMP_ISA, raw.clone());
        assert_eq!(section.flags, 0);
        assert_eq!(section.plaintext, raw);
    }

    #[test]
    fn declared_synchronized_does_not_set_runtime_lock_flag() {
        assert_eq!(0x0002_0000u32 & ACC_SYNCHRONIZED, 0);
        assert_ne!(0x0020u32 & ACC_SYNCHRONIZED, 0);
    }
}
