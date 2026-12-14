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
use shield_apk::axml::manifest_info;
use shield_apk::digest::{sha256, to_hex};
use shield_apk::elf_audit::{audit_elf64, ElfViolation};
use shield_apk::keystore::SigningKey;
use shield_apk::signer::{sign_apk, SignOptions};
use shield_apk::signing_block::{parse_signing_block, V2_BLOCK_ID, V3_BLOCK_ID, VERITY_PADDING_ID};
use shield_apk::verify::verify_apk;
use shield_apk::workspace::SHIELD_DAT_PATH;
use shield_apk::zip_reader::dex_index;
use shield_apk::{ApkError, ApkWorkspace, CompressionMethod, ZipArchive};
use shield_core::shld::container::ShldHeader;
use shield_core::shld::isa;
use shield_core::shld::perm::OpcodePermutation;
use shield_dex::extractor::{
    lower_method, ExtractError, ExtractedMethod, FieldSig, IrOp, MethodSig, Signature, Symbols,
};
use shield_dex::model::DexFile;
use shield_dex::remap::{
    bridge_symbol_additions_for, bridge_symbols_for, remap_dex, remap_dex_dropping_strings,
    RemapError, RemapOutcome, SymbolAdditions,
};
use shield_dex::rules::{
    check_dex_features, check_eligibility, check_invoke_super_interface,
    estimate_stub_additions_for, select_methods_with_options, AutoExcludeIndex, IndexCapacity,
    R8Mapping, SelectedMethod, SkipReason,
};
use shield_dex::shld_emit::emit_container;
use shield_dex::stub::{generate_stub, StubSpec};
use shield_dex::writer::write_dex;
use shield_optimize::OptimizeLevel;

use crate::config::{Config, Scope};

const ACC_STATIC: u32 = 0x0008;

/// Marker embedded in libshield.so (`kNativeAbiMarker` in
/// `runtime-native/include/shield/vmp_interpreter.hpp`); bump
/// both together when the payload/interpreter contract changes.
const NATIVE_ABI_MARKER: &[u8] = b"shield-native-abi-7";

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
    /// Rule-matched methods kept plain by the built-in Compose
    /// exclusion (subset of `not_selected_methods`).
    pub compose_excluded_methods: usize,
    /// Methods kept plain by `scope: core` UI-inheritance and
    /// generated-code auto-exclusion (subset of `not_selected_methods`).
    pub auto_excluded_methods: usize,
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
    /// Rule-matched methods kept plain by the built-in Compose
    /// exclusion (subset of `not_selected_methods`).
    pub compose_excluded_methods: usize,
    /// Methods kept plain by `scope: core` UI-inheritance and
    /// generated-code auto-exclusion (subset of `not_selected_methods`).
    pub auto_excluded_methods: usize,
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

/// One method removed by conservative optimization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedMethod {
    pub dex_entry: String,
    pub class_name: String,
    pub method_name: String,
    pub params: String,
    pub return_type: String,
    pub code_bytes: usize,
}

/// Conservative optimization accounting for a `protect` run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OptimizeReport {
    /// `conservative` | `off`.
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
    /// Non-fatal observations (missing runtime pieces, ELF audit
    /// findings on pre-existing libraries, ...).
    pub warnings: Vec<String>,
    /// Size accounting: input/output totals and per-category
    /// compressed bytes (see [`SizeBreakdown`]).
    pub sizes: SizeBreakdown,
    /// Virtualization coverage accounting (see [`CoverageReport`]).
    pub coverage: CoverageReport,
    /// Conservative optimization accounting (see [`OptimizeReport`]).
    pub optimize: OptimizeReport,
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

fn random_u64() -> u64 {
    let mut buf = [0u8; 8];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if file.read_exact(&mut buf).is_ok() {
            return u64::from_le_bytes(buf);
        }
    }
    // Fallback: time and pid. Only reached where /dev/urandom is
    // unavailable; the permutation/nonce are not key material.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    nanos ^ (u64::from(std::process::id()) << 32) ^ 0x9e37_79b9_7f4a_7c15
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

/// Bridge entry points a set of selected methods' stubs reference:
/// return descriptors (for `exec*` selection) and parameter
/// descriptors (for boxing `valueOf` selection).
fn stub_bridge_needs<'a>(
    methods: impl Iterator<Item = (&'a str, &'a str)>,
) -> (Vec<String>, Vec<String>) {
    let mut returns: Vec<String> = Vec::new();
    let mut params: Vec<String> = Vec::new();
    for (return_type, params_descriptor) in methods {
        if !returns.iter().any(|d| d == return_type) {
            returns.push(return_type.to_string());
        }
        for param in split_params(params_descriptor) {
            if !params.contains(&param) {
                params.push(param);
            }
        }
    }
    (returns, params)
}

/// Run the full protection pipeline over `input` APK bytes and
/// return the signed output plus its report.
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
    let dex_names = workspace.dex_entry_names();
    let mut dex_files: Vec<DexFile> = Vec::new();
    for name in &dex_names {
        let entry = workspace
            .entry(name)
            .expect("dex entry listed by workspace");
        let dex = DexFile::parse(&entry.data)
            .map_err(|e| message(format!("{name}: cannot parse DEX: {e}")))?;
        dex_files.push(dex);
    }

    // Conservative optimization before selection/virtualization:
    // dead private methods and unreferenced strings are removed
    // from the model; a DEX whose optimized form cannot be
    // rewritten safely keeps its original bytes and plan entries
    // for it are discarded with a warning.
    let mut optimized_dex_bytes: Vec<Option<Vec<u8>>> = vec![None; dex_files.len()];
    if config.optimize == OptimizeLevel::Conservative && !dex_files.is_empty() {
        let plan = shield_optimize::analyze(&dex_files);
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
    let mut dex_compose_excluded: Vec<usize> = vec![0; dex_files.len()];
    let mut dex_auto_excluded: Vec<usize> = vec![0; dex_files.len()];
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
        for (dex_index, dex) in dex_files.iter().enumerate() {
            let dex_entry = &dex_names[dex_index];
            let outcome = select_methods_with_options(
                dex,
                &effective.rules,
                options.r8_mapping,
                auto_exclude.as_ref(),
            );
            dex_compose_excluded[dex_index] = outcome.compose_excluded;
            dex_auto_excluded[dex_index] = outcome.auto_excluded;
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
                    let param_refs: Vec<&str> = params.iter().map(String::as_str).collect();
                    let capacity = IndexCapacity::of(
                        dex,
                        estimate_stub_additions_for(dex, &return_refs, &param_refs),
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
                let code = code.expect("eligible methods have code");
                let signature = Signature {
                    is_static: method.access_flags & ACC_STATIC != 0,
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
            let param_refs: Vec<&str> = params.iter().map(String::as_str).collect();
            match remap_dex(
                &dex_files[dex_index],
                &bridge_symbol_additions_for(
                    isa::bridge::CLASS_DESCRIPTOR,
                    &return_refs,
                    &param_refs,
                ),
            ) {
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

    // Emit the SHLD container over all DEX files, then stub-replace
    // each DEX that contributed methods.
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

        let seed = options.seed.unwrap_or_else(random_u64);
        let mut stream = seed;
        let perm = OpcodePermutation::from_seed(splitmix(&mut stream));
        let mut base_nonce = [0u8; 12];
        base_nonce[..8].copy_from_slice(&splitmix(&mut stream).to_le_bytes());
        base_nonce[8..].copy_from_slice(&splitmix(&mut stream).to_le_bytes()[..4]);
        let salt = splitmix(&mut stream).to_le_bytes()[..4]
            .try_into()
            .expect("4-byte salt");
        let key = derive_payload_key(&salt);
        let header = ShldHeader::new(base_nonce, salt, 0, 0);
        let container = emit_container(&extracted_all, &symbols, &perm, header, &key)
            .map_err(|e| message(format!("SHLD emission failed: {e}")))?;
        workspace.inject_payload(container);
        report.payload_injected = true;
        report.warnings.push(
            "fast mode: payload key derives from the generic runtime root key \
             and container salt; it does not resist offline extraction"
                .to_string(),
        );

        for (dex_index, dex_pending) in pending.iter().enumerate() {
            if dex_pending.is_empty() {
                continue;
            }
            let dex_entry = &dex_names[dex_index];
            let outcome = remap_outcomes[dex_index]
                .take()
                .expect("preflight remapped every DEX with pending methods");
            let mut dex = outcome.dex;
            let (returns, params) = stub_bridge_needs(dex_pending.iter().map(|item| {
                (
                    item.selected.return_type.as_str(),
                    item.selected.params.as_str(),
                )
            }));
            let return_refs: Vec<&str> = returns.iter().map(String::as_str).collect();
            let param_refs: Vec<&str> = params.iter().map(String::as_str).collect();
            let symbols = bridge_symbols_for(
                &dex,
                isa::bridge::CLASS_DESCRIPTOR,
                &return_refs,
                &param_refs,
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
    verify_apk(&signed, Some(&report.signer_certificate_sha256))?;
    report.sizes = size_breakdown(
        input,
        &input_archive,
        &signed,
        &report.injected_native_libraries,
        std::mem::take(&mut report.sizes.preexisting_non_16kb_libraries),
        report.sizes.shield_16kb_ok,
    )?;
    report.coverage = build_coverage(
        &dex_names,
        &dex_totals,
        &dex_selected,
        &dex_compose_excluded,
        &dex_auto_excluded,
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

/// Tally final protected/skipped lists into coverage accounting.
fn build_coverage(
    dex_names: &[String],
    dex_totals: &[usize],
    dex_selected: &[usize],
    dex_compose_excluded: &[usize],
    dex_auto_excluded: &[usize],
    report: &ProtectReport,
) -> CoverageReport {
    let mut per_dex: Vec<DexCoverage> = dex_names
        .iter()
        .enumerate()
        .map(|(i, name)| DexCoverage {
            dex_entry: name.clone(),
            total_methods: dex_totals.get(i).copied().unwrap_or(0),
            selected_methods: dex_selected.get(i).copied().unwrap_or(0),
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
            compose_excluded_methods: dex_compose_excluded.get(i).copied().unwrap_or(0),
            auto_excluded_methods: dex_auto_excluded.get(i).copied().unwrap_or(0),
        })
        .collect();
    for dex in &mut per_dex {
        dex.not_selected_methods = dex.total_methods.saturating_sub(dex.selected_methods);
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
                reasons.last_mut().expect("just pushed")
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
        compose_excluded_methods: per_dex.iter().map(|d| d.compose_excluded_methods).sum(),
        auto_excluded_methods: per_dex.iter().map(|d| d.auto_excluded_methods).sum(),
        skip_reasons: reasons,
        per_dex,
    }
}

/// Effective-rule listing for the protect console output: rule
/// source, scope, and effective include/exclude lists, so the
/// selection scope is explainable without opening `report.json`.
pub fn rules_summary(report: &ProtectReport) -> String {
    let builtin = if report.scope == "core" {
        " (built-in: runtime, compose, UI inheritance, generated)"
    } else {
        " (built-in: runtime, compose)"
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
        "coverage: virtualized {}/{} methods ({:.1}% of total, {:.1}% of {} selected), skipped {}, not selected {} (compose excluded {}, auto excluded {}){}\n",
        cov.protected_methods,
        cov.total_methods,
        cov.protected_percent_of_total(),
        cov.protected_percent_of_selected(),
        cov.selected_methods,
        cov.skipped_methods,
        cov.not_selected_methods,
        cov.compose_excluded_methods,
        cov.auto_excluded_methods,
        if top.is_empty() {
            String::new()
        } else {
            format!("; top skip reasons: {}", top.join(", "))
        },
    )
}

/// One-line conservative-optimization summary for the console.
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
                "{{\"dex\": \"{}\", \"total_methods\": {}, \"selected_methods\": {}, \"protected_methods\": {}, \"skipped_methods\": {}, \"not_selected_methods\": {}, \"compose_excluded_methods\": {}, \"auto_excluded_methods\": {}, \"protected_percent_of_total\": {:.2}}}",
                json_escape(&d.dex_entry),
                d.total_methods,
                d.selected_methods,
                d.protected_methods,
                d.skipped_methods,
                d.not_selected_methods,
                d.compose_excluded_methods,
                d.auto_excluded_methods,
                percent(d.protected_methods, d.total_methods),
            )
        })
        .collect();
    format!(
        "  \"coverage\": {{\"total_methods\": {}, \"selected_methods\": {}, \"protected_methods\": {}, \"skipped_methods\": {}, \"not_selected_methods\": {}, \"compose_excluded_methods\": {}, \"auto_excluded_methods\": {}, \"protected_percent_of_total\": {:.2}, \"protected_percent_of_selected\": {:.2}, \"skip_reasons\": [{}], \"per_dex\": [{}]}},\n",
        cov.total_methods,
        cov.selected_methods,
        cov.protected_methods,
        cov.skipped_methods,
        cov.not_selected_methods,
        cov.compose_excluded_methods,
        cov.auto_excluded_methods,
        cov.protected_percent_of_total(),
        cov.protected_percent_of_selected(),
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
    out.push_str(&format!(
        "  \"rules_source\": \"{}\",\n  \"scope\": \"{}\",\n  \"include_rules\": [{}],\n  \"exclude_rules\": [{}],\n  \"payload_injected\": {},\n  \"bridge_dex_entry\": {},\n  \"injected_native_libraries\": [{}],\n  \"signer_certificate_sha256\": \"{}\",\n  \"sizes\": {{\"input_bytes\": {}, \"output_bytes\": {}, \"growth_bytes\": {}, \"input_dex_bytes\": {}, \"output_dex_bytes\": {}, \"payload_bytes\": {}, \"injected_native_bytes\": {}, \"input_other_bytes\": {}, \"output_other_bytes\": {}, \"input_overhead_bytes\": {}, \"output_overhead_bytes\": {}, \"shield_16kb_ok\": {}, \"preexisting_non_16kb_libraries\": [{}]}},\n  \"warnings\": [{}]\n}}\n",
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
    for i in 0..section_count {
        let offset = 32 + i * 32;
        if offset + 32 > raw.len() {
            out.push_str("shld: section directory truncated\n");
            break;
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
        // Sorted strings: I, II, III, Lcom/example/Calc;, add, twice.
        let strings = ["I", "II", "III", "Lcom/example/Calc;", "add", "twice"];
        let header_size = 0x70usize;
        let string_ids_off = header_size;
        let type_ids_off = string_ids_off + strings.len() * 4;
        let proto_ids_off = type_ids_off + 2 * 4;
        let method_ids_off = proto_ids_off + 2 * 12;
        let class_defs_off = method_ids_off + 2 * 8;
        let data_off = class_defs_off + 32;

        let mut data: Vec<u8> = Vec::new();
        let mut string_data_offsets = Vec::new();
        for value in strings {
            string_data_offsets.push(data_off + data.len());
            uleb(&mut data, value.len() as u32);
            data.extend_from_slice(value.as_bytes());
            data.push(0);
        }
        // type_list for (I) then (II), 4-byte aligned.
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

        // code_item: registers, ins, outs, tries, debug_off, insns_size, insns.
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
        // add-int v0, v2, v3 ; return v0
        data.extend_from_slice(&code_item(4, 2, &[0x0090, 0x0302, 0x000f]));
        align4(&mut data);
        let twice_code_off = data_off + data.len();
        // add-int v0, v1, v1 ; return v0
        data.extend_from_slice(&code_item(2, 2, &[0x0090, 0x0101, 0x000f]));

        // class_data: 0 static fields, 0 instance fields,
        // 1 direct method (add, public static), 1 virtual (twice).
        let class_data_off = data_off + data.len();
        uleb(&mut data, 0);
        uleb(&mut data, 0);
        uleb(&mut data, 1);
        uleb(&mut data, 1);
        uleb(&mut data, 0); // method_idx diff: add = 0
        uleb(&mut data, 0x9);
        uleb(&mut data, add_code_off as u32);
        uleb(&mut data, 1); // method_idx diff: twice = 1
        uleb(&mut data, 0x1);
        uleb(&mut data, twice_code_off as u32);

        align4(&mut data);
        let map_off = data_off + data.len();
        let map_entries: [(u16, u32, u32); 8] = [
            (0x0000, 1, 0),
            (0x0001, strings.len() as u32, string_ids_off as u32),
            (0x0002, 2, type_ids_off as u32),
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
        put_u32(&mut out, 64, 2);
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
        // type_ids: I (string 0), Lcom/example/Calc; (string 3).
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&3u32.to_le_bytes());
        // proto_ids sorted: (I)I shorty II, then (II)I shorty III.
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(params_i_off as u32).to_le_bytes());
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(params_ii_off as u32).to_le_bytes());
        // method_ids sorted by name: add (proto 1), twice (proto 0).
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&5u32.to_le_bytes());
        // class_def: Calc, public, no superclass/interfaces/annotations.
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

    fn manifest_with_package(package: &str) -> Vec<u8> {
        let strings = ["manifest", "package", package];
        let mut pool_data = Vec::new();
        let mut offsets = Vec::new();
        for s in strings {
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
                [3, 0, 8, 0].repeat(16),
            ),
            WriteEntry::new("classes.dex", CompressionMethod::Deflated, dex_bytes),
        ])
        .unwrap();
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();

        for (optimize, expect_removed) in [("conservative", 1usize), ("off", 0usize)] {
            let config = Config::parse(&format!(
                "version: 1\noptimize: {optimize}\nvmp:\n  rules:\n    include:\n      - com.example.Calc#add(*)I\n"
            ))
            .unwrap();
            let options = ProtectOptions {
                config: &config,
                r8_mapping: None,
                signing_key: &key,
                bridge_dex: None,
                native_libraries: Vec::new(),
                seed: Some(7),
            };
            let (signed, report) = protect(&apk, &options).unwrap();
            assert_eq!(report.optimize.level, optimize);
            assert_eq!(report.optimize.removed_methods.len(), expect_removed);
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
}
