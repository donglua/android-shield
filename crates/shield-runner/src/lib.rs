//! GUI 与 CLI 共用的执行层（`docs/adr/ADR-0002-gui.md`）。
//!
//! GUI 只消费结构化事件，不拼命令行、不解析 stdout；CLI 与
//! GUI 共用同一条 [`pipeline::protect`] 流水线，行为不分叉。

#![forbid(unsafe_code)]

pub mod config;
pub mod pipeline;

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use shield_apk::keystore::SigningKey;
use shield_dex::rules::R8Mapping;

use config::Config;
pub use pipeline::ProtectReport;
use pipeline::{mapping_text, protect_with_observer, report_json, PipelineError, ProtectOptions};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipelineStep {
    Parse,
    Virtualize,
    EncryptDex,
    Repackage,
    Sign,
    Report,
}

impl PipelineStep {
    pub const ALL: [Self; 6] = [
        Self::Parse,
        Self::Virtualize,
        Self::EncryptDex,
        Self::Repackage,
        Self::Sign,
        Self::Report,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Parse => "解析 APK",
            Self::Virtualize => "方法虚拟化",
            Self::EncryptDex => "DEX 加密抽取",
            Self::Repackage => "重新打包",
            Self::Sign => "签名",
            Self::Report => "生成报告",
        }
    }
}

#[derive(Clone, Debug)]
pub enum PipelineEvent {
    StepStarted(PipelineStep),
    Progress {
        step: PipelineStep,
        done: u64,
        total: u64,
    },
    Log {
        warn: bool,
        message: String,
    },
    Finished,
    Failed(String),
    Cancelled,
}

#[derive(Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// One file-level protect run. Signing material is passed to
/// [`run_protect`] separately as an already-loaded
/// [`SigningKey`]: passwords never enter the request, so they
/// cannot be logged, persisted, or rendered by the GUI.
pub struct ProtectRequest {
    pub input_apk: PathBuf,
    pub output_apk: PathBuf,
    /// `report.json` destination; `None` skips writing it (the
    /// report is still returned).
    pub report_path: Option<PathBuf>,
    /// `vmp-mapping.txt` destination; `None` skips writing it.
    pub mapping_path: Option<PathBuf>,
    pub config: Config,
    pub r8_mapping: Option<R8Mapping>,
    /// Precompiled `vmp-bridge.dex` bytes, when available.
    pub bridge_dex: Option<Vec<u8>>,
    /// Precompiled `libshield.so` bytes by ABI name.
    pub native_libraries: Vec<(String, Vec<u8>)>,
}

#[derive(Debug)]
pub enum RunnerError {
    Cancelled,
    Pipeline(PipelineError),
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

impl fmt::Display for RunnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunnerError::Cancelled => write!(f, "cancelled"),
            RunnerError::Pipeline(e) => write!(f, "{e}"),
            RunnerError::Io { path, source } => {
                write!(f, "cannot access {}: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for RunnerError {}

impl From<PipelineError> for RunnerError {
    fn from(e: PipelineError) -> Self {
        match e {
            PipelineError::Cancelled => RunnerError::Cancelled,
            other => RunnerError::Pipeline(other),
        }
    }
}

fn read_file(path: &PathBuf) -> Result<Vec<u8>, RunnerError> {
    std::fs::read(path).map_err(|source| RunnerError::Io {
        path: path.clone(),
        source,
    })
}

fn write_file(path: &PathBuf, bytes: &[u8]) -> Result<(), RunnerError> {
    std::fs::write(path, bytes).map_err(|source| RunnerError::Io {
        path: path.clone(),
        source,
    })
}

/// Run the protect pipeline end to end: read the input APK,
/// virtualize/encrypt/repack/sign through
/// [`pipeline::protect_with_observer`], then write the output
/// APK plus the optional report and mapping files.
///
/// Events fire at real stage boundaries. Cancellation is
/// cooperative: the token is checked before each stage and
/// before any output file is written, so a cancelled run
/// leaves no partial output from this call (a pre-existing
/// output file is only replaced after the pipeline succeeds).
pub fn run_protect(
    req: &ProtectRequest,
    signing_key: &SigningKey,
    cancel: &CancelToken,
    events: &mut dyn FnMut(PipelineEvent),
) -> Result<ProtectReport, RunnerError> {
    let result = if cancel.is_cancelled() {
        Err(RunnerError::Cancelled)
    } else {
        read_file(&req.input_apk)
            .and_then(|input| run_protect_inner(req, &input, signing_key, cancel, events))
    };
    match &result {
        Ok(_) => events(PipelineEvent::Finished),
        Err(RunnerError::Cancelled) => events(PipelineEvent::Cancelled),
        Err(e) => events(PipelineEvent::Failed(e.to_string())),
    }
    result
}

/// [`run_protect`] for callers that already hold the input APK
/// bytes (the CLI reads them for its pre-run summary); the
/// request's `input_apk` path is then informational only.
pub fn run_protect_with_input(
    req: &ProtectRequest,
    input: &[u8],
    signing_key: &SigningKey,
    cancel: &CancelToken,
    events: &mut dyn FnMut(PipelineEvent),
) -> Result<ProtectReport, RunnerError> {
    let result = run_protect_inner(req, input, signing_key, cancel, events);
    match &result {
        Ok(_) => events(PipelineEvent::Finished),
        Err(RunnerError::Cancelled) => events(PipelineEvent::Cancelled),
        Err(e) => events(PipelineEvent::Failed(e.to_string())),
    }
    result
}

fn run_protect_inner(
    req: &ProtectRequest,
    input: &[u8],
    signing_key: &SigningKey,
    cancel: &CancelToken,
    events: &mut dyn FnMut(PipelineEvent),
) -> Result<ProtectReport, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }
    let options = ProtectOptions {
        config: &req.config,
        r8_mapping: req.r8_mapping.as_ref(),
        signing_key,
        bridge_dex: req.bridge_dex.clone(),
        native_libraries: req.native_libraries.clone(),
        seed: None,
    };
    let (signed, report) = protect_with_observer(input, &options, &mut |step| {
        if cancel.is_cancelled() {
            return Err(PipelineError::Cancelled);
        }
        events(PipelineEvent::StepStarted(step));
        Ok(())
    })?;
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }
    events(PipelineEvent::StepStarted(PipelineStep::Report));
    for warning in &report.warnings {
        events(PipelineEvent::Log {
            warn: true,
            message: warning.clone(),
        });
    }
    if let Some(path) = &req.report_path {
        write_file(path, report_json(&report).as_bytes())?;
    }
    if let Some(path) = &req.mapping_path {
        write_file(path, mapping_text(&report).as_bytes())?;
    }
    write_file(&req.output_apk, &signed)?;
    Ok(report)
}

/// Inspect an APK file (structure, payload, ELF audit summary).
pub fn inspect_file(path: &PathBuf) -> Result<String, RunnerError> {
    let bytes = read_file(path)?;
    pipeline::inspect(&bytes).map_err(RunnerError::from)
}

/// Verify an APK file's v2/v3 signatures and entry alignment.
pub fn verify_file(
    path: &PathBuf,
    expect_cert_sha256: Option<&str>,
    strict_16kb: bool,
) -> Result<String, RunnerError> {
    let bytes = read_file(path)?;
    pipeline::verify(&bytes, expect_cert_sha256, strict_16kb).map_err(RunnerError::from)
}

/// Coverage three-bucket fields extracted from `report.json`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReportCoverageSummary {
    pub total_methods: Option<f64>,
    pub framework_methods: Option<f64>,
    pub own_methods: Option<f64>,
    pub own_virtualized_methods: Option<f64>,
    pub own_extracted_methods: Option<f64>,
    pub own_plaintext_methods: Option<f64>,
    pub own_virtualized_percent_of_own: Option<f64>,
}

/// Parse the `coverage` object from `report.json` via `serde_json`, preserving
/// missing or non-numeric fields as `None`.
pub fn parse_report_coverage_json(text: &str) -> Option<ReportCoverageSummary> {
    let root: serde_json::Value = serde_json::from_str(text).ok()?;
    let cov = root.get("coverage")?.as_object()?;
    let num = |key: &str| cov.get(key).and_then(|v| v.as_f64());
    Some(ReportCoverageSummary {
        total_methods: num("total_methods"),
        framework_methods: num("framework_methods"),
        own_methods: num("own_methods"),
        own_virtualized_methods: num("own_virtualized_methods"),
        own_extracted_methods: num("own_extracted_methods"),
        own_plaintext_methods: num("own_plaintext_methods"),
        own_virtualized_percent_of_own: num("own_virtualized_percent_of_own"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_apk::keystore::load_pem;

    // Test-only signing fixtures shared with shield-apk. Never
    // use for real signing.
    const TEST_CERT_PEM: &str = include_str!("../../shield-apk/src/test_fixtures/cert.pem.txt");
    const TEST_KEY_PEM: &str = include_str!("../../shield-apk/src/test_fixtures/key_pkcs8.pem.txt");

    fn request(input: &str) -> ProtectRequest {
        ProtectRequest {
            input_apk: input.into(),
            output_apk: "out.apk".into(),
            report_path: None,
            mapping_path: None,
            config: Config::default(),
            r8_mapping: None,
            bridge_dex: None,
            native_libraries: Vec::new(),
        }
    }

    #[test]
    fn steps_fixed_six() {
        assert_eq!(PipelineStep::ALL.len(), 6);
    }

    #[test]
    fn cancel_token() {
        let t = CancelToken::default();
        assert!(!t.is_cancelled());
        t.cancel();
        assert!(t.is_cancelled());
    }

    #[test]
    fn cancelled_before_start_writes_nothing() {
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let cancel = CancelToken::default();
        cancel.cancel();
        let mut seen = Vec::new();
        let result = run_protect(&request("missing.apk"), &key, &cancel, &mut |e| {
            seen.push(format!("{e:?}"))
        });
        assert!(matches!(result, Err(RunnerError::Cancelled)));
        assert_eq!(seen, ["Cancelled"]);
    }

    #[test]
    fn missing_input_reports_failed_event() {
        let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let mut seen = Vec::new();
        let result = run_protect(
            &request("definitely-missing-input.apk"),
            &key,
            &CancelToken::default(),
            &mut |e| seen.push(format!("{e:?}")),
        );
        assert!(matches!(result, Err(RunnerError::Io { .. })));
        assert_eq!(seen.len(), 1);
        assert!(seen[0].starts_with("Failed("), "{seen:?}");
    }
}
