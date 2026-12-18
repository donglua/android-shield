use super::*;

/// Per-DEX selection tallies feeding [`build_coverage`], all
/// indexed by DEX position.
pub(super) struct DexCounts<'a> {
    pub(super) names: &'a [String],
    pub(super) totals: &'a [usize],
    pub(super) selected: &'a [usize],
    pub(super) androidx_excluded: &'a [usize],
    pub(super) compose_excluded: &'a [usize],
    pub(super) flutter_excluded: &'a [usize],
    pub(super) hotpath_excluded: &'a [usize],
    pub(super) hotpath_examples: &'a [String],
    pub(super) auto_excluded: &'a [usize],
    pub(super) framework: &'a [usize],
}

/// Tally final protected/skipped lists into coverage accounting.
pub(super) fn build_coverage(counts: &DexCounts<'_>, report: &ProtectReport) -> CoverageReport {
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
                let idx = reasons.len();
                reasons.push(SkipReasonCount {
                    reason: reason.to_string(),
                    count: 0,
                    examples: Vec::new(),
                });
                &mut reasons[idx]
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
pub(super) fn size_breakdown(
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

/// Render one rule pattern as `class#method(params)`.
pub(super) fn render_rule(rule: &shield_dex::rules::MethodPattern) -> String {
    format!(
        "{}#{}{}",
        rule.class_pattern,
        rule.method_pattern,
        rule.params.as_deref().unwrap_or("(*)")
    )
}

// `report.json` serialization: lightweight `Serialize` DTOs
// borrowing from the report, so string escaping and number
// formatting are serde_json's job instead of hand-built strings.
// `shield-dex` stays dependency-free; only shield-cli links
// serde. The custom formatter below preserves the established
// layout (root object indented, nested objects compact,
// `protected`/`skipped` one entry per line, percents with two
// decimals) so existing report consumers see no format change.
mod dto {
    use serde::Serialize;

    #[derive(Serialize)]
    pub(super) struct Protected<'a> {
        pub method_id: u32,
        #[serde(rename = "dex")]
        pub dex_entry: &'a str,
        #[serde(rename = "class")]
        pub class_name: &'a str,
        #[serde(rename = "method")]
        pub method_name: &'a str,
        pub params: &'a str,
        #[serde(rename = "return")]
        pub return_type: &'a str,
    }

    #[derive(Serialize)]
    pub(super) struct Skipped<'a> {
        #[serde(rename = "dex")]
        pub dex_entry: &'a str,
        #[serde(rename = "class")]
        pub class_name: &'a str,
        #[serde(rename = "method")]
        pub method_name: &'a str,
        pub params: &'a str,
        #[serde(rename = "return")]
        pub return_type: &'a str,
        pub skip_reason: &'a str,
    }

    #[derive(Serialize)]
    pub(super) struct SkipReason<'a> {
        pub reason: &'a str,
        pub count: usize,
        pub examples: &'a [String],
    }

    #[derive(Serialize)]
    pub(super) struct PerDex<'a> {
        #[serde(rename = "dex")]
        pub dex_entry: &'a str,
        pub total_methods: usize,
        pub selected_methods: usize,
        pub protected_methods: usize,
        pub skipped_methods: usize,
        pub not_selected_methods: usize,
        pub androidx_excluded_methods: usize,
        pub compose_excluded_methods: usize,
        pub flutter_excluded_methods: usize,
        pub hotpath_excluded_methods: usize,
        pub auto_excluded_methods: usize,
        pub extracted_dex: bool,
        pub exempted_dex: bool,
        pub extracted_methods: usize,
        pub plaintext_methods: usize,
        pub framework_methods: usize,
        pub own_methods: usize,
        pub own_virtualized_methods: usize,
        pub own_extracted_methods: usize,
        pub own_plaintext_methods: usize,
        pub own_virtualized_percent_of_own: f64,
        pub own_plaintext_percent_of_own: f64,
        pub protected_percent_of_total: f64,
        pub extracted_percent_of_total: f64,
        pub plaintext_percent_of_total: f64,
    }

    #[derive(Serialize)]
    pub(super) struct Coverage<'a> {
        pub total_methods: usize,
        pub selected_methods: usize,
        pub protected_methods: usize,
        pub skipped_methods: usize,
        pub not_selected_methods: usize,
        pub androidx_excluded_methods: usize,
        pub compose_excluded_methods: usize,
        pub flutter_excluded_methods: usize,
        pub hotpath_excluded_methods: usize,
        pub hotpath_examples: &'a [String],
        pub auto_excluded_methods: usize,
        pub extracted_methods: usize,
        pub plaintext_methods: usize,
        pub framework_methods: usize,
        pub own_methods: usize,
        pub own_virtualized_methods: usize,
        pub own_extracted_methods: usize,
        pub own_plaintext_methods: usize,
        pub own_virtualized_percent_of_own: f64,
        pub own_plaintext_percent_of_own: f64,
        pub protected_percent_of_total: f64,
        pub protected_percent_of_selected: f64,
        pub extracted_percent_of_total: f64,
        pub plaintext_percent_of_total: f64,
        pub skip_reasons: Vec<SkipReason<'a>>,
        pub per_dex: Vec<PerDex<'a>>,
    }

    #[derive(Serialize)]
    pub(super) struct Removed<'a> {
        #[serde(rename = "dex")]
        pub dex_entry: &'a str,
        #[serde(rename = "class")]
        pub class_name: &'a str,
        #[serde(rename = "method")]
        pub method_name: &'a str,
        pub params: &'a str,
        #[serde(rename = "return")]
        pub return_type: &'a str,
        pub code_bytes: usize,
    }

    #[derive(Serialize)]
    pub(super) struct Optimize<'a> {
        pub level: &'a str,
        pub removed_methods: Vec<Removed<'a>>,
        pub removed_code_bytes: usize,
        pub dropped_strings: usize,
        pub dropped_string_bytes: usize,
        pub duplicate_string_values: usize,
        pub hierarchy_classes: usize,
        #[serde(serialize_with = "super::serialize_pairs_as_map")]
        pub kept_reasons: &'a [(String, usize)],
    }

    #[derive(Serialize)]
    pub(super) struct Extracted<'a> {
        #[serde(rename = "dex")]
        pub dex_entry: &'a str,
        pub methods: usize,
        pub raw_bytes: u64,
        pub compressed_bytes: u64,
    }

    #[derive(Serialize)]
    pub(super) struct Exempted<'a> {
        #[serde(rename = "dex")]
        pub dex_entry: &'a str,
        pub reason: &'a str,
        pub path: &'a str,
    }

    #[derive(Serialize)]
    pub(super) struct DexEncrypt<'a> {
        pub enabled: bool,
        pub entry_mode: Option<&'a str>,
        pub extracted: Vec<Extracted<'a>>,
        pub exempted: Vec<Exempted<'a>>,
        pub truncated_frontier: &'a [String],
        pub total_dex_count: usize,
        pub secondary_dex_count: usize,
        pub extracted_dex_count: usize,
        pub exempted_dex_count: usize,
        pub encryption_rate_percent: f64,
        pub provider_authority: Option<&'a str>,
    }

    #[derive(Serialize)]
    pub(super) struct RuleHits<'a> {
        pub include: &'a [usize],
        pub exclude: &'a [usize],
        pub annotations: &'a [usize],
    }

    #[derive(Serialize)]
    pub(super) struct Sizes<'a> {
        pub input_bytes: u64,
        pub output_bytes: u64,
        pub growth_bytes: i64,
        pub input_dex_bytes: u64,
        pub output_dex_bytes: u64,
        pub payload_bytes: u64,
        pub extracted_payload_bytes: u64,
        pub injected_native_bytes: u64,
        pub input_other_bytes: u64,
        pub output_other_bytes: u64,
        pub input_overhead_bytes: u64,
        pub output_overhead_bytes: u64,
        pub shield_16kb_ok: bool,
        pub preexisting_non_16kb_libraries: &'a [String],
    }

    #[derive(Serialize)]
    pub(super) struct Report<'a> {
        pub protected: Vec<Protected<'a>>,
        pub skipped: Vec<Skipped<'a>>,
        pub coverage: Coverage<'a>,
        pub optimize: Optimize<'a>,
        pub dex_encrypt: DexEncrypt<'a>,
        pub rules_source: &'a str,
        pub scope: &'a str,
        pub include_rules: &'a [String],
        pub exclude_rules: &'a [String],
        pub annotation_rules: &'a [String],
        pub rule_hits: RuleHits<'a>,
        pub payload_injected: bool,
        pub bridge_dex_entry: Option<&'a str>,
        pub injected_native_libraries: &'a [String],
        pub signer_certificate_sha256: &'a str,
        pub sizes: Sizes<'a>,
        pub warnings: &'a [String],
    }
}

fn serialize_pairs_as_map<S>(pairs: &[(String, usize)], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeMap;
    let mut map = serializer.serialize_map(Some(pairs.len()))?;
    for (key, value) in pairs {
        map.serialize_entry(key, value)?;
    }
    map.end()
}

/// Formatter preserving the established `report.json` layout:
/// root keys indented two spaces, nested values compact with
/// `, ` / `: ` separators, `protected`/`skipped` entries one
/// per line, floats (percents) with two decimals.
#[derive(Default)]
struct ReportFormatter {
    stack: Vec<Frame>,
    pending_key: Option<String>,
    capturing_key: bool,
}

enum Frame {
    Object { root: bool },
    Array { multiline: bool },
}

impl serde_json::ser::Formatter for ReportFormatter {
    fn begin_object<W: ?Sized + std::io::Write>(&mut self, writer: &mut W) -> std::io::Result<()> {
        let root = self.stack.is_empty();
        self.stack.push(Frame::Object { root });
        writer.write_all(b"{")
    }

    fn end_object<W: ?Sized + std::io::Write>(&mut self, writer: &mut W) -> std::io::Result<()> {
        match self.stack.pop() {
            Some(Frame::Object { root: true }) => writer.write_all(b"\n}"),
            _ => writer.write_all(b"}"),
        }
    }

    fn begin_object_key<W: ?Sized + std::io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> std::io::Result<()> {
        self.capturing_key = true;
        self.pending_key = Some(String::new());
        match self.stack.last() {
            Some(Frame::Object { root: true }) => {
                if !first {
                    writer.write_all(b",")?;
                }
                writer.write_all(b"\n  ")
            }
            _ if !first => writer.write_all(b", "),
            _ => Ok(()),
        }
    }

    fn end_object_key<W: ?Sized + std::io::Write>(
        &mut self,
        _writer: &mut W,
    ) -> std::io::Result<()> {
        self.capturing_key = false;
        Ok(())
    }

    fn begin_object_value<W: ?Sized + std::io::Write>(
        &mut self,
        writer: &mut W,
    ) -> std::io::Result<()> {
        writer.write_all(b": ")
    }

    fn begin_array<W: ?Sized + std::io::Write>(&mut self, writer: &mut W) -> std::io::Result<()> {
        let multiline = self.stack.len() == 1
            && matches!(self.pending_key.as_deref(), Some("protected" | "skipped"));
        self.stack.push(Frame::Array { multiline });
        writer.write_all(b"[")
    }

    fn end_array<W: ?Sized + std::io::Write>(&mut self, writer: &mut W) -> std::io::Result<()> {
        match self.stack.pop() {
            Some(Frame::Array { multiline: true }) => writer.write_all(b"\n  ]"),
            _ => writer.write_all(b"]"),
        }
    }

    fn begin_array_value<W: ?Sized + std::io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> std::io::Result<()> {
        match self.stack.last() {
            Some(Frame::Array { multiline: true }) => {
                if !first {
                    writer.write_all(b",")?;
                }
                writer.write_all(b"\n    ")
            }
            _ if !first => writer.write_all(b", "),
            _ => Ok(()),
        }
    }

    fn write_string_fragment<W: ?Sized + std::io::Write>(
        &mut self,
        writer: &mut W,
        fragment: &str,
    ) -> std::io::Result<()> {
        if self.capturing_key {
            if let Some(key) = &mut self.pending_key {
                key.push_str(fragment);
            }
        }
        writer.write_all(fragment.as_bytes())
    }

    fn write_f64<W: ?Sized + std::io::Write>(
        &mut self,
        writer: &mut W,
        value: f64,
    ) -> std::io::Result<()> {
        write!(writer, "{value:.2}")
    }
}

/// Render `report.json` for a protect run.
pub fn report_json(report: &ProtectReport) -> String {
    let cov = &report.coverage;
    let opt = &report.optimize;
    let dex = &report.dex_encrypt;
    let extracted_secondary = dex
        .extracted
        .iter()
        .filter(|e| e.dex_entry != "classes.dex")
        .count();
    let exempted_secondary = dex
        .exempted
        .iter()
        .filter(|e| e.dex_entry != "classes.dex")
        .count();
    let secondary_dex_count = extracted_secondary + exempted_secondary;
    let total_dex_count = dex
        .total_dex_count
        .max(dex.extracted.len() + dex.exempted.len());
    let encryption_rate_percent = if dex.entry_mode.as_deref() == Some("standalone-shell") {
        percent(dex.extracted.len(), total_dex_count)
    } else {
        percent(extracted_secondary, secondary_dex_count)
    };
    let dto = dto::Report {
        protected: report
            .protected
            .iter()
            .map(|m| dto::Protected {
                method_id: m.method_id,
                dex_entry: &m.dex_entry,
                class_name: &m.class_name,
                method_name: &m.method_name,
                params: &m.params,
                return_type: &m.return_type,
            })
            .collect(),
        skipped: report
            .skipped
            .iter()
            .map(|m| dto::Skipped {
                dex_entry: &m.dex_entry,
                class_name: &m.class_name,
                method_name: &m.method_name,
                params: &m.params,
                return_type: &m.return_type,
                skip_reason: m.reason.as_str(),
            })
            .collect(),
        coverage: dto::Coverage {
            total_methods: cov.total_methods,
            selected_methods: cov.selected_methods,
            protected_methods: cov.protected_methods,
            skipped_methods: cov.skipped_methods,
            not_selected_methods: cov.not_selected_methods,
            androidx_excluded_methods: cov.androidx_excluded_methods,
            compose_excluded_methods: cov.compose_excluded_methods,
            flutter_excluded_methods: cov.flutter_excluded_methods,
            hotpath_excluded_methods: cov.hotpath_excluded_methods,
            hotpath_examples: &cov.hotpath_examples,
            auto_excluded_methods: cov.auto_excluded_methods,
            extracted_methods: cov.extracted_methods,
            plaintext_methods: cov.plaintext_methods,
            framework_methods: cov.framework_methods,
            own_methods: cov.own_methods,
            own_virtualized_methods: cov.own_virtualized_methods,
            own_extracted_methods: cov.own_extracted_methods,
            own_plaintext_methods: cov.own_plaintext_methods,
            own_virtualized_percent_of_own: cov.own_virtualized_percent_of_own(),
            own_plaintext_percent_of_own: cov.own_plaintext_percent_of_own(),
            protected_percent_of_total: cov.protected_percent_of_total(),
            protected_percent_of_selected: cov.protected_percent_of_selected(),
            extracted_percent_of_total: cov.extracted_percent_of_total(),
            plaintext_percent_of_total: cov.plaintext_percent_of_total(),
            skip_reasons: cov
                .skip_reasons
                .iter()
                .map(|r| dto::SkipReason {
                    reason: &r.reason,
                    count: r.count,
                    examples: &r.examples,
                })
                .collect(),
            per_dex: cov
                .per_dex
                .iter()
                .map(|d| dto::PerDex {
                    dex_entry: &d.dex_entry,
                    total_methods: d.total_methods,
                    selected_methods: d.selected_methods,
                    protected_methods: d.protected_methods,
                    skipped_methods: d.skipped_methods,
                    not_selected_methods: d.not_selected_methods,
                    androidx_excluded_methods: d.androidx_excluded_methods,
                    compose_excluded_methods: d.compose_excluded_methods,
                    flutter_excluded_methods: d.flutter_excluded_methods,
                    hotpath_excluded_methods: d.hotpath_excluded_methods,
                    auto_excluded_methods: d.auto_excluded_methods,
                    extracted_dex: d.extracted_dex,
                    exempted_dex: d.exempted_dex,
                    extracted_methods: d.extracted_methods,
                    plaintext_methods: d.plaintext_methods,
                    framework_methods: d.framework_methods,
                    own_methods: d.own_methods,
                    own_virtualized_methods: d.own_virtualized_methods,
                    own_extracted_methods: d.own_extracted_methods,
                    own_plaintext_methods: d.own_plaintext_methods,
                    own_virtualized_percent_of_own: percent(
                        d.own_virtualized_methods,
                        d.own_methods,
                    ),
                    own_plaintext_percent_of_own: percent(d.own_plaintext_methods, d.own_methods),
                    protected_percent_of_total: percent(d.protected_methods, d.total_methods),
                    extracted_percent_of_total: percent(d.extracted_methods, d.total_methods),
                    plaintext_percent_of_total: percent(d.plaintext_methods, d.total_methods),
                })
                .collect(),
        },
        optimize: dto::Optimize {
            level: &opt.level,
            removed_methods: opt
                .removed_methods
                .iter()
                .map(|m| dto::Removed {
                    dex_entry: &m.dex_entry,
                    class_name: &m.class_name,
                    method_name: &m.method_name,
                    params: &m.params,
                    return_type: &m.return_type,
                    code_bytes: m.code_bytes,
                })
                .collect(),
            removed_code_bytes: opt.removed_code_bytes,
            dropped_strings: opt.dropped_strings,
            dropped_string_bytes: opt.dropped_string_bytes,
            duplicate_string_values: opt.duplicate_string_values,
            hierarchy_classes: opt.hierarchy_classes,
            kept_reasons: &opt.kept_reasons,
        },
        dex_encrypt: dto::DexEncrypt {
            enabled: dex.enabled,
            entry_mode: dex.entry_mode.as_deref(),
            extracted: dex
                .extracted
                .iter()
                .map(|e| dto::Extracted {
                    dex_entry: &e.dex_entry,
                    methods: e.method_count,
                    raw_bytes: e.raw_bytes,
                    compressed_bytes: e.compressed_bytes,
                })
                .collect(),
            exempted: dex
                .exempted
                .iter()
                .map(|e| dto::Exempted {
                    dex_entry: &e.dex_entry,
                    reason: &e.reason,
                    path: &e.path,
                })
                .collect(),
            truncated_frontier: &dex.truncated_frontier,
            total_dex_count,
            secondary_dex_count,
            extracted_dex_count: dex.extracted.len(),
            exempted_dex_count: dex.exempted.len(),
            encryption_rate_percent,
            provider_authority: dex.provider_authority.as_deref(),
        },
        rules_source: &report.rules_source,
        scope: &report.scope,
        include_rules: &report.include_rules,
        exclude_rules: &report.exclude_rules,
        annotation_rules: &report.annotation_rules,
        rule_hits: dto::RuleHits {
            include: &report.include_rule_hits,
            exclude: &report.exclude_rule_hits,
            annotations: &report.annotation_rule_hits,
        },
        payload_injected: report.payload_injected,
        bridge_dex_entry: report.bridge_dex_entry.as_deref(),
        injected_native_libraries: &report.injected_native_libraries,
        signer_certificate_sha256: &report.signer_certificate_sha256,
        sizes: dto::Sizes {
            input_bytes: report.sizes.input_bytes,
            output_bytes: report.sizes.output_bytes,
            growth_bytes: report.sizes.growth_bytes(),
            input_dex_bytes: report.sizes.input_dex_bytes,
            output_dex_bytes: report.sizes.output_dex_bytes,
            payload_bytes: report.sizes.payload_bytes,
            extracted_payload_bytes: report.sizes.extracted_payload_bytes,
            injected_native_bytes: report.sizes.injected_native_bytes,
            input_other_bytes: report.sizes.input_other_bytes,
            output_other_bytes: report.sizes.output_other_bytes,
            input_overhead_bytes: report.sizes.input_overhead_bytes,
            output_overhead_bytes: report.sizes.output_overhead_bytes,
            shield_16kb_ok: report.sizes.shield_16kb_ok,
            preexisting_non_16kb_libraries: &report.sizes.preexisting_non_16kb_libraries,
        },
        warnings: &report.warnings,
    };
    let mut buf = Vec::new();
    let mut serializer =
        serde_json::ser::Serializer::with_formatter(&mut buf, ReportFormatter::default());
    // DTO serialization into an in-memory buffer cannot fail for
    // these plain data types; fall back to an empty object rather
    // than panicking if it ever does.
    if serde::Serialize::serialize(&dto, &mut serializer).is_err() {
        return "{}\n".to_string();
    }
    let mut out = String::from_utf8(buf).unwrap_or_default();
    out.push('\n');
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
