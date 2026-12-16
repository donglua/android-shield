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
pub(super) fn render_rule(rule: &shield_dex::rules::MethodPattern) -> String {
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
