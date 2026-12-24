use super::crypto::{
    derive_payload_key_with_root, has_patchable_key_slot, patch_libshield_key_slot,
    private_pepper_digest, random_bytes, random_u64, splitmix, verify_pepper_fingerprint,
    vmp_section,
};
use super::report::{build_coverage, render_rule, size_breakdown, DexCounts};
use super::*;
use crate::config::EffectiveRules;
use shield_apk::axml::ManifestInfo;

/// Shared state threaded through the four `protect` stages:
/// load/gate, select/lower, emit/inject, repack/sign/verify.
/// Each stage fills the fields the next one consumes; the
/// pipeline behavior is unchanged from the single-function form.
struct ProtectContext<'a> {
    options: &'a ProtectOptions<'a>,
    input_archive: Option<ZipArchive>,
    workspace: Option<ApkWorkspace>,
    manifest: Option<ManifestInfo>,
    dex_names: Vec<String>,
    effective: Option<EffectiveRules>,
    report: Option<ProtectReport>,
    dex_files: Vec<DexFile>,
    optimized_dex_bytes: Vec<Option<Vec<u8>>>,
    dex_totals: Vec<usize>,
    dex_selected: Vec<usize>,
    dex_androidx_excluded: Vec<usize>,
    dex_compose_excluded: Vec<usize>,
    dex_flutter_excluded: Vec<usize>,
    dex_hotpath_excluded: Vec<usize>,
    hotpath_examples: Vec<String>,
    dex_auto_excluded: Vec<usize>,
    dex_framework: Vec<usize>,
    pending: Vec<Vec<PendingMethod>>,
    remap_outcomes: Vec<Option<RemapOutcome>>,
}

impl<'a> ProtectContext<'a> {
    fn new(options: &'a ProtectOptions<'a>) -> Self {
        Self {
            options,
            input_archive: None,
            workspace: None,
            manifest: None,
            dex_names: Vec::new(),
            effective: None,
            report: None,
            dex_files: Vec::new(),
            optimized_dex_bytes: Vec::new(),
            dex_totals: Vec::new(),
            dex_selected: Vec::new(),
            dex_androidx_excluded: Vec::new(),
            dex_compose_excluded: Vec::new(),
            dex_flutter_excluded: Vec::new(),
            dex_hotpath_excluded: Vec::new(),
            hotpath_examples: Vec::new(),
            dex_auto_excluded: Vec::new(),
            dex_framework: Vec::new(),
            pending: Vec::new(),
            remap_outcomes: Vec::new(),
        }
    }

    /// Stage 1: input-form gate, workspace load, dexEncrypt
    /// prerequisites, effective rules, report skeleton.
    fn load_and_gate(&mut self, input: &[u8]) -> Result<(), PipelineError> {
        let options = self.options;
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
        let workspace = ApkWorkspace::load(input)?;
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
        if config.dex_encrypt_enabled {
            if !dex_names.iter().any(|name| dex_index(name) == Some(1)) {
                return Err(message(
                    "dexEncrypt requires a primary classes.dex".to_string(),
                ));
            }
            if manifest
                .package
                .as_deref()
                .is_none_or(|package| package.trim().is_empty())
            {
                return Err(message(
                    "dexEncrypt requires a readable manifest package".to_string(),
                ));
            }
            let bridge_dex = options.bridge_dex.as_deref().ok_or_else(|| {
                message(
                    "dexEncrypt requires --bridge-dex (carrying StubAppComponentFactory and StubApplication)"
                        .to_string(),
                )
            })?;
            let bridge = DexFile::parse(bridge_dex)
                .map_err(|e| message(format!("--bridge-dex is not a parseable DEX: {e}")))?;
            let has_factory = bridge.class_defs.iter().any(|class_def| {
                bridge.type_descriptor(class_def.class_idx)
                    == Some(isa::bridge::STUB_FACTORY_CLASS_DESCRIPTOR)
            });
            let has_stub_app = bridge.class_defs.iter().any(|class_def| {
                bridge.type_descriptor(class_def.class_idx)
                    == Some(isa::bridge::STUB_APPLICATION_CLASS_DESCRIPTOR)
            });
            if !has_factory || !has_stub_app {
                return Err(message(format!(
                    "--bridge-dex does not declare both {} and {}; rebuild it with scripts/build-bridge-dex.sh",
                    isa::bridge::STUB_FACTORY_CLASS_NAME,
                    isa::bridge::STUB_APPLICATION_CLASS_NAME,
                )));
            }
            if options.native_libraries.is_empty() {
                return Err(message(
                    "dexEncrypt requires --native-lib-dir (libshield.so decrypts the extracted DEX at startup)"
                        .to_string(),
                ));
            }
        }
        let effective = config.resolve_effective_rules(manifest.package.as_deref());
        let scope_label = match effective.scope {
            Some(scope) => scope.as_str(),
            None if effective.rules.include.is_empty()
                && effective.rules.annotations.is_empty() =>
            {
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
                total_dex_count: dex_names.len(),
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

        self.input_archive = Some(input_archive);
        self.workspace = Some(workspace);
        self.manifest = Some(manifest);
        self.dex_names = dex_names;
        self.effective = Some(effective);
        self.report = Some(report);
        Ok(())
    }

    /// Stage 2: parse DEX files, optimize, select methods by
    /// rules, check eligibility, lower to VMP, preflight remap.
    fn select_and_lower(&mut self) -> Result<(), PipelineError> {
        let options = self.options;
        let config = options.config;
        let workspace = self
            .workspace
            .as_ref()
            .ok_or_else(|| message("protect stage order: workspace not loaded".to_string()))?;
        let manifest = self
            .manifest
            .as_ref()
            .ok_or_else(|| message("protect stage order: manifest not loaded".to_string()))?;
        let effective = self
            .effective
            .as_ref()
            .ok_or_else(|| message("protect stage order: rules not resolved".to_string()))?;
        let dex_names: &[String] = &self.dex_names;
        let mut report = self
            .report
            .as_mut()
            .ok_or_else(|| message("protect stage order: report not created".to_string()))?;
        // Pass 1+2 per DEX: select, check eligibility, lower.
        let mut dex_files: Vec<DexFile> = Vec::new();
        for name in dex_names {
            let entry = workspace
                .entry(name)
                .ok_or_else(|| message(format!("{name}: missing DEX entry in workspace")))?;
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
                    match remap_dex_dropping_strings(&candidate, &SymbolAdditions::default(), &drop)
                    {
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
                let explicit_includes = &effective.rules.include[effective.baseline_include_len..];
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
                    let eligibility = check_eligibility(
                        &method.method_name,
                        method.access_flags,
                        code,
                    )
                    .and_then(|()| {
                        code.map(|code| {
                            check_invoke_super_interface(dex, code)
                                .and_then(|()| check_caller_classloader_sensitive(dex, code))
                                .and_then(|()| {
                                    if config.skip_trivial {
                                        check_trivial_method(method.access_flags, code)
                                    } else {
                                        Ok(())
                                    }
                                })
                                .and_then(|()| {
                                    if config.skip_hot_ui {
                                        check_hot_ui_method_with_r8(
                                            &method.class_name,
                                            &method.method_name,
                                            &method.params,
                                            options.r8_mapping,
                                        )
                                    } else {
                                        Ok(())
                                    }
                                })
                                .and_then(|()| {
                                    if config.skip_third_party && !method.via_annotation {
                                        let candidates = method_match_candidates(
                                            &method.class_name,
                                            &method.method_name,
                                            &method.params,
                                            &method.return_type,
                                            options.r8_mapping,
                                        );
                                        let explicitly_included =
                                            explicit_includes.iter().any(|pat| {
                                                candidates
                                                    .iter()
                                                    .any(|(c, m, p, r)| pat.matches(c, m, p, r))
                                            });
                                        if explicitly_included {
                                            Ok(())
                                        } else {
                                            check_third_party_library_with_r8(
                                                &method.class_name,
                                                options.r8_mapping,
                                            )
                                        }
                                    } else {
                                        Ok(())
                                    }
                                })
                        })
                        .unwrap_or(Ok(()))
                    });
                    if let Err(reason) = eligibility {
                        skip(&mut report, reason);
                        continue;
                    }
                    let code = code.ok_or_else(|| message("eligible method missing code item"))?;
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

        self.dex_files = dex_files;
        self.optimized_dex_bytes = optimized_dex_bytes;
        self.dex_totals = dex_totals;
        self.dex_selected = dex_selected;
        self.dex_androidx_excluded = dex_androidx_excluded;
        self.dex_compose_excluded = dex_compose_excluded;
        self.dex_flutter_excluded = dex_flutter_excluded;
        self.dex_hotpath_excluded = dex_hotpath_excluded;
        self.hotpath_examples = hotpath_examples;
        self.dex_auto_excluded = dex_auto_excluded;
        self.dex_framework = dex_framework;
        self.pending = pending;
        self.remap_outcomes = remap_outcomes;
        Ok(())
    }

    /// Stage 3: stub replacement, DEX extraction, SHLD container
    /// emission, runtime injection, ELF audit.
    fn emit_and_inject(&mut self) -> Result<(), PipelineError> {
        let options = self.options;
        let config = options.config;
        let _manifest = self
            .manifest
            .as_ref()
            .ok_or_else(|| message("protect stage order: manifest not loaded".to_string()))?;
        let dex_names: &[String] = &self.dex_names;
        let dex_files = &self.dex_files;
        let optimized_dex_bytes = &self.optimized_dex_bytes;
        let dex_totals = &self.dex_totals;
        let pending = &self.pending;
        let remap_outcomes = &mut self.remap_outcomes;
        let workspace = self
            .workspace
            .as_mut()
            .ok_or_else(|| message("protect stage order: workspace not loaded".to_string()))?;
        let report = self
            .report
            .as_mut()
            .ok_or_else(|| message("protect stage order: report not created".to_string()))?;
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
                        "{dex_entry}: missing remapped DEX for pending methods"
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
                    let mapped_method_idx =
                        outcome.table.methods[item.selected.method_idx as usize];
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

        // DEX extraction (`dexEncrypt`): every DEX file, in its
        // final stub-rewritten form, is compressed into an
        // encrypted SHLD section and removed from the archive;
        // the bridge DEX appended below then becomes the only
        // `classes.dex` and the standalone shell decrypts the
        // sections back into the class loader at startup.
        let extracted_names: Vec<String> = if config.dex_encrypt_enabled {
            dex_names.to_vec()
        } else {
            Vec::new()
        };
        let extracted_dex_bytes: Vec<(String, u32, Vec<u8>)> = extracted_names
            .iter()
            .map(|name| {
                let bytes = workspace
                    .entry(name)
                    .ok_or_else(|| message(format!("{name}: missing DEX in workspace")))?
                    .data
                    .clone();
                Ok((name.clone(), dex_index(name).unwrap_or(0), bytes))
            })
            .collect::<Result<Vec<_>, PipelineError>>()?;

        // Emit one SHLD container: VMP sections when methods were
        // virtualized, one DEX_ENCRYPTED section per extracted DEX.
        let mut per_apk_master_key: Option<[u8; 32]> = None;
        if !report.protected.is_empty() || !extracted_dex_bytes.is_empty() {
            if options.native_libraries.is_empty() {
                return Err(message(
                    "SHLD payload encryption requires --native-lib-dir containing a slotted libshield.so; rebuild/replace libshield.so with scripts/build-native.sh"
                        .to_string(),
                ));
            }
            let pepper_digest_check = private_pepper_digest();
            for (abi, bytes) in &options.native_libraries {
                if !has_patchable_key_slot(bytes) {
                    return Err(message(format!(
                        "lib/{abi}/libshield.so is missing a patchable SHLD_KSLOT_V1 key slot (legacy unslotted or corrupt slot); rebuild/replace lib/{abi}/libshield.so with a slotted build from scripts/build-native.sh"
                    )));
                }
                verify_pepper_fingerprint(abi, bytes, &pepper_digest_check)?;
            }
            if pepper_digest_check == [0u8; 32] {
                report.warnings.push(
                    "default pepper in use (SHIELD_PRIVATE_PEPPER unset): per-APK key shares \
                     are reconstructible from the libshield.so slot alone; set \
                     SHIELD_PRIVATE_PEPPER and rebuild libshield.so for the stronger \
                     protection tier"
                        .to_string(),
                );
            }
            let (perm, mut stream) = match options.seed {
                Some(seed) => {
                    let mut s = seed;
                    let p = OpcodePermutation::from_seed(splitmix(&mut s));
                    (p, s)
                }
                None => {
                    let entropy = random_bytes::<510>()?;
                    let p = OpcodePermutation::from_random_bytes(&entropy);
                    (p, random_u64()?)
                }
            };
            let mut base_nonce = [0u8; 12];
            base_nonce[..8].copy_from_slice(&splitmix(&mut stream).to_le_bytes());
            base_nonce[8..].copy_from_slice(&splitmix(&mut stream).to_le_bytes()[..4]);
            let salt_words = splitmix(&mut stream).to_le_bytes();
            let salt = [salt_words[0], salt_words[1], salt_words[2], salt_words[3]];
            let master_key = random_bytes::<32>()?;
            per_apk_master_key = Some(master_key);
            let key = derive_payload_key_with_root(&master_key, &salt);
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
                let lz4_bytes = shield_apk::lz4::compress(bytes);
                let (section_flags, payload_slice): (u8, &[u8]) = if lz4_bytes.len() < bytes.len() {
                    (2, &lz4_bytes)
                } else {
                    (0, bytes.as_slice())
                };
                // Section plaintext: dex_index | raw_size |
                // compressed_size | crc32, then payload stream
                // (flags: 0 = raw, 1 = DEFLATE, 2 = LZ4; shld_spec.toml).
                let mut plaintext = Vec::with_capacity(16 + payload_slice.len());
                plaintext.extend_from_slice(&index.to_le_bytes());
                plaintext.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                plaintext.extend_from_slice(&(payload_slice.len() as u32).to_le_bytes());
                plaintext.extend_from_slice(&crc32(bytes).to_le_bytes());
                plaintext.extend_from_slice(payload_slice);
                report.dex_encrypt.extracted.push(ExtractedDex {
                    dex_entry: name.clone(),
                    method_count: dex_totals
                        .get(dex_names.iter().position(|n| n == name).unwrap_or(0))
                        .copied()
                        .unwrap_or(0),
                    raw_bytes: bytes.len() as u64,
                    compressed_bytes: payload_slice.len() as u64,
                });
                sections.push(SectionInput {
                    section_type: isa::section::DEX_ENCRYPTED,
                    flags: section_flags,
                    plaintext,
                });
            }
            let container = encode_container(header, &sections, &key)
                .map_err(|e| message(format!("SHLD emission failed: {e}")))?;
            workspace.inject_payload(container);
            report.payload_injected = true;
        }

        if !extracted_names.is_empty() {
            for name in &extracted_names {
                workspace.remove_entry(name)?;
            }
            let manifest_bytes = workspace
                .entry("AndroidManifest.xml")
                .ok_or_else(|| message("missing AndroidManifest.xml in workspace"))?
                .data
                .clone();
            {
                let skip_joined = config.dex_skip_processes.join(",");
                let extra_meta: Vec<(&str, &str)> = if skip_joined.is_empty() {
                    Vec::new()
                } else {
                    vec![("com.shield.skip_processes", skip_joined.as_str())]
                };
                let rewritten = rewrite_application_entry(
                    &manifest_bytes,
                    isa::bridge::STUB_FACTORY_CLASS_NAME,
                    isa::bridge::STUB_APPLICATION_CLASS_NAME,
                    isa::bridge::META_ORIGINAL_FACTORY,
                    isa::bridge::META_ORIGINAL_APPLICATION,
                    &extra_meta,
                )
                .map_err(|e| message(format!("standalone shell manifest rewrite failed: {e}")))?;
                workspace.replace_entry("AndroidManifest.xml", rewritten)?;
            }
            // All original DEX entries were extracted above, so
            // the bridge DEX appended below becomes classes.dex.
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
            let pepper_digest = private_pepper_digest();
            let mut patched_libraries: Vec<(String, Vec<u8>)> =
                Vec::with_capacity(options.native_libraries.len());
            for (abi, bytes) in &options.native_libraries {
                verify_pepper_fingerprint(abi, bytes, &pepper_digest)?;
                let mut lib_bytes = bytes.clone();
                if let Some(ref master) = per_apk_master_key {
                    if !patch_libshield_key_slot(&mut lib_bytes, master, &pepper_digest)? {
                        return Err(message(format!(
                            "failed to patch SHLD_KSLOT_V1 key slot in lib/{abi}/libshield.so (missing or corrupt slot); rebuild/replace lib/{abi}/libshield.so with a slotted build from scripts/build-native.sh"
                        )));
                    }
                }
                patched_libraries.push((abi.clone(), lib_bytes));
            }
            report.injected_native_libraries =
                workspace.inject_native_libraries(config.abi_filter, &|abi| {
                    patched_libraries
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

        Ok(())
    }

    /// Stage 4: repack, sign, self-verify, finalize sizes and
    /// coverage accounting.
    fn repack_sign_verify(
        &mut self,
        input: &[u8],
        observer: &mut dyn FnMut(crate::PipelineStep) -> Result<(), PipelineError>,
    ) -> Result<(Vec<u8>, ProtectReport), PipelineError> {
        let options = self.options;
        let input_archive = self
            .input_archive
            .as_ref()
            .ok_or_else(|| message("protect stage order: input not parsed".to_string()))?;
        let dex_names: &[String] = &self.dex_names;
        let dex_totals = &self.dex_totals;
        let dex_selected = &self.dex_selected;
        let dex_androidx_excluded = &self.dex_androidx_excluded;
        let dex_compose_excluded = &self.dex_compose_excluded;
        let dex_flutter_excluded = &self.dex_flutter_excluded;
        let dex_hotpath_excluded = &self.dex_hotpath_excluded;
        let hotpath_examples = &self.hotpath_examples;
        let dex_auto_excluded = &self.dex_auto_excluded;
        let dex_framework = &self.dex_framework;
        let workspace = self
            .workspace
            .as_mut()
            .ok_or_else(|| message("protect stage order: workspace not loaded".to_string()))?;
        let mut report = self
            .report
            .take()
            .ok_or_else(|| message("protect stage order: report not created".to_string()))?;
        let unsigned = workspace.repack()?;
        observer(crate::PipelineStep::Sign)?;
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
            input_archive,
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
                names: dex_names,
                totals: dex_totals,
                selected: dex_selected,
                androidx_excluded: dex_androidx_excluded,
                compose_excluded: dex_compose_excluded,
                flutter_excluded: dex_flutter_excluded,
                hotpath_excluded: dex_hotpath_excluded,
                hotpath_examples,
                auto_excluded: dex_auto_excluded,
                framework: dex_framework,
            },
            &report,
        );
        Ok((signed, report))
    }
}

pub fn protect(
    input: &[u8],
    options: &ProtectOptions,
) -> Result<(Vec<u8>, ProtectReport), PipelineError> {
    protect_with_observer(input, options, &mut |_| Ok(()))
}

/// [`protect`] with a stage observer: called before each stage
/// (parse, virtualize, dex-encrypt/inject, repack, then sign
/// inside the repack stage). Returning an error aborts the run
/// before that stage starts; the runner maps its cancel token
/// to [`PipelineError::Cancelled`] here, so cancellation is
/// cooperative between stages, never mid-stage.
pub fn protect_with_observer(
    input: &[u8],
    options: &ProtectOptions,
    observer: &mut dyn FnMut(crate::PipelineStep) -> Result<(), PipelineError>,
) -> Result<(Vec<u8>, ProtectReport), PipelineError> {
    let mut ctx = ProtectContext::new(options);
    observer(crate::PipelineStep::Parse)?;
    ctx.load_and_gate(input)?;
    observer(crate::PipelineStep::Virtualize)?;
    ctx.select_and_lower()?;
    observer(crate::PipelineStep::EncryptDex)?;
    ctx.emit_and_inject()?;
    observer(crate::PipelineStep::Repackage)?;
    ctx.repack_sign_verify(input, observer)
}

pub(super) fn top_dex_packages(dex_files: &[DexFile]) -> Vec<String> {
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
