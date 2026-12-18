//! `shield-cli`: command-line entry point for the android-shield
//! protection pipeline (`docs/architecture.md` section 5).
//!
//! Commands: `protect`, `inspect`, `verify`. Passwords are accepted
//! only as `env:VAR` / `file:PATH` / `pass:VALUE` sources and are
//! never printed; `pass:` is accepted for compatibility and warned
//! about because it leaks into process listings and CI logs.

#![forbid(unsafe_code)]

mod config;
mod pipeline;
mod prompt;

use std::collections::HashMap;
use std::process::ExitCode;

use shield_apk::axml::manifest_package_name;
use shield_apk::keystore::{
    load_jks, load_pem_with_password, load_pkcs12, parse_jks, JksEntry, PasswordSource, SigningKey,
};
use shield_apk::pkcs12::parse_pkcs12;
use shield_apk::ApkWorkspace;
use shield_dex::rules::R8Mapping;

use config::{generated_config, Config, Scope, EXAMPLE_CONFIG};
use pipeline::{
    coverage_summary, inspect, mapping_text, optimize_summary, protect, report_json, rules_summary,
    size_summary, verify, ProtectOptions,
};

const USAGE: &str = "\
shield-cli <command> [options]

Commands:
  protect   Virtualize configured methods, inject payload, repack, sign
  inspect   Show APK structure, alignment, payload, and ELF audit summary
  verify    Verify v2/v3 signatures and entry alignment

protect options:
  --input <apk>            Input APK (required)
  --output <apk>           Output APK (default: <input>-protected.apk
                           next to the input)
  --config <yaml>          shield-config.yaml (optional; without it,
                           rules default to the manifest package)
  --init-config            Write shield-config.yaml to the current
                           directory and exit (refuses to overwrite
                           an existing file). With --input <apk>,
                           generate rules for that APK (manifest
                           package and dex package structure);
                           without it, write the generic example
  --scope <core|app|all>   Protection scope:
                           core (default: manifest pkg, auto-excludes
                                 UI inheritance & generated code),
                           app  (full manifest pkg incl. UI),
                           all  (whole APK when no rules, or rules only)
  --include <glob>         Include rule, repeatable (replaces config
                           include; without --scope, switches to all)
  --exclude <glob>         Exclude rule, repeatable (always appends)
  --optimize <level>       Pre-virtualization optimization:
                           off (default) | strict | conservative
  --dex-encrypt            Encrypt DEX files into assets/shield.dat
                           and remove them from the APK (default
                           off; requires --bridge-dex and
                           --native-lib-dir)
  --dex-entry-mode <mode>  standalone-shell (default: dual-entry
                           shell, extracts all classes*.dex) |
                           provider (deprecated ShieldProvider,
                           secondary DEX only)
  --r8-mapping <txt>       R8 mapping.txt for original-name rule matching
  --keystore <path>        JKS or PKCS#12 keystore (detected by content)
  --ks-pass <source>       Keystore password: env:VAR | file:PATH | pass:VALUE
                           (aliases: --store-pass, --store-password)
  --ks-key-alias <alias>   Key entry alias (alias: --alias)
  --key-pass <source>      Key password: env:VAR | file:PATH | pass:VALUE
                           (alias: --key-password; default: keystore
                           password)
  --cert <pem>             PEM certificate chain (with --key)
  --key <pem>              PEM private key (with --cert)
  --bridge-dex <path>      Precompiled vmp-bridge.dex to append
  --native-lib-dir <dir>   Directory with <abi>/libshield.so prebuilts
                           (alias: --native-dir)
  --mapping-out <txt>      vmp-mapping.txt path (default: next to output)
  --report <json>          report.json path (default: next to output)
  --no-bridge-dex          Do not auto-detect dist/bridge/vmp-bridge.dex
  --no-native-lib-dir      Do not auto-detect dist/native prebuilts
  --yes                    Skip the confirmation asked after
                           interactive completion
  --no-interactive         Never prompt for missing values

When stdin is a terminal, everything is settled before the run:
missing protect values (input, keystore, passwords, alias) are
asked up front, including the key password (empty answer: same
as the keystore password), prebuilts under dist/ are
auto-detected, signing material is verified, and one summary
checklist is shown. The checklist asks for a single confirmation
only when values were filled in by prompting; a fully specified
command line prints the summary and proceeds directly (existing
outputs it overwrites are marked in the summary). --yes skips
that confirmation; non-terminal stdin never prompts.

inspect options:
  --input <apk>            Input APK (required)

verify options:
  --input <apk>            Input APK (required)
  --expect-cert-sha256 <hex>
  --strict-16kb            Fail on alignment or ELF 16 KB findings
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(output) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<String, String> {
    let Some(command) = args.first() else {
        return Err(format!("missing command\n\n{USAGE}"));
    };
    match command.as_str() {
        "protect" => cmd_protect(&parse_options(&args[1..])?),
        "inspect" => {
            let options = parse_options(&args[1..])?;
            let input = required(&options, "input")?;
            let bytes = read_file(input)?;
            inspect(&bytes).map_err(|e| e.to_string())
        }
        "verify" => {
            let options = parse_options(&args[1..])?;
            let input = required(&options, "input")?;
            let bytes = read_file(input)?;
            verify(
                &bytes,
                opt(&options, "expect-cert-sha256"),
                options.contains_key("strict-16kb"),
            )
            .map_err(|e| e.to_string())
        }
        "--help" | "-h" | "help" => Ok(USAGE.to_string()),
        "--version" | "-V" => Ok(format!("shield-cli {}\n", env!("CARGO_PKG_VERSION"))),
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    }
}

/// Parsed options; repeatable options (`--include`, `--exclude`)
/// keep every occurrence in order.
type Options = HashMap<String, Vec<String>>;

/// First value of an option, for non-repeatable options.
fn opt<'a>(options: &'a Options, name: &str) -> Option<&'a str> {
    options
        .get(name)
        .and_then(|values| values.first())
        .map(String::as_str)
}

/// Canonical option name for accepted aliases. Without this, a
/// plausible spelling such as `--store-pass` was stored under its
/// own key, never read, and interactive completion asked for the
/// password again as if none had been given.
fn canonical_option(name: &str) -> &str {
    match name {
        "store-pass" | "store-password" => "ks-pass",
        "alias" => "ks-key-alias",
        "native-dir" => "native-lib-dir",
        other => other,
    }
}

/// Every option any command accepts. Unknown options are an
/// error: silently ignoring one makes a supplied value look
/// missing and interactive completion re-asks for it.
const KNOWN_OPTIONS: &[&str] = &[
    "input",
    "output",
    "config",
    "scope",
    "include",
    "exclude",
    "optimize",
    "r8-mapping",
    "keystore",
    "ks-pass",
    "ks-key-alias",
    "key-pass",
    "key-password",
    "cert",
    "key",
    "bridge-dex",
    "dex-entry-mode",
    "native-lib-dir",
    "mapping-out",
    "report",
    "expect-cert-sha256",
];

/// Parse `--name value`, `--name=value`, and boolean `--flag` options.
fn parse_options(args: &[String]) -> Result<Options, String> {
    const BOOLEAN: &[&str] = &[
        "strict-16kb",
        "no-interactive",
        "init-config",
        "dex-encrypt",
        "yes",
        "no-bridge-dex",
        "no-native-lib-dir",
    ];
    let mut options: Options = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let Some(raw) = arg.strip_prefix("--") else {
            return Err(format!("unexpected argument {arg:?}\n\n{USAGE}"));
        };
        let (raw_name, inline_value) = match raw.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (raw, None),
        };
        let name = canonical_option(raw_name);
        if !BOOLEAN.contains(&name) && !KNOWN_OPTIONS.contains(&name) {
            return Err(format!("unknown option --{raw_name}\n\n{USAGE}"));
        }
        if BOOLEAN.contains(&name) {
            if inline_value.is_some() {
                return Err(format!("--{raw_name} does not take a value"));
            }
            options
                .entry(name.to_string())
                .or_default()
                .push("true".to_string());
            i += 1;
        } else if let Some(value) = inline_value {
            if value.is_empty() {
                return Err(format!("--{name} requires a value"));
            }
            options
                .entry(name.to_string())
                .or_default()
                .push(value.to_string());
            i += 1;
        } else {
            let value = args
                .get(i + 1)
                .ok_or_else(|| format!("--{name} requires a value"))?;
            if value.starts_with("--") {
                return Err(format!("--{name} requires a value"));
            }
            options
                .entry(name.to_string())
                .or_default()
                .push(value.clone());
            i += 2;
        }
    }
    Ok(options)
}

fn required<'a>(options: &'a Options, name: &str) -> Result<&'a str, String> {
    opt(options, name).ok_or_else(|| format!("--{name} is required"))
}

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))
}

fn read_text(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))
}

fn write_file(path: &str, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("cannot write {path}: {e}"))
}

fn resolve_password(spec: &str, what: &str) -> Result<Vec<u8>, String> {
    let source = PasswordSource::parse(spec).map_err(|e| e.to_string())?;
    if matches!(source, PasswordSource::Pass(_)) {
        eprintln!(
            "warning: {what} given as pass:VALUE leaks into process listings and logs; \
             prefer env: or file:"
        );
    }
    source.resolve().map_err(|e| e.to_string())
}

/// Key password from `--key-pass` / `--key-password`, if given.
fn key_password_option(options: &Options) -> Result<Option<Vec<u8>>, String> {
    match opt(options, "key-pass").or_else(|| opt(options, "key-password")) {
        Some(spec) => Ok(Some(resolve_password(spec, "key password")?)),
        None => Ok(None),
    }
}

/// Reject an input that is already a protect output, so a second
/// protection pass never stacks payloads. Unreadable or non-APK
/// inputs pass through; later stages report those errors.
fn reject_already_protected(input_path: &str) -> Result<(), String> {
    let Ok(bytes) = read_file(input_path) else {
        return Ok(());
    };
    if let Ok(workspace) = ApkWorkspace::load(&bytes) {
        if workspace.entry("assets/shield.dat").is_some() {
            return Err(
                "input APK is already protected (contains assets/shield.dat); \
                 protect the original APK instead"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// In interactive runs the key password is asked at a prompt, so
/// error text must not direct the user to `--key-pass`.
fn signing_error(message: String, interactive: bool) -> String {
    if interactive {
        message.replace(
            "provide it separately (--key-pass)",
            "enter it at the Key password prompt",
        )
    } else {
        message
    }
}

fn load_signing_key(
    options: &Options,
    keystore_path: Option<&str>,
    mut store_password: Option<Vec<u8>>,
    alias: Option<&str>,
    prompted_key_password: Option<Vec<u8>>,
    interactive: bool,
) -> Result<SigningKey, String> {
    if let Some(keystore_path) = keystore_path {
        let bytes = read_file(keystore_path)?;
        let is_jks = bytes.len() >= 4 && bytes[..4] == [0xfe, 0xed, 0xfe, 0xed];
        let mut store_password = store_password
            .take()
            .ok_or_else(|| "--ks-pass is required".to_string())?;
        // Precedence: --key-pass/--key-password, then the
        // interactively entered key password, then (inside the
        // loaders) the store password.
        let mut key_password = match key_password_option(options)? {
            Some(password) => Some(password),
            None => prompted_key_password,
        };
        let result = if is_jks {
            load_jks(&bytes, &store_password, key_password.as_deref(), alias)
        } else {
            load_pkcs12(&bytes, &store_password, key_password.as_deref(), alias)
        };
        store_password.fill(0);
        if let Some(password) = &mut key_password {
            password.fill(0);
        }
        return result.map_err(|e| signing_error(e.to_string(), interactive));
    }
    if let (Some(cert), Some(key)) = (opt(options, "cert"), opt(options, "key")) {
        let cert_pem = read_text(cert)?;
        let key_pem = read_text(key)?;
        let mut key_password = match key_password_option(options)? {
            Some(password) => Some(password),
            None => prompted_key_password,
        };
        let result = load_pem_with_password(&cert_pem, &key_pem, key_password.as_deref());
        if let Some(password) = &mut key_password {
            password.fill(0);
        }
        return result.map_err(|e| signing_error(e.to_string(), interactive));
    }
    Err("signing material required: --keystore with --ks-pass, or --cert with --key".to_string())
}

/// Collect `<dir>/<abi>/libshield.so` prebuilts.
fn load_native_libraries(dir: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut libraries = Vec::new();
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("cannot read native lib dir {dir}: {e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read native lib dir {dir}: {e}"))?;
        let abi = entry.file_name().to_string_lossy().into_owned();
        let so_path = entry.path().join("libshield.so");
        if so_path.is_file() {
            libraries.push((abi, read_file(&so_path.to_string_lossy())?));
        }
    }
    libraries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(libraries)
}

/// Private-key aliases in a keystore, for interactive selection.
fn list_key_aliases(
    keystore_path: &str,
    store_password: &[u8],
    key_password: Option<&[u8]>,
) -> Result<Vec<String>, String> {
    let bytes = read_file(keystore_path)?;
    let is_jks = bytes.len() >= 4 && bytes[..4] == [0xfe, 0xed, 0xfe, 0xed];
    if is_jks {
        let entries = parse_jks(&bytes, store_password).map_err(|e| e.to_string())?;
        Ok(entries
            .iter()
            .filter_map(|entry| match entry {
                JksEntry::PrivateKey(private) => Some(private.alias.clone()),
                JksEntry::TrustedCert(_) => None,
            })
            .collect())
    } else {
        let contents =
            parse_pkcs12(&bytes, store_password, key_password).map_err(|e| e.to_string())?;
        Ok(contents
            .key_bags
            .iter()
            .filter_map(|bag| bag.alias.clone())
            .collect())
    }
}

/// File name `--init-config` generates in the current directory.
/// Listed in the repository `.gitignore` so a generated copy never
/// pollutes the working tree; the tracked example is
/// `shield-config.example.yaml`.
const INIT_CONFIG_NAME: &str = "shield-config.yaml";

/// Write the configuration into `dir`, refusing to overwrite an
/// existing file so local edits are never lost. With `input`,
/// the text is generated for that APK; without it, the generic
/// example is written.
fn init_config(dir: &std::path::Path, input: Option<&str>) -> Result<String, String> {
    let path = dir.join(INIT_CONFIG_NAME);
    if path.exists() {
        return Err(format!(
            "{} already exists; edit it or remove it before re-running --init-config",
            path.display()
        ));
    }
    let (text, hint) = match input {
        Some(apk) => (
            config_text_for_apk(&read_file(apk)?)?,
            "review include/exclude, then run",
        ),
        None => (
            EXAMPLE_CONFIG.to_string(),
            "edit the package names, then run",
        ),
    };
    std::fs::write(&path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(format!(
        "wrote {}\n{hint}: shield-cli protect --config {} --input <apk> ...\n",
        path.display(),
        INIT_CONFIG_NAME
    ))
}

/// Configuration text for one APK: manifest package name plus
/// the subpackage structure under it, scanned from every
/// `classes*.dex` class table. Dex files that fail to parse are
/// skipped for the structure summary; the rules only need the
/// package name.
fn config_text_for_apk(bytes: &[u8]) -> Result<String, String> {
    let workspace = ApkWorkspace::load(bytes).map_err(|e| e.to_string())?;
    let package = workspace
        .entry("AndroidManifest.xml")
        .and_then(|entry| manifest_package_name(&entry.data))
        .ok_or_else(|| {
            "cannot read the package name from AndroidManifest.xml; \
             not a standalone APK or unsupported manifest"
                .to_string()
        })?;
    let prefix = format!("L{}/", package.replace('.', "/"));
    let mut counts: std::collections::BTreeMap<String, usize> = Default::default();
    for entry in workspace.entries() {
        let name = entry.name.rsplit('/').next().unwrap_or(&entry.name);
        if !(name.starts_with("classes") && name.ends_with(".dex")) {
            continue;
        }
        let Ok(dex) = shield_dex::model::DexFile::parse(&entry.data) else {
            continue;
        };
        for class_def in &dex.class_defs {
            let Some(descriptor) = dex.type_descriptor(class_def.class_idx) else {
                continue;
            };
            let Some(rest) = descriptor.strip_prefix(&prefix) else {
                continue;
            };
            let segment = match rest.split_once('/') {
                Some((segment, _)) => segment.to_string(),
                None => String::new(),
            };
            *counts.entry(segment).or_default() += 1;
        }
    }
    let mut subpackages: Vec<(String, usize)> = counts.into_iter().collect();
    subpackages.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    subpackages.truncate(30);
    Ok(generated_config(&package, &subpackages))
}

fn cmd_protect(options: &Options) -> Result<String, String> {
    if options.contains_key("init-config") {
        return init_config(std::path::Path::new("."), opt(options, "input"));
    }
    // Resolve an explicit --ks-pass first: it wins over prompting
    // and lets alias listing run before any question is asked.
    let mut store_password = match opt(options, "ks-pass") {
        Some(spec) => Some(resolve_password(spec, "keystore password")?),
        None => None,
    };
    if let Some(input) = opt(options, "input") {
        reject_already_protected(input)?;
    }
    let mut filled = prompt::Filled::default();
    let interactive = prompt::interactive_allowed(options.contains_key("no-interactive"));
    if interactive {
        let current = prompt::Current {
            input: opt(options, "input"),
            keystore: opt(options, "keystore"),
            pem_signing: opt(options, "cert").is_some() && opt(options, "key").is_some(),
            store_password: store_password.clone(),
            key_password: key_password_option(options)?,
            alias: opt(options, "ks-key-alias"),
            bridge_dex: opt(options, "bridge-dex"),
            native_lib_dir: opt(options, "native-lib-dir"),
            decline_bridge_dex: options.contains_key("no-bridge-dex"),
            decline_native_lib_dir: options.contains_key("no-native-lib-dir"),
        };
        filled = prompt::fill_missing(
            &current,
            &mut prompt::TerminalPrompter,
            &|keystore, password, key| list_key_aliases(keystore, password, key),
            &|path| std::path::Path::new(path).exists(),
            &|path| reject_already_protected(path),
        )?;
        if store_password.is_none() {
            store_password = filled.store_password.take();
        }
    }
    let input_path_owned;
    let input_path = match opt(options, "input") {
        Some(path) => path,
        None => {
            input_path_owned = filled
                .input
                .clone()
                .ok_or_else(|| "--input is required".to_string())?;
            &input_path_owned
        }
    };
    let output_path = opt(options, "output")
        .map(str::to_string)
        .unwrap_or_else(|| default_output_path(input_path));
    let input = read_file(input_path)?;

    let mut config = match opt(options, "config") {
        Some(path) => Config::parse(&read_text(path)?).map_err(|e| e.to_string())?,
        None => Config::default(),
    };
    let cli_scope = match opt(options, "scope") {
        Some(value) => Some(Scope::parse(value).map_err(|e| e.to_string())?),
        None => None,
    };
    let cli_include = options.get("include").cloned().unwrap_or_default();
    let cli_exclude = options.get("exclude").cloned().unwrap_or_default();
    config
        .apply_cli_overrides(cli_scope, &cli_include, &cli_exclude)
        .map_err(|e| e.to_string())?;
    if options.contains_key("dex-encrypt") {
        config.dex_encrypt_enabled = true;
    }
    if let Some(entry_mode) = opt(options, "dex-entry-mode") {
        config.dex_entry_mode = crate::config::DexEntryMode::parse(entry_mode).map_err(|_| {
            format!("--dex-entry-mode must be provider or standalone-shell, got {entry_mode:?}")
        })?;
    }
    if let Some(level) = opt(options, "optimize") {
        config.optimize =
            shield_optimize::OptimizeLevel::parse(level).map_err(|e| e.to_string())?;
    }
    let r8_mapping = match opt(options, "r8-mapping") {
        Some(path) => Some(R8Mapping::parse(&read_text(path)?).map_err(|e| e.to_string())?),
        None => None,
    };
    // Verify signing material before the summary confirmation:
    // interactive runs ask for the key password up front, and if
    // it was left empty (or mistyped) and decryption fails, ask
    // again here -- still before confirmation, never mid-run.
    // The store password is cloned per attempt because loading
    // zeroizes its copy.
    let mut signing_key = None;
    let mut last_error = String::new();
    for attempt in 0..=2 {
        match load_signing_key(
            options,
            opt(options, "keystore").or(filled.keystore.as_deref()),
            store_password.clone(),
            opt(options, "ks-key-alias").or(filled.alias.as_deref()),
            filled.key_password.clone(),
            interactive,
        ) {
            Ok(key) => {
                signing_key = Some(key);
                break;
            }
            Err(error) => {
                let retryable = interactive
                    && attempt < 2
                    && key_password_option(options)?.is_none()
                    && error.contains("private key decryption failed");
                last_error = error;
                if !retryable {
                    break;
                }
                eprintln!(
                    "note: the key password differs from the store password \
                     (or was mistyped); enter the key password"
                );
                filled.prompted = true;
                let password =
                    prompt::Prompter::ask_secret(&mut prompt::TerminalPrompter, "Key password")?;
                filled.key_password = (!password.is_empty()).then_some(password);
            }
        }
    }
    if let Some(password) = &mut store_password {
        password.fill(0);
    }
    if let Some(password) = &mut filled.key_password {
        password.fill(0);
    }
    let signing_key = signing_key.ok_or(last_error)?;
    let bridge_dex_path = opt(options, "bridge-dex").or(filled.bridge_dex.as_deref());
    let bridge_dex = match bridge_dex_path {
        Some(path) => Some(read_file(path)?),
        None => None,
    };
    let native_lib_dir = opt(options, "native-lib-dir").or(filled.native_lib_dir.as_deref());
    let native_libraries = match native_lib_dir {
        Some(dir) => load_native_libraries(dir)?,
        None => Vec::new(),
    };
    let report_path = opt(options, "report")
        .map(str::to_string)
        .unwrap_or_else(|| sibling_path(&output_path, "report.json"));
    let mapping_path = opt(options, "mapping-out")
        .map(str::to_string)
        .unwrap_or_else(|| sibling_path(&output_path, "vmp-mapping.txt"));

    // Fail fast on dexEncrypt prerequisites that would otherwise
    // surface only inside the pipeline, after confirmation.
    if config.dex_encrypt_enabled {
        let needs_runtime_assets = config.dex_entry_mode
            == crate::config::DexEntryMode::StandaloneShell
            || ApkWorkspace::load(&input)
                .map(|workspace| {
                    workspace
                        .dex_entry_names()
                        .iter()
                        .any(|name| name != "classes.dex")
                })
                .unwrap_or(false);
        if needs_runtime_assets && bridge_dex.is_none() {
            return Err(
                "dexEncrypt requires --bridge-dex (the bridge DEX carries the standalone shell that decrypts the extracted DEX)"
                    .to_string(),
            );
        }
        if needs_runtime_assets && native_libraries.is_empty() {
            return Err(
                "dexEncrypt requires --native-lib-dir (libshield.so decrypts the extracted DEX at startup)"
                    .to_string(),
            );
        }
    }

    // Summary gate: every value above is resolved and verified
    // (including signing-key decryption), so after this point
    // the run writes output without prompting again. The summary
    // is always shown on a terminal; it asks for confirmation
    // only when interactive completion actually prompted for
    // values. A fully specified command line (unambiguous
    // auto-detection included) proceeds straight through --
    // overwrites are marked in the summary, not gated -- and
    // --yes skips the confirmation in all cases.
    if interactive && !options.contains_key("yes") {
        let summary = protect_summary_lines(&Summary {
            input_path,
            input_bytes: input.len(),
            output_path: &output_path,
            config_path: opt(options, "config"),
            config: &config,
            signing: signing_summary(
                opt(options, "keystore").or(filled.keystore.as_deref()),
                opt(options, "ks-key-alias").or(filled.alias.as_deref()),
                opt(options, "cert"),
                opt(options, "key"),
            ),
            bridge_dex: bridge_dex_path
                .map(|path| (path, filled.bridge_dex.as_deref() == Some(path))),
            native_lib_dir: native_lib_dir.map(|dir| {
                (
                    dir,
                    filled.native_lib_dir.as_deref() == Some(dir),
                    native_libraries
                        .iter()
                        .map(|(abi, _)| abi.as_str())
                        .collect::<Vec<_>>(),
                )
            }),
            report_path: &report_path,
            mapping_path: &mapping_path,
        });
        let confirming =
            prompt::confirmation_required(options.contains_key("yes"), filled.prompted);
        prompt::show_summary(&mut prompt::TerminalPrompter, &summary, confirming);
        if confirming && !prompt::confirm_proceed(&mut prompt::TerminalPrompter)? {
            return Err("aborted at confirmation; nothing was written".to_string());
        }
    }

    let (signed, report) = protect(
        &input,
        &ProtectOptions {
            config: &config,
            r8_mapping: r8_mapping.as_ref(),
            signing_key: &signing_key,
            bridge_dex,
            native_libraries,
            seed: None,
        },
    )
    .map_err(|e| e.to_string())?;

    write_file(&output_path, &signed)?;
    write_file(&report_path, report_json(&report).as_bytes())?;
    write_file(&mapping_path, mapping_text(&report).as_bytes())?;

    let mut out = String::new();
    out.push_str(&rules_summary(&report));
    out.push_str(&coverage_summary(&report));
    out.push_str(&optimize_summary(&report));
    for warning in &report.warnings {
        out.push_str(&format!("warning: {warning}\n"));
    }
    out.push_str(&size_summary(&report));
    out.push_str(&format!("wrote {output_path} ({} bytes)\n", signed.len()));
    Ok(out)
}

/// Resolved protect run, for the pre-run summary checklist.
/// Passwords are never part of it.
struct Summary<'a> {
    input_path: &'a str,
    input_bytes: usize,
    output_path: &'a str,
    config_path: Option<&'a str>,
    config: &'a Config,
    signing: String,
    /// (path, auto-detected under `dist/`)
    bridge_dex: Option<(&'a str, bool)>,
    /// (dir, auto-detected under `dist/`, ABIs found)
    native_lib_dir: Option<(&'a str, bool, Vec<&'a str>)>,
    report_path: &'a str,
    mapping_path: &'a str,
}

fn signing_summary(
    keystore: Option<&str>,
    alias: Option<&str>,
    cert: Option<&str>,
    key: Option<&str>,
) -> String {
    if let Some(keystore) = keystore {
        format!(
            "keystore {keystore}, alias {} (passwords verified)",
            alias.unwrap_or("auto")
        )
    } else if let (Some(cert), Some(key)) = (cert, key) {
        format!("PEM cert {cert}, key {key} (verified)")
    } else {
        "none".to_string()
    }
}

fn overwrite_note(path: &str) -> &'static str {
    if std::path::Path::new(path).exists() {
        " [overwrites existing file]"
    } else {
        ""
    }
}

/// Checklist lines for the single pre-run confirmation: every
/// input the run uses and every file it writes, with overwrites
/// and auto-detected prebuilts marked.
fn protect_summary_lines(summary: &Summary<'_>) -> Vec<String> {
    let config = summary.config;
    let scope = config.scope.map(|scope| scope.as_str()).unwrap_or("rules");
    let bridge = match summary.bridge_dex {
        Some((path, true)) => format!("{path} (auto-detected)"),
        Some((path, false)) => path.to_string(),
        None => "none".to_string(),
    };
    let native = match &summary.native_lib_dir {
        Some((dir, auto, abis)) => format!(
            "{dir}{} ({})",
            if *auto { " (auto-detected)" } else { "" },
            if abis.is_empty() {
                "no libshield.so found".to_string()
            } else {
                abis.join(", ")
            }
        ),
        None => "none".to_string(),
    };
    vec![
        format!(
            "input:    {} ({} bytes)",
            summary.input_path, summary.input_bytes
        ),
        format!(
            "output:   {}{}",
            summary.output_path,
            overwrite_note(summary.output_path)
        ),
        format!(
            "config:   {}",
            summary
                .config_path
                .unwrap_or("defaults (manifest package rules)")
        ),
        format!(
            "scope:    {scope}, optimize {}, dex-encrypt {}",
            config.optimize.as_str(),
            if config.dex_encrypt_enabled {
                "on"
            } else {
                "off"
            }
        ),
        format!(
            "rules:    include {}, exclude {}, annotations {}",
            config.rules.include.len(),
            config.rules.exclude.len(),
            config.rules.annotations.len()
        ),
        format!("signing:  {}", summary.signing),
        format!("bridge:   {bridge}"),
        format!("native:   {native}"),
        format!(
            "report:   {}{}",
            summary.report_path,
            overwrite_note(summary.report_path)
        ),
        format!(
            "mapping:  {}{}",
            summary.mapping_path,
            overwrite_note(summary.mapping_path)
        ),
    ]
}

/// Default output path: input path with `-protected` inserted
/// before the extension (`app.apk` -> `app-protected.apk`).
fn default_output_path(input: &str) -> String {
    let path = std::path::Path::new(input);
    let stem = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "app".to_string());
    let file_name = match path.extension() {
        Some(extension) => format!("{stem}-protected.{}", extension.to_string_lossy()),
        None => format!("{stem}-protected"),
    };
    sibling_path(input, &file_name)
}

/// `name` placed in the same directory as `path`.
fn sibling_path(path: &str, name: &str) -> String {
    match std::path::Path::new(path).parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            parent.join(name).to_string_lossy().into_owned()
        }
        _ => name.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_output_and_sibling_paths() {
        assert_eq!(default_output_path("app.apk"), "app-protected.apk");
        assert_eq!(
            default_output_path("/tmp/build/app.apk"),
            "/tmp/build/app-protected.apk"
        );
        assert_eq!(default_output_path("app"), "app-protected");
        assert_eq!(
            sibling_path("/tmp/build/app-protected.apk", "report.json"),
            "/tmp/build/report.json"
        );
        assert_eq!(
            sibling_path("app-protected.apk", "vmp-mapping.txt"),
            "vmp-mapping.txt"
        );
    }

    #[test]
    fn init_config_writes_example_once_and_refuses_overwrite() {
        let dir =
            std::env::temp_dir().join(format!("shield-init-config-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let message = init_config(&dir, None).unwrap();
        assert!(message.contains(INIT_CONFIG_NAME));
        let written = std::fs::read_to_string(dir.join(INIT_CONFIG_NAME)).unwrap();
        assert_eq!(written, EXAMPLE_CONFIG);
        // The generated file must parse as a valid config.
        Config::parse(&written).unwrap();
        let error = init_config(&dir, None).unwrap_err();
        assert!(error.contains("already exists"));
        std::fs::remove_dir_all(&dir).unwrap();
        // The flag parses as a boolean protect option.
        let options = parse_options(&["--init-config".to_string()]).unwrap();
        assert!(options.contains_key("init-config"));
        let options = parse_options(&["--dex-encrypt".to_string()]).unwrap();
        assert!(options.contains_key("dex-encrypt"));
    }

    #[test]
    fn init_config_for_apk_rejects_non_apk_input() {
        let error = config_text_for_apk(b"not an apk").unwrap_err();
        assert!(!error.is_empty());
        // A zip without a manifest cannot yield a package name.
        let dir = std::env::temp_dir().join(format!(
            "shield-init-config-apk-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let apk = dir.join("app.apk");
        std::fs::write(&apk, b"not an apk").unwrap();
        let error = init_config(&dir, Some(apk.to_str().unwrap())).unwrap_err();
        assert!(!dir.join(INIT_CONFIG_NAME).exists(), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn key_password_alias_matches_key_pass() {
        for name in ["key-pass", "key-password"] {
            let args = vec![format!("--{name}"), "pass:secret".to_string()];
            let options = parse_options(&args).unwrap();
            assert_eq!(
                key_password_option(&options).unwrap().as_deref(),
                Some(b"secret".as_slice())
            );
        }
        let options = parse_options(&[]).unwrap();
        assert!(key_password_option(&options).unwrap().is_none());
    }

    #[test]
    fn interactive_signing_error_names_the_prompt_not_the_flag() {
        let message = "JKS private key decryption failed: the key password \
                       likely differs from the store password; provide it \
                       separately (--key-pass)"
            .to_string();
        let interactive = signing_error(message.clone(), true);
        assert!(interactive.contains("Key password prompt"));
        assert!(!interactive.contains("--key-pass"));
        assert_eq!(signing_error(message.clone(), false), message);
    }

    #[test]
    fn option_aliases_normalize_to_canonical_names() {
        // A supplied alias must be visible under the canonical
        // name every consumer (including interactive completion)
        // reads, or the value is asked for again.
        let args: Vec<String> = [
            "--store-pass",
            "env:STORE_PW",
            "--alias",
            "release",
            "--native-dir",
            "dist/native",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let options = parse_options(&args).unwrap();
        assert_eq!(opt(&options, "ks-pass"), Some("env:STORE_PW"));
        assert_eq!(opt(&options, "ks-key-alias"), Some("release"));
        assert_eq!(opt(&options, "native-lib-dir"), Some("dist/native"));
        let args = vec!["--store-password".to_string(), "env:STORE_PW".to_string()];
        let options = parse_options(&args).unwrap();
        assert_eq!(opt(&options, "ks-pass"), Some("env:STORE_PW"));
    }

    #[test]
    fn confirmation_flags_parse_as_booleans() {
        for flag in ["--yes", "--no-bridge-dex", "--no-native-lib-dir"] {
            let options = parse_options(&[flag.to_string()]).unwrap();
            assert!(
                options.contains_key(flag.trim_start_matches("--")),
                "{flag}"
            );
        }
    }

    #[test]
    fn summary_lists_everything_without_passwords() {
        let config = Config::default();
        let lines = protect_summary_lines(&Summary {
            input_path: "app.apk",
            input_bytes: 42,
            output_path: "app-protected.apk",
            config_path: None,
            config: &config,
            signing: signing_summary(Some("release.p12"), Some("release"), None, None),
            bridge_dex: Some((prompt::DEFAULT_BRIDGE_DEX, true)),
            native_lib_dir: Some((prompt::DEFAULT_NATIVE_LIB_DIR, true, vec!["arm64-v8a"])),
            report_path: "report.json",
            mapping_path: "vmp-mapping.txt",
        });
        let text = lines.join("\n");
        for expected in [
            "input:    app.apk (42 bytes)",
            "output:   app-protected.apk",
            "scope:    core",
            "optimize off",
            "dex-encrypt off",
            "signing:  keystore release.p12, alias release (passwords verified)",
            "bridge:   dist/bridge/vmp-bridge.dex (auto-detected)",
            "native:   dist/native (auto-detected) (arm64-v8a)",
            "report:   report.json",
            "mapping:  vmp-mapping.txt",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
        }
    }

    #[test]
    fn unknown_options_are_rejected_not_ignored() {
        let args = vec!["--store-pas".to_string(), "env:STORE_PW".to_string()];
        let error = parse_options(&args).unwrap_err();
        assert!(error.contains("unknown option --store-pas"));
    }

    #[test]
    fn repeatable_options_keep_every_value() {
        let args: Vec<String> = [
            "--include",
            "a.B#*",
            "--exclude",
            "a.C#*",
            "--include",
            "a.D#*",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let options = parse_options(&args).unwrap();
        assert_eq!(options["include"], vec!["a.B#*", "a.D#*"]);
        assert_eq!(options["exclude"], vec!["a.C#*"]);
    }

    #[test]
    fn dex_entry_mode_option_is_accepted_and_validated() {
        let standalone = parse_options(&[
            "--dex-entry-mode".to_string(),
            "standalone-shell".to_string(),
        ])
        .unwrap();
        assert_eq!(standalone["dex-entry-mode"], vec!["standalone-shell"]);
        assert_eq!(
            crate::config::DexEntryMode::parse(&standalone["dex-entry-mode"][0]).unwrap(),
            crate::config::DexEntryMode::StandaloneShell
        );

        let provider = parse_options(&[
            "--dex-entry-mode".to_string(),
            "provider".to_string(),
        ])
        .unwrap();
        assert_eq!(provider["dex-entry-mode"], vec!["provider"]);
        assert_eq!(
            crate::config::DexEntryMode::parse(&provider["dex-entry-mode"][0]).unwrap(),
            crate::config::DexEntryMode::Provider
        );

        assert!(crate::config::DexEntryMode::parse("invalid").is_err());
    }

    #[test]
    fn equals_syntax_works_for_value_options_and_rejects_flags_or_unknown() {
        let eq_opts = parse_options(&["--dex-entry-mode=provider".to_string()]).unwrap();
        assert_eq!(eq_opts["dex-entry-mode"], vec!["provider"]);

        let sp_opts =
            parse_options(&["--dex-entry-mode".to_string(), "provider".to_string()]).unwrap();
        assert_eq!(sp_opts["dex-entry-mode"], vec!["provider"]);

        let err_unknown = parse_options(&["--unknown=x".to_string()]).unwrap_err();
        assert!(err_unknown.contains("unknown option --unknown"));

        let err_bool = parse_options(&["--dex-encrypt=true".to_string()]).unwrap_err();
        assert!(err_bool.contains("--dex-encrypt does not take a value"));
    }
}
