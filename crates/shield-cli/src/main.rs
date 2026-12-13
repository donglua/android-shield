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

use config::Config;
use pipeline::{inspect, mapping_text, protect, report_json, size_summary, verify, ProtectOptions};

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
  --include <glob>         Include rule, repeatable (overrides config)
  --exclude <glob>         Exclude rule, repeatable (overrides config)
  --mode <mode>            Protection mode (overrides config)
  --r8-mapping <txt>       R8 mapping.txt for original-name rule matching
  --keystore <path>        JKS or PKCS#12 keystore (detected by content)
  --ks-pass <source>       Keystore password: env:VAR | file:PATH | pass:VALUE
  --ks-key-alias <alias>   Key entry alias
  --key-pass <source>      Key password: env:VAR | file:PATH | pass:VALUE
                           (alias: --key-password; default: keystore
                           password)
  --cert <pem>             PEM certificate chain (with --key)
  --key <pem>              PEM private key (with --cert)
  --bridge-dex <path>      Precompiled vmp-bridge.dex to append
  --native-lib-dir <dir>   Directory with <abi>/libshield.so prebuilts
  --mapping-out <txt>      vmp-mapping.txt path (default: next to output)
  --report <json>          report.json path (default: next to output)
  --no-interactive         Never prompt for missing values

When stdin is a terminal, missing protect values (input, keystore,
passwords, alias) are asked interactively, including the key
password up front (empty answer: same as the keystore password);
prebuilts under dist/ are
offered for confirmation. Non-terminal stdin never prompts.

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

/// Parse `--name value` and boolean `--flag` options.
fn parse_options(args: &[String]) -> Result<Options, String> {
    const BOOLEAN: &[&str] = &["strict-16kb", "no-interactive"];
    let mut options: Options = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let Some(name) = arg.strip_prefix("--") else {
            return Err(format!("unexpected argument {arg:?}\n\n{USAGE}"));
        };
        if BOOLEAN.contains(&name) {
            options
                .entry(name.to_string())
                .or_default()
                .push("true".to_string());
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

fn load_signing_key(
    options: &Options,
    keystore_path: Option<&str>,
    mut store_password: Option<Vec<u8>>,
    alias: Option<&str>,
    prompted_key_password: Option<Vec<u8>>,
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
        return result.map_err(|e| e.to_string());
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
        return result.map_err(|e| e.to_string());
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

fn cmd_protect(options: &Options) -> Result<String, String> {
    // Resolve an explicit --ks-pass first: it wins over prompting
    // and lets alias listing run before any question is asked.
    let mut store_password = match opt(options, "ks-pass") {
        Some(spec) => Some(resolve_password(spec, "keystore password")?),
        None => None,
    };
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
        };
        filled = prompt::fill_missing(
            &current,
            &mut prompt::TerminalPrompter,
            &|keystore, password, key| list_key_aliases(keystore, password, key),
            &|path| std::path::Path::new(path).exists(),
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
    let cli_include = options.get("include").cloned().unwrap_or_default();
    let cli_exclude = options.get("exclude").cloned().unwrap_or_default();
    // No config file and no CLI include rules: default to the
    // application package from the binary manifest. A manifest that
    // cannot be parsed leaves the rule set empty; the pipeline
    // records that as a report warning.
    if opt(options, "config").is_none() && cli_include.is_empty() {
        if let Ok(workspace) = ApkWorkspace::load(&input) {
            if let Some(package) = workspace
                .entry("AndroidManifest.xml")
                .and_then(|entry| manifest_package_name(&entry.data))
            {
                config.apply_default_rules(&package);
            }
        }
    }
    config
        .apply_cli_overrides(opt(options, "mode"), &cli_include, &cli_exclude)
        .map_err(|e| e.to_string())?;
    let r8_mapping = match opt(options, "r8-mapping") {
        Some(path) => Some(R8Mapping::parse(&read_text(path)?).map_err(|e| e.to_string())?),
        None => None,
    };
    let signing_key = load_signing_key(
        options,
        opt(options, "keystore").or(filled.keystore.as_deref()),
        store_password,
        opt(options, "ks-key-alias").or(filled.alias.as_deref()),
        filled.key_password.clone(),
    )?;
    let bridge_dex = match opt(options, "bridge-dex").or(filled.bridge_dex.as_deref()) {
        Some(path) => Some(read_file(path)?),
        None => None,
    };
    let native_libraries = match opt(options, "native-lib-dir").or(filled.native_lib_dir.as_deref())
    {
        Some(dir) => load_native_libraries(dir)?,
        None => Vec::new(),
    };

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
    let report_path = opt(options, "report")
        .map(str::to_string)
        .unwrap_or_else(|| sibling_path(&output_path, "report.json"));
    write_file(&report_path, report_json(&report).as_bytes())?;
    let mapping_path = opt(options, "mapping-out")
        .map(str::to_string)
        .unwrap_or_else(|| sibling_path(&output_path, "vmp-mapping.txt"));
    write_file(&mapping_path, mapping_text(&report).as_bytes())?;

    let mut out = String::new();
    out.push_str(&format!(
        "protected {} method(s), skipped {}\n",
        report.protected.len(),
        report.skipped.len()
    ));
    for skipped in &report.skipped {
        out.push_str(&format!(
            "skipped {}.{}{}: {}\n",
            skipped.class_name,
            skipped.method_name,
            skipped.params,
            skipped.reason.as_str()
        ));
    }
    for warning in &report.warnings {
        out.push_str(&format!("warning: {warning}\n"));
    }
    out.push_str(&size_summary(&report));
    out.push_str(&format!("wrote {output_path} ({} bytes)\n", signed.len()));
    Ok(out)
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
}
