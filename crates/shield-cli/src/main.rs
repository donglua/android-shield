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

use std::collections::HashMap;
use std::process::ExitCode;

use shield_apk::keystore::{
    load_jks, load_pem_with_password, load_pkcs12, PasswordSource, SigningKey,
};
use shield_dex::rules::R8Mapping;

use config::Config;
use pipeline::{inspect, mapping_text, protect, report_json, verify, ProtectOptions};

const USAGE: &str = "\
shield-cli <command> [options]

Commands:
  protect   Virtualize configured methods, inject payload, repack, sign
  inspect   Show APK structure, alignment, payload, and ELF audit summary
  verify    Verify v2/v3 signatures and entry alignment

protect options:
  --input <apk>            Input APK (required)
  --output <apk>           Output APK (required)
  --config <yaml>          shield-config.yaml (default: no rules)
  --r8-mapping <txt>       R8 mapping.txt for original-name rule matching
  --keystore <path>        JKS or PKCS#12 keystore (detected by content)
  --ks-pass <source>       Keystore password: env:VAR | file:PATH | pass:VALUE
  --ks-key-alias <alias>   Key entry alias
  --key-pass <source>      Key password source (default: keystore password)
  --cert <pem>             PEM certificate chain (with --key)
  --key <pem>              PEM private key (with --cert)
  --bridge-dex <path>      Precompiled vmp-bridge.dex to append
  --native-lib-dir <dir>   Directory with <abi>/libshield.so prebuilts
  --mapping-out <txt>      Write vmp-mapping.txt
  --report <json>          Write report.json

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
                options.get("expect-cert-sha256").map(String::as_str),
                options.contains_key("strict-16kb"),
            )
            .map_err(|e| e.to_string())
        }
        "--help" | "-h" | "help" => Ok(USAGE.to_string()),
        "--version" | "-V" => Ok(format!("shield-cli {}\n", env!("CARGO_PKG_VERSION"))),
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    }
}

/// Parse `--name value` and boolean `--flag` options.
fn parse_options(args: &[String]) -> Result<HashMap<String, String>, String> {
    const BOOLEAN: &[&str] = &["strict-16kb"];
    let mut options = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let Some(name) = arg.strip_prefix("--") else {
            return Err(format!("unexpected argument {arg:?}\n\n{USAGE}"));
        };
        if BOOLEAN.contains(&name) {
            options.insert(name.to_string(), "true".to_string());
            i += 1;
        } else {
            let value = args
                .get(i + 1)
                .ok_or_else(|| format!("--{name} requires a value"))?;
            if value.starts_with("--") {
                return Err(format!("--{name} requires a value"));
            }
            options.insert(name.to_string(), value.clone());
            i += 2;
        }
    }
    Ok(options)
}

fn required<'a>(options: &'a HashMap<String, String>, name: &str) -> Result<&'a str, String> {
    options
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("--{name} is required"))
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

fn load_signing_key(options: &HashMap<String, String>) -> Result<SigningKey, String> {
    if let Some(keystore_path) = options.get("keystore") {
        let bytes = read_file(keystore_path)?;
        let is_jks = bytes.len() >= 4 && bytes[..4] == [0xfe, 0xed, 0xfe, 0xed];
        let ks_pass_spec = required(options, "ks-pass")?;
        let mut store_password = resolve_password(ks_pass_spec, "keystore password")?;
        let mut key_password = match options.get("key-pass") {
            Some(spec) => Some(resolve_password(spec, "key password")?),
            None => None,
        };
        let alias = options.get("ks-key-alias").map(String::as_str);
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
    if let (Some(cert), Some(key)) = (options.get("cert"), options.get("key")) {
        let cert_pem = read_text(cert)?;
        let key_pem = read_text(key)?;
        let mut key_password = match options.get("key-pass") {
            Some(spec) => Some(resolve_password(spec, "key password")?),
            None => None,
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

fn cmd_protect(options: &HashMap<String, String>) -> Result<String, String> {
    let input_path = required(options, "input")?;
    let output_path = required(options, "output")?;
    let input = read_file(input_path)?;

    let config = match options.get("config") {
        Some(path) => Config::parse(&read_text(path)?).map_err(|e| e.to_string())?,
        None => Config::default(),
    };
    let r8_mapping = match options.get("r8-mapping") {
        Some(path) => Some(R8Mapping::parse(&read_text(path)?).map_err(|e| e.to_string())?),
        None => None,
    };
    let signing_key = load_signing_key(options)?;
    let bridge_dex = match options.get("bridge-dex") {
        Some(path) => Some(read_file(path)?),
        None => None,
    };
    let native_libraries = match options.get("native-lib-dir") {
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

    write_file(output_path, &signed)?;
    if let Some(path) = options.get("report") {
        write_file(path, report_json(&report).as_bytes())?;
    }
    if let Some(path) = options.get("mapping-out") {
        write_file(path, mapping_text(&report).as_bytes())?;
    }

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
    out.push_str(&format!("wrote {output_path} ({} bytes)\n", signed.len()));
    Ok(out)
}
