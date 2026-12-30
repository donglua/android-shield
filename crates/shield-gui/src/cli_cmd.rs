//! 等价 `shield-cli protect` 命令构造器（`docs/adr/ADR-0002-gui.md` §2.1、§2.3）。
//!
//! 本模块只接收路径、配置与环境变量名（`ks_pass_env` / `key_pass_env`），
//! 从类型签名上杜绝口令明文进入命令串。

use std::path::PathBuf;

use shield_runner::config::{format_method_pattern, Config, OptimizeLevel, Scope};

#[derive(Clone, Debug, Default)]
pub struct CliCommandInput {
    pub input_apk: Option<PathBuf>,
    pub output_apk: Option<PathBuf>,
    pub config_yaml: Option<PathBuf>,
    pub r8_mapping: Option<PathBuf>,
    /// 0=JKS/PKCS#12, 1=PEM
    pub sign_mode: usize,
    pub keystore: Option<PathBuf>,
    pub alias: String,
    pub pem_cert: Option<PathBuf>,
    pub pem_key: Option<PathBuf>,
    pub ks_pass_env: Option<String>,
    pub key_pass_env: Option<String>,
    /// 当未设置旧版 `key_pass_env` 且使用独立私钥口令时，输出固定占位符 `env:SHIELD_KEY_PASS`。
    pub separate_key_pass: bool,
    pub bridge_dex: Option<PathBuf>,
    pub native_lib_dir: Option<PathBuf>,
    pub effective: Config,
    pub include_override: bool,
    pub exclude_override: bool,
    pub scope_override: bool,
    pub dex_override: bool,
    pub optimize_override: bool,
}

pub fn shell_quote(raw: &str) -> String {
    if !raw.is_empty()
        && raw.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '+' | '=')
        })
    {
        return raw.to_string();
    }
    let escaped = raw.replace('\'', "'\\''");
    format!("'{escaped}'")
}

pub fn build_cli_command(input: &CliCommandInput) -> String {
    let mut parts: Vec<String> = vec!["shield-cli".into(), "protect".into()];
    let push_opt = |parts: &mut Vec<String>, flag: &str, value: &str| {
        parts.push(flag.into());
        parts.push(shell_quote(value));
    };
    if let Some(apk) = &input.input_apk {
        push_opt(&mut parts, "--input", &apk.to_string_lossy());
    } else {
        push_opt(&mut parts, "--input", "<app.apk>");
    }
    if let Some(out) = &input.output_apk {
        push_opt(&mut parts, "--output", &out.to_string_lossy());
    }
    if let Some(yaml) = &input.config_yaml {
        push_opt(&mut parts, "--config", &yaml.to_string_lossy());
    }
    if let Some(mapping) = &input.r8_mapping {
        push_opt(&mut parts, "--r8-mapping", &mapping.to_string_lossy());
    }
    let no_yaml = input.config_yaml.is_none();
    if no_yaml || input.scope_override {
        if let Some(scope) = input.effective.scope {
            if scope != Scope::Core
                || input.scope_override
                || (no_yaml && !input.effective.rules.include.is_empty())
            {
                push_opt(&mut parts, "--scope", scope.as_str());
            }
        }
    }
    if no_yaml || input.include_override {
        for pat in &input.effective.rules.include {
            push_opt(&mut parts, "--include", &format_method_pattern(pat));
        }
    }
    if no_yaml || input.exclude_override {
        for pat in &input.effective.rules.exclude {
            push_opt(&mut parts, "--exclude", &format_method_pattern(pat));
        }
    }
    if (no_yaml || input.optimize_override) && input.effective.optimize != OptimizeLevel::Off {
        let level = match input.effective.optimize {
            OptimizeLevel::Off => "off",
            OptimizeLevel::Conservative => "conservative",
            OptimizeLevel::Strict => "strict",
        };
        push_opt(&mut parts, "--optimize", level);
    }
    if (no_yaml || input.dex_override) && input.effective.dex_encrypt_enabled {
        parts.push("--dex-encrypt".into());
    }
    if input.sign_mode == 1 {
        if let Some(cert) = &input.pem_cert {
            push_opt(&mut parts, "--cert", &cert.to_string_lossy());
        }
        if let Some(key) = &input.pem_key {
            push_opt(&mut parts, "--key", &key.to_string_lossy());
        }
        if let Some(env_name) = &input.key_pass_env {
            push_opt(&mut parts, "--key-pass", &format!("env:{env_name}"));
        }
    } else {
        if let Some(ks) = &input.keystore {
            push_opt(&mut parts, "--keystore", &ks.to_string_lossy());
        }
        if !input.alias.trim().is_empty() {
            push_opt(&mut parts, "--ks-key-alias", input.alias.trim());
        }
        let ks_env = input.ks_pass_env.as_deref().unwrap_or("SHIELD_KS_PASS");
        push_opt(&mut parts, "--ks-pass", &format!("env:{ks_env}"));
        if let Some(key_env) = &input.key_pass_env {
            push_opt(&mut parts, "--key-pass", &format!("env:{key_env}"));
        } else if input.separate_key_pass {
            push_opt(&mut parts, "--key-pass", "env:SHIELD_KEY_PASS");
        }
    }
    if let Some(bridge) = &input.bridge_dex {
        push_opt(&mut parts, "--bridge-dex", &bridge.to_string_lossy());
    }
    if let Some(native_dir) = &input.native_lib_dir {
        push_opt(&mut parts, "--native-lib-dir", &native_dir.to_string_lossy());
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_dex::rules::MethodPattern;

    #[test]
    fn builds_jks_command_with_env_only_no_plaintext() {
        let mut cfg = Config {
            scope: Some(Scope::App),
            dex_encrypt_enabled: true,
            optimize: OptimizeLevel::Conservative,
            ..Config::default()
        };
        cfg.rules
            .include
            .push(MethodPattern::parse("com.demo.core.*").unwrap());
        let cmd = build_cli_command(&CliCommandInput {
            input_apk: Some(PathBuf::from("/tmp/my app/demo.apk")),
            output_apk: Some(PathBuf::from("/tmp/out/demo-protected.apk")),
            keystore: Some(PathBuf::from("/keys/release.jks")),
            alias: "release".into(),
            ks_pass_env: Some("RELEASE_KS_PASS".into()),
            key_pass_env: Some("RELEASE_KEY_PASS".into()),
            effective: cfg,
            ..CliCommandInput::default()
        });
        assert!(cmd.starts_with("shield-cli protect "));
        assert!(cmd.contains("--input '/tmp/my app/demo.apk'"));
        assert!(cmd.contains("--output /tmp/out/demo-protected.apk"));
        assert!(cmd.contains("--ks-key-alias release"));
        assert!(cmd.contains("--ks-pass env:RELEASE_KS_PASS"));
        assert!(cmd.contains("--key-pass env:RELEASE_KEY_PASS"));
        assert!(cmd.contains("--scope app"));
        assert!(cmd.contains("--include 'com.demo.core.*'"));
        assert!(cmd.contains("--optimize conservative"));
        assert!(cmd.contains("--dex-encrypt"));
        assert!(!cmd.contains("pass:"));
    }

    #[test]
    fn builds_pem_command_without_ks_pass() {
        let cmd = build_cli_command(&CliCommandInput {
            input_apk: Some(PathBuf::from("/tmp/a.apk")),
            sign_mode: 1,
            pem_cert: Some(PathBuf::from("/keys/cert.pem")),
            pem_key: Some(PathBuf::from("/keys/key.pem")),
            key_pass_env: Some("PEM_KEY_PASS".into()),
            ..CliCommandInput::default()
        });
        assert!(cmd.contains("--cert /keys/cert.pem"));
        assert!(cmd.contains("--key /keys/key.pem"));
        assert!(cmd.contains("--key-pass env:PEM_KEY_PASS"));
        assert!(!cmd.contains("--ks-pass"));
    }

    #[test]
    fn defaults_ks_pass_to_placeholder_env_var() {
        let cmd = build_cli_command(&CliCommandInput {
            input_apk: Some(PathBuf::from("/tmp/a.apk")),
            keystore: Some(PathBuf::from("/keys/a.jks")),
            ..CliCommandInput::default()
        });
        assert!(cmd.contains("--ks-pass env:SHIELD_KS_PASS"));
        assert!(!cmd.contains("--key-pass"));

        let sep = build_cli_command(&CliCommandInput {
            input_apk: Some(PathBuf::from("/tmp/a.apk")),
            keystore: Some(PathBuf::from("/keys/a.jks")),
            separate_key_pass: true,
            ..CliCommandInput::default()
        });
        assert!(sep.contains("--ks-pass env:SHIELD_KS_PASS"));
        assert!(sep.contains("--key-pass env:SHIELD_KEY_PASS"));
    }

    #[test]
    fn shell_quote_escapes_spaces_quotes_and_empty() {
        assert_eq!(shell_quote("/a/b_c-1.apk"), "/a/b_c-1.apk");
        assert_eq!(shell_quote("env:SHIELD_KS_PASS"), "env:SHIELD_KS_PASS");
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("my app/it's.apk"), "'my app/it'\\''s.apk'");
        assert_eq!(shell_quote("com.demo.*"), "'com.demo.*'");
    }

    #[test]
    fn yaml_suppresses_non_overridden_flags_and_emits_overrides() {
        let mut cfg = Config {
            scope: Some(Scope::Core),
            dex_encrypt_enabled: true,
            optimize: OptimizeLevel::Strict,
            ..Config::default()
        };
        cfg.rules
            .include
            .push(MethodPattern::parse("com.demo.inc.*").unwrap());
        cfg.rules
            .exclude
            .push(MethodPattern::parse("com.demo.exc.*").unwrap());

        let base = build_cli_command(&CliCommandInput {
            config_yaml: Some(PathBuf::from("/proj/shield-config.yaml")),
            r8_mapping: Some(PathBuf::from("/proj/mapping.txt")),
            bridge_dex: Some(PathBuf::from("/dist/vmp-bridge.dex")),
            native_lib_dir: Some(PathBuf::from("/dist/native")),
            effective: cfg.clone(),
            ..CliCommandInput::default()
        });
        assert!(base.contains("--input '<app.apk>'"));
        assert!(base.contains("--config /proj/shield-config.yaml"));
        assert!(base.contains("--r8-mapping /proj/mapping.txt"));
        assert!(base.contains("--bridge-dex /dist/vmp-bridge.dex"));
        assert!(base.contains("--native-lib-dir /dist/native"));
        assert!(!base.contains("--scope"));
        assert!(!base.contains("--include"));
        assert!(!base.contains("--exclude"));
        assert!(!base.contains("--optimize"));
        assert!(!base.contains("--dex-encrypt"));

        let overridden = build_cli_command(&CliCommandInput {
            config_yaml: Some(PathBuf::from("/proj/shield-config.yaml")),
            effective: cfg,
            scope_override: true,
            include_override: true,
            exclude_override: true,
            optimize_override: true,
            dex_override: true,
            ..CliCommandInput::default()
        });
        assert!(overridden.contains("--scope core"));
        assert!(overridden.contains("--include 'com.demo.inc.*'"));
        assert!(overridden.contains("--exclude 'com.demo.exc.*'"));
        assert!(overridden.contains("--optimize strict"));
        assert!(overridden.contains("--dex-encrypt"));
    }

    #[test]
    fn no_yaml_core_scope_with_include_emits_scope_core() {
        let mut cfg = Config {
            scope: Some(Scope::Core),
            ..Config::default()
        };
        cfg.rules
            .include
            .push(MethodPattern::parse("com.demo.core.*").unwrap());
        let cmd = build_cli_command(&CliCommandInput {
            input_apk: Some(PathBuf::from("/tmp/a.apk")),
            effective: cfg,
            ..CliCommandInput::default()
        });
        assert!(cmd.contains("--scope core"), "expected --scope core in: {cmd}");
        assert!(cmd.contains("--include 'com.demo.core.*'"));
    }
}
