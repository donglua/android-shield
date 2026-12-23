# shield-gui 桌面端重构与全面完善 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 将 4457 行单文件 `shield-gui` 拆分为清晰的模块化架构，并按设计文档完整落地严格八态机与表单锁定、原生系统菜单栏 + 极简标题栏 + 3 页导航、控制台全闭环（APK 实时解析、动态依赖/签名条、可滚动可展开日志、同源结构化报告、等价 CLI 命令复制）、YAML 规则可视化编辑与 Effective Rules 预览抽屉、以及独立「检查与审计（Inspect & Verify）」功能页。

**Architecture:** 先在 `shield-runner` 补齐 `Config::to_yaml()` 与往返单测，随后在 `crates/shield-gui/src/` 下自底向上拆分无状态层（`theme` / `widgets` / `cli_cmd`）、后台解析与 runner 封装层（`backend`）、状态机与原生快捷键层（`actions` / `state`），再逐一完成桌面外壳与弹窗抽屉（`chrome` / `modals`）、加固控制台与设置页升级（`pages/console.rs` / `pages/settings.rs`）、检查与审计真功能页（`pages/inspect.rs`），最后同步修订 `docs/rfc-gui.md` 并执行全量验证门禁。

**Tech Stack:** Rust (edition 2021), GPUI via `gpui-kit` (~1.0, wrapping `gpui` 0.3.0 + `gpui-component` 0.13.0), `shield-runner`, `shield-apk`, `shield-dex`, `dirs`.

**Spec:** [docs/superpowers/specs/2026-12-23-gui-overhaul-design.md](../specs/2026-12-23-gui-overhaul-design.md)

## Global Constraints

- 口令零明文落盘：不写入 `gui-settings.toml`、项目 YAML、日志、报告或复制出的等价 CLI 命令；口令取走后立即清空输入框并 `fill(0)` 清零字节缓冲。
- 进程内调用 `shield-runner`，严禁子进程套壳调用 `shield-cli`。
- 界面只呈现真实能力与真实数据：无假开关、无伪精确 ETA、无空壳占位页；所有覆盖率与体积数据直接来自 `ProtectReport` 或 `report.json`。
- 严格遵守 `docs/rfc-gui.md` 与 spec 的八态状态机：`Confirming | Running | Cancelling` 下锁定所有表单与拖放；写回 YAML 与保存设置均采用同目录 `.tmp` + `rename` 原子写，不静默落盘。
- 维持深浅双主题 MD3 色彩角色与 WCAG AA >= 4.5:1 对比度；`cargo test -p shield-runner -p shield-gui` 与 `cargo clippy -p shield-runner -p shield-gui -- -D warnings` 每步保持全绿。
- GPUI 0.3.0 / `gpui-component` 0.13.0 已确认可用 API：`cx.set_menus(...)`、`Menu::new(...)`、`MenuItem::action(...)`、`cx.bind_keys(...)`、`window.on_window_should_close(cx, ...)`、`cx.write_to_clipboard(ClipboardItem::new_string(...))`、`cx.reveal_path(&path)`、`cx.prompt_for_new_path(dir, suggested)`、`gpui_kit::component::tooltip::Tooltip::new(text).build(window, cx)`、`ScrollHandle`。

---

## File Structure

| Path | Action | Responsibility |
| --- | --- | --- |
| `crates/shield-runner/src/config.rs` | Modify | 新增 `Config::to_yaml(&self) -> String` 与全字段往返单测 |
| `crates/shield-gui/src/theme.rs` | Create | MD3 深浅双主题色彩角色 token、`state_layer`、WCAG AA 对比度测试 |
| `crates/shield-gui/src/widgets.rs` | Create | `WhenExt`、`card`、`pill_button`（含禁用态）、`toggle`、`badge`、`field`、`ellipsize_middle`、`path_field`（Tooltip + 复制）、`icon`、`ring` |
| `crates/shield-gui/src/cli_cmd.rs` | Create | 等价 `shield-cli protect` 命令纯函数构造器（零口令明文）与单测 |
| `crates/shield-gui/src/backend.rs` | Create | `ApkSummary` 解析、`RuntimeProbeStatus` 探测、签名加载与 alias 枚举、配置诊断、`parse_inspect_output`/`parse_verify_output`、原子 YAML 写回、报告摘要解析 |
| `crates/shield-gui/src/actions.rs` | Create | GPUI `actions!` 定义、跨平台 `secondary-*` 快捷键绑定与系统原生菜单构造 |
| `crates/shield-gui/src/state.rs` | Create | `Page`（3 真实页）、8 态 `RunState`、`LogEntry`、`RuleDraft`、`InspectState`、`App` 状态与全部业务方法 |
| `crates/shield-gui/src/chrome.rs` | Create | 极简 36px 标题栏与 3 页精简侧边栏 |
| `crates/shield-gui/src/modals.rs` | Create | 运行前确认弹窗、离开设置三选一弹窗、关窗守卫弹窗、右侧规则编辑与 Effective Rules 预览抽屉 |
| `crates/shield-gui/src/pages/mod.rs` | Create | 页面子模块导出 |
| `crates/shield-gui/src/pages/console.rs` | Create | 加固控制台（动态五步条、动态依赖/签名条、APK 信息卡、可滚动可展开日志、同源结构化 `ProtectReport` 结果卡） |
| `crates/shield-gui/src/pages/inspect.rs` | Create | 独立「检查与审计（Inspect & Verify）」功能页 |
| `crates/shield-gui/src/pages/settings.rs` | Create | 全局系统设置页（真实工具链探测路径 + 恢复内置默认） |
| `crates/shield-gui/src/main.rs` | Modify | 精简为入口、窗口打开、原生菜单/关窗守卫注册与 `--smoke-protect` |
| `docs/rfc-gui.md` | Modify | 同步 3 页架构、原生菜单、规则抽屉契约与 §8 验收清单 |

---

### Task 1: 在 `shield-runner` 新增 `Config::to_yaml()` 与往返单测

**Files:**
- Modify: `crates/shield-runner/src/config.rs` (在 `impl Config` 末尾追加 `to_yaml` 与内部 `yaml_quote`，在 `#[cfg(test)] mod tests` 追加往返测试)

**Interfaces:**
- Consumes: `Config`, `Scope`, `AbiFilter`, `OptimizeLevel`, `RuleSet`, `MethodPattern`, `Config::parse(&str) -> Result<Config, ConfigError>`
- Produces: `pub use shield_apk::AbiFilter;`, `pub use shield_optimize::OptimizeLevel;`, `pub fn format_method_pattern(pat: &MethodPattern) -> String`, `Config::to_yaml(&self) -> String`（输出符合 `Config::parse` 规范的 YAML 子集文本）

- [ ] **Step 1: 在 `crates/shield-runner/src/config.rs` 的测试模块末尾编写失败测试**

在 `crates/shield-runner/src/config.rs` 现有 `#[cfg(test)] mod tests` 末尾追加：

```rust
    #[test]
    fn to_yaml_round_trip_default_and_full() {
        let default_cfg = Config::default();
        let parsed_default = Config::parse(&default_cfg.to_yaml()).unwrap();
        assert_eq!(parsed_default.abi_filter, default_cfg.abi_filter);
        assert_eq!(parsed_default.optimize, default_cfg.optimize);
        assert_eq!(parsed_default.vmp_enabled, default_cfg.vmp_enabled);
        assert_eq!(parsed_default.scope, default_cfg.scope);
        assert_eq!(parsed_default.rules, default_cfg.rules);
        assert_eq!(parsed_default.skip_unsupported, default_cfg.skip_unsupported);
        assert_eq!(parsed_default.skip_trivial, default_cfg.skip_trivial);
        assert_eq!(parsed_default.skip_hot_ui, default_cfg.skip_hot_ui);
        assert_eq!(parsed_default.skip_third_party, default_cfg.skip_third_party);
        assert_eq!(
            parsed_default.dex_encrypt_enabled,
            default_cfg.dex_encrypt_enabled
        );
        assert_eq!(
            parsed_default.dex_skip_processes,
            default_cfg.dex_skip_processes
        );

        let custom = Config {
            abi_filter: AbiFilter::Arm64Only,
            vmp_enabled: true,
            scope: Some(Scope::All),
            rules: RuleSet {
                annotations: vec!["com.example.KeepVmp".into()],
                include: vec![
                    MethodPattern::parse("com.example.core.*").unwrap(),
                    MethodPattern::parse("com.example.Auth#check(Ljava/lang/String;)Z").unwrap(),
                ],
                exclude: vec![MethodPattern::parse("com.example.core.ui.*").unwrap()],
            },
            rules_source: RulesSource::Config,
            skip_unsupported: false,
            skip_trivial: false,
            skip_hot_ui: false,
            skip_third_party: false,
            optimize: OptimizeLevel::Strict,
            dex_encrypt_enabled: true,
            dex_skip_processes: vec![":push".into(), "com.example.app:remote".into()],
        };
        let yaml = custom.to_yaml();
        let parsed = Config::parse(&yaml).unwrap();
        assert_eq!(parsed, custom);

        let no_scope = Config {
            scope: None,
            optimize: OptimizeLevel::Conservative,
            ..Config::default()
        };
        let parsed_no_scope = Config::parse(&no_scope.to_yaml()).unwrap();
        assert_eq!(parsed_no_scope.scope, None);
        assert_eq!(parsed_no_scope.optimize, OptimizeLevel::Conservative);
    }
```

- [ ] **Step 2: 运行测试确认编译失败（尚未实现 `to_yaml`）**

Run: `cargo test -p shield-runner to_yaml_round_trip_default_and_full`
Expected: FAIL (`no method named 'to_yaml' found for struct 'Config'`)

- [ ] **Step 3: 在 `crates/shield-runner/src/config.rs` 导出 `AbiFilter` / `OptimizeLevel`，实现 `format_method_pattern` 与 `Config::to_yaml(&self) -> String`**

在文件顶部改为 `pub use shield_apk::AbiFilter;` 与 `pub use shield_optimize::OptimizeLevel;`，并添加无损规则格式化函数：

```rust
/// Format a [`MethodPattern`] back to canonical rule syntax accepted by
/// [`MethodPattern::parse`].
pub fn format_method_pattern(pat: &MethodPattern) -> String {
    if pat.method_pattern == "*" && pat.params.is_none() && pat.return_type.is_none() {
        return pat.class_pattern.clone();
    }
    let mut out = format!("{}#{}", pat.class_pattern, pat.method_pattern);
    if let Some(params) = &pat.params {
        out.push_str(params);
    }
    if let Some(ret) = &pat.return_type {
        out.push_str(ret);
    }
    out
}

fn yaml_scalar(value: &str) -> String {
    let needs_quotes = value.is_empty()
        || value.starts_with(':')
        || value.starts_with('#')
        || value.starts_with('*')
        || value.starts_with('"')
        || value.starts_with('\'')
        || value.contains(": ")
        || value.contains('#')
        || value.contains('"')
        || value.contains('\'')
        || value.chars().any(|c| c.is_whitespace());
    if !needs_quotes {
        return value.to_string();
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
```

以及 `Config::to_yaml(&self) -> String`：

```rust
    /// Serialize this configuration to the canonical YAML subset accepted
    /// by [`Config::parse`].
    pub fn to_yaml(&self) -> String {
        let mut out = String::from("# android-shield configuration\nversion: 1\n");
        let abi = match self.abi_filter {
            AbiFilter::Auto => "auto",
            AbiFilter::Arm64Only => "arm64-only",
        };
        let opt = match self.optimize {
            OptimizeLevel::Off => "off",
            OptimizeLevel::Conservative => "conservative",
            OptimizeLevel::Strict => "strict",
        };
        out.push_str(&format!("abiFilter: {abi}\n"));
        out.push_str(&format!("optimize: {opt}\n\n"));
        out.push_str("vmp:\n");
        out.push_str(&format!("  enabled: {}\n", self.vmp_enabled));
        if let Some(scope) = self.scope {
            out.push_str(&format!("  scope: {}\n", scope.as_str()));
        }
        out.push_str("  rules:\n");
        if !self.rules.annotations.is_empty() {
            out.push_str("    annotations:\n");
            for item in &self.rules.annotations {
                out.push_str(&format!("      - {}\n", yaml_scalar(item)));
            }
        }
        if !self.rules.include.is_empty() {
            out.push_str("    include:\n");
            for pat in &self.rules.include {
                out.push_str(&format!(
                    "      - {}\n",
                    yaml_scalar(&format_method_pattern(pat))
                ));
            }
        }
        if !self.rules.exclude.is_empty() {
            out.push_str("    exclude:\n");
            for pat in &self.rules.exclude {
                out.push_str(&format!(
                    "      - {}\n",
                    yaml_scalar(&format_method_pattern(pat))
                ));
            }
        }
        out.push_str(&format!("  skipUnsupported: {}\n", self.skip_unsupported));
        out.push_str(&format!("  skipTrivial: {}\n", self.skip_trivial));
        out.push_str(&format!("  skipHotUi: {}\n", self.skip_hot_ui));
        out.push_str(&format!("  skipThirdParty: {}\n\n", self.skip_third_party));
        out.push_str("dexEncrypt:\n");
        out.push_str(&format!("  enabled: {}\n", self.dex_encrypt_enabled));
        if !self.dex_skip_processes.is_empty() {
            out.push_str("  skipProcesses:\n");
            for proc_name in &self.dex_skip_processes {
                out.push_str(&format!("    - {}\n", yaml_scalar(proc_name)));
            }
        }
        out
    }
```

（注意：若 `Config::parse` 对空 `rules:` 块无子项时的缩进解析有限制，当 `annotations`/`include`/`exclude` 全为空时仅在至少一项非空时输出 `  rules:\n`，或在单测中验证空 `rules:` 块的解析结果并按实际 parser 行为对齐。）

- [ ] **Step 4: 运行全量 `shield-runner` 测试与 clippy**

Run: `cargo test -p shield-runner && cargo clippy -p shield-runner -- -D warnings`
Expected: PASS (含 `to_yaml_round_trip_default_and_full` 全绿，无 clippy 警告)

- [ ] **Step 5: 提交**

```bash
git add crates/shield-runner/src/config.rs
git commit -m "feat(runner): add Config::to_yaml with round-trip tests"
```

---

### Task 2: 抽取 `theme.rs`、`widgets.rs`、`cli_cmd.rs`（含禁用态按钮、路径中间省略+Tooltip+复制、等价 CLI 命令）

**Files:**
- Create: `crates/shield-gui/src/theme.rs`
- Create: `crates/shield-gui/src/widgets.rs`
- Create: `crates/shield-gui/src/cli_cmd.rs`
- Modify: `crates/shield-gui/src/main.rs` (声明 `mod theme; mod widgets; mod cli_cmd;` 并替换为模块导入，删除 `main.rs` 内重复定义的色板与基础小组件)

**Interfaces:**
- Consumes: `gpui_kit::*`, `gpui_kit::component::tooltip::Tooltip`, `shield_runner::config::{Config, Scope}`, `shield_apk::AbiFilter`, `shield_optimize::OptimizeLevel`
- Produces:
  - `theme`: `set_light(bool)`, `is_light() -> bool`, `state_layer(u32, u32, f32) -> u32`, 全套 MD3 token 函数（`bg()`, `sidebar()`, `panel()`, `panel_2()`, `surface_high()`, `inset()`, `border()`, `outline()`, `text()`, `muted()`, `faint()`, `blue()`, `blue_bright()`, `primary_container()`, `on_primary_container()`, `primary_container_soft()`, `selected()`, `on_secondary_container()`, `yellow()`, `warning_container()`, `on_warning_container()`, `soft_text()`, `on_blue()`, `green()`, `success_container()`, `on_success_container()`, `error()`, `error_container()`, `on_error_container()`, `ring_track()`, `disabled_blue()`, `toggle_disabled()`, `toggle_off()`, `knob_disabled()`, `rgba_pick(u32, u32)`）
  - `widgets`: `WhenExt`, `ButtonVariant` (`Primary | Tonal | Outlined | Danger`), `pill_button(id, label, variant, disabled) -> Stateful<Div>`, `card() -> Div`, `toggle(on, disabled) -> Div`, `badge(text, color, bg) -> Div`, `field(value) -> Div`, `ellipsize_middle(&str, usize) -> String`, `path_field(id, label, path, max_chars, on_copy) -> Div`, `icon(&str, u32, f32) -> Svg`, `ring(f32) -> AnyElement`
  - `cli_cmd`: `CliCommandInput`, `shell_quote(&str) -> String`, `build_cli_command(&CliCommandInput) -> String`

- [ ] **Step 1: 创建 `crates/shield-gui/src/theme.rs`（迁出 MD3 色板、state_layer 与 WCAG AA 测试）**

把现有 `main.rs` 第 32–211 行色板逻辑与 `md3_tests` 迁入 `crates/shield-gui/src/theme.rs`，补充 `pub fn set_light(light: bool)` 与 `pub fn is_light() -> bool`，将所有 token 函数标为 `pub`。

- [ ] **Step 2: 创建 `crates/shield-gui/src/cli_cmd.rs`（先含完整单测）**

```rust
//! 等价 `shield-cli protect` 命令构造器（`docs/rfc-gui.md` §2.1、§2.3）。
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
            if scope != Scope::Core || input.scope_override {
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
        let ks_env = input
            .ks_pass_env
            .as_deref()
            .unwrap_or("SHIELD_KS_PASS");
        push_opt(&mut parts, "--ks-pass", &format!("env:{ks_env}"));
        if let Some(key_env) = &input.key_pass_env {
            push_opt(&mut parts, "--key-pass", &format!("env:{key_env}"));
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
        let mut cfg = Config::default();
        cfg.scope = Some(Scope::App);
        cfg.dex_encrypt_enabled = true;
        cfg.optimize = OptimizeLevel::Conservative;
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
        assert!(cmd.contains("--ks-key-alias release"));
        assert!(cmd.contains("--ks-pass env:RELEASE_KS_PASS"));
        assert!(cmd.contains("--key-pass env:RELEASE_KEY_PASS"));
        assert!(cmd.contains("--scope app"));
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
            ..CliCommandInput::default()
        });
        assert!(cmd.contains("--cert /keys/cert.pem"));
        assert!(cmd.contains("--key /keys/key.pem"));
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
    }
}
```

- [ ] **Step 3: 创建 `crates/shield-gui/src/widgets.rs`（迁出基础小组件 + 新增 `pill_button` / `ellipsize_middle` / `path_field` + 单测）**

迁出 `WhenExt`、`card`、`toggle`、`badge`、`field`、`icon`、`ring`，并新增：

```rust
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ButtonVariant {
    Primary,
    Tonal,
    Outlined,
    Danger,
}

pub fn pill_button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    variant: ButtonVariant,
    disabled: bool,
) -> Stateful<Div> {
    let (bg_color, fg_color, border_col, hover_bg) = if disabled {
        (
            theme::disabled_blue(),
            theme::faint(),
            Some(theme::border()),
            theme::disabled_blue(),
        )
    } else {
        match variant {
            ButtonVariant::Primary => (
                theme::blue(),
                theme::on_blue(),
                None,
                theme::state_layer(theme::blue(), theme::on_blue(), 0.08),
            ),
            ButtonVariant::Tonal => (
                theme::selected(),
                theme::on_secondary_container(),
                None,
                theme::state_layer(theme::selected(), theme::on_secondary_container(), 0.08),
            ),
            ButtonVariant::Outlined => (
                theme::panel_2(),
                theme::text(),
                Some(theme::border()),
                theme::state_layer(theme::panel_2(), theme::text(), 0.08),
            ),
            ButtonVariant::Danger => (
                theme::panel_2(),
                theme::error(),
                Some(theme::error()),
                theme::state_layer(theme::panel_2(), theme::error(), 0.10),
            ),
        }
    };
    div()
        .id(id)
        .px(px(14.))
        .py(px(7.))
        .rounded_full()
        .bg(rgb(bg_color))
        .text_color(rgb(fg_color))
        .text_size(px(12.))
        .font_weight(FontWeight::MEDIUM)
        .when(border_col.is_some(), |d| {
            d.border_1().border_color(rgb(border_col.unwrap()))
        })
        .when(!disabled, |d| d.cursor_pointer().hover(move |s| s.bg(rgb(hover_bg))))
        .child(label.into())
}

/// 中间省略长路径：保留首尾可读段（总字符数 <= max_chars）。
pub fn ellipsize_middle(raw: &str, max_chars: usize) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= max_chars || max_chars < 5 {
        return raw.to_string();
    }
    let keep = max_chars - 1;
    let tail = (keep * 3) / 5;
    let head = keep - tail;
    let prefix: String = chars[..head].iter().collect();
    let suffix: String = chars[chars.len() - tail..].iter().collect();
    format!("{prefix}…{suffix}")
}
```

以及带悬浮 `Tooltip` 和复制按钮的 `path_field`（点击复制调用 `cx.write_to_clipboard(ClipboardItem::new_string(full))`）：

```rust
pub fn path_field(
    id: impl Into<ElementId>,
    full_path: &str,
    placeholder: &str,
    max_chars: usize,
) -> Div {
    let has_value = !full_path.is_empty();
    let shown = if has_value {
        ellipsize_middle(full_path, max_chars)
    } else {
        placeholder.to_string()
    };
    let full_for_tip = full_path.to_string();
    let full_for_copy = full_path.to_string();
    let id = id.into();
    let copy_id = SharedString::from(format!("copy-{id:?}"));
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(4.))
        .child(
            div()
                .id(id)
                .flex_1()
                .min_w_0()
                .px(px(9.))
                .py(px(6.))
                .rounded(px(8.))
                .border_1()
                .border_color(rgb(theme::border()))
                .bg(rgb(theme::inset()))
                .text_size(px(12.))
                .text_color(rgb(if has_value {
                    theme::soft_text()
                } else {
                    theme::faint()
                }))
                .whitespace_nowrap()
                .overflow_hidden()
                .when(has_value, |d| {
                    d.tooltip(move |window, cx| {
                        gpui_kit::component::tooltip::Tooltip::new(full_for_tip.clone())
                            .build(window, cx)
                    })
                })
                .child(shown),
        )
        .when(has_value, |d| {
            d.child(
                div()
                    .id(copy_id)
                    .px(px(7.))
                    .py(px(5.))
                    .rounded(px(6.))
                    .border_1()
                    .border_color(rgb(theme::border()))
                    .bg(rgb(theme::panel_2()))
                    .text_size(px(11.))
                    .text_color(rgb(theme::muted()))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(theme::selected())))
                    .on_click(move |_, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(full_for_copy.clone()));
                    })
                    .child("复制"),
            )
        })
}
```

并在 `widgets.rs` 末尾添加 `ellipsize_middle` 单元测试（短字符串原样返回、长路径保留头尾且包含 `…`、多字节中文路径不 panic）。

- [ ] **Step 4: 在 `crates/shield-gui/src/main.rs` 接入 `theme` / `widgets` / `cli_cmd` 并删除重复代码**

把 `main.rs` 中色板与小组件定义替换为 `use theme::*;` 和 `use widgets::*;`。

- [ ] **Step 5: 运行测试与 clippy**

Run: `cargo test -p shield-gui && cargo clippy -p shield-gui -- -D warnings`
Expected: PASS（原有测试 + `cli_cmd::tests` + `widgets::tests` + `theme::md3_tests` 全部通过）

- [ ] **Step 6: 提交**

```bash
git add crates/shield-gui/src/theme.rs crates/shield-gui/src/widgets.rs crates/shield-gui/src/cli_cmd.rs crates/shield-gui/src/main.rs
git commit -m "refactor(gui): extract theme, widgets and cli_cmd modules"
```

---

### Task 3: 抽取 `backend.rs`（APK 元信息解析、运行时探测缓存、Inspect/Verify 结构化解析、原子 YAML 写回）

**Files:**
- Create: `crates/shield-gui/src/backend.rs`
- Modify: `crates/shield-gui/src/main.rs` (声明 `mod backend;` 并替换为调用 `backend::*`)

**Interfaces:**
- Consumes: `crate::settings::GuiSettings`, `shield_runner::{config::Config, inspect_file, verify_file, ProtectReport}`, `shield_apk::{axml::manifest_info, ZipArchive}`, `shield_dex::rules::R8Mapping`
- Produces:
  - `ApkSummary`, `inspect_apk_summary(&Path) -> ApkSummary`
  - `ProbeSource` (`Explicit(PathBuf) | Dist(PathBuf) | Missing`), `RuntimeProbeStatus`, `probe_runtime_status(&GuiSettings) -> RuntimeProbeStatus`
  - `CheckSnapshot`, `compute_diagnostics(&CheckSnapshot) -> Vec<(u8, String)>`
  - `ShldSectionRow`, `ElfAuditRow`, `ParsedInspect`, `ParsedVerify`, `InspectReportView`, `parse_inspect_output(&str) -> ParsedInspect`, `parse_verify_output(&Result<String, String>) -> ParsedVerify`, `run_inspect_and_verify(&Path, Option<&str>, bool) -> InspectReportView`
  - `save_yaml_atomic(&Path, &Config) -> Result<(), String>`
  - `load_signing`, `load_signing_pem`, `load_yaml_config`, `load_r8_mapping`, `list_keystore_aliases`, `probe_bridge_dex`, `probe_native_libraries`, `summarize_report_json`, `file_name`, `default_output`

- [ ] **Step 1: 创建 `crates/shield-gui/src/backend.rs`（含上述全部类型、函数与单元测试）**

核心新增类型与函数实现要点：

1. `inspect_apk_summary(path: &Path) -> ApkSummary`:
   - 读取文件字节，调用 `ZipArchive::parse(&bytes)`；
   - 提取 `dex_count = archive.dex_entries().len()`、`abis = archive.native_abis()`、`has_signing_block = archive.signing_block.is_some()`、`has_existing_payload = archive.entry("assets/shield.dat").is_some()`；
   - 若存在 `AndroidManifest.xml` 条目，按存储/DEFLATE 解压并调用 `manifest_info(&manifest_bytes)` 获取 `package`、`min_sdk_version`、`is_split()`（复用 `shield_apk::ApkWorkspace::open(&bytes)` 若其提供已解压的 `manifest` 字段则直接用，避免手写 DEFLATE 解压）。
   - 解析失败时填充 `parse_error = Some(err.to_string())`，不 panic。

2. `probe_runtime_status(settings: &GuiSettings) -> RuntimeProbeStatus`:
   - 区分 `Explicit(path)`（来自 `settings.bridge_dex` / `settings.native_lib_dir`）、`Dist(path)`（来自随包 `dist/` 或环境变量探测）、`Missing`；
   - 当找到 `native_dir` 时扫描其下含 `libshield.so` 的 ABI 子目录列表（`arm64-v8a` / `armeabi-v7a` / `x86_64` / `x86`），供状态条和诊断按 APK ABI 实时校验缺失项。

3. `parse_inspect_output(&str) -> ParsedInspect` & `parse_verify_output(&Result<String, String>) -> ParsedVerify`:
   - 逐行解析 `entries:`、`dex:`、`abis:`、`signing_block:`、`alignment:`、`payload:`、`warning:`、`shld:`、`elf:` 前缀；
   - 逐行解析 `v2 signers:`、`v3 signers:`、`leaf certificate sha256:`、`alignment:`、`verify: ok`；失败时记录 `ok = false` 与 `error = Some(msg)`。

4. `save_yaml_atomic(path: &Path, config: &Config) -> Result<(), String>`:
   - 创建父目录（如不存在）→ 写入同目录 `.yaml.tmp` → `std::fs::rename` 原子替换目标文件。

5. `#[cfg(test)] mod tests`:
   - `parse_inspect_output_extracts_sections_and_elf`：构造真实格式多行 inspect 输出（含 SHLD 区段、warning、alignment、elf findings），断言所有字段解析准确。
   - `parse_verify_output_handles_ok_and_error`：验证通过（提取 v2/v3 signers 与 cert sha256）与失败分支。
   - `save_yaml_atomic_round_trips`：写入临时目录文件后用 `load_yaml_config` 读回并断言相等。
   - `three_bucket_summary`（从 `main.rs` 迁移）。
   - `diagnostics_detects_missing_pem_and_abi_gap`：验证 PEM 缺私钥报错、选包后缺对应 ABI native 库告警。

- [ ] **Step 2: 在 `crates/shield-gui/src/main.rs` 切换到 `mod backend;` 并删除重复的后台函数**

- [ ] **Step 3: 运行测试与 clippy**

Run: `cargo test -p shield-gui && cargo clippy -p shield-gui -- -D warnings`
Expected: PASS

- [ ] **Step 4: 提交**

```bash
git add crates/shield-gui/src/backend.rs crates/shield-gui/src/main.rs
git commit -m "refactor(gui): extract backend module with APK summary and inspect/verify parsers"
```

---

### Task 4: 定义 `actions.rs`、抽取 `state.rs`（严格八态机与覆盖追踪），并完成模块目录骨架拆分

**Files:**
- Create: `crates/shield-gui/src/actions.rs`
- Create: `crates/shield-gui/src/state.rs`
- Create: `crates/shield-gui/src/chrome.rs`
- Create: `crates/shield-gui/src/modals.rs`
- Create: `crates/shield-gui/src/pages/mod.rs`
- Create: `crates/shield-gui/src/pages/console.rs`
- Create: `crates/shield-gui/src/pages/inspect.rs`
- Create: `crates/shield-gui/src/pages/settings.rs`
- Modify: `crates/shield-gui/src/main.rs` (精简为启动入口、原生菜单、关窗守卫、`--smoke-protect`)

**Interfaces:**
- Consumes: `crate::{theme, widgets, settings, backend, cli_cmd}`
- Produces:
  - `actions`: `Quit`, `OpenApk`, `MountYaml`, `MountMapping`, `PickOutputDir`, `StartProtect`, `CancelProtect`, `CheckConfig`, `ToggleRulesDrawer`, `CopyCliCommand`, `GoConsole`, `GoInspect`, `GoSettings`, `ToggleWarnOnly`, `CloseOverlay`, plus `register_menus_and_keys(cx: &mut gpui_kit::App)`
  - `state`: `Page` (`Console | Inspect | Settings`), `RunState` (8 态), `LogEntry`, `RuleDraft`, `InspectState`, `CloseGuardKind`, `App` 及所有状态转换与后台调度方法（`is_form_locked`, `sync_idle_state`, `elapsed_duration`, `effective_config`, `override_notes`, `validate_rule_pattern`, `validate_annotation_name`, `detect_package_drift`, `build_cli_command_text`, `send_to_inspect`, `start`, `confirm_and_run`, `cancel_run`, `request_close`）

- [ ] **Step 1: 创建 `crates/shield-gui/src/actions.rs`**

```rust
use gpui_kit::*;

actions!(
    shield_gui,
    [
        Quit,
        OpenApk,
        MountYaml,
        MountMapping,
        PickOutputDir,
        StartProtect,
        CancelProtect,
        CheckConfig,
        ToggleRulesDrawer,
        CopyCliCommand,
        GoConsole,
        GoInspect,
        GoSettings,
        ToggleWarnOnly,
        CloseOverlay,
    ]
);

pub fn register_menus_and_keys(cx: &mut gpui_kit::App) {
    cx.bind_keys([
        KeyBinding::new("secondary-q", Quit, None),
        KeyBinding::new("secondary-o", OpenApk, None),
        KeyBinding::new("secondary-r", StartProtect, None),
        KeyBinding::new("secondary-.", CancelProtect, None),
        KeyBinding::new("secondary-shift-k", CheckConfig, None),
        KeyBinding::new("secondary-e", ToggleRulesDrawer, None),
        KeyBinding::new("secondary-shift-c", CopyCliCommand, None),
        KeyBinding::new("secondary-1", GoConsole, None),
        KeyBinding::new("secondary-2", GoInspect, None),
        KeyBinding::new("secondary-3", GoSettings, None),
        KeyBinding::new("secondary-,", GoSettings, None),
        KeyBinding::new("escape", CloseOverlay, None),
    ]);

    cx.set_menus(vec![
        Menu::new("android-shield").items(vec![
            MenuItem::action("全局系统设置…", GoSettings),
            MenuItem::separator(),
            MenuItem::action("退出 android-shield", Quit),
        ]),
        Menu::new("文件").items(vec![
            MenuItem::action("打开 APK…", OpenApk),
            MenuItem::separator(),
            MenuItem::action("挂载项目 YAML…", MountYaml),
            MenuItem::action("挂载 R8 mapping…", MountMapping),
            MenuItem::action("选择输出目录…", PickOutputDir),
        ]),
        Menu::new("操作").items(vec![
            MenuItem::action("开始加固", StartProtect),
            MenuItem::action("终止加固", CancelProtect),
            MenuItem::separator(),
            MenuItem::action("配置检查", CheckConfig),
            MenuItem::action("规则编辑与预览", ToggleRulesDrawer),
            MenuItem::action("复制等价 CLI 命令", CopyCliCommand),
        ]),
        Menu::new("视图").items(vec![
            MenuItem::action("加固控制台", GoConsole),
            MenuItem::action("检查与审计", GoInspect),
            MenuItem::action("全局系统设置", GoSettings),
            MenuItem::separator(),
            MenuItem::action("仅看警告日志", ToggleWarnOnly),
        ]),
    ]);
}
```

- [ ] **Step 2: 创建 `crates/shield-gui/src/state.rs`（含 8 态机、表单锁定、日志列表、规则草稿、InspectState、关窗守卫状态与单测）**

核心状态字段与方法：
- `Page`: 仅 `Console | Inspect | Settings` 三页（彻底删除 `Placeholder`）。
- `RunState`: `Empty | Ready | Confirming | Running | Cancelling | Succeeded | Failed | Cancelled`。
  - `pub fn is_form_locked(self) -> bool { matches!(self, Self::Confirming | Self::Running | Self::Cancelling) }`
  - `pub fn is_active_run(self) -> bool { matches!(self, Self::Running | Self::Cancelling) }`
- `LogEntry { seq: usize, warn: bool, message: String }`，上限 2000 条，附带 `log_scroll: ScrollHandle` 与 `selected_log_seq: Option<usize>`。
- `started: Option<Instant>` + `finished_elapsed: Option<Duration>`：终态写入 `finished_elapsed`，UI 读取 `elapsed_duration()` 永不在完成后继续跳动。
- `last_report: Option<Box<ProtectReport>>`：`GuiEvent::Done` 直接回传完整 `Box<ProtectReport>`。
- `apk_summary: Option<ApkSummary>` 与 `runtime_probe: RuntimeProbeStatus`：后台异步刷新。
- `working_config: Config`（当前控制台生效配置，与 `baseline_config()` 逐字段比对得到 `override_notes()`）：
  - `baseline_config(&self) -> Config`：若挂载了 `yaml_config` 则返回 `yaml_config`，否则返回按 `settings` 构造的默认 `Config`。
  - `override_notes(&self) -> Vec<&'static str>`：比对 `scope`、`vmp_enabled`、`dex_encrypt_enabled`、`optimize`、`abi_filter`、`rules.include`、`rules.exclude`、`rules.annotations`。
  - `discard_config_overrides(&mut self)`：将 `working_config` 还原为 `baseline_config()`。
  - `write_back_yaml(&mut self, cx: &mut Context<Self>)`：已挂载 YAML 直接后台 `save_yaml_atomic`；未挂载时调用 `cx.prompt_for_new_path` 另存为 `shield-config.yaml` 并自动挂载。
- `rules_drawer_open: bool` + 抽屉内 3 个 `Entity<InputState>`（`rule_include_input`、`rule_exclude_input`、`rule_annotation_input`）+ `rule_input_error: Option<String>`。
- `InspectState`: `apk: Option<(PathBuf, u64)>`, `strict_16kb: bool`, `cert_sha256_input: Entity<InputState>`, `running: bool`, `report: Option<InspectReportView>`, `show_raw: bool`, `drag_over: bool`。
- `pending_leave_settings: Option<LeaveTarget>`（`LeaveTarget::Page(Page) | LeaveTarget::CloseWindow`）与 `pending_close_running: bool` + `quit_after_cancel: bool` + `allow_immediate_close: bool`。
- 纯函数单测（放在 `state.rs` `#[cfg(test)] mod tests`）：
  - `eight_state_lock_matrix`：逐一验证 8 个状态的 `is_form_locked()` 与 `is_active_run()`。
  - `override_notes_tracks_all_fields`：修改 `scope`/`vmp`/`dex`/`optimize`/`abi_filter`/`include`/`exclude`/`annotations` 后精准报告差异，还原后为空。
  - `rule_validation_and_package_drift`：验证非法模式拒绝、合法模式通过、包名漂移检测。

- [ ] **Step 3: 将现有渲染代码拆分迁出到 `chrome.rs`、`modals.rs`、`pages/{mod,console,inspect,settings}.rs`，并精简 `main.rs`**

在 `main.rs` 中：
- 调用 `actions::register_menus_and_keys(cx)`；
- 在窗口创建回调内注册 `window.on_window_should_close(cx, ...)`：检查 `App` 的 `allow_immediate_close` / `run_state.is_active_run()` / `settings_dirty()`，需要拦截时设置对应守卫弹窗状态并返回 `false`；
- 在 `App::render` 根 `div()` 挂接全部 `.on_action(cx.listener(...))` 分发器，并处理 `Quit` 走与关窗一致的守卫逻辑（无阻拦时 `cx.quit()`）。
- 保留 `--smoke-protect` 无头入口不变。

- [ ] **Step 4: 运行全量编译、测试与 clippy**

Run: `cargo test -p shield-gui && cargo clippy -p shield-gui -- -D warnings`
Expected: PASS（`main.rs` 精简至 < 250 行，新模块全部编译通过，所有单测全绿）

- [ ] **Step 5: 提交**

```bash
git add crates/shield-gui/src/
git commit -m "refactor(gui): split main.rs into modular architecture with 8-state machine and native menus"
```

---

### Task 5: 完善 `chrome.rs`（极简标题栏 + 3 页侧边栏）与 `modals.rs`（确认弹窗、关窗守卫、规则编辑与 Effective Rules 抽屉）

**Files:**
- Modify: `crates/shield-gui/src/chrome.rs`
- Modify: `crates/shield-gui/src/modals.rs`
- Modify: `crates/shield-gui/src/state.rs` (补充抽屉内添加/删除规则、写回/另存 YAML、状态消息反馈方法)

**Interfaces:**
- Consumes: `crate::{state::*, theme, widgets, backend, actions}`
- Produces:
  - `App::titlebar(&self, cx: &mut Context<Self>) -> Div`（36px 极简标题栏：macOS 红绿灯留位 + 页面名 + 实时状态胶囊 + 快捷复制 CLI 按钮 + 主题提示）
  - `App::sidebar(&self, cx: &mut Context<Self>) -> Div`（仅 3 个真实页：加固控制台 / 检查与审计 / 全局系统设置）
  - `App::confirm_run_modal(&self, cx: &mut Context<Self>) -> Div`
  - `App::leave_settings_modal(&self, cx: &mut Context<Self>) -> Div`（兼容切页与关窗两种离开目标）
  - `App::close_running_modal(&self, cx: &mut Context<Self>) -> Div`
  - `App::rules_drawer(&self, cx: &mut Context<Self>) -> Div`

- [ ] **Step 1: 完善 `crates/shield-gui/src/chrome.rs`**

实现：
- `titlebar`：高度 `px(36.)`，macOS 左侧 `pl(px(78.))`，显示当前页中英文名（`加固控制台` / `检查与审计` / `全局系统设置`），若正在运行显示蓝色胶囊 `运行中 · <阶段>`，若 `busy.is_some()` 显示后台状态胶囊，右侧提供「复制 CLI 命令」小按钮（控制台页可见，点击写入剪贴板并记录短提示 `toast`）。
- `sidebar`：宽度 `px(220.)`，保留 3 项导航，去掉所有占位项；底部展示真实运行环境与快捷提示（`⌘1/2/3 切页`）。

- [ ] **Step 2: 完善 `crates/shield-gui/src/modals.rs`**

1. **`confirm_run_modal`（`RunState::Confirming` 时展示）**：
   - 圆角 28px MD3 对话框，列出：输入 APK（含包名/DEX 数）、输出路径、生效 `scope`、VMP / DEX 加密 / `optimize`、挂载 YAML & R8 mapping、当次覆盖清单（黄色 badge 标出）、签名方式与档案名；
   - 按钮：「返回修改」（切回 `Ready` 并解锁表单）、「确认开始加固」（调用 `execute_run(window, cx)` 进入 `Running`）。
2. **`close_running_modal`（运行中尝试关闭窗口或 `⌘Q` 时展示）**：
   - 说明当前加固正在运行，直接关闭将等待当前阶段边界协作取消且不留半成品；
   - 按钮：「继续运行」（取消拦截）、「终止加固并退出」（触发 `cancel_run` 并设 `quit_after_cancel = true`，在 `GuiEvent::Done` 收到后自动退出）。
3. **`leave_settings_modal`（支持 `LeaveTarget::Page(p)` 与 `LeaveTarget::CloseWindow`）**：
   - 文案与按钮随离开目标动态适配（「保存并离开 / 保存并退出」、「放弃改动 / 放弃并退出」、「取消」）。
4. **`rules_drawer`（宽 `px(540.)` 右侧抽屉）**：
   - 顶部标题「规则编辑与 Effective Rules 预览」+ 关闭按钮 `×`；
   - 中间纵向可滚动区：
     - 3 个规则编辑区块（`include`、`exclude`、`annotations`）：展示现有规则 chips（带 `×` 删除按钮）+ `Input` 输入框 + 「添加」按钮；行内校验错误标红显示；
     - 高级参数行：`optimize`（`off` / `conservative` / `strict`）与 `abiFilter`（`auto` / `arm64-only`）分段选择；
     - **Effective Rules 实时预览卡片**：调用 `self.effective_config().resolve_effective_rules(pkg)`，展示：
       - `rules_source` + `scope` + 包名基线（有 APK 包名显示 `<pkg>.*`，无 APK 显示待解析提示）；
       - 最终生效的 `include` / `exclude` / `annotations` 列表与内置排除说明；
       - `scope: all` 且规则为空时黄色提示「整包选中 `*`」；
       - 触发 `detect_package_drift` 时黄色提示包名漂移告警。
   - 底部固定动作栏：
     - 「放弃改动」（仅当 `override_notes` 非空时启用）；
     - 「写回 YAML」/「另存为 YAML」（已挂载 YAML 时原子写回，未挂载时 `prompt_for_new_path` 另存并挂载）；
     - 「应用并关闭」（保留第 4 层当次覆盖，关闭抽屉）。

- [ ] **Step 3: 运行测试与 clippy**

Run: `cargo test -p shield-gui && cargo clippy -p shield-gui -- -D warnings`
Expected: PASS

- [ ] **Step 4: 提交**

```bash
git add crates/shield-gui/src/chrome.rs crates/shield-gui/src/modals.rs crates/shield-gui/src/state.rs
git commit -m "feat(gui): implement native chrome, guard modals and rules preview drawer"
```

---

### Task 6: 升级 `pages/console.rs` 与 `pages/settings.rs`（控制台全闭环与设置页打磨）

**Files:**
- Modify: `crates/shield-gui/src/pages/console.rs`
- Modify: `crates/shield-gui/src/pages/settings.rs`

**Interfaces:**
- Consumes: `crate::{state::*, theme, widgets::{self, ButtonVariant, path_field, pill_button}, backend::*}`
- Produces: 完整闭环的 `App::console(&self, cx)` 与 `App::settings(&self, cx)` 视图

- [ ] **Step 1: 升级 `crates/shield-gui/src/pages/console.rs`**

逐项落实现有缺口修复与新能力：
1. **五步流程条**：步骤 1–5 的状态文案严格按 `RunState` 与 `current_step` 动态计算（`[已完成]` / `[进行中]` / `[失败]` / `[已取消]` / `[待执行]`），彻底消除写死的 `[待执行]`。
2. **动态依赖与签名状态条**：
   - 左侧展示 `self.runtime_probe` 真实状态（显式配置 / 随包 dist / 未就绪），选 APK 后自动核对 `apk_summary.abis` 与 `runtime_probe.native_abis`，缺失对应 ABI 时标黄明示；
   - 中间签名状态同时识别 `sign_mode == 0`（密钥库）与 `sign_mode == 1`（PEM 证书 + 私钥），缺哪项提示哪项；
   - 右侧放「复制 CLI 命令」快捷按钮。
3. **APK 卡片 + 拖放锁定**：
   - `is_form_locked()` 时忽略拖放高亮与导入、禁用「选择/更换 APK」「配置检查」按钮；
   - 渲染 `apk_summary` 真实信息（包名、`minSdk`、DEX 数、ABI 列表），若是 Split APK 或已含 `assets/shield.dat` 显示黄色警示徽章，解析失败显示红色错误条。
4. **加固范围与 YAML/mapping 卡片**：
   - 使用 `path_field` 展示已挂载 YAML 与 R8 mapping（中间省略 + Tooltip + 复制）；
   - 显示规则数量与精确 `override_notes()` 徽章；
   - 提供「规则编辑与预览」按钮，有当次覆盖时额外显示「写回 YAML」与「放弃改动」按钮；
   - `is_form_locked()` 时锁定 scope 卡片与挂载按钮。
5. **核心防护策略与签名卡片**：
   - 所有开关、模式切换、签名档案 chips、选择密钥库/PEM/列出别名按钮在 `is_form_locked()` 下严格锁定并呈现禁用态；
   - 输出目录展示改用 `path_field`；
   - 删去不可用的营销占位假开关或保留为清晰禁用「规划中」条目（遵守 RFC §1「未实现能力只能以禁用规划中标示，不得可点」）。
6. **右侧执行与监控区**：
   - 进度圆环 + 百分比 + 真实状态文案 + 冻结/实时已耗时（去掉 `预计剩余: --:--`）；
   - 六阶段列表（失败态当前阶段标红 `[失败]`、取消态标黄 `[已取消]`）；
   - **可滚动日志控制台**：`ScrollHandle` 纵向滚动渲染全部过滤后日志（最多 2000 条），工具栏含 `全部` / `警告` chips + 「复制日志」+「清空」；点击任意日志行在底部展开完整详情栏 +「复制此行」；
   - **结构化 `ProtectReport` 结果卡**（当 `last_report.is_some()` 时展示，取代单行摘要胶囊）：
     - 主数字「自有代码虚拟化率」+ 三段色条（自有虚拟化绿 / 自有仅加密蓝 / 自有明文黄，附框架桶数）；
     - 体积拆分（输入 → 输出、净增量、载荷 `shield.dat`、注入 native）；
     - `warnings` 与 `skip_reasons` Top 3（无内容时隐藏）；
     - 快捷按钮：「显示产物」（`cx.reveal_path(&output_path)`）、「送入检查与审计」（`app.send_output_to_inspect(cx)`）、「查看磁盘报告」；
   - 底部操作栏统一使用 `pill_button`（主按钮按 8 态表启用/禁用与切换文案，取消按钮仅 `Running` 可点）。

- [ ] **Step 2: 升级 `crates/shield-gui/src/pages/settings.rs`**

- 路径配置行（默认 YAML、桥接 DEX、native 目录）全部改用 `path_field`（中间省略 + Tooltip + 复制）；
- 工具链探测状态卡片展示真实 `runtime_probe` 来源与完整路径（不再只显示“就绪/未找到”）；
- 底部按钮栏补充「恢复内置默认」（仅更新 `settings_draft = GuiSettings::default()`，需用户显式点「保存设置」才落盘），按钮统一用 `pill_button`。

- [ ] **Step 3: 运行测试与 clippy**

Run: `cargo test -p shield-gui && cargo clippy -p shield-gui -- -D warnings`
Expected: PASS

- [ ] **Step 4: 提交**

```bash
git add crates/shield-gui/src/pages/console.rs crates/shield-gui/src/pages/settings.rs
git commit -m "feat(gui): complete console workbench closure, scrollable logs, structured report and settings polish"
```

---

### Task 7: 实现独立「检查与审计（Inspect & Verify）」功能页（`pages/inspect.rs`）

**Files:**
- Modify: `crates/shield-gui/src/pages/inspect.rs`
- Modify: `crates/shield-gui/src/state.rs` (补齐 `inspect_pick_apk`、`inspect_drop_paths`、`run_inspect_page`、`send_output_to_inspect`)

**Interfaces:**
- Consumes: `crate::{state::*, backend::{InspectReportView, ParsedInspect, ParsedVerify, run_inspect_and_verify}, theme, widgets}`
- Produces: 完整可用的 `App::inspect_page(&self, cx: &mut Context<Self>) -> Stateful<Div>`

- [ ] **Step 1: 在 `state.rs` 补齐 Inspect 页动作**

- `inspect_import_apk(&mut self, path: PathBuf, cx: &mut Context<Self>)`：设置 `inspect.apk`（含文件大小）并立即自动触发 `run_inspect_page(cx)`；
- `send_output_to_inspect(&mut self, cx: &mut Context<Self>)`：若有 `output_path` 且存在，切换到 `Page::Inspect` 并调用 `inspect_import_apk`；
- `run_inspect_page(&mut self, cx: &mut Context<Self>)`：读取 `cert_sha256_input` 与 `strict_16kb`，在后台线程调用 `backend::run_inspect_and_verify(&path, expect_sha256, strict_16kb)`，完成后经 `BgResult::InspectDone(InspectReportView)` 回填 UI 状态（不阻塞主线程）。

- [ ] **Step 2: 实现 `crates/shield-gui/src/pages/inspect.rs`**

布局设计（对齐 MD3 紧凑双栏/上下流式布局，适配 1280×800）：
1. **顶部输入与校验选项卡**（支持整个页面拖放 `.apk`）：
   - 目标 APK 展示（`path_field`）+ 「选择 APK」按钮 + 若控制台已有输入 APK 则提供「载入控制台 APK」按钮；
   - 校验选项行：`strict 16KB` MD3 开关 + 「预期叶子证书 SHA-256（可选）」`Input` 输入框 + 「重新检查与验签」主按钮（运行中禁用并显示「检查中…」）。
2. **结果区（无数据时展示引导空态，有 `InspectReportView` 时渲染 4 张结构化卡片）**：
   - **卡片 1：签名与对齐结论**
     - 绿色/红色结论徽章（`验签通过` / `验签失败`），展示 `v2 signers`、`v3 signers`、叶子证书 SHA-256（每条附「复制指纹」按钮）、对齐结论或具体违规条目；失败时标红显示错误原文。
   - **卡片 2：APK 与 DEX 结构**
     - 包名、`minSdk`、是否 Split APK、条目总数、DEX 列表 chips、原生 ABI chips、签名块状态。
   - **卡片 3：SHLD 载荷与区段明细**
     - 有 `assets/shield.dat` 时展示字节数、压缩方式（非 STORED 标黄告警）、SHLD 版本、区段表（类型 / crypto / offset / raw / enc）；无载荷时标示中性灰「未检测到 SHLD 载荷（未加固 APK）」。
   - **卡片 4：64 位 ELF 16KB 审计**
     - 逐条展示 `.so` 路径与绿色 `通过` 或黄色/红色 findings；无 64 位 STORED `.so` 时显示说明。
   - **底部原始输出折叠区**：可点击「展开/收起原始文本」+ 「复制原始输出」按钮（复制完整 inspect + verify 文本）。

- [ ] **Step 3: 运行测试与 clippy**

Run: `cargo test -p shield-gui && cargo clippy -p shield-gui -- -D warnings`
Expected: PASS

- [ ] **Step 4: 提交**

```bash
git add crates/shield-gui/src/pages/inspect.rs crates/shield-gui/src/state.rs
git commit -m "feat(gui): implement Inspect & Verify workbench page"
```

---

### Task 8: 同步修订 `docs/rfc-gui.md` 与全量验收门禁

**Files:**
- Modify: `docs/rfc-gui.md`

**Interfaces:**
- Consumes: 全部已完成代码与测试输出
- Produces: 与实现 100% 对齐的 `docs/rfc-gui.md` 及全绿验收记录

- [ ] **Step 1: 同步更新 `docs/rfc-gui.md`**

按 RFC 头部要求（“偏离处须先修订本文”）更新：
- §3 信息架构：从「v1 两页 + 顶部文字菜单栏 + 导航规划中占位项」修订为「三页（加固控制台 / 检查与审计 / 全局系统设置）+ 系统原生菜单栏 + 极简标题栏，不保留不可用占位页」；
- §3.1 加固控制台：补充右侧规则编辑与 Effective Rules 预览抽屉、`Config::to_yaml` 原子写回、APK 实时元信息解析、可滚动可展开日志、同源 `ProtectReport` 结构化结果卡与等价 `shield-cli` 命令复制；
- 新增 §3.3「检查与审计（Inspect & Verify）」说明；
- §7 分阶段推进与 §8 验收清单：对照实际代码与自动化测试，勾选已验证通过的项（口令零落盘、八态状态机锁定表、语义色与三桶口径映射、深浅主题 WCAG AA 对比度），保留待实机人工点验的项（IME/文件弹窗/Windows 核显）。

- [ ] **Step 2: 运行全量验证门禁**

依次运行并核对输出：

```bash
cargo test -p shield-runner -p shield-gui
cargo clippy -p shield-runner -p shield-gui -- -D warnings
wc -l crates/shield-gui/src/*.rs crates/shield-gui/src/pages/*.rs
```

Expected:
- `cargo test -p shield-runner -p shield-gui` 全部 PASS（0 failed）
- `cargo clippy -p shield-runner -p shield-gui -- -D warnings` 0 warnings / 0 errors
- `crates/shield-gui/src/main.rs` < 250 行，各模块边界清晰

- [ ] **Step 3: 如本地存在样本 APK 与测试密钥库，执行 `--smoke-protect` 无头冒烟验证**

检查 `samples/` 或测试夹具；如存在可用 APK 与密钥库则运行一次 `cargo run -p shield-gui -- --smoke-protect ...` 确认端到端无头加固链路不回归，否则在验收报告中如实说明。

- [ ] **Step 4: 提交 RFC 更新**

```bash
git add docs/rfc-gui.md
git commit -m "docs(rfc): align rfc-gui with 3-page native desktop architecture and checklist"
```
