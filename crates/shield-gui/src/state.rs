//! GUI 核心状态机（严格 8 态）、配置覆盖追踪、日志列表与后台任务调度。

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::*;
use shield_dex::rules::MethodPattern;
use shield_runner::config::{
    format_method_pattern, AbiFilter, Config, OptimizeLevel, RulesSource, Scope,
};
use shield_runner::{
    run_protect, CancelToken, PipelineEvent, PipelineStep, ProtectReport, ProtectRequest,
};

use crate::backend::{
    self, ApkSummary, CheckSnapshot, InspectReportView, ProbeSource, RuntimeProbeStatus,
};
use crate::cli_cmd::{build_cli_command, CliCommandInput};
use crate::settings::{self, GuiSettings, SigningProfile};

const MAX_LOGS: usize = 2000;

/// 应用主导航（仅三个真实可用页面，不含占位页）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Console,
    Inspect,
    Settings,
}

/// 严格 8 态运行状态机。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunState {
    Empty,
    Ready,
    Confirming,
    Running,
    Cancelling,
    Succeeded,
    Failed,
    Cancelled,
}

impl RunState {
    /// 确认弹窗展示中或流水线执行/取消中时锁定主表单。
    pub fn is_form_locked(self) -> bool {
        matches!(self, Self::Confirming | Self::Running | Self::Cancelling)
    }

    /// 流水线仍在后台线程运行时为 true（关窗前需拦截确认）。
    pub fn is_active_run(self) -> bool {
        matches!(self, Self::Running | Self::Cancelling)
    }
}

/// 未保存设置时尝试离开的目标。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaveTarget {
    Page(Page),
    CloseWindow,
}

/// 当前激活的关窗/离页守卫类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseGuardKind {
    None,
    LeaveSettings(LeaveTarget),
    RunningTask,
}

/// 单条控制台日志。
#[derive(Clone, Debug)]
pub struct LogEntry {
    pub seq: usize,
    pub warn: bool,
    pub error: bool,
    pub message: String,
}

impl LogEntry {
    pub fn level_label(&self) -> &'static str {
        if self.error {
            "ERROR"
        } else if self.warn {
            "WARN"
        } else {
            "INFO"
        }
    }
}

/// 规则抽屉中的三类规则分组。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleKind {
    Include,
    Exclude,
    Annotation,
}

/// 规则抽屉草稿输入状态。
pub struct RuleDraft {
    pub include_input: Entity<InputState>,
    pub exclude_input: Entity<InputState>,
    pub annotation_input: Entity<InputState>,
    pub error: Option<String>,
    pub error_kind: Option<RuleKind>,
}

/// 写回项目 YAML 时的安全策略。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum YamlWriteTarget {
    Overwrite(PathBuf),
    SaveAs,
    BlockUnparseableAndSaveAs(PathBuf),
}

/// 检查与审计页状态。
pub struct InspectState {
    pub apk: Option<(PathBuf, u64)>,
    pub strict_16kb: bool,
    pub cert_sha256_input: Entity<InputState>,
    pub running: bool,
    pub report: Option<InspectReportView>,
    pub show_raw: bool,
    pub drag_over: bool,
}

/// 后台线程完成事件：耗时操作在后台执行，结果回 UI 线程应用。
pub enum BgResult {
    Yaml {
        path: PathBuf,
        result: Result<Config, String>,
    },
    YamlSaved {
        path: PathBuf,
        config: Config,
        result: Result<(), String>,
    },
    Mapping {
        path: PathBuf,
        result: Result<(), String>,
    },
    ApkPicked {
        path: PathBuf,
        size: u64,
        summary: ApkSummary,
        auto_mapping: Option<PathBuf>,
    },
    Aliases(Result<Vec<String>, String>),
    Diagnostics(Vec<(u8, String)>),
    Report {
        lines: Vec<String>,
        log: (bool, String),
    },
}

pub enum GuiEvent {
    Pipeline(PipelineEvent),
    Done(Result<Box<ProtectReport>, String>),
}

pub struct App {
    pub focus_handle: FocusHandle,
    pub page: Page,
    /// 当前控制台生效配置（与 `baseline_config()` 逐字段比对得到覆盖项）。
    pub working_config: Config,
    pub apk: Option<(PathBuf, u64)>,
    pub apk_summary: Option<ApkSummary>,
    pub runtime_probe: RuntimeProbeStatus,
    /// 挂载的项目 YAML 与其解析结果（优先级第 3 层）。
    pub config_yaml: Option<PathBuf>,
    pub yaml_config: Option<Config>,
    pub r8_mapping_path: Option<PathBuf>,
    /// 0 密钥库（JKS/PKCS#12） 1 PEM 证书+私钥。
    pub sign_mode: usize,
    pub keystore: Option<PathBuf>,
    pub pem_cert: Option<PathBuf>,
    pub pem_key: Option<PathBuf>,
    pub aliases: Vec<String>,
    pub alias_status: Option<String>,
    pub alias_input: Entity<InputState>,
    pub ks_pass_input: Entity<InputState>,
    pub key_pass_input: Entity<InputState>,
    /// 签名档案名（控制台内管理：选择/新建/改名/删除/保存）。
    pub profile_name_input: Entity<InputState>,
    /// 口令环境变量名输入（仅名字，可写 env:VAR；口令不落盘）。
    pub ks_env_input: Entity<InputState>,
    pub key_env_input: Entity<InputState>,
    pub output_dir: Option<PathBuf>,
    pub profile_status: Option<String>,
    pub run_state: RunState,
    pub current_step: Option<usize>,
    pub logs: Vec<LogEntry>,
    pub next_log_seq: usize,
    pub log_scroll: ScrollHandle,
    pub selected_log_seq: Option<usize>,
    /// 日志过滤：false=全部，true=仅警告（runner 事件只分 INFO/WARN 两级）。
    pub log_warn_only: bool,
    pub cancel: Option<CancelToken>,
    pub started: Option<Instant>,
    pub finished_elapsed: Option<Duration>,
    pub last_report: Option<Box<ProtectReport>>,
    /// 最近一次已完成运行在执行时是否开启并成功通过 `strict_verify`。
    pub last_report_strict_verified: bool,
    pub result: Option<String>,
    pub output_path: Option<PathBuf>,
    /// 已保存的全局设置（新建任务默认值，优先级第 2 层）。
    pub settings: GuiSettings,
    /// 设置页编辑草稿；与 `settings` 不等即为未保存改动。
    pub settings_draft: GuiSettings,
    pub settings_status: Option<String>,
    /// 设置页有未保存改动时离开页面或关窗，等待三选一确认。
    pub pending_leave_settings: Option<LeaveTarget>,
    /// 任务运行中尝试关窗/退出，等待二选一确认。
    pub pending_close_running: bool,
    /// 用户选择「取消并退出」后，待取消落地即退出进程。
    pub quit_after_cancel: bool,
    /// 已确认放行关窗（绕过 `on_window_should_close` 二次拦截）。
    pub allow_immediate_close: bool,
    pub applied_light: Option<bool>,
    /// 配置检查诊断：(0 通过 / 1 警告 / 2 错误, 文案)。
    pub diagnostics: Vec<(u8, String)>,
    /// 查看报告解析出的三桶摘要行。
    pub report_lines: Vec<String>,
    pub rules_drawer_open: bool,
    pub rules_draft: RuleDraft,
    pub inspect: InspectState,
    /// 后台耗时操作（解析/检查/枚举）进行中标签；Some 时相关按钮禁用。
    pub busy: Option<&'static str>,
    pub busy_gen: u64,
    /// 文件拖入窗口悬停中（APK 投放区高亮）。
    pub drag_over: bool,
    /// 标题栏短提示（例如复制 CLI 命令成功反馈）。
    pub toast: Option<String>,
    toast_gen: u64,
    runtime_probe_gen: u64,
    _subscriptions: Vec<Subscription>,
}

pub fn scope_from_index(idx: usize) -> Scope {
    match idx {
        1 => Scope::App,
        2 => Scope::All,
        _ => Scope::Core,
    }
}

pub fn scope_to_index(scope: Scope) -> usize {
    match scope {
        Scope::Core => 0,
        Scope::App => 1,
        Scope::All => 2,
    }
}

pub fn baseline_config_from(yaml_config: Option<&Config>, settings: &GuiSettings) -> Config {
    match yaml_config {
        Some(cfg) => cfg.clone(),
        None => Config {
            scope: Some(scope_from_index(settings.default_scope)),
            vmp_enabled: true,
            dex_encrypt_enabled: settings.default_dex_encrypt,
            ..Config::default()
        },
    }
}

pub fn override_notes_between(baseline: &Config, working: &Config) -> Vec<&'static str> {
    let mut notes = Vec::new();
    if working.scope != baseline.scope {
        notes.push("scope");
    }
    if working.vmp_enabled != baseline.vmp_enabled {
        notes.push("VMP");
    }
    if working.dex_encrypt_enabled != baseline.dex_encrypt_enabled {
        notes.push("DEX加密");
    }
    if working.optimize != baseline.optimize {
        notes.push("optimize");
    }
    if working.abi_filter != baseline.abi_filter {
        notes.push("abiFilter");
    }
    if working.rules.include != baseline.rules.include {
        notes.push("include");
    }
    if working.rules.exclude != baseline.rules.exclude {
        notes.push("exclude");
    }
    if working.rules.annotations != baseline.rules.annotations {
        notes.push("annotations");
    }
    notes
}

pub fn validate_rule_pattern(raw: &str) -> Result<MethodPattern, String> {
    MethodPattern::parse(raw).map_err(|e| e.to_string())
}

pub fn validate_annotation_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("注解类名不能为空".into());
    }
    if trimmed.chars().any(|c| c.is_whitespace()) {
        return Err("注解类名不能包含空白字符".into());
    }
    if trimmed.contains(['*', '?', '#', '(', ')']) {
        return Err("注解类名不能包含通配符或方法签名字符".into());
    }
    let normalized = shield_dex::rules::normalize_class_name(trimmed);
    if normalized.is_empty()
        || normalized.starts_with('.')
        || normalized.ends_with('.')
        || normalized.contains("..")
    {
        return Err(format!("非法注解类名: {trimmed}"));
    }
    if !normalized
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '$'))
    {
        return Err(format!("注解类名包含非法字符: {trimmed}"));
    }
    Ok(normalized)
}

pub fn add_rule_to_config(
    config: &mut Config,
    kind: RuleKind,
    raw: &str,
) -> Result<String, String> {
    match kind {
        RuleKind::Include | RuleKind::Exclude => {
            let pat = validate_rule_pattern(raw)?;
            let formatted = format_method_pattern(&pat);
            let target = match kind {
                RuleKind::Include => &mut config.rules.include,
                RuleKind::Exclude => &mut config.rules.exclude,
                RuleKind::Annotation => unreachable!(),
            };
            if target.contains(&pat) {
                return Err(format!("规则已存在: {formatted}"));
            }
            target.push(pat);
            Ok(formatted)
        }
        RuleKind::Annotation => {
            let normalized = validate_annotation_name(raw)?;
            if config.rules.annotations.contains(&normalized) {
                return Err(format!("注解规则已存在: {normalized}"));
            }
            config.rules.annotations.push(normalized.clone());
            Ok(normalized)
        }
    }
}

pub fn remove_rule_from_config(
    config: &mut Config,
    kind: RuleKind,
    index: usize,
) -> Option<String> {
    match kind {
        RuleKind::Include => {
            if index < config.rules.include.len() {
                Some(format_method_pattern(&config.rules.include.remove(index)))
            } else {
                None
            }
        }
        RuleKind::Exclude => {
            if index < config.rules.exclude.len() {
                Some(format_method_pattern(&config.rules.exclude.remove(index)))
            } else {
                None
            }
        }
        RuleKind::Annotation => {
            if index < config.rules.annotations.len() {
                Some(config.rules.annotations.remove(index))
            } else {
                None
            }
        }
    }
}

pub fn plan_yaml_write(config_yaml: Option<&Path>, yaml_parsed: bool) -> YamlWriteTarget {
    match (config_yaml, yaml_parsed) {
        (Some(path), true) => YamlWriteTarget::Overwrite(path.to_path_buf()),
        (Some(path), false) => YamlWriteTarget::BlockUnparseableAndSaveAs(path.to_path_buf()),
        (None, _) => YamlWriteTarget::SaveAs,
    }
}

fn pattern_overlaps_package(class_pattern: &str, package: &str) -> bool {
    if class_pattern == "*" {
        return true;
    }
    let prefix = match class_pattern.find(['*', '?']) {
        Some(idx) => &class_pattern[..idx],
        None => class_pattern,
    };
    if prefix.is_empty() {
        return true;
    }
    let pkg_dot = format!("{package}.");
    let prefix_trimmed = prefix.trim_end_matches('.');
    prefix_trimmed == package
        || prefix.starts_with(&pkg_dot)
        || pkg_dot.starts_with(prefix)
}

/// 检查 `working_config.rules.include` 中是否存在与当前 APK 包名明显不重合的规则。
pub fn detect_package_drift(package: Option<&str>, config: &Config) -> Option<String> {
    let pkg = package.map(str::trim).filter(|p| !p.is_empty())?;
    let drifted: Vec<String> = config
        .rules
        .include
        .iter()
        .filter(|pat| !pattern_overlaps_package(&pat.class_pattern, pkg))
        .map(|pat| pat.class_pattern.clone())
        .collect();
    if drifted.is_empty() {
        None
    } else {
        Some(format!(
            "包名漂移: APK 为 {pkg}，以下 include 规则未重合: {}",
            drifted.join("、")
        ))
    }
}

/// 退出作用域时自动清零口令字节，确保未执行的闭包丢弃路径也不会残留明文。
struct SecretBuf(Vec<u8>);

impl Drop for SecretBuf {
    fn drop(&mut self) {
        backend::secure_zero(&mut self.0);
    }
}

pub fn resolve_run_err_outcome(prev: RunState, message: &str) -> (RunState, bool) {
    let is_cancelled = message.trim() == "cancelled";
    let next_state = if prev == RunState::Cancelling || is_cancelled {
        RunState::Cancelled
    } else {
        RunState::Failed
    };
    (next_state, !is_cancelled)
}

pub fn format_elapsed(elapsed: Duration) -> String {
    let secs = elapsed.as_secs();
    format!("{:02}:{:02}", secs / 60, secs % 60)
}

fn summarize_protect_report(report: &ProtectReport, strict_verify: bool) -> String {
    let own = report.coverage.own_methods.max(1);
    let mut text = format!(
        "虚拟化 {} · 自有虚拟化率 {:.1}% · 明文 {} · 载荷 {:.1} KB",
        report.coverage.protected_methods,
        report.coverage.own_virtualized_methods as f64 * 100.0 / own as f64,
        report.coverage.own_plaintext_methods,
        report.sizes.payload_bytes as f64 / 1024.0,
    );
    if strict_verify {
        text.push_str(" · 严格校验通过");
    }
    text
}

impl App {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus_handle = cx.focus_handle();
        let alias_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("别名（单条目可留空）"));
        // 口令框恒掩码：不启用 mask_toggle 显隐开关，无回掩码窗口。
        let ks_pass_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("密钥库口令（仅会话内存）")
                .masked(true)
        });
        let key_pass_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("私钥口令（空=同密钥库）")
                .masked(true)
        });
        let profile_name_input = cx.new(|cx| InputState::new(window, cx).placeholder("档案名"));
        let ks_env_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("ks env:VAR（可选）"));
        let key_env_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("key env:VAR（可选）"));

        let rule_include_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("例: com.example.core.*#sign(*)")
        });
        let rule_exclude_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("例: com.example.ui.*")
        });
        let rule_annotation_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("例: com.example.VmpProtect")
        });
        let subscriptions = [
            (&rule_include_input, RuleKind::Include),
            (&rule_exclude_input, RuleKind::Exclude),
            (&rule_annotation_input, RuleKind::Annotation),
        ]
        .into_iter()
        .map(|(entity, kind)| {
            cx.subscribe_in(entity, window, move |app, _, event: &InputEvent, window, cx| {
                match event {
                    InputEvent::PressEnter { .. } => {
                        app.add_rule_from_draft(kind, window, cx);
                    }
                    InputEvent::Change
                        if app.rules_draft.error_kind == Some(kind) =>
                    {
                        app.rules_draft.error = None;
                        app.rules_draft.error_kind = None;
                        cx.notify();
                    }
                    _ => {}
                }
            })
        })
        .collect();
        let cert_sha256_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("可选：期望证书 SHA-256（十六进制）")
        });

        let page = match std::env::var("SHIELD_GUI_PAGE").as_deref() {
            Ok("settings") => Page::Settings,
            Ok("inspect") => Page::Inspect,
            _ => Page::Console,
        };
        let (mut settings, settings_error) = GuiSettings::load();
        // 截图/冒烟用环境覆盖只影响本次进程，不写回设置文件。
        match std::env::var("SHIELD_GUI_THEME").as_deref() {
            Ok("light") => settings.theme = 1,
            Ok("dark") => settings.theme = 0,
            _ => {}
        }

        let mut logs = vec![LogEntry {
            seq: 0,
            warn: false,
            error: false,
            message: "等待任务开始".into(),
        }];
        let mut next_log_seq = 1;
        let mut push_init_log = |warn: bool, message: String| {
            logs.push(LogEntry {
                seq: next_log_seq,
                warn,
                error: false,
                message,
            });
            next_log_seq += 1;
        };

        // 全局默认 YAML 作为新建任务的项目配置挂载（可清除/更换）。
        let (config_yaml, yaml_config) = match &settings.default_config {
            Some(path) if path.is_file() => match backend::load_yaml_config(path) {
                Ok(config) => {
                    push_init_log(
                        false,
                        format!("已挂载默认项目 YAML: {}", backend::file_name(path)),
                    );
                    (Some(path.clone()), Some(config))
                }
                Err(e) => {
                    push_init_log(true, format!("默认项目 YAML 解析失败: {e}"));
                    (Some(path.clone()), None)
                }
            },
            _ => (None, None),
        };
        let working_config = baseline_config_from(yaml_config.as_ref(), &settings);
        if let Some(error) = settings_error {
            push_init_log(true, error);
        }

        // 上次选中的签名档案启动自动带出；路径失效明示不崩溃。
        let init_profile = settings.active_profile().cloned();
        let mut profile_status = None;
        if let Some(profile) = &init_profile {
            let missing = profile.missing_paths();
            if missing.is_empty() {
                push_init_log(false, format!("已带出签名档案: {}", profile.name));
            } else {
                let msg = format!(
                    "签名档案 {} 路径失效: {}，请重新选择后保存档案",
                    profile.name,
                    missing.join("、")
                );
                push_init_log(true, msg.clone());
                profile_status = Some(msg);
            }
            alias_input.update(cx, |state, cx| {
                state.set_value(profile.alias.clone(), window, cx)
            });
            profile_name_input.update(cx, |state, cx| {
                state.set_value(profile.name.clone(), window, cx)
            });
            ks_env_input.update(cx, |state, cx| {
                state.set_value(
                    profile
                        .ks_pass_env
                        .as_deref()
                        .map(|n| format!("env:{n}"))
                        .unwrap_or_default(),
                    window,
                    cx,
                )
            });
            key_env_input.update(cx, |state, cx| {
                state.set_value(
                    profile
                        .key_pass_env
                        .as_deref()
                        .map(|n| format!("env:{n}"))
                        .unwrap_or_default(),
                    window,
                    cx,
                )
            });
        }

        window.focus(&focus_handle, cx);
        let mut app = Self {
            focus_handle,
            page,
            working_config,
            apk: None,
            apk_summary: None,
            runtime_probe: RuntimeProbeStatus::default(),
            config_yaml,
            yaml_config,
            r8_mapping_path: None,
            sign_mode: init_profile.as_ref().map(|p| p.mode).unwrap_or(0),
            keystore: init_profile.as_ref().and_then(|p| p.keystore.clone()),
            pem_cert: init_profile.as_ref().and_then(|p| p.pem_cert.clone()),
            pem_key: init_profile.as_ref().and_then(|p| p.pem_key.clone()),
            aliases: Vec::new(),
            alias_status: None,
            alias_input,
            ks_pass_input,
            key_pass_input,
            profile_name_input,
            ks_env_input,
            key_env_input,
            output_dir: init_profile.as_ref().and_then(|p| p.output_dir.clone()),
            profile_status,
            run_state: RunState::Empty,
            current_step: None,
            logs,
            next_log_seq,
            log_scroll: ScrollHandle::new(),
            selected_log_seq: None,
            log_warn_only: false,
            cancel: None,
            started: None,
            finished_elapsed: None,
            last_report: None,
            last_report_strict_verified: false,
            result: None,
            output_path: None,
            settings_draft: settings.clone(),
            settings,
            settings_status: None,
            pending_leave_settings: None,
            pending_close_running: false,
            quit_after_cancel: false,
            allow_immediate_close: false,
            applied_light: None,
            diagnostics: Vec::new(),
            report_lines: Vec::new(),
            rules_drawer_open: false,
            rules_draft: RuleDraft {
                include_input: rule_include_input,
                exclude_input: rule_exclude_input,
                annotation_input: rule_annotation_input,
                error: None,
                error_kind: None,
            },
            inspect: InspectState {
                apk: None,
                strict_16kb: false,
                cert_sha256_input,
                running: false,
                report: None,
                show_raw: false,
                drag_over: false,
            },
            busy: None,
            busy_gen: 0,
            drag_over: false,
            toast: None,
            toast_gen: 0,
            runtime_probe_gen: 0,
            _subscriptions: subscriptions,
        };
        app.refresh_runtime_probe(cx);
        app
    }

    pub fn is_form_locked(&self) -> bool {
        self.run_state.is_form_locked()
    }

    pub fn close_guard_kind(&self) -> CloseGuardKind {
        if self.pending_close_running {
            CloseGuardKind::RunningTask
        } else if let Some(target) = self.pending_leave_settings {
            CloseGuardKind::LeaveSettings(target)
        } else {
            CloseGuardKind::None
        }
    }

    pub fn settings_dirty(&self) -> bool {
        self.settings_draft != self.settings
    }

    pub fn scope_index(&self) -> usize {
        self.working_config
            .scope
            .map(scope_to_index)
            .unwrap_or(self.settings.default_scope)
    }

    pub fn sync_idle_state(&mut self) {
        match self.run_state {
            RunState::Empty | RunState::Ready => {
                self.run_state = if self.apk.is_some() {
                    RunState::Ready
                } else {
                    RunState::Empty
                };
            }
            RunState::Confirming
            | RunState::Succeeded
            | RunState::Failed
            | RunState::Cancelled
                if self.apk.is_none() =>
            {
                self.run_state = RunState::Empty;
            }
            _ => {}
        }
    }

    pub fn elapsed_duration(&self) -> Duration {
        if let Some(done) = self.finished_elapsed {
            return done;
        }
        self.started.map(|t| t.elapsed()).unwrap_or(Duration::ZERO)
    }

    pub fn baseline_config(&self) -> Config {
        baseline_config_from(self.yaml_config.as_ref(), &self.settings)
    }

    /// 生效配置：内置默认 < 全局默认 < 项目 YAML < 控制台当次修改。
    pub fn effective_config(&self) -> Config {
        self.working_config.clone()
    }

    pub fn override_notes(&self) -> Vec<&'static str> {
        override_notes_between(&self.baseline_config(), &self.working_config)
    }

    pub fn current_stage_label(&self) -> &'static str {
        if self.run_state == RunState::Cancelling {
            return "取消中";
        }
        self.current_step
            .and_then(|idx| PipelineStep::ALL.get(idx))
            .map(|step| step.label())
            .unwrap_or("准备中")
    }

    pub fn show_toast(&mut self, msg: impl Into<String>, cx: &mut Context<Self>) {
        self.toast_gen += 1;
        let gen = self.toast_gen;
        self.toast = Some(msg.into());
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(2500))
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.toast_gen == gen {
                    app.toast = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub fn discard_config_overrides(&mut self, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        self.working_config = self.baseline_config();
        self.rules_draft.error = None;
        self.rules_draft.error_kind = None;
        self.sync_idle_state();
        self.log(false, "已丢弃控制台当次配置覆盖，回到基线".into());
        cx.notify();
    }

    pub fn add_rule_from_draft(
        &mut self,
        kind: RuleKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.is_form_locked() {
            return;
        }
        let input = match kind {
            RuleKind::Include => self.rules_draft.include_input.clone(),
            RuleKind::Exclude => self.rules_draft.exclude_input.clone(),
            RuleKind::Annotation => self.rules_draft.annotation_input.clone(),
        };
        let raw = input.read(cx).value().to_string();
        match add_rule_to_config(&mut self.working_config, kind, &raw) {
            Ok(added) => {
                input.update(cx, |state, cx| state.set_value("", window, cx));
                self.rules_draft.error = None;
                self.rules_draft.error_kind = None;
                let group = match kind {
                    RuleKind::Include => "include",
                    RuleKind::Exclude => "exclude",
                    RuleKind::Annotation => "annotations",
                };
                self.log(false, format!("已添加 {group} 规则: {added}"));
            }
            Err(err) => {
                self.rules_draft.error = Some(err);
                self.rules_draft.error_kind = Some(kind);
            }
        }
        cx.notify();
    }

    pub fn remove_rule(&mut self, kind: RuleKind, index: usize, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        if let Some(removed) = remove_rule_from_config(&mut self.working_config, kind, index) {
            if self.rules_draft.error_kind == Some(kind) {
                self.rules_draft.error = None;
                self.rules_draft.error_kind = None;
            }
            let group = match kind {
                RuleKind::Include => "include",
                RuleKind::Exclude => "exclude",
                RuleKind::Annotation => "annotations",
            };
            self.log(false, format!("已移除 {group} 规则: {removed}"));
            cx.notify();
        }
    }

    pub fn set_optimize_level(&mut self, level: OptimizeLevel, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        self.working_config.optimize = level;
        cx.notify();
    }

    pub fn set_abi_filter(&mut self, filter: AbiFilter, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        self.working_config.abi_filter = filter;
        cx.notify();
    }

    pub fn close_rules_drawer(&mut self, cx: &mut Context<Self>) {
        self.rules_drawer_open = false;
        self.rules_draft.error = None;
        self.rules_draft.error_kind = None;
        cx.notify();
    }

    pub fn write_back_yaml(&mut self, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        let config = self.working_config.clone();
        let (default_dir, suggested_name, blocked_path) = match plan_yaml_write(
            self.config_yaml.as_deref(),
            self.yaml_config.is_some(),
        ) {
            YamlWriteTarget::Overwrite(path) => {
                self.run_bg("写入项目 YAML 中…", cx, move || BgResult::YamlSaved {
                    result: backend::save_yaml_atomic(&path, &config),
                    path,
                    config,
                });
                return;
            }
            YamlWriteTarget::BlockUnparseableAndSaveAs(broken_path) => {
                let msg = format!(
                    "当前挂载的 {} 解析失败，已阻止覆盖原文件；请另存为新 YAML",
                    backend::file_name(&broken_path)
                );
                self.log(true, msg.clone());
                self.rules_draft.error = Some(msg);
                self.rules_draft.error_kind = None;
                cx.notify();
                let dir = broken_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .or_else(|| {
                        self.apk
                            .as_ref()
                            .and_then(|(p, _)| p.parent().map(Path::to_path_buf))
                    })
                    .or_else(|| std::env::current_dir().ok())
                    .unwrap_or_else(|| PathBuf::from("."));
                (dir, "shield-config-fixed.yaml", Some(broken_path))
            }
            YamlWriteTarget::SaveAs => {
                let dir = self
                    .apk
                    .as_ref()
                    .and_then(|(p, _)| p.parent().map(Path::to_path_buf))
                    .or_else(|| std::env::current_dir().ok())
                    .unwrap_or_else(|| PathBuf::from("."));
                (dir, "shield-config.yaml", None)
            }
        };
        let rx = cx.prompt_for_new_path(&default_dir, Some(suggested_name));
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(path))) = rx.await {
                let path = settings::absolutize(&path);
                let _ = this.update(cx, |app, cx| {
                    if app.is_form_locked() {
                        return;
                    }
                    if blocked_path.as_deref() == Some(path.as_path()) {
                        let msg = "不能直接覆盖解析失败的原 YAML，请另选文件名或先修复原文件".to_string();
                        app.log(true, msg.clone());
                        app.rules_draft.error = Some(msg);
                        app.rules_draft.error_kind = None;
                        cx.notify();
                        return;
                    }
                    app.run_bg("保存项目 YAML 中…", cx, move || BgResult::YamlSaved {
                        result: backend::save_yaml_atomic(&path, &config),
                        path,
                        config,
                    });
                });
            }
        })
        .detach();
    }

    pub fn refresh_runtime_probe(&mut self, cx: &mut Context<Self>) {
        self.runtime_probe_gen += 1;
        let gen = self.runtime_probe_gen;
        let snapshot = self.settings.clone();
        let (tx, rx) = mpsc::channel::<RuntimeProbeStatus>();
        std::thread::spawn(move || {
            let _ = tx.send(backend::probe_runtime_status(&snapshot));
        });
        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(40))
                .await;
            match rx.try_recv() {
                Ok(status) => {
                    let _ = this.update(cx, |app, cx| {
                        if app.runtime_probe_gen == gen {
                            app.runtime_probe = status;
                            cx.notify();
                        }
                    });
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => continue,
                Err(mpsc::TryRecvError::Disconnected) => break,
            }
        })
        .detach();
    }

    /// 耗时操作统一走后台线程 + 40ms 节流回收结果（同流水线事件模式）。
    /// 已有后台操作时拒绝新操作（返回 false），避免结果乱序覆盖。
    pub fn run_bg(
        &mut self,
        label: &'static str,
        cx: &mut Context<Self>,
        work: impl FnOnce() -> BgResult + Send + 'static,
    ) -> bool {
        if let Some(cur) = self.busy {
            self.log(true, format!("{cur}，请等当前操作完成"));
            cx.notify();
            return false;
        }
        self.busy_gen += 1;
        let gen = self.busy_gen;
        self.busy = Some(label);
        cx.notify();
        let (tx, rx) = mpsc::channel::<BgResult>();
        std::thread::spawn(move || {
            let _ = tx.send(work());
        });
        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(40))
                .await;
            match rx.try_recv() {
                Ok(result) => {
                    let _ = this.update(cx, |app, cx| {
                        if app.busy_gen == gen {
                            app.busy = None;
                            app.apply_bg(result, cx);
                        }
                        cx.notify();
                    });
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    let _ = this.update(cx, |app, cx| {
                        if app.busy_gen == gen {
                            app.busy = None;
                            app.log(true, "后台操作异常结束".into());
                        }
                        cx.notify();
                    });
                    break;
                }
            }
        })
        .detach();
        true
    }

    fn apply_bg(&mut self, result: BgResult, cx: &mut Context<Self>) {
        match result {
            BgResult::Yaml { path, result } => self.apply_yaml_result(path, result),
            BgResult::YamlSaved {
                path,
                mut config,
                result,
            } => match result {
                Ok(()) => {
                    let name = backend::file_name(&path);
                    self.log(false, format!("已写入项目 YAML: {name}"));
                    config.rules_source = RulesSource::Config;
                    self.yaml_config = Some(config);
                    self.working_config.rules_source = RulesSource::Config;
                    self.config_yaml = Some(path);
                    self.rules_draft.error = None;
                    self.rules_draft.error_kind = None;
                    self.show_toast(format!("已写入 {name}"), cx);
                }
                Err(e) => {
                    let msg = format!("项目 YAML 写入失败: {e}");
                    self.log(true, msg.clone());
                    self.rules_draft.error = Some(msg);
                    self.rules_draft.error_kind = None;
                }
            },
            BgResult::Mapping { path, result } => match result {
                Ok(()) => {
                    self.log(
                        false,
                        format!("已挂载 R8 mapping: {}", backend::file_name(&path)),
                    );
                    self.r8_mapping_path = Some(path);
                }
                Err(e) => self.log(true, format!("R8 mapping 解析失败，未挂载: {e}")),
            },
            BgResult::ApkPicked {
                path,
                size,
                summary,
                auto_mapping,
            } => {
                if let Some(candidate) = auto_mapping {
                    if self.r8_mapping_path.is_none() {
                        self.log(
                            false,
                            format!("已自动关联 R8 mapping: {}", candidate.display()),
                        );
                        self.r8_mapping_path = Some(settings::absolutize(&candidate));
                    }
                }
                if let Some(err) = &summary.parse_error {
                    self.log(true, format!("APK 元信息解析提示: {err}"));
                }
                if let Some(drift) =
                    detect_package_drift(summary.package_name.as_deref(), &self.working_config)
                {
                    self.log(true, drift);
                }
                self.apk = Some((path, size));
                self.apk_summary = Some(summary);
                self.current_step = None;
                self.result = None;
                self.last_report = None;
                self.last_report_strict_verified = false;
                self.finished_elapsed = None;
                self.run_state = RunState::Ready;
            }
            BgResult::Aliases(result) => match result {
                Ok(aliases) if aliases.is_empty() => {
                    self.aliases = aliases;
                    self.alias_status = Some("密钥库中没有私钥条目".into());
                }
                Ok(aliases) => {
                    self.alias_status = Some(format!("{} 个私钥别名，点击填入", aliases.len()));
                    self.aliases = aliases;
                }
                Err(e) => {
                    self.aliases.clear();
                    self.alias_status = Some(format!("枚举失败: {e}"));
                }
            },
            BgResult::Diagnostics(d) => {
                let errors = d.iter().filter(|(sev, _)| *sev == 2).count();
                let warnings = d.iter().filter(|(sev, _)| *sev == 1).count();
                self.log(
                    errors > 0,
                    format!(
                        "配置检查完成: {errors} 错误 · {warnings} 警告 · {} 通过",
                        d.len() - errors - warnings
                    ),
                );
                self.diagnostics = d;
            }
            BgResult::Report { lines, log } => {
                self.report_lines = lines;
                self.log(log.0, log.1);
            }
        }
    }

    pub fn navigate(&mut self, page: Page, cx: &mut Context<Self>) {
        if self.page == page {
            return;
        }
        if self.page == Page::Settings && page != Page::Settings && self.settings_dirty() {
            self.pending_leave_settings = Some(LeaveTarget::Page(page));
            cx.notify();
            return;
        }
        if page == Page::Settings {
            self.settings_draft = self.settings.clone();
            self.settings_status = None;
        }
        self.page = page;
        cx.notify();
    }

    pub fn complete_leave_settings(
        &mut self,
        save: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(target) = self.pending_leave_settings else {
            return;
        };
        if save {
            if !self.save_settings(cx) {
                return;
            }
        } else {
            self.settings_draft = self.settings.clone();
        }
        self.pending_leave_settings = None;
        match target {
            LeaveTarget::Page(page) => {
                self.page = page;
                cx.notify();
            }
            LeaveTarget::CloseWindow => {
                self.allow_immediate_close = true;
                window.remove_window();
                cx.quit();
            }
        }
    }

    pub fn request_close(&mut self, cx: &mut Context<Self>) -> bool {
        if self.allow_immediate_close {
            return true;
        }
        if self.run_state.is_active_run() {
            self.pending_close_running = true;
            cx.notify();
            return false;
        }
        if self.settings_dirty() {
            self.pending_leave_settings = Some(LeaveTarget::CloseWindow);
            cx.notify();
            return false;
        }
        true
    }

    pub fn request_quit(&mut self, cx: &mut Context<Self>) {
        if self.request_close(cx) {
            cx.quit();
        }
    }

    pub fn close_overlay(&mut self, cx: &mut Context<Self>) {
        if self.pending_close_running {
            self.pending_close_running = false;
            cx.notify();
        } else if self.pending_leave_settings.is_some() {
            self.pending_leave_settings = None;
            cx.notify();
        } else if self.run_state == RunState::Confirming {
            self.cancel_confirm(cx);
        } else if self.rules_drawer_open {
            self.close_rules_drawer(cx);
        }
    }

    pub fn toggle_rules_drawer(&mut self, cx: &mut Context<Self>) {
        if self.rules_drawer_open {
            self.close_rules_drawer(cx);
            return;
        }
        if self.is_form_locked() {
            return;
        }
        self.rules_drawer_open = true;
        cx.notify();
    }

    pub fn save_settings(&mut self, cx: &mut Context<Self>) -> bool {
        // 路径类设置保存时归一化为绝对路径。
        for path in [
            &mut self.settings_draft.default_config,
            &mut self.settings_draft.bridge_dex,
            &mut self.settings_draft.native_lib_dir,
        ]
        .into_iter()
        .flatten()
        {
            *path = settings::absolutize(path);
        }
        for profile in &mut self.settings_draft.signing_profiles {
            for path in [
                &mut profile.keystore,
                &mut profile.pem_cert,
                &mut profile.pem_key,
                &mut profile.output_dir,
            ]
            .into_iter()
            .flatten()
            {
                *path = settings::absolutize(path);
            }
        }
        match self.settings_draft.save() {
            Ok(path) => {
                self.settings = self.settings_draft.clone();
                self.settings_status = Some(format!("已保存到 {}", path.display()));
                self.refresh_runtime_probe(cx);
                cx.notify();
                true
            }
            Err(e) => {
                self.settings_status = Some(e);
                cx.notify();
                false
            }
        }
    }

    pub fn pick_settings_path(&mut self, kind: &'static str, cx: &mut Context<Self>) {
        let directories = kind == "native";
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: !directories,
            directories,
            multiple: false,
            prompt: Some(SharedString::from(match kind {
                "bridge" => "选择桥接 DEX（vmp-bridge.dex）",
                "native" => "选择 native 库目录",
                _ => "选择默认项目配置（shield-config.yaml）",
            })),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(path) = paths.into_iter().next() {
                    let path = settings::absolutize(&path);
                    let _ = this.update(cx, |app, cx| {
                        match kind {
                            "bridge" => app.settings_draft.bridge_dex = Some(path),
                            "native" => app.settings_draft.native_lib_dir = Some(path),
                            _ => app.settings_draft.default_config = Some(path),
                        }
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }

    pub fn apply_profile(
        &mut self,
        profile: &SigningProfile,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.sign_mode = profile.mode;
        self.keystore = profile.keystore.clone();
        self.pem_cert = profile.pem_cert.clone();
        self.pem_key = profile.pem_key.clone();
        self.output_dir = profile.output_dir.clone();
        self.aliases.clear();
        self.alias_status = None;
        self.alias_input.update(cx, |state, cx| {
            state.set_value(profile.alias.clone(), window, cx)
        });
        self.profile_name_input.update(cx, |state, cx| {
            state.set_value(profile.name.clone(), window, cx)
        });
        self.ks_env_input.update(cx, |state, cx| {
            state.set_value(
                profile
                    .ks_pass_env
                    .as_deref()
                    .map(|n| format!("env:{n}"))
                    .unwrap_or_default(),
                window,
                cx,
            )
        });
        self.key_env_input.update(cx, |state, cx| {
            state.set_value(
                profile
                    .key_pass_env
                    .as_deref()
                    .map(|n| format!("env:{n}"))
                    .unwrap_or_default(),
                window,
                cx,
            )
        });
        let missing = profile.missing_paths();
        self.profile_status = if missing.is_empty() {
            Some(format!(
                "已选择签名档案: {}（口令不落盘，运行时输入或 env:VAR）",
                profile.name
            ))
        } else {
            Some(format!(
                "档案 {} 路径失效: {}，重新选择后点保存档案",
                profile.name,
                missing.join("、")
            ))
        };
    }

    pub fn select_profile(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        if self.settings.select_profile(&name) {
            // 选中态持久化；保存失败明示但不阻塞当次使用。
            if let Err(e) = self.settings.save() {
                self.profile_status = Some(format!("档案选中态保存失败: {e}"));
            }
            self.settings_draft.signing_profiles = self.settings.signing_profiles.clone();
            self.settings_draft.active_signing_profile =
                self.settings.active_signing_profile.clone();
            if let Some(profile) = self.settings.active_profile().cloned() {
                self.apply_profile(&profile, window, cx);
            }
        }
        cx.notify();
    }

    /// 控制台当次签名配置保存回档案（同名更新，改名即新档案；
    /// 口令永不写入，只存环境变量名）。
    pub fn save_profile(&mut self, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        let name = self.profile_name_input.read(cx).value().trim().to_string();
        if name.is_empty() {
            self.profile_status = Some("先填档案名再保存".into());
            cx.notify();
            return;
        }
        let ks_env_raw = self.ks_env_input.read(cx).value().to_string();
        let key_env_raw = self.key_env_input.read(cx).value().to_string();
        let ks_pass_env = settings::normalize_env_name(&ks_env_raw);
        let key_pass_env = settings::normalize_env_name(&key_env_raw);
        if (ks_pass_env.is_none() && !ks_env_raw.trim().is_empty())
            || (key_pass_env.is_none() && !key_env_raw.trim().is_empty())
        {
            self.profile_status = Some("口令环境变量名非法（应为 env:VAR 形式）".into());
            cx.notify();
            return;
        }
        let profile = SigningProfile {
            name: name.clone(),
            mode: self.sign_mode,
            keystore: self.keystore.clone(),
            alias: self.alias_input.read(cx).value().trim().to_string(),
            pem_cert: self.pem_cert.clone(),
            pem_key: self.pem_key.clone(),
            output_dir: self.output_dir.clone(),
            ks_pass_env,
            key_pass_env,
        };
        self.settings.upsert_profile(profile);
        match self.settings.save() {
            Ok(_) => {
                self.settings_draft.signing_profiles = self.settings.signing_profiles.clone();
                self.settings_draft.active_signing_profile =
                    self.settings.active_signing_profile.clone();
                self.profile_status = Some(format!(
                    "已保存签名档案: {name}（口令不落盘，下次启动自动带出）"
                ));
            }
            Err(e) => self.profile_status = Some(format!("签名档案保存失败: {e}")),
        }
        cx.notify();
    }

    pub fn new_profile(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        self.sign_mode = 0;
        self.keystore = None;
        self.pem_cert = None;
        self.pem_key = None;
        self.output_dir = None;
        self.aliases.clear();
        self.alias_status = None;
        for input in [
            &self.alias_input,
            &self.profile_name_input,
            &self.ks_env_input,
            &self.key_env_input,
        ] {
            input.update(cx, |state, cx| state.set_value("", window, cx));
        }
        self.profile_status = Some("新建档案：填好签名配置与档案名后点保存档案".into());
        cx.notify();
    }

    pub fn delete_profile(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        let name = self.profile_name_input.read(cx).value().trim().to_string();
        if name.is_empty() || !self.settings.remove_profile(&name) {
            self.profile_status = Some("没有可删除的同名档案".into());
            cx.notify();
            return;
        }
        match self.settings.save() {
            Ok(_) => {
                self.settings_draft.signing_profiles = self.settings.signing_profiles.clone();
                self.settings_draft.active_signing_profile =
                    self.settings.active_signing_profile.clone();
                match self.settings.active_profile().cloned() {
                    Some(profile) => self.apply_profile(&profile, window, cx),
                    None => self.new_profile(window, cx),
                }
                self.profile_status = Some(format!("已删除签名档案: {name}"));
            }
            Err(e) => self.profile_status = Some(format!("签名档案删除保存失败: {e}")),
        }
        cx.notify();
    }

    pub fn pick_output_dir(&mut self, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(SharedString::from("选择输出目录（存入签名档案）")),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(path) = paths.into_iter().next() {
                    let _ = this.update(cx, |app, cx| {
                        if app.is_form_locked() {
                            return;
                        }
                        app.output_dir = Some(settings::absolutize(&path));
                        app.profile_status = Some("输出目录已改，点保存档案后下次自动带出".into());
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }

    /// 口令解析：输入框优先；为空时按档案环境变量名读取（env:VAR，
    /// 与 CLI 同口径）。只返回字节，不记录来源值。
    fn resolve_pass(
        &self,
        input: &Entity<InputState>,
        env_input: &Entity<InputState>,
        cx: &Context<Self>,
    ) -> Vec<u8> {
        let typed = input.read(cx).value().as_bytes().to_vec();
        if !typed.is_empty() {
            return typed;
        }
        match settings::normalize_env_name(&env_input.read(cx).value()) {
            Some(name) => std::env::var_os(&name)
                .map(|v| v.to_string_lossy().as_bytes().to_vec())
                .unwrap_or_default(),
            None => Vec::new(),
        }
    }

    /// 导入 APK（选择器与拖放共用）：文件信息、摘要解析与自动关联 mapping 走后台。
    pub fn import_apk(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        let auto = self.settings.auto_r8_mapping && self.r8_mapping_path.is_none();
        self.run_bg("加载 APK 信息中…", cx, move || {
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let summary = backend::inspect_apk_summary(&path);
            let auto_mapping = if auto {
                path.parent().and_then(|dir| {
                    [dir.join("mapping.txt"), dir.join("../mapping.txt")]
                        .into_iter()
                        .find(|c| c.is_file() && backend::load_r8_mapping(c).is_ok())
                })
            } else {
                None
            };
            BgResult::ApkPicked {
                path,
                size,
                summary,
                auto_mapping,
            }
        });
    }

    /// 窗口文件拖放：只接受 .apk，其余明示拒绝不静默吞。
    pub fn drop_paths(&mut self, paths: &[PathBuf], cx: &mut Context<Self>) {
        self.drag_over = false;
        if self.is_form_locked() {
            return;
        }
        match paths
            .iter()
            .find(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("apk")))
        {
            Some(path) => self.import_apk(path.clone(), cx),
            None => {
                self.log(true, "拖入的文件不是 APK，已忽略".into());
                cx.notify();
            }
        }
    }

    pub fn pick_apk(&mut self, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("选择要加固的 APK")),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(path) = paths.into_iter().next() {
                    let _ = this.update(cx, |app, cx| app.import_apk(path, cx));
                }
            }
        })
        .detach();
    }

    pub fn pick_config_yaml(&mut self, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("选择项目配置（shield-config.yaml）")),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(path) = paths.into_iter().next() {
                    let path = settings::absolutize(&path);
                    let _ = this.update(cx, |app, cx| {
                        if app.is_form_locked() {
                            return;
                        }
                        app.run_bg("解析项目 YAML 中…", cx, move || BgResult::Yaml {
                            result: backend::load_yaml_config(&path),
                            path,
                        });
                    });
                }
            }
        })
        .detach();
    }

    /// 应用后台解析好的 YAML：同步工作配置，覆盖差值归零。
    fn apply_yaml_result(&mut self, path: PathBuf, result: Result<Config, String>) {
        match result {
            Ok(config) => {
                self.log(
                    false,
                    format!(
                        "已挂载项目 YAML: {}（include {} · exclude {} · annotations {}）",
                        backend::file_name(&path),
                        config.rules.include.len(),
                        config.rules.exclude.len(),
                        config.rules.annotations.len(),
                    ),
                );
                if let Some(drift) = detect_package_drift(
                    self.apk_summary
                        .as_ref()
                        .and_then(|s| s.package_name.as_deref()),
                    &config,
                ) {
                    self.log(true, drift);
                }
                self.working_config = config.clone();
                self.yaml_config = Some(config);
                self.config_yaml = Some(path);
            }
            Err(e) => {
                self.log(true, format!("项目 YAML 解析失败，未挂载: {e}"));
            }
        }
        self.sync_idle_state();
    }

    pub fn clear_yaml(&mut self, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        self.config_yaml = None;
        self.yaml_config = None;
        self.working_config = self.baseline_config();
        self.sync_idle_state();
        self.log(false, "已清除项目 YAML，回到全局默认".into());
        cx.notify();
    }

    pub fn pick_r8_mapping(&mut self, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("选择 R8 mapping.txt")),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(path) = paths.into_iter().next() {
                    let path = settings::absolutize(&path);
                    let _ = this.update(cx, |app, cx| {
                        if app.is_form_locked() {
                            return;
                        }
                        app.run_bg("解析 R8 mapping 中…", cx, move || BgResult::Mapping {
                            result: backend::load_r8_mapping(&path).map(|_| ()),
                            path,
                        });
                    });
                }
            }
        })
        .detach();
    }

    pub fn pick_pem(&mut self, cert: bool, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from(if cert {
                "选择 PEM 证书（CERTIFICATE）"
            } else {
                "选择 PEM 私钥（PRIVATE KEY）"
            })),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(path) = paths.into_iter().next() {
                    let path = settings::absolutize(&path);
                    let _ = this.update(cx, |app, cx| {
                        if app.is_form_locked() {
                            return;
                        }
                        if cert {
                            app.pem_cert = Some(path);
                        } else {
                            app.pem_key = Some(path);
                        }
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }

    /// 用当前输入的密钥库口令枚举 alias。口令副本用后清零，
    /// 输入框保留（掩码）以便随后开始加固时取走清空。
    pub fn list_aliases(&mut self, cx: &mut Context<Self>) {
        if self.is_form_locked() || self.busy.is_some() {
            return;
        }
        let Some(keystore) = self.keystore.clone() else {
            self.alias_status = Some("先选择密钥库".into());
            cx.notify();
            return;
        };
        let ks_pass = SecretBuf(self.resolve_pass(&self.ks_pass_input, &self.ks_env_input, cx));
        let key_pass = SecretBuf(self.resolve_pass(&self.key_pass_input, &self.key_env_input, cx));
        if ks_pass.0.is_empty() {
            drop(key_pass);
            drop(ks_pass);
            self.alias_status =
                Some("先输入密钥库口令（或填口令环境变量 env:VAR）再列出别名".into());
            cx.notify();
            return;
        }
        let started = self.run_bg("枚举别名中…", cx, move || {
            let mut ks_pass = ks_pass;
            let mut key_pass = key_pass;
            let result = backend::list_keystore_aliases(&keystore, &mut ks_pass.0, &mut key_pass.0);
            backend::secure_zero(&mut ks_pass.0);
            backend::secure_zero(&mut key_pass.0);
            BgResult::Aliases(result)
        });
        if started {
            self.alias_status = Some("枚举别名中…".into());
            cx.notify();
        }
    }

    pub fn pick_keystore(&mut self, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("选择签名密钥库（JKS / PKCS#12）")),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(path) = paths.into_iter().next() {
                    let _ = this.update(cx, |app, cx| {
                        if app.is_form_locked() {
                            return;
                        }
                        app.keystore = Some(settings::absolutize(&path));
                        app.aliases.clear();
                        app.alias_status = None;
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }

    /// 配置检查：快照输入后在后台校验与探测，不执行加固、不读口令。
    pub fn check_config(&mut self, cx: &mut Context<Self>) {
        let apk_abis = self
            .apk_summary
            .as_ref()
            .map(|s| s.abis.clone())
            .unwrap_or_default();
        let snapshot = CheckSnapshot {
            apk: self.apk.clone(),
            config_yaml: self.config_yaml.clone(),
            yaml_parsed: self.yaml_config.is_some(),
            yaml_include_empty: self.working_config.rules.include.is_empty()
                && self.working_config.rules.annotations.is_empty(),
            r8_mapping_path: self.r8_mapping_path.clone(),
            scope: self.scope_index(),
            sign_mode: self.sign_mode,
            keystore: self.keystore.clone(),
            pem_cert: self.pem_cert.clone(),
            pem_key: self.pem_key.clone(),
            dex_encrypt: self.working_config.dex_encrypt_enabled,
            vmp: self.working_config.vmp_enabled,
            settings: self.settings.clone(),
            apk_abis,
        };
        self.run_bg("配置检查中…", cx, move || {
            BgResult::Diagnostics(backend::compute_diagnostics(&snapshot))
        });
    }

    /// 查看报告：后台读取输出目录旁的 report.json，展示三桶摘要。
    pub fn view_report(&mut self, cx: &mut Context<Self>) {
        let candidates: Vec<PathBuf> = [
            self.output_path
                .as_ref()
                .and_then(|p| p.parent().map(|d| d.join("report.json"))),
            self.apk
                .as_ref()
                .and_then(|(p, _)| p.parent().map(|d| d.join("report.json"))),
            self.output_dir.as_ref().map(|d| d.join("report.json")),
        ]
        .into_iter()
        .flatten()
        .collect();
        self.run_bg("读取报告中…", cx, move || {
            let found = candidates.iter().find(|p| p.is_file());
            match found {
                Some(path) => match std::fs::read_to_string(path) {
                    Ok(text) => BgResult::Report {
                        lines: backend::summarize_report_json(&text),
                        log: (false, format!("已读取报告: {}", path.display())),
                    },
                    Err(e) => BgResult::Report {
                        lines: vec![format!("报告读取失败: {e}")],
                        log: (true, format!("报告读取失败: {e}")),
                    },
                },
                None => BgResult::Report {
                    lines: vec!["未找到 report.json：先完成一次加固并开启自动导出".into()],
                    log: (true, "未找到 report.json".into()),
                },
            }
        });
    }

    pub fn build_cli_command_text(&self, cx: &Context<Self>) -> String {
        let baseline = self.baseline_config();
        let output_apk = self.apk.as_ref().map(|(input, _)| {
            let def = backend::default_output(input);
            match &self.output_dir {
                Some(dir) => dir.join(backend::file_name(&def)),
                None => def,
            }
        });
        let bridge_dex = match &self.runtime_probe.bridge_source {
            ProbeSource::Explicit(p) => Some(p.clone()),
            _ => self.settings.bridge_dex.clone(),
        };
        let native_lib_dir = match &self.runtime_probe.native_source {
            ProbeSource::Explicit(p) => Some(p.clone()),
            _ => self.settings.native_lib_dir.clone(),
        };
        build_cli_command(&CliCommandInput {
            input_apk: self.apk.as_ref().map(|(p, _)| p.clone()),
            output_apk,
            config_yaml: self.config_yaml.clone(),
            r8_mapping: self.r8_mapping_path.clone(),
            sign_mode: self.sign_mode,
            keystore: self.keystore.clone(),
            alias: self.alias_input.read(cx).value().trim().to_string(),
            pem_cert: self.pem_cert.clone(),
            pem_key: self.pem_key.clone(),
            ks_pass_env: settings::normalize_env_name(&self.ks_env_input.read(cx).value()),
            key_pass_env: settings::normalize_env_name(&self.key_env_input.read(cx).value()),
            bridge_dex,
            native_lib_dir,
            effective: self.working_config.clone(),
            include_override: self.working_config.rules.include != baseline.rules.include,
            exclude_override: self.working_config.rules.exclude != baseline.rules.exclude,
            scope_override: self.working_config.scope != baseline.scope,
            dex_override: self.working_config.dex_encrypt_enabled != baseline.dex_encrypt_enabled,
            optimize_override: self.working_config.optimize != baseline.optimize,
        })
    }

    pub fn copy_cli_command(&mut self, cx: &mut Context<Self>) {
        let cmd = self.build_cli_command_text(cx);
        cx.write_to_clipboard(ClipboardItem::new_string(cmd));
        self.log(false, "已复制等价 CLI 命令（不含口令）".into());
        self.show_toast("已复制 CLI 命令", cx);
    }

    pub fn inspect_import_apk(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if self.inspect.running {
            self.show_toast("检查与审计正在执行中，请稍候", cx);
            return;
        }
        let path = settings::absolutize(&path);
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        self.inspect.apk = Some((path, size));
        self.inspect.report = None;
        self.run_inspect_page(cx);
    }

    pub fn inspect_pick_apk(&mut self, cx: &mut Context<Self>) {
        if self.inspect.running {
            return;
        }
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("选择要检查审计的 APK")),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(path) = paths.into_iter().next() {
                    let _ = this.update(cx, |app, cx| app.inspect_import_apk(path, cx));
                }
            }
        })
        .detach();
    }

    /// 检查与审计页文件拖放：仅接受 `.apk`，其余明示反馈不静默忽略。
    pub fn inspect_drop_paths(&mut self, paths: &[PathBuf], cx: &mut Context<Self>) {
        self.inspect.drag_over = false;
        if self.inspect.running {
            self.show_toast("检查与审计正在执行中，请稍候", cx);
            return;
        }
        match paths
            .iter()
            .find(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("apk")))
        {
            Some(path) => self.inspect_import_apk(path.clone(), cx),
            None => {
                self.log(true, "检查与审计页：拖入的文件不是 APK，已忽略".into());
                self.show_toast("拖入的文件不是 APK，已忽略", cx);
            }
        }
    }

    pub fn send_output_to_inspect(&mut self, cx: &mut Context<Self>) {
        let Some(path) = self.output_path.clone() else {
            return;
        };
        if !path.is_file() {
            let msg = format!("输出 APK 不存在，无法送入检查与审计: {}", path.display());
            self.log(true, msg);
            self.show_toast("输出 APK 不存在", cx);
            return;
        }
        if self.inspect.running {
            self.show_toast("检查与审计正在执行中，请稍候", cx);
            return;
        }
        self.navigate(Page::Inspect, cx);
        if self.page == Page::Inspect {
            self.inspect_import_apk(path, cx);
        }
    }

    pub fn run_inspect_page(&mut self, cx: &mut Context<Self>) {
        if self.inspect.running {
            return;
        }
        let Some((path, _)) = self.inspect.apk.clone() else {
            return;
        };
        let strict_16kb = self.inspect.strict_16kb;
        let expect_sha = self
            .inspect
            .cert_sha256_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        self.inspect.running = true;
        cx.notify();
        let (tx, rx) = mpsc::channel::<InspectReportView>();
        std::thread::spawn(move || {
            let expect = if expect_sha.is_empty() {
                None
            } else {
                Some(expect_sha.as_str())
            };
            let _ = tx.send(backend::run_inspect_and_verify(&path, expect, strict_16kb));
        });
        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(40))
                .await;
            match rx.try_recv() {
                Ok(report) => {
                    let _ = this.update(cx, |app, cx| {
                        app.inspect.running = false;
                        app.inspect.report = Some(report);
                        cx.notify();
                    });
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    let _ = this.update(cx, |app, cx| {
                        app.inspect.running = false;
                        app.show_toast("检查与审计后台任务异常结束", cx);
                    });
                    break;
                }
            }
        })
        .detach();
    }

    pub fn clear_logs(&mut self, cx: &mut Context<Self>) {
        self.logs.clear();
        self.selected_log_seq = None;
        cx.notify();
    }

    pub fn copy_visible_logs(&mut self, cx: &mut Context<Self>) {
        let lines: Vec<String> = self
            .logs
            .iter()
            .filter(|e| !self.log_warn_only || e.warn)
            .map(|e| format!("[{}] {}", e.level_label(), e.message))
            .collect();
        if lines.is_empty() {
            return;
        }
        let count = lines.len();
        cx.write_to_clipboard(ClipboardItem::new_string(lines.join("\n")));
        self.show_toast(format!("已复制 {count} 条日志"), cx);
    }

    pub fn copy_single_log(&mut self, seq: usize, cx: &mut Context<Self>) {
        let Some(entry) = self.logs.iter().find(|e| e.seq == seq) else {
            return;
        };
        let text = format!("[{}] {}", entry.level_label(), entry.message);
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.show_toast("已复制日志行", cx);
    }

    pub fn log(&mut self, warn: bool, message: String) {
        self.push_log(warn, false, message);
    }

    pub fn log_error(&mut self, message: String) {
        self.push_log(true, true, message);
    }

    fn push_log(&mut self, warn: bool, error: bool, message: String) {
        let entry = LogEntry {
            seq: self.next_log_seq,
            warn,
            error,
            message,
        };
        self.next_log_seq += 1;
        self.logs.push(entry);
        if self.logs.len() > MAX_LOGS {
            self.logs.drain(..self.logs.len() - MAX_LOGS);
        }
        self.log_scroll.scroll_to_bottom();
    }

    pub fn start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_form_locked() {
            return;
        }
        if let Some(label) = self.busy {
            self.log(true, format!("{label}，请等当前操作完成再开始加固"));
            cx.notify();
            return;
        }
        let Some((input, _)) = self.apk.clone() else {
            self.run_state = RunState::Empty;
            self.log(true, "未选择 APK".into());
            cx.notify();
            return;
        };
        if self.sign_mode == 0 && self.keystore.is_none() {
            self.log(true, "未选择签名密钥库（JKS / PKCS#12）".into());
            cx.notify();
            return;
        }
        if self.sign_mode == 1 && (self.pem_cert.is_none() || self.pem_key.is_none()) {
            self.log(true, "PEM 签名需要同时选择证书与私钥文件".into());
            cx.notify();
            return;
        }
        if self.settings.confirm_before_run {
            let output_name = backend::file_name(&match &self.output_dir {
                Some(dir) => dir.join(backend::file_name(&backend::default_output(&input))),
                None => backend::default_output(&input),
            });
            let notes = self.override_notes();
            self.run_state = RunState::Confirming;
            self.rules_drawer_open = false;
            self.rules_draft.error = None;
            self.rules_draft.error_kind = None;
            self.log(
                false,
                format!(
                    "运行前确认: scope={} VMP={} DEX加密={} YAML={} mapping={} 当次覆盖={} 输出={}",
                    ["core", "app", "all"][self.scope_index()],
                    if self.working_config.vmp_enabled { "开" } else { "关" },
                    if self.working_config.dex_encrypt_enabled { "开" } else { "关" },
                    self.config_yaml
                        .as_ref()
                        .map(|p| backend::file_name(p))
                        .unwrap_or_else(|| "无".into()),
                    self.r8_mapping_path
                        .as_ref()
                        .map(|p| backend::file_name(p))
                        .unwrap_or_else(|| "无".into()),
                    if notes.is_empty() {
                        "无".to_string()
                    } else {
                        notes.join("/")
                    },
                    output_name,
                ),
            );
            cx.notify();
            return;
        }
        self.launch_protect(window, cx);
    }

    pub fn confirm_and_run(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.run_state != RunState::Confirming {
            return;
        }
        self.launch_protect(window, cx);
    }

    pub fn cancel_confirm(&mut self, cx: &mut Context<Self>) {
        if self.run_state == RunState::Confirming {
            self.run_state = if self.apk.is_some() {
                RunState::Ready
            } else {
                RunState::Empty
            };
            cx.notify();
        }
    }

    fn launch_protect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((input, _)) = self.apk.clone() else {
            self.run_state = RunState::Empty;
            cx.notify();
            return;
        };
        let keystore = self.keystore.clone();
        let pem_cert = self.pem_cert.clone();
        let pem_key = self.pem_key.clone();
        let sign_mode = self.sign_mode;
        let alias = self.alias_input.read(cx).value().trim().to_string();
        let ks_pass = SecretBuf(self.resolve_pass(&self.ks_pass_input, &self.ks_env_input, cx));
        let key_pass = SecretBuf(self.resolve_pass(&self.key_pass_input, &self.key_env_input, cx));
        // 口令只进会话内存：取走后立即清空输入框，不落盘、不进日志。
        self.ks_pass_input
            .update(cx, |state, cx| state.set_value("", window, cx));
        self.key_pass_input
            .update(cx, |state, cx| state.set_value("", window, cx));
        if sign_mode == 0 && ks_pass.0.is_empty() {
            drop(key_pass);
            drop(ks_pass);
            self.run_state = RunState::Ready;
            self.log(
                true,
                "密钥库口令为空（输入口令或填环境变量 env:VAR）".into(),
            );
            cx.notify();
            return;
        }
        let output = match &self.output_dir {
            Some(dir) => dir.join(backend::file_name(&backend::default_output(&input))),
            None => backend::default_output(&input),
        };
        let config = self.effective_config();
        let r8_mapping_path = self.r8_mapping_path.clone();
        let auto_export = self.settings.auto_export_report;
        let strict_verify = self.settings.strict_verify;
        let run_settings = self.settings.clone();
        let cancel = CancelToken::default();
        self.cancel = Some(cancel.clone());
        self.run_state = RunState::Running;
        self.rules_drawer_open = false;
        self.rules_draft.error = None;
        self.rules_draft.error_kind = None;
        self.pending_close_running = false;
        self.quit_after_cancel = false;
        self.current_step = None;
        self.result = None;
        self.last_report = None;
        self.last_report_strict_verified = false;
        self.output_path = Some(output.clone());
        self.started = Some(Instant::now());
        self.finished_elapsed = None;
        self.logs.clear();
        self.selected_log_seq = None;
        self.log(false, format!("开始加固: {}", backend::file_name(&input)));
        cx.notify();

        let (tx, rx) = mpsc::channel::<GuiEvent>();
        std::thread::spawn(move || {
            let send = |event: GuiEvent| {
                let _ = tx.send(event);
            };
            let mut ks_pass = ks_pass;
            let mut key_pass = key_pass;
            let signing = if sign_mode == 1 {
                match (pem_cert.as_deref(), pem_key.as_deref()) {
                    (Some(cert), Some(key)) => {
                        backend::load_signing_pem(cert, key, &mut key_pass.0)
                    }
                    _ => Err("PEM 签名需要同时选择证书与私钥文件".into()),
                }
            } else {
                match keystore.as_deref() {
                    Some(ks) => backend::load_signing(ks, &mut ks_pass.0, &mut key_pass.0, &alias),
                    None => Err("未选择签名密钥库（JKS / PKCS#12）".into()),
                }
            };
            backend::secure_zero(&mut ks_pass.0);
            backend::secure_zero(&mut key_pass.0);
            let signing = match signing {
                Ok(key) => key,
                Err(e) => {
                    send(GuiEvent::Done(Err(format!("签名材料加载失败: {e}"))));
                    return;
                }
            };
            let bridge_dex = backend::probe_bridge_dex(&run_settings);
            let native_libraries = backend::probe_native_libraries(&run_settings);
            let apk_abis = backend::inspect_apk_summary(&input).abis;
            let expected_pepper = shield_runner::pipeline::private_pepper_digest();
            match backend::preflight_runtime(
                config.dex_encrypt_enabled || config.vmp_enabled,
                bridge_dex.as_deref(),
                &native_libraries,
                &apk_abis,
                &run_settings,
                &expected_pepper,
            ) {
                Ok(warnings) => {
                    for w in warnings {
                        send(GuiEvent::Pipeline(PipelineEvent::Log {
                            warn: true,
                            message: w,
                        }));
                    }
                }
                Err(msg) => {
                    send(GuiEvent::Done(Err(msg)));
                    return;
                }
            }
            let dir = output.parent().map(|d| d.to_path_buf());
            let request = ProtectRequest {
                input_apk: input,
                output_apk: output,
                report_path: if auto_export {
                    dir.as_ref().map(|d| d.join("report.json"))
                } else {
                    None
                },
                mapping_path: if auto_export {
                    dir.as_ref().map(|d| d.join("vmp-mapping.txt"))
                } else {
                    None
                },
                config,
                r8_mapping: match &r8_mapping_path {
                    Some(path) => match backend::load_r8_mapping(path) {
                        Ok(mapping) => Some(mapping),
                        Err(e) => {
                            send(GuiEvent::Done(Err(format!("R8 mapping 解析失败: {e}"))));
                            return;
                        }
                    },
                    None => None,
                },
                bridge_dex,
                native_libraries,
            };
            let tx_events = tx.clone();
            let result = run_protect(&request, &signing, &cancel, &mut |event| {
                let _ = tx_events.send(GuiEvent::Pipeline(event));
            });
            let result = result.and_then(|report| {
                if strict_verify {
                    shield_runner::verify_file(&request.output_apk, None, true).map_err(|e| {
                        shield_runner::RunnerError::Pipeline(
                            shield_runner::pipeline::PipelineError::Message(format!(
                                "严格校验失败: {e}"
                            )),
                        )
                    })?;
                }
                Ok(report)
            });
            send(GuiEvent::Done(
                result.map(Box::new).map_err(|e| e.to_string()),
            ));
        });

        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(40))
                .await;
            let mut events = Vec::new();
            let mut disconnected = false;
            loop {
                match rx.try_recv() {
                    Ok(event) => events.push(event),
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
            let saw_done = events.iter().any(|e| matches!(e, GuiEvent::Done(_)));
            if disconnected && !saw_done {
                events.push(GuiEvent::Done(Err("加固后台线程异常结束".into())));
            }
            let done = this.update(cx, |app, cx| {
                let mut finished = false;
                let mut should_quit = false;
                for event in events {
                    match event {
                        GuiEvent::Pipeline(PipelineEvent::StepStarted(step)) => {
                            app.current_step = PipelineStep::ALL.iter().position(|s| *s == step);
                            app.log(false, format!("[RUNNING] {}", step.label()));
                        }
                        GuiEvent::Pipeline(PipelineEvent::Progress { step, done, total }) => {
                            app.log(false, format!("{} {done}/{total}", step.label()));
                        }
                        GuiEvent::Pipeline(PipelineEvent::Log { warn, message }) => {
                            app.log(warn, backend::format_gui_elf_warning(&message));
                        }
                        GuiEvent::Pipeline(PipelineEvent::Finished) => {
                            app.log(false, "流水线完成".into());
                        }
                        GuiEvent::Pipeline(PipelineEvent::Failed(message)) => {
                            app.log(true, message);
                        }
                        GuiEvent::Pipeline(PipelineEvent::Cancelled) => {
                            app.log(true, "已取消，未写出半成品".into());
                        }
                        GuiEvent::Done(Ok(report)) => {
                            app.run_state = RunState::Succeeded;
                            app.finished_elapsed = app.started.map(|t| t.elapsed());
                            app.current_step = Some(PipelineStep::ALL.len());
                            app.result = Some(summarize_protect_report(&report, strict_verify));
                            app.last_report = Some(report);
                            app.last_report_strict_verified = strict_verify;
                            finished = true;
                        }
                        GuiEvent::Done(Err(message)) => {
                            app.finished_elapsed = app.started.map(|t| t.elapsed());
                            let (next_state, should_log) =
                                resolve_run_err_outcome(app.run_state, &message);
                            app.run_state = next_state;
                            if should_log {
                                app.log_error(backend::format_gui_runtime_error(&message));
                            }
                            finished = true;
                        }
                    }
                }
                if finished {
                    app.cancel = None;
                    app.pending_close_running = false;
                    if app.quit_after_cancel {
                        app.quit_after_cancel = false;
                        app.allow_immediate_close = true;
                        should_quit = true;
                    }
                }
                cx.notify();
                if should_quit {
                    cx.quit();
                }
                finished
            });
            match done {
                Ok(true) | Err(_) => break,
                Ok(false) if saw_done || disconnected => break,
                Ok(false) => continue,
            }
        })
        .detach();
    }

    pub fn cancel_run(&mut self, cx: &mut Context<Self>) {
        if self.run_state == RunState::Running {
            if let Some(cancel) = &self.cancel {
                cancel.cancel();
            }
            self.run_state = RunState::Cancelling;
            self.log(true, "已请求取消，等待当前阶段边界停机".into());
            cx.notify();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        add_rule_to_config, detect_package_drift, override_notes_between, plan_yaml_write,
        remove_rule_from_config, resolve_run_err_outcome, validate_annotation_name,
        validate_rule_pattern, RuleKind, RunState, YamlWriteTarget,
    };
    use shield_dex::rules::MethodPattern;
    use shield_runner::config::{AbiFilter, Config, OptimizeLevel, Scope};
    use std::path::Path;

    #[test]
    fn eight_state_lock_matrix() {
        let cases = [
            (RunState::Empty, false, false),
            (RunState::Ready, false, false),
            (RunState::Confirming, true, false),
            (RunState::Running, true, true),
            (RunState::Cancelling, true, true),
            (RunState::Succeeded, false, false),
            (RunState::Failed, false, false),
            (RunState::Cancelled, false, false),
        ];
        for (state, locked, active) in cases {
            assert_eq!(state.is_form_locked(), locked, "{state:?} lock mismatch");
            assert_eq!(state.is_active_run(), active, "{state:?} active mismatch");
        }
    }

    #[test]
    fn override_notes_tracks_all_fields() {
        let base = Config::default();
        let mut working = base.clone();
        assert!(override_notes_between(&base, &working).is_empty());

        working.scope = Some(Scope::App);
        assert_eq!(override_notes_between(&base, &working), vec!["scope"]);

        working.vmp_enabled = false;
        working.dex_encrypt_enabled = true;
        working.optimize = OptimizeLevel::Conservative;
        working.abi_filter = AbiFilter::Arm64Only;
        working
            .rules
            .include
            .push(MethodPattern::parse("com.demo.core.*").unwrap());
        working
            .rules
            .exclude
            .push(MethodPattern::parse("com.demo.ui.*").unwrap());
        working.rules.annotations.push("com.demo.Protect".into());

        assert_eq!(
            override_notes_between(&base, &working),
            vec![
                "scope",
                "VMP",
                "DEX加密",
                "optimize",
                "abiFilter",
                "include",
                "exclude",
                "annotations",
            ]
        );

        working = base.clone();
        assert!(override_notes_between(&base, &working).is_empty());
    }

    #[test]
    fn rule_validation_and_package_drift() {
        assert!(validate_rule_pattern("").is_err());
        assert!(validate_rule_pattern("#sign(*)").is_err());
        assert!(validate_rule_pattern("com.demo.Foo#").is_err());
        assert!(validate_rule_pattern("com.demo.Foo#bar(I").is_err());
        assert!(validate_rule_pattern("com.demo.Foo#bar(I)Z").is_ok());
        assert!(validate_rule_pattern("com.demo.core.*").is_ok());

        assert!(validate_annotation_name("").is_err());
        assert!(validate_annotation_name("com.demo.*").is_err());
        assert!(validate_annotation_name("com..Foo").is_err());
        assert!(validate_annotation_name("com.demo.VmpProtect").is_ok());
        assert_eq!(
            validate_annotation_name("Lcom/demo/VmpProtect;").unwrap(),
            "com.demo.VmpProtect"
        );

        let mut cfg = Config::default();
        cfg.rules
            .include
            .push(MethodPattern::parse("com.demo.app.crypto.*").unwrap());
        assert!(detect_package_drift(Some("com.demo.app"), &cfg).is_none());

        cfg.rules
            .exclude
            .push(MethodPattern::parse("okhttp3.*").unwrap());
        assert!(detect_package_drift(Some("com.demo.app"), &cfg).is_none());

        cfg.rules
            .include
            .push(MethodPattern::parse("com.other.legacy.*").unwrap());
        let drift = detect_package_drift(Some("com.demo.app"), &cfg).unwrap();
        assert!(drift.contains("com.demo.app"));
        assert!(drift.contains("com.other.legacy.*"));
    }

    #[test]
    fn resolve_run_err_logs_non_cancel_errors_while_cancelling() {
        assert_eq!(
            resolve_run_err_outcome(RunState::Running, "io error"),
            (RunState::Failed, true)
        );
        assert_eq!(
            resolve_run_err_outcome(RunState::Running, "cancelled"),
            (RunState::Cancelled, false)
        );
        assert_eq!(
            resolve_run_err_outcome(RunState::Cancelling, "cancelled"),
            (RunState::Cancelled, false)
        );
        assert_eq!(
            resolve_run_err_outcome(RunState::Cancelling, "签名材料加载失败: bad password"),
            (RunState::Cancelled, true)
        );
        assert_eq!(
            resolve_run_err_outcome(RunState::Running, "io error: request cancelled by peer"),
            (RunState::Failed, true)
        );
    }

    #[test]
    fn drawer_rule_add_remove_rejects_invalid_and_duplicates() {
        let mut cfg = Config::default();

        assert!(add_rule_to_config(&mut cfg, RuleKind::Include, "").is_err());
        assert!(add_rule_to_config(&mut cfg, RuleKind::Include, "#sign(*)").is_err());
        assert!(cfg.rules.include.is_empty());

        let added =
            add_rule_to_config(&mut cfg, RuleKind::Include, "com.demo.core.*#sign(*)").unwrap();
        assert_eq!(added, "com.demo.core.*#sign");
        assert!(
            add_rule_to_config(&mut cfg, RuleKind::Include, "com.demo.core.*#sign(*)").is_err()
        );
        assert!(add_rule_to_config(&mut cfg, RuleKind::Include, "com.demo.core.*#sign").is_err());

        let ex = add_rule_to_config(&mut cfg, RuleKind::Exclude, "com.demo.ui.*").unwrap();
        assert_eq!(ex, "com.demo.ui.*");

        assert!(add_rule_to_config(&mut cfg, RuleKind::Annotation, "com.demo.*").is_err());
        let ann =
            add_rule_to_config(&mut cfg, RuleKind::Annotation, "Lcom/demo/VmpProtect;").unwrap();
        assert_eq!(ann, "com.demo.VmpProtect");
        assert!(
            add_rule_to_config(&mut cfg, RuleKind::Annotation, "com.demo.VmpProtect").is_err()
        );

        assert_eq!(
            remove_rule_from_config(&mut cfg, RuleKind::Include, 0),
            Some("com.demo.core.*#sign".into())
        );
        assert_eq!(remove_rule_from_config(&mut cfg, RuleKind::Include, 0), None);
        assert_eq!(
            remove_rule_from_config(&mut cfg, RuleKind::Exclude, 0),
            Some("com.demo.ui.*".into())
        );
        assert_eq!(
            remove_rule_from_config(&mut cfg, RuleKind::Annotation, 0),
            Some("com.demo.VmpProtect".into())
        );
    }

    #[test]
    fn yaml_write_plan_guards_unparseable_file() {
        let p = Path::new("/tmp/shield-config.yaml");
        assert_eq!(
            plan_yaml_write(Some(p), true),
            YamlWriteTarget::Overwrite(p.to_path_buf())
        );
        assert_eq!(
            plan_yaml_write(Some(p), false),
            YamlWriteTarget::BlockUnparseableAndSaveAs(p.to_path_buf())
        );
        assert_eq!(plan_yaml_write(None, false), YamlWriteTarget::SaveAs);
        assert_eq!(plan_yaml_write(None, true), YamlWriteTarget::SaveAs);
    }
}
