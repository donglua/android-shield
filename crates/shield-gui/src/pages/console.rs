//! 加固控制台页面（2026-12-30 定稿）：
//! 按 `RunState` 在三套视图间切换：
//! - 配置态（`Empty / Ready / Confirming`）：左侧配置 + 右侧环境自检 / 6 步执行预览 / 报告口径；
//! - 运行态与异常终态（`Running / Cancelling / Failed / Cancelled`）：6 阶段列表 + 进度圆环 + 2000 行日志；
//! - 报告态（`Succeeded`）：同源 `ProtectReport` 审计报告视图（KPI、覆盖构成、跳过明细、产物校验与信息）。

use gpui_kit::component::input::Input;
use gpui_kit::*;
use shield_runner::config::OptimizeLevel;
use shield_runner::pipeline::SkipReasonCount;
use shield_runner::{PipelineStep, ProtectReport};

use crate::backend::{self, ProbeSource};
use crate::embedded_runtime;
use crate::state::{format_elapsed, scope_from_index, App, RunState};
use crate::theme::{
    blue, blue_bright, card_border, error, error_container, faint, green, info, inset,
    muted, on_blue, on_error_container, on_success_container, on_warning_container, panel_2,
    primary_container_soft, selected, soft_text, success_container, surface_high, text,
    warning_container, yellow,
};
use crate::widgets::{
    badge, card, ellipsize_middle, icon, path_field, pill_button, ring, segmented_control, toggle,
    ButtonVariant, WhenExt,
};

const STEP_TITLES: [&str; 5] = [
    "Step 1 · 导入应用文件",
    "Step 2 · 配置加固策略",
    "Step 3 · 执行加固",
    "Step 4 · 签名",
    "Step 5 · 审计导出",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StepVisual {
    Done,
    Active,
    Failed,
    Cancelled,
    Pending,
}

pub(crate) fn pipeline_to_ui_step(current_step: Option<usize>) -> usize {
    match current_step {
        Some(4) => 3,
        Some(5) | Some(6..) => 4,
        _ => 2,
    }
}

/// 按 8 态状态机与 `current_step` 计算五步流程条状态与文案。
pub(crate) fn derive_step_statuses(
    run_state: RunState,
    has_apk: bool,
    current_step: Option<usize>,
) -> [(StepVisual, &'static str); 5] {
    let mut out = [(StepVisual::Pending, "[待执行]"); 5];
    match run_state {
        RunState::Succeeded => {
            out.fill((StepVisual::Done, "[已完成]"));
        }
        RunState::Running | RunState::Cancelling => {
            let active = pipeline_to_ui_step(current_step);
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = if i < active {
                    (StepVisual::Done, "[已完成]")
                } else if i == active {
                    (StepVisual::Active, "[进行中]")
                } else {
                    (StepVisual::Pending, "[待执行]")
                };
            }
        }
        RunState::Failed => match current_step {
            Some(step) => {
                let failed = pipeline_to_ui_step(Some(step));
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = if i < failed {
                        (StepVisual::Done, "[已完成]")
                    } else if i == failed {
                        (StepVisual::Failed, "[失败]")
                    } else {
                        (StepVisual::Pending, "[待执行]")
                    };
                }
            }
            None => {
                if has_apk {
                    out[0] = (StepVisual::Done, "[已完成]");
                    out[1] = (StepVisual::Failed, "[失败]");
                } else {
                    out[0] = (StepVisual::Failed, "[失败]");
                }
            }
        },
        RunState::Cancelled => match current_step {
            Some(step) => {
                let cancelled = pipeline_to_ui_step(Some(step));
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = if i < cancelled {
                        (StepVisual::Done, "[已完成]")
                    } else if i == cancelled {
                        (StepVisual::Cancelled, "[已取消]")
                    } else {
                        (StepVisual::Pending, "[待执行]")
                    };
                }
            }
            None => {
                if has_apk {
                    out[0] = (StepVisual::Done, "[已完成]");
                    out[1] = (StepVisual::Cancelled, "[已取消]");
                } else {
                    out[0] = (StepVisual::Cancelled, "[已取消]");
                }
            }
        },
        RunState::Empty | RunState::Ready | RunState::Confirming => {
            if has_apk {
                out[0] = (StepVisual::Done, "[已完成]");
                out[1] = (StepVisual::Active, "[进行中]");
            } else {
                out[0] = (StepVisual::Active, "[进行中]");
            }
        }
    }
    out
}

/// 按 8 态状态机计算六阶段列表单行标记、文案与语义色。
pub(crate) fn derive_pipeline_stage_status(
    run_state: RunState,
    current_step: Option<usize>,
    index: usize,
) -> (&'static str, &'static str, u32) {
    match run_state {
        RunState::Succeeded => ("✓", "[已完成]", green()),
        RunState::Failed => match current_step {
            Some(cur) if index < cur => ("✓", "[已完成]", green()),
            Some(cur) if index == cur => ("✕", "[失败]", error()),
            _ => ("○", "[等待中]", faint()),
        },
        RunState::Cancelled => match current_step {
            Some(cur) if index < cur => ("✓", "[已完成]", green()),
            Some(cur) if index == cur => ("!", "[已取消]", yellow()),
            _ => ("○", "[等待中]", faint()),
        },
        RunState::Running | RunState::Cancelling => match current_step {
            Some(cur) if index < cur => ("✓", "[已完成]", green()),
            Some(cur) if index == cur => {
                if run_state == RunState::Cancelling {
                    ("!", "[取消中]", yellow())
                } else {
                    ("●", "[RUNNING]", blue_bright())
                }
            }
            _ => ("○", "[等待中]", faint()),
        },
        RunState::Empty | RunState::Ready | RunState::Confirming => ("○", "[等待中]", faint()),
    }
}

/// 主操作按钮在 8 态表中的文案与禁用态。
pub(crate) fn primary_button_spec(run_state: RunState) -> (&'static str, bool) {
    match run_state {
        RunState::Empty => ("开始加固", true),
        RunState::Ready => ("开始加固", false),
        RunState::Confirming => ("确认中…", true),
        RunState::Running => ("加固中…", true),
        RunState::Cancelling => ("取消中…", true),
        RunState::Succeeded | RunState::Failed | RunState::Cancelled => ("再次运行", false),
    }
}

pub(crate) fn probe_source_label(source: &ProbeSource) -> &'static str {
    match source {
        ProbeSource::Explicit(_) => "显式配置",
        ProbeSource::Env(_) => "环境变量",
        ProbeSource::Dist(_) => "随包 dist",
        ProbeSource::Embedded => "内嵌默认",
        ProbeSource::Missing => "未就绪",
    }
}

/// 返回 APK 包含但运行时探测缺失的 ABI 列表（保持 APK 原顺序）。
pub(crate) fn missing_native_abis<'a>(
    apk_abis: &'a [String],
    runtime_abis: &[String],
) -> Vec<&'a str> {
    apk_abis
        .iter()
        .filter(|abi| !runtime_abis.iter().any(|found| found == *abi))
        .map(String::as_str)
        .collect()
}

/// 同时检查密钥库模式（0）与 PEM 模式（1），缺失时指明具体缺失项。
#[allow(dead_code)]
pub(crate) fn signing_status_text(
    sign_mode: usize,
    has_keystore: bool,
    has_pem_cert: bool,
    has_pem_key: bool,
) -> (bool, &'static str) {
    if sign_mode == 1 {
        match (has_pem_cert, has_pem_key) {
            (true, true) => (true, "✓ 签名材料就绪（PEM）"),
            (true, false) => (false, "⚠ 签名材料缺失: PEM 私钥"),
            (false, true) => (false, "⚠ 签名材料缺失: PEM 证书"),
            (false, false) => (false, "⚠ 签名材料缺失: PEM 证书与私钥"),
        }
    } else if has_keystore {
        (true, "✓ 签名材料就绪（密钥库）")
    } else {
        (false, "⚠ 签名材料缺失: 密钥库")
    }
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MB", bytes as f64 / 1_048_576.0)
    }
}

pub(crate) fn format_bytes_delta(delta: i64) -> String {
    if delta == 0 {
        return "0 B".to_string();
    }
    let sign = if delta > 0 { "+" } else { "-" };
    format!("{sign}{}", format_bytes(delta.unsigned_abs()))
}

pub(crate) fn top_skip_reasons(reasons: &[SkipReasonCount], limit: usize) -> &[SkipReasonCount] {
    let end = reasons.len().min(limit);
    &reasons[..end]
}

#[allow(dead_code)]
pub(crate) fn runtime_status_indicator(
    runtime_ready: bool,
    has_missing_abis: bool,
) -> (&'static str, u32) {
    if runtime_ready && !has_missing_abis {
        ("✓", green())
    } else {
        ("⚠", yellow())
    }
}

pub(crate) fn report_completion_badge(strict_verified: bool) -> &'static str {
    if strict_verified {
        "严格校验通过"
    } else {
        "已完成"
    }
}

fn compact_pill(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    variant: ButtonVariant,
    disabled: bool,
) -> Stateful<Div> {
    pill_button(id, label, variant, disabled)
        .px(px(10.))
        .py(px(3.))
        .rounded(px(6.))
        .text_size(px(11.))
}

fn step_bar(app: &App) -> Div {
    let has_apk = app.apk.is_some();
    let step_states = derive_step_statuses(app.run_state, has_apk, app.current_step);
    div()
        .h(px(38.))
        .flex_shrink_0()
        .flex()
        .flex_row()
        .rounded(px(8.))
        .border_1()
        .border_color(card_border())
        .bg(rgb(crate::theme::panel()))
        .overflow_hidden()
        .children(
            STEP_TITLES
                .into_iter()
                .zip(step_states)
                .enumerate()
                .map(|(i, (title, (vis, sub)))| {
                    let (mark, icon_color, bg_opt, title_color, sub_color) = match vis {
                        StepVisual::Done => ("✓", green(), None, soft_text(), faint()),
                        StepVisual::Active => (
                            "●",
                            on_blue(),
                            Some(blue()),
                            on_blue(),
                            on_blue(),
                        ),
                        StepVisual::Failed => (
                            "✕",
                            error(),
                            Some(error_container()),
                            on_error_container(),
                            on_error_container(),
                        ),
                        StepVisual::Cancelled => (
                            "!",
                            yellow(),
                            Some(warning_container()),
                            on_warning_container(),
                            on_warning_container(),
                        ),
                        StepVisual::Pending => ("○", faint(), None, muted(), faint()),
                    };
                    let num_label = if vis == StepVisual::Active || vis == StepVisual::Pending {
                        format!("{}", i + 1)
                    } else {
                        mark.to_string()
                    };
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.))
                        .px(px(10.))
                        .when(bg_opt.is_some(), |d| d.bg(rgb(bg_opt.unwrap())))
                        .child(
                            div()
                                .w(px(18.))
                                .h(px(18.))
                                .flex_shrink_0()
                                .rounded_full()
                                .border_1()
                                .border_color(rgb(icon_color))
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_size(px(10.))
                                .text_color(rgb(icon_color))
                                .child(num_label),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(0.))
                                .min_w_0()
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(title_color))
                                        .whitespace_nowrap()
                                        .overflow_hidden()
                                        .child(title),
                                )
                                .child(
                                    div()
                                        .text_size(px(10.))
                                        .text_color(rgb(sub_color))
                                        .child(sub),
                                ),
                        )
                }),
        )
}

struct StrategyRowSpec {
    id: &'static str,
    on: bool,
    title: &'static str,
    code_hint: Option<&'static str>,
    subtitle: &'static str,
    default_tag: Option<&'static str>,
}

fn strategy_switch_row(
    app: &App,
    cx: &mut Context<App>,
    spec: StrategyRowSpec,
) -> Stateful<Div> {
    let locked = app.is_form_locked();
    let id = spec.id;
    let mut row = div()
        .id(id)
        .flex()
        .flex_row()
        .items_center()
        .gap(px(10.))
        .py(px(3.))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(1.))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(if locked { faint() } else { text() }))
                                .child(spec.title),
                        )
                        .when(spec.code_hint.is_some(), |d| {
                            d.child(
                                div()
                                    .text_size(px(10.))
                                    .text_color(rgb(faint()))
                                    .child(spec.code_hint.unwrap_or_default()),
                            )
                        }),
                )
                .child(
                    div()
                        .text_size(px(10.))
                        .text_color(rgb(faint()))
                        .child(spec.subtitle),
                ),
        )
        .when(spec.default_tag.is_some(), |d| {
            d.child(badge(spec.default_tag.unwrap_or_default(), faint(), panel_2()))
        })
        .child(toggle(spec.on, locked));
    if !locked {
        row = row.cursor_pointer().on_click(cx.listener(move |app, _, _, cx| {
            match id {
                "vmp" => app.working_config.vmp_enabled = !app.working_config.vmp_enabled,
                "dex" => {
                    app.working_config.dex_encrypt_enabled =
                        !app.working_config.dex_encrypt_enabled
                }
                _ => {}
            }
            app.sync_idle_state();
            cx.notify();
        }));
    }
    row
}

fn signing_summary_bar(app: &App, cx: &mut Context<App>) -> Div {
    let locked = app.is_form_locked();
    let profile_name = app
        .settings
        .active_profile()
        .map(|p| p.name.clone())
        .unwrap_or_default();
    let out_part = match &app.output_dir {
        Some(dir) => format!("输出 {}", ellipsize_middle(&dir.display().to_string(), 20)),
        None => "同目录输出".to_string(),
    };
    let (ok, summary_text) = if app.sign_mode == 1 {
        match (&app.pem_cert, &app.pem_key) {
            (Some(_), Some(_)) => (
                true,
                format!(
                    "签名 {} · PEM 证书+私钥 · {out_part}",
                    if profile_name.is_empty() {
                        "未命名"
                    } else {
                        &profile_name
                    }
                ),
            ),
            _ => (false, "未配置 PEM 证书或私钥 · 点右侧「配置」前往设置".into()),
        }
    } else if app.keystore.is_none() {
        (false, "未配置签名档案 · 点右侧「配置」前往设置".into())
    } else {
        let label = if profile_name.is_empty() {
            app.keystore
                .as_ref()
                .map(|p| backend::file_name(p))
                .unwrap_or_else(|| "密钥库".into())
        } else {
            profile_name
        };
        let alias = app
            .selected_alias
            .as_deref()
            .filter(|a| !a.is_empty())
            .unwrap_or("自动");
        let secret = if app.secret_error.is_some() {
            "钥匙串读取失败"
        } else if app.secret_ready {
            "口令已存钥匙串"
        } else {
            "口令未记住"
        };
        (
            app.secret_error.is_none(),
            format!("签名 {label} · 别名 {alias} · {secret} · {out_part}"),
        )
    };
    let need_inline_pass = !locked
        && ((app.sign_mode == 0 && app.keystore.is_some() && !app.secret_ready)
            || app.secret_error.is_some());

    div()
        .flex()
        .flex_col()
        .gap(px(5.))
        .child(
            div()
                .px(px(10.))
                .py(px(7.))
                .rounded(px(8.))
                .border_1()
                .border_color(if !ok || app.secret_error.is_some() {
                    rgb(yellow())
                } else {
                    card_border()
                })
                .bg(rgb(crate::theme::panel()))
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.))
                .child(icon(
                    "key",
                    if ok && app.secret_error.is_none() {
                        muted()
                    } else {
                        yellow()
                    },
                    14.,
                ))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(11.))
                        .text_color(rgb(if ok && app.secret_error.is_none() {
                            soft_text()
                        } else {
                            yellow()
                        }))
                        .whitespace_nowrap()
                        .overflow_hidden()
                        .child(summary_text),
                )
                .child(
                    compact_pill("open-signing-settings", "配置", ButtonVariant::Outlined, locked)
                        .when(!locked, |d| {
                            d.on_click(cx.listener(|app, _, _, cx| {
                                app.navigate(crate::state::Page::Settings, cx)
                            }))
                        }),
                ),
        )
        .when(need_inline_pass, |d| {
            d.child(
                div()
                    .px(px(10.))
                    .py(px(6.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(card_border())
                    .bg(rgb(panel_2()))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(px(11.))
                            .text_color(rgb(if app.secret_error.is_some() {
                                yellow()
                            } else {
                                muted()
                            }))
                            .child(if let Some(err) = &app.secret_error {
                                format!("会话口令（{err}）")
                            } else {
                                "本次会话口令".to_string()
                            }),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&app.ks_pass_input).disabled(locked)),
                    )
                    .when(!app.key_pass_same_as_ks, |row| {
                        row.child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(Input::new(&app.key_pass_input).disabled(locked)),
                        )
                    }),
            )
        })
}

fn config_view(app: &App, cx: &mut Context<App>) -> Div {
    let has_apk = app.apk.is_some();
    let locked = app.is_form_locked();
    let mount_disabled = locked || app.busy.is_some();
    let scope_idx = app.scope_index();
    let (primary_label, primary_disabled) = primary_button_spec(app.run_state);
    let view = cx.entity();

    let (apk_title, apk_size_label, apk_sub) = match &app.apk {
        Some((path, size)) => {
            let sub = match &app.apk_summary {
                Some(sum) => format!(
                    "{} · minSdk {} · {} DEX · {}",
                    sum.package_name.as_deref().unwrap_or("未知包名"),
                    sum.min_sdk
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "?".into()),
                    sum.dex_count,
                    if sum.abis.is_empty() {
                        "无 native ABI".into()
                    } else {
                        sum.abis.join(" / ")
                    }
                ),
                None => "后台解析元信息中…".to_string(),
            };
            (
                backend::file_name(path),
                format!("{:.1} MB", *size as f64 / 1_048_576.0),
                sub,
            )
        }
        None => (
            "未选择 APK".to_string(),
            String::new(),
            if app.drag_over && !locked {
                "松开导入 APK"
            } else {
                "点击「选择 APK」或拖入 .apk 文件开始"
            }
            .to_string(),
        ),
    };

    let scopes = [
        (
            "core",
            Some("推荐"),
            "自有业务代码，框架与生成代码自动排除，稳定优先。",
        ),
        (
            "app",
            None,
            "本包全部类参与（仍排除框架与 UI 热路径），覆盖广、风险高。",
        ),
        (
            "all",
            None,
            "include 与 annotations 均为空时整包保护；配置规则后仅保护命中规则。",
        ),
    ];

    let overrides = app.override_notes();
    let scope_all_empty = scope_idx == 2
        && app.working_config.rules.include.is_empty()
        && app.working_config.rules.annotations.is_empty();
    let yaml_write_label = if app.config_yaml.is_some() && app.yaml_config.is_some() {
        "写回 YAML"
    } else {
        "另存为 YAML"
    };
    let show_scope_footer = app.config_yaml.is_some() || !overrides.is_empty() || scope_all_empty;

    // 右栏自检信息
    let bridge_label = probe_source_label(&app.runtime_probe.bridge_source);
    let runtime_ready = !matches!(app.runtime_probe.bridge_source, ProbeSource::Missing)
        && !matches!(app.runtime_probe.native_source, ProbeSource::Missing)
        && !app.runtime_probe.native_abis.is_empty();
    let is_embedded = matches!(app.runtime_probe.bridge_source, ProbeSource::Embedded);
    let missing_abis = app
        .apk_summary
        .as_ref()
        .map(|sum| missing_native_abis(&sum.abis, &app.runtime_probe.native_abis))
        .unwrap_or_default();
    let runtime_desc = if !runtime_ready {
        format!("桥接 DEX: {bridge_label}；请在「设置」指定运行时")
    } else if is_embedded {
        format!(
            "bridge dex 与 {} libshield.so 随包就绪；{}",
            app.runtime_probe.native_abis.join("/"),
            embedded_runtime::ZERO_PEPPER_NOTE
        )
    } else {
        format!(
            "来源: {bridge_label} · ABI: {}",
            app.runtime_probe.native_abis.join(", ")
        )
    };
    let output_dir_target = app
        .output_dir
        .clone()
        .or_else(|| app.apk.as_ref().and_then(|(p, _)| p.parent().map(|d| d.to_path_buf())));
    let output_writable = output_dir_target
        .as_ref()
        .map(|d| {
            d.is_dir()
                && std::fs::metadata(d)
                    .map(|m| !m.permissions().readonly())
                    .unwrap_or(false)
        })
        .unwrap_or(true);
    let output_desc = match (&app.output_dir, output_writable) {
        (None, true) => "与输入同目录".to_string(),
        (None, false) => "输入目录不可写，请在设置指定输出目录".to_string(),
        (Some(dir), true) => ellipsize_middle(&dir.display().to_string(), 28),
        (Some(dir), false) => format!(
            "不可写: {}",
            ellipsize_middle(&dir.display().to_string(), 22)
        ),
    };

    div()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_row()
        .gap(px(10.))
        // 左栏：配置区
        .child(
            div()
                .flex_1()
                .min_w_0()
                .min_h_0()
                .id("console-left-scroll")
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap(px(8.))
                // APK 卡片
                .child(
                    card()
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .when(app.drag_over && !locked, |d| {
                            d.border_2()
                                .border_color(rgb(blue()))
                                .bg(rgb(primary_container_soft()))
                        })
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(9.))
                                .child(
                                    div()
                                        .w(px(34.))
                                        .h(px(34.))
                                        .flex_shrink_0()
                                        .rounded(px(8.))
                                        .bg(rgb(primary_container_soft()))
                                        .border_1()
                                        .border_color(card_border())
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .child(icon("upload", blue_bright(), 17.)),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_col()
                                        .gap(px(2.))
                                        .child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .items_baseline()
                                                .gap(px(6.))
                                                .child(
                                                    div()
                                                        .text_size(px(13.))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(rgb(text()))
                                                        .whitespace_nowrap()
                                                        .overflow_hidden()
                                                        .child(apk_title),
                                                )
                                                .when(!apk_size_label.is_empty(), |d| {
                                                    d.child(
                                                        div()
                                                            .text_size(px(11.))
                                                            .text_color(rgb(faint()))
                                                            .child(apk_size_label),
                                                    )
                                                }),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(11.))
                                                .text_color(rgb(muted()))
                                                .whitespace_nowrap()
                                                .overflow_hidden()
                                                .child(apk_sub),
                                        ),
                                )
                                .child(
                                    compact_pill(
                                        "pick-apk",
                                        if has_apk { "更换文件" } else { "选择 APK" },
                                        ButtonVariant::Outlined,
                                        locked,
                                    )
                                    .when(!locked, |d| {
                                        d.on_click(cx.listener(|app, _, _, cx| app.pick_apk(cx)))
                                    }),
                                )
                                .child(
                                    compact_pill(
                                        "check-config",
                                        if app.busy.is_some() {
                                            "检查中…"
                                        } else {
                                            "重新解析"
                                        },
                                        ButtonVariant::Outlined,
                                        locked || app.busy.is_some(),
                                    )
                                    .when(!locked && app.busy.is_none(), |d| {
                                        d.on_click(cx.listener(|app, _, _, cx| {
                                            app.check_config(cx)
                                        }))
                                    }),
                                ),
                        )
                        .when(
                            app.apk_summary
                                .as_ref()
                                .is_some_and(|s| s.is_split || s.has_existing_payload),
                            |d| {
                                let sum = app.apk_summary.as_ref().unwrap();
                                d.child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .flex_wrap()
                                        .gap(px(6.))
                                        .when(sum.is_split, |row| {
                                            row.child(badge(
                                                "⚠ Split APK",
                                                on_warning_container(),
                                                warning_container(),
                                            ))
                                        })
                                        .when(sum.has_existing_payload, |row| {
                                            row.child(badge(
                                                "⚠ 已含 assets/shield.dat（二次加固）",
                                                on_warning_container(),
                                                warning_container(),
                                            ))
                                        }),
                                )
                            },
                        )
                        .when(
                            app.apk_summary
                                .as_ref()
                                .and_then(|s| s.parse_error.as_ref())
                                .is_some(),
                            |d| {
                                let err = app
                                    .apk_summary
                                    .as_ref()
                                    .and_then(|s| s.parse_error.clone())
                                    .unwrap_or_default();
                                d.child(
                                    div()
                                        .px(px(8.))
                                        .py(px(5.))
                                        .rounded(px(6.))
                                        .border_1()
                                        .border_color(rgb(error()))
                                        .bg(rgb(error_container()))
                                        .text_size(px(11.))
                                        .text_color(rgb(on_error_container()))
                                        .child(format!("APK 解析失败: {err}")),
                                )
                            },
                        ),
                )
                // 加固范围卡片
                .child(
                    card()
                        .flex()
                        .flex_col()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(6.))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(text()))
                                        .child("加固范围"),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_size(px(10.))
                                        .text_color(rgb(faint()))
                                        .whitespace_nowrap()
                                        .overflow_hidden()
                                        .child("--scope · 决定哪些方法进入虚拟化"),
                                )
                                .child(
                                    compact_pill(
                                        "pick-yaml",
                                        "挂载 YAML",
                                        ButtonVariant::Outlined,
                                        mount_disabled,
                                    )
                                    .when(!mount_disabled, |d| {
                                        d.on_click(
                                            cx.listener(|app, _, _, cx| app.pick_config_yaml(cx)),
                                        )
                                    }),
                                )
                                .child(
                                    compact_pill(
                                        "open-rules-drawer",
                                        if cfg!(target_os = "macos") {
                                            "规则编辑与预览 ⌘E"
                                        } else {
                                            "规则编辑与预览 Ctrl+E"
                                        },
                                        ButtonVariant::Outlined,
                                        locked,
                                    )
                                    .when(!locked, |d| {
                                        d.on_click(cx.listener(|app, _, _, cx| {
                                            app.toggle_rules_drawer(cx)
                                        }))
                                    }),
                                ),
                        )
                        .child(div().flex().flex_row().gap(px(7.)).children(
                            scopes.into_iter().enumerate().map(|(i, (name, tag, desc))| {
                                let sel = i == scope_idx;
                                div()
                                    .id(SharedString::from(format!("scope-{i}")))
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .gap(px(4.))
                                    .p(px(9.))
                                    .rounded(px(8.))
                                    .border_1()
                                    .border_color(if locked {
                                        card_border()
                                    } else if sel {
                                        rgb(blue())
                                    } else {
                                        card_border()
                                    })
                                    .bg(rgb(if sel && !locked {
                                        primary_container_soft()
                                    } else {
                                        panel_2()
                                    }))
                                    .when(!locked, |d| {
                                        d.cursor_pointer()
                                            .hover(|s| s.bg(rgb(surface_high())))
                                            .on_click(cx.listener(move |app, _, _, cx| {
                                                app.working_config.scope =
                                                    Some(scope_from_index(i));
                                                app.sync_idle_state();
                                                cx.notify();
                                            }))
                                    })
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(5.))
                                            .child(
                                                div()
                                                    .text_size(px(12.))
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(rgb(if locked {
                                                        faint()
                                                    } else {
                                                        text()
                                                    }))
                                                    .child(name),
                                            )
                                            .when(tag.is_some(), |d| {
                                                d.child(
                                                    div()
                                                        .px(px(5.))
                                                        .py(px(1.))
                                                        .rounded(px(4.))
                                                        .bg(rgb(blue()))
                                                        .text_size(px(9.))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(rgb(on_blue()))
                                                        .child(tag.unwrap_or_default()),
                                                )
                                            })
                                            .child(div().flex_1())
                                            .when(sel, |d| {
                                                d.child(
                                                    div()
                                                        .text_size(px(12.))
                                                        .text_color(rgb(if locked {
                                                            faint()
                                                        } else {
                                                            blue_bright()
                                                        }))
                                                        .child("✓"),
                                                )
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.))
                                            .text_color(rgb(if locked {
                                                faint()
                                            } else {
                                                muted()
                                            }))
                                            .child(desc),
                                    )
                            }),
                        ))
                        .when(show_scope_footer, |d| {
                            d.child(
                                div()
                                    .pt(px(4.))
                                    .border_t_1()
                                    .border_color(card_border())
                                    .flex()
                                    .flex_row()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(6.))
                                    .when(app.config_yaml.is_some(), |row| {
                                        let name = app
                                            .config_yaml
                                            .as_ref()
                                            .map(|p| backend::file_name(p))
                                            .unwrap_or_default();
                                        row.child(badge(
                                            &format!("YAML: {name}"),
                                            soft_text(),
                                            panel_2(),
                                        ))
                                        .child(
                                            compact_pill(
                                                "clear-yaml",
                                                "卸载",
                                                ButtonVariant::Outlined,
                                                locked,
                                            )
                                            .when(!locked, |b| {
                                                b.on_click(cx.listener(|app, _, _, cx| {
                                                    app.clear_yaml(cx)
                                                }))
                                            }),
                                        )
                                    })
                                    .when(scope_all_empty, |row| {
                                        row.child(badge(
                                            "scope=all 且规则为空 = 整包选中",
                                            on_warning_container(),
                                            warning_container(),
                                        ))
                                    })
                                    .when(!overrides.is_empty(), |row| {
                                        row.child(badge(
                                            &format!("当次覆盖: {}", overrides.join(" / ")),
                                            on_warning_container(),
                                            warning_container(),
                                        ))
                                        .child(div().flex_1())
                                        .child(
                                            compact_pill(
                                                "console-write-yaml",
                                                yaml_write_label,
                                                ButtonVariant::Outlined,
                                                mount_disabled,
                                            )
                                            .when(!mount_disabled, |b| {
                                                b.on_click(cx.listener(|app, _, _, cx| {
                                                    app.write_back_yaml(cx)
                                                }))
                                            }),
                                        )
                                        .child(
                                            compact_pill(
                                                "console-discard-overrides",
                                                "放弃改动",
                                                ButtonVariant::Outlined,
                                                locked,
                                            )
                                            .when(!locked, |b| {
                                                b.on_click(cx.listener(|app, _, _, cx| {
                                                    app.discard_config_overrides(cx)
                                                }))
                                            }),
                                        )
                                    }),
                            )
                        }),
                )
                // 防护策略卡片
                .child(
                    card()
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(text()))
                                .child("防护策略"),
                        )
                        .child(strategy_switch_row(
                            app,
                            cx,
                            StrategyRowSpec {
                                id: "vmp",
                                on: app.working_config.vmp_enabled,
                                title: "Dex-VMP 虚拟化保护",
                                code_hint: None,
                                subtitle:
                                    "抽取核心方法为 VMP 字节码（SHLD 载荷），解释器在运行时还原执行",
                                default_tag: None,
                            },
                        ))
                        .child(div().h(px(1.)).bg(card_border()))
                        .child(strategy_switch_row(
                            app,
                            cx,
                            StrategyRowSpec {
                                id: "dex",
                                on: app.working_config.dex_encrypt_enabled,
                                title: "DEX 整包加密",
                                code_hint: Some("--dex-encrypt"),
                                subtitle:
                                    "全部 classes*.dex（含主 DEX）抽入 assets/shield.dat，桥接壳启动时解密装载",
                                default_tag: Some("默认关"),
                            },
                        ))
                        .child(div().h(px(1.)).bg(card_border()))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(10.))
                                .py(px(2.))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_col()
                                        .gap(px(1.))
                                        .child(
                                            div()
                                                .text_size(px(12.))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(rgb(text()))
                                                .child("运行时反调试"),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(10.))
                                                .text_color(rgb(faint()))
                                                .child("RASP 反调试与反 Hook 校验，编译在运行时内，无配置开关"),
                                        ),
                                )
                                .child(badge("内置启用 · 随运行时生效", soft_text(), panel_2())),
                        )
                        .child(div().h(px(1.)).bg(card_border()))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(10.))
                                .py(px(2.))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_col()
                                        .gap(px(1.))
                                        .child(
                                            div()
                                                .text_size(px(12.))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(rgb(text()))
                                                .child("裁剪模式 (optimize)"),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(10.))
                                                .text_color(rgb(faint()))
                                                .child("虚拟化前裁剪未引用 private 方法（strict 跨 DEX/Manifest/SO 校验；conservative 仅查 DEX）"),
                                        ),
                                )
                                .child(segmented_control(
                                    "console-optimize",
                                    ["关闭", "strict", "conservative"],
                                    app.optimize_index(),
                                    locked,
                                    move |idx, _window, cx| {
                                        view.update(cx, |app, cx| {
                                            app.set_optimize_index(idx);
                                            app.sync_idle_state();
                                            cx.notify();
                                        });
                                    },
                                )),
                        ),
                )
                // 配置检查诊断（按需展示）
                .when(!app.diagnostics.is_empty(), |d| {
                    d.child(
                        card()
                            .flex()
                            .flex_col()
                            .gap(px(4.))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("配置检查诊断"),
                            )
                            .children(app.diagnostics.iter().map(|(sev, msg)| {
                                let (tag, color) = match sev {
                                    2 => ("错误", error()),
                                    1 => ("警告", yellow()),
                                    _ => ("通过", green()),
                                };
                                div()
                                    .flex()
                                    .flex_row()
                                    .gap(px(6.))
                                    .text_size(px(11.))
                                    .child(div().text_color(rgb(color)).child(tag))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_color(rgb(soft_text()))
                                            .child(msg.clone()),
                                    )
                            })),
                    )
                })
                // 单行签名与输出摘要条
                .child(signing_summary_bar(app, cx))
                // 通栏主按钮
                .child(
                    pill_button(
                        "start-protect",
                        primary_label,
                        ButtonVariant::Primary,
                        primary_disabled,
                    )
                    .w_full()
                    .h(px(36.))
                    .rounded(px(8.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(13.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .when(!primary_disabled, |d| {
                        d.on_click(cx.listener(|app, _, window, cx| app.start(window, cx)))
                    }),
                ),
        )
        // 右栏：环境自检 + 执行预览 + 报告口径
        .child(
            div()
                .w(px(292.))
                .flex_shrink_0()
                .min_h_0()
                .id("console-right-scroll")
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap(px(8.))
                // 环境自检
                .child(
                    card()
                        .flex()
                        .flex_col()
                        .gap(px(8.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(text()))
                                .child("环境自检"),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_start()
                                .gap(px(7.))
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(rgb(
                                            if runtime_ready && missing_abis.is_empty() {
                                                green()
                                            } else {
                                                yellow()
                                            },
                                        ))
                                        .child(if runtime_ready && missing_abis.is_empty() {
                                            "✓"
                                        } else {
                                            "⚠"
                                        }),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(1.))
                                        .child(
                                            div()
                                                .text_size(px(11.))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(rgb(text()))
                                                .child(if !runtime_ready {
                                                    "桥接运行时未就绪"
                                                } else if is_embedded {
                                                    "桥接运行时已内嵌"
                                                } else {
                                                    "桥接运行时已就绪"
                                                }),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(10.))
                                                .text_color(rgb(faint()))
                                                .child(runtime_desc),
                                        )
                                        .when(!missing_abis.is_empty(), |d| {
                                            d.child(
                                                div()
                                                    .pt(px(2.))
                                                    .text_size(px(10.))
                                                    .text_color(rgb(yellow()))
                                                    .child(format!(
                                                        "缺 ABI: {}",
                                                        missing_abis.join(", ")
                                                    )),
                                            )
                                        }),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_start()
                                .gap(px(7.))
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(rgb(if output_writable {
                                            green()
                                        } else {
                                            yellow()
                                        }))
                                        .child(if output_writable { "✓" } else { "⚠" }),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(1.))
                                        .child(
                                            div()
                                                .text_size(px(11.))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(rgb(text()))
                                                .child(if output_writable {
                                                    "输出目录可写"
                                                } else {
                                                    "输出目录不可写"
                                                }),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(10.))
                                                .text_color(rgb(faint()))
                                                .child(output_desc),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_start()
                                .gap(px(7.))
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(rgb(if app.r8_mapping_path.is_some() {
                                            green()
                                        } else {
                                            info()
                                        }))
                                        .child(if app.r8_mapping_path.is_some() {
                                            "✓"
                                        } else {
                                            "i"
                                        }),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_col()
                                        .gap(px(1.))
                                        .child(
                                            div()
                                                .text_size(px(11.))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(rgb(text()))
                                                .child(if let Some(p) = &app.r8_mapping_path {
                                                    format!("已关联: {}", backend::file_name(p))
                                                } else {
                                                    "未关联 R8 mapping（可选）".to_string()
                                                }),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(10.))
                                                .text_color(rgb(faint()))
                                                .child("关联后可还原原始类名跳过，堆栈更易读"),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap(px(6.))
                                .child(
                                    compact_pill(
                                        "pick-mapping",
                                        if app.r8_mapping_path.is_some() {
                                            "更换 mapping"
                                        } else {
                                            "关联 mapping 文件"
                                        },
                                        ButtonVariant::Outlined,
                                        mount_disabled,
                                    )
                                    .when(!mount_disabled, |d| {
                                        d.on_click(cx.listener(|app, _, _, cx| {
                                            app.pick_r8_mapping(cx)
                                        }))
                                    }),
                                )
                                .when(app.r8_mapping_path.is_some(), |d| {
                                    d.child(
                                        compact_pill(
                                            "clear-mapping",
                                            "清除",
                                            ButtonVariant::Outlined,
                                            locked,
                                        )
                                        .when(!locked, |b| {
                                            b.on_click(cx.listener(|app, _, _, cx| {
                                                app.r8_mapping_path = None;
                                                cx.notify();
                                            }))
                                        }),
                                    )
                                }),
                        ),
                )
                // 执行预览（后端真实 6 阶段）
                .child(
                    card()
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(text()))
                                .child("执行预览"),
                        )
                        .children(PipelineStep::ALL.iter().enumerate().map(|(i, step)| {
                            let skipped = *step == PipelineStep::EncryptDex
                                && !app.working_config.dex_encrypt_enabled;
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(7.))
                                .px(px(6.))
                                .py(px(3.))
                                .rounded(px(6.))
                                .when(skipped, |d| d.bg(rgb(panel_2())))
                                .child(
                                    div()
                                        .w(px(16.))
                                        .h(px(16.))
                                        .flex_shrink_0()
                                        .rounded_full()
                                        .border_1()
                                        .border_color(card_border())
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_size(px(9.))
                                        .text_color(rgb(faint()))
                                        .child(format!("{}", i + 1)),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_size(px(11.))
                                        .text_color(rgb(if skipped { faint() } else { soft_text() }))
                                        .child(step.label()),
                                )
                                .when(skipped, |d| {
                                    d.child(badge("已关闭 · 跳过", faint(), inset()))
                                })
                        })),
                )
                // 报告口径
                .child(
                    card()
                        .flex()
                        .flex_col()
                        .gap(px(4.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(text()))
                                .child("报告口径"),
                        )
                        .child(
                            div()
                                .text_size(px(10.))
                                .text_color(rgb(faint()))
                                .child("覆盖率按三桶分别统计：自有业务代码、框架代码（AndroidX / Compose / Flutter）、运行时桥接。加固效果以自有业务一桶为准，跳过与降级逐条写入报告。"),
                        ),
                ),
        )
}

fn running_view(app: &App, cx: &mut Context<App>) -> Div {
    let can_cancel = app.run_state == RunState::Running;
    let is_terminal = matches!(app.run_state, RunState::Failed | RunState::Cancelled);
    let fraction = match app.run_state {
        RunState::Succeeded => 1.0,
        RunState::Running | RunState::Cancelling | RunState::Failed | RunState::Cancelled => app
            .current_step
            .map(|i| (i.min(PipelineStep::ALL.len()) as f32) / PipelineStep::ALL.len() as f32)
            .unwrap_or(0.0),
        _ => 0.0,
    };
    let status = match app.run_state {
        RunState::Running => format!("正在执行：{}", app.current_stage_label()),
        RunState::Cancelling => "取消中：等待当前阶段边界停机".to_string(),
        RunState::Failed => "加固失败：请查看右侧日志定位".to_string(),
        RunState::Cancelled => "已取消（未写出半成品）".to_string(),
        _ => String::new(),
    };
    let elapsed = format!("已耗时 {}", format_elapsed(app.elapsed_duration()));
    let warn_count = app.logs.iter().filter(|e| e.warn).count();
    let visible_logs: Vec<_> = app
        .logs
        .iter()
        .filter(|e| !app.log_warn_only || e.warn)
        .collect();
    let selected_entry = app
        .selected_log_seq
        .and_then(|seq| visible_logs.iter().copied().find(|e| e.seq == seq));

    let apk_name = app
        .apk
        .as_ref()
        .map(|(p, sz)| {
            format!(
                "{} · {:.1} MB",
                backend::file_name(p),
                *sz as f64 / 1_048_576.0
            )
        })
        .unwrap_or_else(|| "无 APK".into());
    let scope_str = scope_from_index(app.scope_index()).as_str();
    let opt_str = match app.working_config.optimize {
        OptimizeLevel::Off => "裁剪 关",
        OptimizeLevel::Strict => "裁剪 strict",
        OptimizeLevel::Conservative => "裁剪 conservative",
    };
    let profile_name = app
        .settings
        .active_profile()
        .map(|p| format!("签名 {}", p.name))
        .unwrap_or_else(|| "未命名签名".into());

    div()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_row()
        .gap(px(10.))
        // 左栏：执行阶段 + 本次配置 + 阶段说明
        .child(
            div()
                .w(px(300.))
                .flex_shrink_0()
                .min_h_0()
                .id("run-left-scroll")
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap(px(8.))
                .child(
                    card()
                        .flex()
                        .flex_col()
                        .gap(px(7.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(text()))
                                .child("执行阶段"),
                        )
                        .children(PipelineStep::ALL.iter().enumerate().map(|(i, step)| {
                            let skipped = *step == PipelineStep::EncryptDex
                                && !app.working_config.dex_encrypt_enabled
                                && app.current_step != Some(i);
                            let (mark, _tag, color) =
                                derive_pipeline_stage_status(app.run_state, app.current_step, i);
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(7.))
                                .px(px(6.))
                                .py(px(4.))
                                .rounded(px(6.))
                                .when(skipped, |d| d.bg(rgb(panel_2())))
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(rgb(if skipped { faint() } else { color }))
                                        .child(if skipped { "○" } else { mark }),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_size(px(11.))
                                        .text_color(rgb(if skipped {
                                            faint()
                                        } else if color == faint() {
                                            muted()
                                        } else {
                                            text()
                                        }))
                                        .child(step.label()),
                                )
                                .when(skipped, |d| {
                                    d.child(badge("已关闭 · 跳过", faint(), inset()))
                                })
                        })),
                )
                .child(
                    card()
                        .flex()
                        .flex_col()
                        .gap(px(8.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(text()))
                                .child("本次配置"),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .gap(px(5.))
                                .child(badge(&apk_name, soft_text(), panel_2()))
                                .child(badge(&format!("范围 {scope_str}"), soft_text(), panel_2()))
                                .child(badge(
                                    if app.working_config.vmp_enabled {
                                        "VMP 开"
                                    } else {
                                        "VMP 关"
                                    },
                                    soft_text(),
                                    panel_2(),
                                ))
                                .child(badge(
                                    if app.working_config.dex_encrypt_enabled {
                                        "DEX 加密开"
                                    } else {
                                        "DEX 加密关"
                                    },
                                    soft_text(),
                                    panel_2(),
                                ))
                                .child(badge(opt_str, soft_text(), panel_2()))
                                .child(badge("反调试内置", soft_text(), panel_2()))
                                .child(badge(&profile_name, soft_text(), panel_2())),
                        )
                        .child(
                            div()
                                .text_size(px(10.))
                                .text_color(rgb(faint()))
                                .child(if is_terminal {
                                    "任务已结束，可返回配置调整后重新运行。"
                                } else {
                                    "执行中配置已锁定。终止将在当前阶段边界生效，清理临时文件，不产出半成品包。"
                                }),
                        )
                        .when(!is_terminal, |d| {
                            d.child(
                                pill_button(
                                    "cancel-protect",
                                    if app.run_state == RunState::Cancelling {
                                        "取消中…"
                                    } else {
                                        "终止加固"
                                    },
                                    ButtonVariant::Danger,
                                    !can_cancel,
                                )
                                .when(can_cancel, |b| {
                                    b.on_click(cx.listener(|app, _, _, cx| app.cancel_run(cx)))
                                }),
                            )
                        })
                        .when(is_terminal, |d| {
                            d.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .gap(px(6.))
                                    .child(
                                        compact_pill(
                                            "back-to-config",
                                            "返回配置",
                                            ButtonVariant::Outlined,
                                            false,
                                        )
                                        .on_click(cx.listener(|app, _, _, cx| {
                                            app.reset_to_config_view(cx)
                                        })),
                                    )
                                    .child(
                                        compact_pill(
                                            "start-protect",
                                            "再次运行",
                                            ButtonVariant::Primary,
                                            false,
                                        )
                                        .on_click(cx.listener(|app, _, window, cx| {
                                            app.start(window, cx)
                                        })),
                                    ),
                            )
                        }),
                )
                .child(
                    card()
                        .flex()
                        .flex_col()
                        .gap(px(4.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(text()))
                                .child("阶段说明"),
                        )
                        .child(
                            div()
                                .text_size(px(10.))
                                .text_color(rgb(faint()))
                                .child("流水线按 6 个真实阶段依次执行，语义等价优先。个别不兼容方法会降级为明文保留并写入报告，不会产出必崩的包。"),
                        ),
                ),
        )
        // 右栏：进度圆环 + 2000 行日志
        .child(
            div()
                .flex_1()
                .min_w_0()
                .min_h_0()
                .flex()
                .flex_col()
                .gap(px(8.))
                .child(
                    card()
                        .flex()
                        .flex_col()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(12.))
                                .child(ring(fraction))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_col()
                                        .gap(px(3.))
                                        .child(
                                            div()
                                                .text_size(px(28.))
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(rgb(text()))
                                                .child(format!("{}%", (fraction * 100.0) as u32)),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(12.))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(rgb(soft_text()))
                                                .child(status),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(11.))
                                                .text_color(rgb(faint()))
                                                .child(elapsed),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .gap(px(6.))
                                .child(badge(
                                    &format!(
                                        "阶段 {}/{}",
                                        app.current_step
                                            .map(|s| s.min(PipelineStep::ALL.len()))
                                            .unwrap_or(0),
                                        PipelineStep::ALL.len()
                                    ),
                                    on_success_container(),
                                    success_container(),
                                ))
                                .when(warn_count > 0, |d| {
                                    d.child(badge(
                                        &format!("⚠ {warn_count} 条警告"),
                                        on_warning_container(),
                                        warning_container(),
                                    ))
                                }),
                        ),
                )
                .child(
                    card()
                        .flex_1()
                        .min_h_0()
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(6.))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(text()))
                                        .child("运行日志"),
                                )
                                .child(div().flex_1())
                                .child(
                                    compact_pill(
                                        "log-filter-all",
                                        format!("全部 {}", app.logs.len()),
                                        if app.log_warn_only {
                                            ButtonVariant::Outlined
                                        } else {
                                            ButtonVariant::Tonal
                                        },
                                        false,
                                    )
                                    .on_click(cx.listener(|app, _, _, cx| {
                                        app.log_warn_only = false;
                                        cx.notify();
                                    })),
                                )
                                .child(
                                    compact_pill(
                                        "log-filter-warn",
                                        format!("警告 {warn_count}"),
                                        if app.log_warn_only {
                                            ButtonVariant::Tonal
                                        } else {
                                            ButtonVariant::Outlined
                                        },
                                        false,
                                    )
                                    .on_click(cx.listener(|app, _, _, cx| {
                                        app.log_warn_only = true;
                                        cx.notify();
                                    })),
                                )
                                .child(
                                    compact_pill(
                                        "log-copy-all",
                                        "复制",
                                        ButtonVariant::Outlined,
                                        visible_logs.is_empty(),
                                    )
                                    .when(!visible_logs.is_empty(), |d| {
                                        d.on_click(cx.listener(|app, _, _, cx| {
                                            app.copy_visible_logs(cx)
                                        }))
                                    }),
                                )
                                .child(
                                    compact_pill(
                                        "log-clear",
                                        "清空",
                                        ButtonVariant::Outlined,
                                        app.logs.is_empty(),
                                    )
                                    .when(!app.logs.is_empty(), |d| {
                                        d.on_click(cx.listener(|app, _, _, cx| app.clear_logs(cx)))
                                    }),
                                ),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_h_0()
                                .rounded(px(8.))
                                .border_1()
                                .border_color(card_border())
                                .bg(rgb(inset()))
                                .overflow_hidden()
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .id("console-log-scroll")
                                        .track_scroll(&app.log_scroll)
                                        .overflow_y_scroll()
                                        .flex_1()
                                        .min_h(px(140.))
                                        .p(px(9.))
                                        .flex()
                                        .flex_col()
                                        .gap(px(3.))
                                        .text_size(px(11.))
                                        .when(visible_logs.is_empty(), |d| {
                                            d.child(
                                                div()
                                                    .text_color(rgb(faint()))
                                                    .child("暂无匹配日志"),
                                            )
                                        })
                                        .children(visible_logs.iter().map(|entry| {
                                            let selected_row =
                                                app.selected_log_seq == Some(entry.seq);
                                            let seq = entry.seq;
                                            div()
                                                .id(("log-entry", seq))
                                                .flex_shrink_0()
                                                .min_h(px(17.))
                                                .rounded(px(4.))
                                                .px(px(4.))
                                                .py(px(1.))
                                                .when(selected_row, |d| d.bg(rgb(selected())))
                                                .text_color(rgb(if entry.error {
                                                    error()
                                                } else if entry.warn {
                                                    yellow()
                                                } else {
                                                    muted()
                                                }))
                                                .whitespace_nowrap()
                                                .overflow_hidden()
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |app, _, _, cx| {
                                                    app.selected_log_seq =
                                                        if app.selected_log_seq == Some(seq) {
                                                            None
                                                        } else {
                                                            Some(seq)
                                                        };
                                                    cx.notify();
                                                }))
                                                .child(format!(
                                                    "[{}] {}",
                                                    entry.level_label(),
                                                    entry.message
                                                ))
                                        })),
                                )
                                .when(selected_entry.is_some(), |d| {
                                    let entry = selected_entry.unwrap();
                                    let seq = entry.seq;
                                    d.child(
                                        div()
                                            .border_t_1()
                                            .border_color(card_border())
                                            .bg(rgb(panel_2()))
                                            .p(px(7.))
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(8.))
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .text_size(px(11.))
                                                    .text_color(rgb(if entry.error {
                                                        error()
                                                    } else if entry.warn {
                                                        yellow()
                                                    } else {
                                                        soft_text()
                                                    }))
                                                    .child(format!(
                                                        "#{} [{}] {}",
                                                        entry.seq,
                                                        entry.level_label(),
                                                        entry.message
                                                    )),
                                            )
                                            .child(
                                                compact_pill(
                                                    "log-copy-selected",
                                                    "复制此行",
                                                    ButtonVariant::Outlined,
                                                    false,
                                                )
                                                .on_click(cx.listener(move |app, _, _, cx| {
                                                    app.copy_single_log(seq, cx)
                                                })),
                                            ),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .text_size(px(10.))
                                .text_color(rgb(faint()))
                                .child("日志不记录签名口令等敏感参数；完整审计信息随 report.json 导出。"),
                        ),
                ),
        )
}

fn kpi_card(title: &str, value: String, value_color: u32, sub: String) -> Div {
    card()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(px(3.))
        .child(
            div()
                .text_size(px(22.))
                .font_weight(FontWeight::BOLD)
                .text_color(rgb(value_color))
                .child(value),
        )
        .child(
            div()
                .text_size(px(11.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(rgb(soft_text()))
                .child(title.to_string()),
        )
        .child(div().text_size(px(10.)).text_color(rgb(faint())).child(sub))
}

fn report_view(app: &App, report: &ProtectReport, cx: &mut Context<App>) -> Stateful<Div> {
    let cov = &report.coverage;
    let sizes = &report.sizes;
    let own_pct = cov.own_virtualized_percent_of_own();
    let total_pct = cov.protected_percent_of_total();
    let own_remain = cov.own_plaintext_methods;
    let own_total =
        cov.own_virtualized_methods + cov.own_extracted_methods + cov.own_plaintext_methods;
    let has_output = app.output_path.is_some();
    let reveal_path = app.output_path.clone();
    let out_name = app
        .output_path
        .as_ref()
        .map(|p| backend::file_name(p))
        .unwrap_or_else(|| "产物 APK".into());
    let out_full = app
        .output_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let profile_name = app
        .settings
        .active_profile()
        .map(|p| p.name.clone())
        .unwrap_or_else(|| "默认签名".into());
    let cert_sha = report.signer_certificate_sha256.clone();
    let cert_sha_short = if cert_sha.is_empty() {
        "—".to_string()
    } else {
        ellipsize_middle(&cert_sha, 18)
    };
    let dex_enc_on = !report.dex_encrypt.extracted.is_empty();
    let preexisting_16kb_issues = &sizes.preexisting_non_16kb_libraries;
    let skip_total: usize = cov.skip_reasons.iter().map(|s| s.count).sum();

    div()
        .flex_1()
        .min_h_0()
        .id("report-main-scroll")
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap(px(9.))
        // 顶部标题与动作栏
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(8.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(6.))
                                .child(
                                    div()
                                        .text_size(px(14.))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(rgb(text()))
                                        .child(format!("审计报告 · {out_name}")),
                                )
                                .child(badge(
                                    report_completion_badge(app.last_report_strict_verified),
                                    on_success_container(),
                                    success_container(),
                                )),
                        )
                        .child(
                            div()
                                .text_size(px(10.))
                                .text_color(rgb(faint()))
                                .child(format!(
                                    "耗时 {} · {} · {} · 整包参考 {:.1}%",
                                    format_elapsed(app.elapsed_duration()),
                                    report.scope,
                                    profile_name,
                                    total_pct
                                )),
                        ),
                )
                .child(
                    compact_pill("back-to-config", "返回配置", ButtonVariant::Outlined, false)
                        .on_click(cx.listener(|app, _, _, cx| app.reset_to_config_view(cx))),
                )
                .child(
                    compact_pill(
                        "report-export-json",
                        "导出 report.json",
                        ButtonVariant::Outlined,
                        false,
                    )
                    .on_click(cx.listener(|app, _, _, cx| app.export_report_json(cx))),
                )
                .child(
                    compact_pill(
                        "report-copy-cli",
                        "复制等价 CLI 命令",
                        ButtonVariant::Outlined,
                        false,
                    )
                    .on_click(cx.listener(|app, _, _, cx| app.copy_cli_command(cx))),
                )
                .child(
                    compact_pill(
                        "report-send-inspect",
                        "送入检查与审计",
                        ButtonVariant::Outlined,
                        !has_output,
                    )
                    .when(has_output, |d| {
                        d.on_click(cx.listener(|app, _, _, cx| app.send_output_to_inspect(cx)))
                    }),
                )
                .child(
                    compact_pill(
                        "report-reveal-output",
                        "在文件夹中显示",
                        ButtonVariant::Primary,
                        !has_output,
                    )
                    .when(has_output, |d| {
                        d.on_click(move |_, _, cx| {
                            if let Some(path) = &reveal_path {
                                cx.reveal_path(path);
                            }
                        })
                    }),
                ),
        )
        // 4 张 KPI 卡片
        .child(
            div()
                .flex()
                .flex_row()
                .gap(px(8.))
                .child(kpi_card(
                    "自有业务方法虚拟化率",
                    format!("{own_pct:.1}%"),
                    text(),
                    format!("{} / {}", cov.own_virtualized_methods, cov.own_methods),
                ))
                .child(kpi_card(
                    "自有方法明文剩余",
                    own_remain.to_string(),
                    text(),
                    "跳过 + 降级，逐条可查".to_string(),
                ))
                .child(kpi_card(
                    "DEX 整包加密",
                    if dex_enc_on {
                        "已开启".to_string()
                    } else {
                        "未开启".to_string()
                    },
                    if dex_enc_on { blue_bright() } else { text() },
                    if dex_enc_on {
                        format!("已抽取 {} 个 DEX", report.dex_encrypt.extracted.len())
                    } else {
                        "本次未抽取 DEX".to_string()
                    },
                ))
                .child(kpi_card(
                    "包体积变化",
                    format_bytes_delta(sizes.growth_bytes()),
                    text(),
                    format!(
                        "{} → {} (载荷 {})",
                        format_bytes(sizes.input_bytes),
                        format_bytes(sizes.output_bytes),
                        format_bytes(sizes.payload_bytes)
                    ),
                )),
        )
        // 覆盖构成条
        .child(
            card()
                .flex()
                .flex_col()
                .gap(px(6.))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(text()))
                                .child("覆盖构成"),
                        )
                        .child(
                            div()
                                .text_size(px(10.))
                                .text_color(rgb(faint()))
                                .child("三桶口径 · 分母只计入自有业务"),
                        ),
                )
                .child(
                    div()
                        .h(px(22.))
                        .w_full()
                        .rounded(px(6.))
                        .bg(rgb(panel_2()))
                        .overflow_hidden()
                        .flex()
                        .flex_row()
                        .when(own_total > 0, |d| {
                            d.when(cov.own_virtualized_methods > 0, |bar| {
                                bar.child(
                                    div()
                                        .h_full()
                                        .flex_grow(cov.own_virtualized_methods as f32)
                                        .bg(rgb(blue()))
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_size(px(10.))
                                        .text_color(rgb(on_blue()))
                                        .child(format!("已虚拟化 {}", cov.own_virtualized_methods)),
                                )
                            })
                            .when(cov.own_extracted_methods > 0, |bar| {
                                bar.child(
                                    div()
                                        .h_full()
                                        .flex_grow(cov.own_extracted_methods as f32)
                                        .bg(rgb(info()))
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_size(px(10.))
                                        .text_color(rgb(on_blue()))
                                        .child(format!("仅加密 {}", cov.own_extracted_methods)),
                                )
                            })
                            .when(cov.own_plaintext_methods > 0, |bar| {
                                bar.child(
                                    div()
                                        .h_full()
                                        .flex_grow(cov.own_plaintext_methods as f32)
                                        .bg(rgb(surface_high()))
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_size(px(10.))
                                        .text_color(rgb(soft_text()))
                                        .child(format!("明文 {}", cov.own_plaintext_methods)),
                                )
                            })
                        }),
                )
                .child(
                    div()
                        .text_size(px(10.))
                        .text_color(rgb(faint()))
                        .child(format!(
                            "自有业务 {} · 框架与 UI 热路径 {}（自动排除） · 开启 DEX 整包加密时多一段「自有 · 仅加密」",
                            cov.own_methods, cov.framework_methods
                        )),
                ),
        )
        // 底部双栏：跳过与降级明细 + 产物校验 & 信息
        .child(
            div()
                .flex()
                .flex_row()
                .gap(px(9.))
                .child(
                    card()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(text()))
                                        .child("跳过与降级明细"),
                                )
                                .child(
                                    div()
                                        .text_size(px(10.))
                                        .text_color(rgb(faint()))
                                        .child(format!("共 {skip_total} 条，完整列表见 report.json")),
                                ),
                        )
                        .when(cov.skip_reasons.is_empty(), |d| {
                            d.child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(faint()))
                                    .child("本次没有跳过或降级的方法。"),
                            )
                        })
                        .children(top_skip_reasons(&cov.skip_reasons, 6).iter().map(|sr| {
                            let sample = sr
                                .examples
                                .first()
                                .map(|s| ellipsize_middle(s, 36))
                                .unwrap_or_else(|| "—".into());
                            div()
                                .py(px(4.))
                                .border_b_1()
                                .border_color(card_border())
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(8.))
                                .text_size(px(11.))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_color(rgb(soft_text()))
                                        .whitespace_nowrap()
                                        .overflow_hidden()
                                        .child(sample),
                                )
                                .child(badge(&format!("{}", sr.count), yellow(), warning_container()))
                                .child(
                                    div()
                                        .w(px(130.))
                                        .flex_shrink_0()
                                        .text_size(px(10.))
                                        .text_color(rgb(faint()))
                                        .whitespace_nowrap()
                                        .overflow_hidden()
                                        .child(sr.reason.clone()),
                                )
                        }))
                        .when(!report.warnings.is_empty(), |d| {
                            d.child(
                                div()
                                    .pt(px(4.))
                                    .flex()
                                    .flex_col()
                                    .gap(px(3.))
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(yellow()))
                                            .child("运行告警"),
                                    )
                                    .children(report.warnings.iter().map(|w| {
                                        div()
                                            .text_size(px(10.))
                                            .text_color(rgb(on_warning_container()))
                                            .child(format!("• {}", backend::format_gui_elf_warning(w)))
                                    })),
                            )
                        }),
                )
                .child(
                    div()
                        .w(px(270.))
                        .flex_shrink_0()
                        .flex()
                        .flex_col()
                        .gap(px(8.))
                        .child(
                            card()
                                .flex()
                                .flex_col()
                                .gap(px(7.))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(text()))
                                        .child("产物校验"),
                                )
                                .child(check_item(
                                    true,
                                    "结构校验通过",
                                    "DEX 头、校验和签名区完整".into(),
                                ))
                                .child(check_item(
                                    true,
                                    "签名 V2 + V3 验签通过",
                                    "叶子证书指纹见下方；未与原包证书做比对".into(),
                                ))
                                .child(check_item(
                                    sizes.shield_16kb_ok && preexisting_16kb_issues.is_empty(),
                                    "16 KB 页对齐",
                                    if !sizes.shield_16kb_ok {
                                        "注入的 libshield.so 未通过 16KB 审计".into()
                                    } else if !preexisting_16kb_issues.is_empty() {
                                        format!(
                                            "原包存在 {} 个非 16KB SO",
                                            preexisting_16kb_issues.len()
                                        )
                                    } else {
                                        "注入运行时满足 16KB 页对齐要求".into()
                                    },
                                ))
                                .child(check_item(
                                    report.payload_injected,
                                    if report.payload_injected {
                                        "SHLD 载荷校验通过"
                                    } else {
                                        "未写入 SHLD 载荷"
                                    },
                                    if report.payload_injected {
                                        "assets/shield.dat 已写入，存储模式为 STORED".into()
                                    } else {
                                        "本次无虚拟化方法或未注入载荷".into()
                                    },
                                )),
                        )
                        .child(
                            card()
                                .flex()
                                .flex_col()
                                .gap(px(6.))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(text()))
                                        .child("产物信息"),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(6.))
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .flex_col()
                                                .child(
                                                    div()
                                                        .text_size(px(10.))
                                                        .text_color(rgb(faint()))
                                                        .child("签名证书 SHA-256"),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(11.))
                                                        .text_color(rgb(soft_text()))
                                                        .child(cert_sha_short),
                                                ),
                                        )
                                        .when(!cert_sha.is_empty(), |d| {
                                            d.child(
                                                compact_pill(
                                                    "copy-cert-sha256",
                                                    "复制",
                                                    ButtonVariant::Outlined,
                                                    false,
                                                )
                                                .on_click(cx.listener(move |app, _, _, cx| {
                                                    app.copy_text_with_toast(
                                                        cert_sha.clone(),
                                                        "已复制证书 SHA-256",
                                                        cx,
                                                    )
                                                })),
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .child(
                                            div()
                                                .text_size(px(10.))
                                                .text_color(rgb(faint()))
                                                .child("载荷 / 注入 native"),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(11.))
                                                .text_color(rgb(soft_text()))
                                                .child(format!(
                                                    "SHLD {} · native {}",
                                                    format_bytes(sizes.payload_bytes),
                                                    format_bytes(sizes.injected_native_bytes)
                                                )),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(3.))
                                        .child(
                                            div()
                                                .text_size(px(10.))
                                                .text_color(rgb(faint()))
                                                .child("输出路径"),
                                        )
                                        .child(path_field(
                                            "report-output-path",
                                            &out_full,
                                            "—",
                                            26,
                                        )),
                                ),
                        ),
                ),
        )
}

fn check_item(ok: bool, title: &str, subtitle: String) -> Div {
    div()
        .flex()
        .flex_row()
        .items_start()
        .gap(px(6.))
        .child(
            div()
                .text_size(px(11.))
                .text_color(rgb(if ok { green() } else { yellow() }))
                .child(if ok { "✓" } else { "⚠" }),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(1.))
                .child(
                    div()
                        .text_size(px(11.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgb(text()))
                        .child(title.to_string()),
                )
                .child(
                    div()
                        .text_size(px(10.))
                        .text_color(rgb(faint()))
                        .child(subtitle),
                ),
        )
}

pub fn render(app: &App, cx: &mut Context<App>) -> Stateful<Div> {
    let show_report = app.run_state == RunState::Succeeded && app.last_report.is_some();
    let show_running = matches!(
        app.run_state,
        RunState::Running | RunState::Cancelling | RunState::Failed | RunState::Cancelled
    );

    div()
        .id("console-drop")
        .flex_1()
        .min_w_0()
        .min_h_0()
        .flex()
        .flex_col()
        .p(px(10.))
        .gap(px(8.))
        .on_drag_move(cx.listener(|app, event: &DragMoveEvent<ExternalPaths>, _, cx| {
            if app.is_form_locked() {
                if app.drag_over {
                    app.drag_over = false;
                    cx.notify();
                }
                return;
            }
            let over = event.bounds.contains(&event.event.position);
            if app.drag_over != over {
                app.drag_over = over;
                cx.notify();
            }
        }))
        .on_file_drop_exit(cx.listener(|app, _, _, cx| {
            if app.drag_over {
                app.drag_over = false;
                cx.notify();
            }
        }))
        .on_drop(cx.listener(|app, paths: &ExternalPaths, _, cx| {
            app.drop_paths(paths.paths(), cx)
        }))
        .when(!show_report, |d| d.child(step_bar(app)))
        .child(if show_report {
            report_view(app, app.last_report.as_ref().unwrap(), cx).into_any_element()
        } else if show_running {
            running_view(app, cx).into_any_element()
        } else {
            config_view(app, cx).into_any_element()
        })
}

#[cfg(test)]
mod tests {
    use super::{
        derive_pipeline_stage_status, derive_step_statuses, format_bytes, format_bytes_delta,
        missing_native_abis, primary_button_spec, report_completion_badge,
        runtime_status_indicator, signing_status_text, top_skip_reasons, StepVisual,
    };
    use crate::state::RunState;
    use crate::theme::{error, faint, green, yellow};
    use shield_runner::pipeline::SkipReasonCount;

    #[test]
    fn step_statuses_follow_all_eight_run_states() {
        let empty = derive_step_statuses(RunState::Empty, false, None);
        assert_eq!(empty[0], (StepVisual::Active, "[进行中]"));
        assert_eq!(empty[1], (StepVisual::Pending, "[待执行]"));

        let ready = derive_step_statuses(RunState::Ready, true, None);
        assert_eq!(ready[0], (StepVisual::Done, "[已完成]"));
        assert_eq!(ready[1], (StepVisual::Active, "[进行中]"));
        assert_eq!(ready[2], (StepVisual::Pending, "[待执行]"));

        let confirming = derive_step_statuses(RunState::Confirming, true, None);
        assert_eq!(confirming, ready);

        let running_sign = derive_step_statuses(RunState::Running, true, Some(4));
        assert_eq!(running_sign[2], (StepVisual::Done, "[已完成]"));
        assert_eq!(running_sign[3], (StepVisual::Active, "[进行中]"));
        assert_eq!(running_sign[4], (StepVisual::Pending, "[待执行]"));

        let cancelling = derive_step_statuses(RunState::Cancelling, true, Some(2));
        assert_eq!(cancelling[1], (StepVisual::Done, "[已完成]"));
        assert_eq!(cancelling[2], (StepVisual::Active, "[进行中]"));

        let succeeded = derive_step_statuses(RunState::Succeeded, true, Some(6));
        assert!(succeeded
            .iter()
            .all(|s| *s == (StepVisual::Done, "[已完成]")));

        let failed_sign = derive_step_statuses(RunState::Failed, true, Some(4));
        assert_eq!(failed_sign[2], (StepVisual::Done, "[已完成]"));
        assert_eq!(failed_sign[3], (StepVisual::Failed, "[失败]"));
        assert_eq!(failed_sign[4], (StepVisual::Pending, "[待执行]"));

        let failed_pre = derive_step_statuses(RunState::Failed, true, None);
        assert_eq!(failed_pre[0], (StepVisual::Done, "[已完成]"));
        assert_eq!(failed_pre[1], (StepVisual::Failed, "[失败]"));
        assert_eq!(failed_pre[2], (StepVisual::Pending, "[待执行]"));
        assert_eq!(failed_pre[3], (StepVisual::Pending, "[待执行]"));
        assert_eq!(failed_pre[4], (StepVisual::Pending, "[待执行]"));

        let failed_pre_no_apk = derive_step_statuses(RunState::Failed, false, None);
        assert_eq!(failed_pre_no_apk[0], (StepVisual::Failed, "[失败]"));
        assert_eq!(failed_pre_no_apk[1], (StepVisual::Pending, "[待执行]"));

        let cancelled_report = derive_step_statuses(RunState::Cancelled, true, Some(5));
        assert_eq!(cancelled_report[3], (StepVisual::Done, "[已完成]"));
        assert_eq!(cancelled_report[4], (StepVisual::Cancelled, "[已取消]"));

        let cancelled_pre = derive_step_statuses(RunState::Cancelled, true, None);
        assert_eq!(cancelled_pre[0], (StepVisual::Done, "[已完成]"));
        assert_eq!(cancelled_pre[1], (StepVisual::Cancelled, "[已取消]"));
        assert_eq!(cancelled_pre[2], (StepVisual::Pending, "[待执行]"));
    }

    #[test]
    fn pipeline_stage_status_marks_failed_and_cancelled_correctly() {
        for idx in 0..6 {
            assert_eq!(
                derive_pipeline_stage_status(RunState::Failed, None, idx),
                ("○", "[等待中]", faint())
            );
            assert_eq!(
                derive_pipeline_stage_status(RunState::Cancelled, None, idx),
                ("○", "[等待中]", faint())
            );
        }
        assert_eq!(
            derive_pipeline_stage_status(RunState::Failed, Some(3), 2),
            ("✓", "[已完成]", green())
        );
        assert_eq!(
            derive_pipeline_stage_status(RunState::Failed, Some(3), 3),
            ("✕", "[失败]", error())
        );
        assert_eq!(
            derive_pipeline_stage_status(RunState::Failed, Some(3), 4),
            ("○", "[等待中]", faint())
        );
        assert_eq!(
            derive_pipeline_stage_status(RunState::Cancelled, Some(1), 1),
            ("!", "[已取消]", yellow())
        );
        assert_eq!(
            derive_pipeline_stage_status(RunState::Cancelling, Some(2), 2),
            ("!", "[取消中]", yellow())
        );
        assert_eq!(
            derive_pipeline_stage_status(RunState::Succeeded, Some(6), 5),
            ("✓", "[已完成]", green())
        );
    }

    #[test]
    fn format_bytes_and_delta_cover_units_and_signs() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(3 * 1_048_576), "3.00 MB");
        assert_eq!(format_bytes_delta(0), "0 B");
        assert_eq!(format_bytes_delta(1536), "+1.5 KB");
        assert_eq!(format_bytes_delta(-2 * 1_048_576), "-2.00 MB");
    }

    #[test]
    fn missing_native_abis_reports_only_gaps() {
        let apk = vec!["arm64-v8a".into(), "armeabi-v7a".into(), "x86_64".into()];
        let runtime = vec!["arm64-v8a".into()];
        assert_eq!(
            missing_native_abis(&apk, &runtime),
            vec!["armeabi-v7a", "x86_64"]
        );
        assert!(missing_native_abis(&runtime, &apk).is_empty());
    }

    #[test]
    fn signing_status_text_checks_both_jks_and_pem_modes() {
        assert_eq!(
            signing_status_text(0, true, false, false),
            (true, "✓ 签名材料就绪（密钥库）")
        );
        assert_eq!(
            signing_status_text(0, false, true, true),
            (false, "⚠ 签名材料缺失: 密钥库")
        );
        assert_eq!(
            signing_status_text(1, false, true, true),
            (true, "✓ 签名材料就绪（PEM）")
        );
        assert_eq!(
            signing_status_text(1, true, true, false),
            (false, "⚠ 签名材料缺失: PEM 私钥")
        );
        assert_eq!(
            signing_status_text(1, true, false, true),
            (false, "⚠ 签名材料缺失: PEM 证书")
        );
        assert_eq!(
            signing_status_text(1, true, false, false),
            (false, "⚠ 签名材料缺失: PEM 证书与私钥")
        );
    }

    #[test]
    fn primary_button_spec_matches_eight_state_matrix() {
        assert_eq!(primary_button_spec(RunState::Empty), ("开始加固", true));
        assert_eq!(primary_button_spec(RunState::Ready), ("开始加固", false));
        assert_eq!(primary_button_spec(RunState::Confirming), ("确认中…", true));
        assert_eq!(primary_button_spec(RunState::Running), ("加固中…", true));
        assert_eq!(primary_button_spec(RunState::Cancelling), ("取消中…", true));
        assert_eq!(primary_button_spec(RunState::Succeeded), ("再次运行", false));
        assert_eq!(primary_button_spec(RunState::Failed), ("再次运行", false));
        assert_eq!(primary_button_spec(RunState::Cancelled), ("再次运行", false));
    }

    #[test]
    fn runtime_indicator_and_report_badge_stay_truthful() {
        assert_eq!(runtime_status_indicator(true, false), ("✓", green()));
        assert_eq!(runtime_status_indicator(true, true), ("⚠", yellow()));
        assert_eq!(runtime_status_indicator(false, false), ("⚠", yellow()));
        assert_eq!(runtime_status_indicator(false, true), ("⚠", yellow()));
        assert_eq!(report_completion_badge(true), "严格校验通过");
        assert_eq!(report_completion_badge(false), "已完成");
    }

    #[test]
    fn top_skip_reasons_caps_at_limit() {
        let reasons: Vec<SkipReasonCount> = (0..5)
            .map(|i| SkipReasonCount {
                reason: format!("r{i}"),
                count: 5 - i,
                examples: Vec::new(),
            })
            .collect();
        assert_eq!(top_skip_reasons(&reasons, 3).len(), 3);
        assert_eq!(top_skip_reasons(&reasons[..2], 3).len(), 2);
        assert!(top_skip_reasons(&[], 3).is_empty());
    }
}
