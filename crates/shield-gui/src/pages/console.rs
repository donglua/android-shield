//! 加固控制台页面：动态五步流程条、实时依赖/签名状态条、拖放锁定、
//! 规则覆盖闭环、2000 行可滚动日志控制台与结构化 `ProtectReport` 结果卡。

use gpui_kit::component::input::Input;
use gpui_kit::*;
use shield_runner::pipeline::SkipReasonCount;
use shield_runner::{PipelineStep, ProtectReport};

use crate::backend::{self, ProbeSource};
use crate::embedded_runtime;
use crate::state::{format_elapsed, scope_from_index, App, RunState};
use crate::theme::{
    blue, blue_bright, border, error, error_container, faint, green, info, inset, muted,
    on_error_container, on_primary_container, on_warning_container, panel_2, primary_container_soft, selected, soft_text, text, warning_container, yellow,
};
use crate::widgets::{badge, card, icon, path_field, pill_button, ring, toggle, ButtonVariant, WhenExt};

const STEP_TITLES: [&str; 5] = [
    "Step 1: 导入应用文件",
    "Step 2: 配置加固策略",
    "Step 3: VMP 核心加固处理",
    "Step 4: v2/v3 自动签名",
    "Step 5: 安全审计与导出",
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
        .text_size(px(11.))
}

fn status_bar(app: &App, cx: &mut Context<App>) -> Div {
    let bridge_label = probe_source_label(&app.runtime_probe.bridge_source);
    let native_label = probe_source_label(&app.runtime_probe.native_source);
    let native_detail = if app.runtime_probe.native_abis.is_empty() {
        native_label.to_string()
    } else if matches!(app.runtime_probe.native_source, ProbeSource::Embedded) {
        format!(
            "{native_label} ({} · {})",
            app.runtime_probe.native_abis.join(", "),
            embedded_runtime::ZERO_PEPPER_NOTE
        )
    } else {
        format!(
            "{native_label} ({})",
            app.runtime_probe.native_abis.join(", ")
        )
    };
    let runtime_ready = !matches!(app.runtime_probe.bridge_source, ProbeSource::Missing)
        && !matches!(app.runtime_probe.native_source, ProbeSource::Missing)
        && !app.runtime_probe.native_abis.is_empty();
    let missing_abis = app
        .apk_summary
        .as_ref()
        .map(|sum| missing_native_abis(&sum.abis, &app.runtime_probe.native_abis))
        .unwrap_or_default();
    let (sign_ok, sign_text) = signing_status_text(
        app.sign_mode,
        app.keystore.is_some(),
        app.pem_cert.is_some(),
        app.pem_key.is_some(),
    );
    let (runtime_mark, runtime_color) =
        runtime_status_indicator(runtime_ready, !missing_abis.is_empty());

    div()
        .min_h(px(34.))
        .flex_shrink_0()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(10.))
        .px(px(12.))
        .py(px(4.))
        .rounded(px(8.))
        .bg(rgb(panel_2()))
        .text_size(px(11.))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(8.))
                .child(div().text_color(rgb(runtime_color)).child(format!(
                    "{runtime_mark} 桥接 DEX: {bridge_label} · native: {native_detail}"
                )))
                .when(!missing_abis.is_empty(), |d| {
                    d.child(
                        div()
                            .px(px(7.))
                            .py(px(1.))
                            .rounded(px(6.))
                            .bg(rgb(warning_container()))
                            .text_color(rgb(on_warning_container()))
                            .child(format!("缺 ABI: {}", missing_abis.join(", "))),
                    )
                })
                .child(div().text_color(rgb(faint())).child("|"))
                .child(
                    div()
                        .text_color(rgb(if sign_ok { green() } else { yellow() }))
                        .child(sign_text),
                ),
        )
        .child(
            compact_pill("bar-copy-cli", "复制 CLI 命令", ButtonVariant::Outlined, false)
                .on_click(cx.listener(|app, _, _, cx| app.copy_cli_command(cx))),
        )
}

/// 签名档案行（控制台内管理）：所有按钮与档案 chips 在表单锁定时禁用。
fn profile_row(app: &App, cx: &mut Context<App>) -> Div {
    let active = app
        .settings
        .active_profile()
        .map(|p| p.name.clone())
        .unwrap_or_default();
    let locked = app.is_form_locked();
    div()
        .flex()
        .flex_col()
        .gap(px(4.))
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(rgb(muted()))
                        .child("签名档案"),
                )
                .when(app.settings.signing_profiles.is_empty(), |d| {
                    d.child(
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(faint()))
                            .child("暂无档案，填好下方配置后保存，下次不用重配"),
                    )
                })
                .children(app.settings.signing_profiles.iter().map(|profile| {
                    let name = profile.name.clone();
                    let pick = name.clone();
                    let sel = name == active;
                    compact_pill(
                        SharedString::from(format!("profile-{name}")),
                        name,
                        if sel {
                            ButtonVariant::Tonal
                        } else {
                            ButtonVariant::Outlined
                        },
                        locked,
                    )
                    .when(!locked, |d| {
                        d.on_click(cx.listener(move |app, _, window, cx| {
                            app.select_profile(pick.clone(), window, cx)
                        }))
                    })
                })),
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
                        .child(Input::new(&app.profile_name_input).disabled(locked)),
                )
                .child(
                    compact_pill("save-profile", "保存档案", ButtonVariant::Tonal, locked).when(
                        !locked,
                        |d| d.on_click(cx.listener(|app, _, _, cx| app.save_profile(cx))),
                    ),
                )
                .child(
                    compact_pill("new-profile", "新建", ButtonVariant::Outlined, locked).when(
                        !locked,
                        |d| {
                            d.on_click(cx.listener(|app, _, window, cx| {
                                app.new_profile(window, cx)
                            }))
                        },
                    ),
                )
                .child(
                    compact_pill("delete-profile", "删除", ButtonVariant::Outlined, locked).when(
                        !locked,
                        |d| {
                            d.on_click(cx.listener(|app, _, window, cx| {
                                app.delete_profile(window, cx)
                            }))
                        },
                    ),
                )
                .when(app.secret_ready, |d| {
                    d.child(badge("口令已就绪（系统钥匙串）", green(), inset()))
                        .child(
                            compact_pill(
                                "clear-profile-secret",
                                "清除已存口令",
                                ButtonVariant::Outlined,
                                locked,
                            )
                            .when(!locked, |d| {
                                d.on_click(cx.listener(|app, _, window, cx| {
                                    app.clear_profile_secret(window, cx)
                                }))
                            }),
                        )
                }),
        )
        .when(app.profile_status.is_some(), |d| {
            d.child(
                div()
                    .text_size(px(11.))
                    .text_color(rgb(muted()))
                    .child(app.profile_status.clone().unwrap_or_default()),
            )
        })
}

/// 签名材料区：密钥库模式（选择 + alias 枚举 + 双口令）或 PEM 模式。
fn signing_body(app: &App, cx: &mut Context<App>) -> Div {
    let locked = app.is_form_locked();
    let list_disabled = locked || app.busy.is_some();
    if app.sign_mode == 1 {
        let cert_full = app
            .pem_cert
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let key_full = app
            .pem_key
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        return div()
            .flex()
            .flex_col()
            .gap(px(5.))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(6.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(6.))
                            .child(path_field(
                                "pem-cert-path",
                                &cert_full,
                                "证书: 未选择（PEM CERTIFICATE）",
                                28,
                            ))
                            .child(
                                compact_pill(
                                    "pick-pem-cert",
                                    "选择",
                                    ButtonVariant::Outlined,
                                    locked,
                                )
                                .when(!locked, |d| {
                                    d.on_click(
                                        cx.listener(|app, _, _, cx| app.pick_pem(true, cx)),
                                    )
                                }),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(6.))
                            .child(path_field(
                                "pem-key-path",
                                &key_full,
                                "私钥: 未选择（PEM PRIVATE KEY）",
                                28,
                            ))
                            .child(
                                compact_pill(
                                    "pick-pem-key",
                                    "选择",
                                    ButtonVariant::Outlined,
                                    locked,
                                )
                                .when(!locked, |d| {
                                    d.on_click(
                                        cx.listener(|app, _, _, cx| app.pick_pem(false, cx)),
                                    )
                                }),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(7.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&app.key_pass_input).disabled(locked)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(12.))
                            .text_color(rgb(muted()))
                            .child("私钥口令仅加密 PKCS#8 需要；未加密留空"),
                    ),
            );
    }

    let ks_full = app
        .keystore
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    div()
        .flex()
        .flex_col()
        .gap(px(5.))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(6.))
                .child(path_field(
                    "keystore-path",
                    &ks_full,
                    "签名库: 未配置（JKS / PKCS#12）",
                    36,
                ))
                .child(
                    compact_pill(
                        "pick-keystore",
                        "选择密钥库",
                        ButtonVariant::Outlined,
                        locked,
                    )
                    .when(!locked, |d| {
                        d.on_click(cx.listener(|app, _, _, cx| app.pick_keystore(cx)))
                    }),
                ),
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
                        .child(Input::new(&app.ks_pass_input).disabled(locked)),
                )
                .child(
                    compact_pill(
                        "list-aliases",
                        if app.busy.is_some() {
                            "处理中…"
                        } else {
                            "列出别名"
                        },
                        ButtonVariant::Outlined,
                        list_disabled,
                    )
                    .when(!list_disabled, |d| {
                        d.on_click(cx.listener(|app, _, _, cx| app.list_aliases(cx)))
                    }),
                ),
        )
        .when(
            app.alias_status.is_some()
                || !app.aliases.is_empty()
                || app.selected_alias.is_some(),
            |d| d.child(alias_picker(app, cx)),
        )
        .when(!app.key_pass_same_as_ks, |d| {
            d.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(7.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&app.key_pass_input).disabled(locked)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(12.))
                            .text_color(rgb(muted()))
                            .child("私钥口令与库口令不同时填写"),
                    ),
            )
        })
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(14.))
                .child(
                    div()
                        .id("toggle-same-key-pass")
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.))
                        .cursor_pointer()
                        .child(toggle(app.key_pass_same_as_ks, locked))
                        .child(
                            div()
                                .text_size(px(12.))
                                .text_color(rgb(text()))
                                .child("私钥口令与密钥库相同"),
                        )
                        .when(!locked, |d| {
                            d.on_click(cx.listener(|app, _, window, cx| {
                                app.toggle_key_pass_same_as_ks(window, cx)
                            }))
                        }),
                )
                .when(app.secret_store_supported(), |d| {
                    d.child(
                        div()
                            .id("toggle-remember-secret")
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(6.))
                            .cursor_pointer()
                            .child(toggle(app.remember_secret, locked))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(rgb(text()))
                                    .child("记住口令到系统钥匙串"),
                            )
                            .when(!locked, |d| {
                                d.on_click(
                                    cx.listener(|app, _, _, cx| app.toggle_remember_secret(cx)),
                                )
                            }),
                    )
                })
                .when(!app.secret_store_supported(), |d| {
                    d.child(
                        div()
                            .text_size(px(11.))
                            .text_color(rgb(muted()))
                            .child("当前平台不支持系统钥匙串，口令仅本次会话有效"),
                    )
                })
                .when(app.secret_ready, |d| {
                    d.child(
                        div()
                            .text_size(px(11.))
                            .text_color(rgb(muted()))
                            .child("已保存到系统钥匙串（留空则直接复用）"),
                    )
                }),
        )
        .when(app.secret_error.is_some(), |d| {
            d.child(
                div()
                    .text_size(px(11.))
                    .text_color(rgb(yellow()))
                    .child(app.secret_error.clone().unwrap_or_default()),
            )
        })
        .when(
            {
                let has_legacy = app
                    .settings
                    .active_profile()
                    .map(|p| p.has_legacy_env() && !p.keychain_saved)
                    .unwrap_or(false);
                has_legacy || app.signing_advanced_open
            },
            |d| {
                let has_legacy = app
                    .settings
                    .active_profile()
                    .map(|p| p.has_legacy_env() && !p.keychain_saved)
                    .unwrap_or(false);
                d.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(5.))
                        .pt(px(2.))
                        .child(
                            compact_pill(
                                "toggle-signing-advanced",
                                if app.signing_advanced_open {
                                    "收起 高级 / 兼容"
                                } else {
                                    "高级 / 兼容"
                                },
                                ButtonVariant::Outlined,
                                false,
                            )
                            .on_click(cx.listener(|app, _, _, cx| app.toggle_signing_advanced(cx))),
                        )
                        .when(has_legacy && !app.migration_dismissed, |d| {
                            d.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(6.))
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .text_color(rgb(yellow()))
                                            .child("此档案使用旧版环境变量口令。建议一键迁移到系统钥匙串，之后双击应用即可直接使用。若迁移提示读不到口令（双击打开读不到环境变量），在上方手输口令后再点迁移，或勾选记住口令后保存档案。"),
                                    )
                                    .child(
                                        compact_pill(
                                            "migrate-to-keychain",
                                            "迁移到钥匙串",
                                            ButtonVariant::Tonal,
                                            locked,
                                        )
                                        .when(!locked, |d| {
                                            d.on_click(cx.listener(|app, _, window, cx| {
                                                app.migrate_profile_to_keychain(window, cx)
                                            }))
                                        }),
                                    )
                                    .child(
                                        compact_pill(
                                            "dismiss-migration",
                                            "暂不迁移",
                                            ButtonVariant::Outlined,
                                            locked,
                                        )
                                        .when(!locked, |d| {
                                            d.on_click(cx.listener(|app, _, _, cx| {
                                                app.dismiss_migration(cx)
                                            }))
                                        }),
                                    ),
                            )
                        }),
                )
            },
        )
}

/// 别名选择区：枚举结果渲染为可点选列表（选中态品牌蓝填充），
/// 不再回填文本框。尚未枚举但档案已带出别名时，展示当前别名与
/// 更换提示；状态文案（枚举进度/无私钥条目/错误分类）同区呈现。
fn alias_picker(app: &App, cx: &mut Context<App>) -> Div {
    let locked = app.is_form_locked();
    let mut area = div().flex().flex_col().gap(px(5.));
    if let Some(status) = &app.alias_status {
        area = area.child(
            div()
                .text_size(px(12.))
                .text_color(rgb(muted()))
                .child(status.clone()),
        );
    }
    if !app.aliases.is_empty() {
        area = area.child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(rgb(muted()))
                        .child("私钥别名"),
                )
                .children(app.aliases.iter().map(|alias| {
                    let selected = app.selected_alias.as_deref() == Some(alias.as_str());
                    let fill = alias.clone();
                    compact_pill(
                        SharedString::from(format!("alias-{alias}")),
                        alias.clone(),
                        if selected {
                            ButtonVariant::Primary
                        } else {
                            ButtonVariant::Tonal
                        },
                        locked,
                    )
                    .when(!locked, |d| {
                        d.on_click(cx.listener(move |app, _, _, cx| {
                            app.selected_alias = Some(fill.clone());
                            cx.notify();
                        }))
                    })
                })),
        );
    } else if let Some(selected) = &app.selected_alias {
        area = area.child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(rgb(muted()))
                        .child("私钥别名"),
                )
                .child(compact_pill(
                    SharedString::from(format!("alias-{selected}")),
                    selected.clone(),
                    ButtonVariant::Primary,
                    true,
                ))
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(rgb(muted()))
                        .child("来自已存档案；输入库口令后点「列出别名」可更换"),
                ),
        );
    }
    area
}

/// YAML / R8 mapping 挂载行（scope 卡内）：使用 `path_field`，展示精确覆盖徽章与写回/放弃按钮。
fn mount_rows(app: &App, cx: &mut Context<App>) -> Div {
    let locked = app.is_form_locked();
    let mount_disabled = locked || app.busy.is_some();
    let yaml_full = app
        .config_yaml
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let mapping_full = app
        .r8_mapping_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let overrides = app.override_notes();
    let effective_scope = scope_from_index(app.scope_index()).as_str();
    let rules_summary = format!(
        "生效 scope={effective_scope} · include {} · exclude {} · annotations {}",
        app.working_config.rules.include.len(),
        app.working_config.rules.exclude.len(),
        app.working_config.rules.annotations.len(),
    );
    let scope_all_empty = app.scope_index() == 2
        && app.working_config.rules.include.is_empty()
        && app.working_config.rules.annotations.is_empty();
    let yaml_write_label = if app.config_yaml.is_some() && app.yaml_config.is_some() {
        "写回 YAML"
    } else {
        "另存为 YAML"
    };

    div()
        .flex()
        .flex_col()
        .gap(px(7.))
        .child(
            div()
                .flex()
                .flex_row()
                .gap(px(7.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.))
                        .child(path_field("yaml-path", &yaml_full, "项目 YAML: 未挂载", 26))
                        .child(
                            compact_pill(
                                "pick-yaml",
                                if app.busy.is_some() {
                                    "处理中…"
                                } else {
                                    "挂载"
                                },
                                ButtonVariant::Outlined,
                                mount_disabled,
                            )
                            .when(!mount_disabled, |d| {
                                d.on_click(cx.listener(|app, _, _, cx| app.pick_config_yaml(cx)))
                            }),
                        )
                        .when(app.config_yaml.is_some(), |d| {
                            d.child(
                                compact_pill(
                                    "clear-yaml",
                                    "清除",
                                    ButtonVariant::Outlined,
                                    locked,
                                )
                                .when(!locked, |d| {
                                    d.on_click(cx.listener(|app, _, _, cx| app.clear_yaml(cx)))
                                }),
                            )
                        }),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.))
                        .child(path_field(
                            "mapping-path",
                            &mapping_full,
                            "R8 mapping: 未挂载",
                            26,
                        ))
                        .child(
                            compact_pill(
                                "pick-mapping",
                                if app.busy.is_some() {
                                    "处理中…"
                                } else {
                                    "挂载"
                                },
                                ButtonVariant::Outlined,
                                mount_disabled,
                            )
                            .when(!mount_disabled, |d| {
                                d.on_click(cx.listener(|app, _, _, cx| app.pick_r8_mapping(cx)))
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
                                .when(!locked, |d| {
                                    d.on_click(cx.listener(|app, _, _, cx| {
                                        app.r8_mapping_path = None;
                                        cx.notify();
                                    }))
                                }),
                            )
                        }),
                ),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(11.))
                        .text_color(rgb(if scope_all_empty { yellow() } else { muted() }))
                        .child(if scope_all_empty {
                            format!("{rules_summary} · scope=all 且规则为空 = 整包选中")
                        } else {
                            rules_summary
                        }),
                )
                .when(!overrides.is_empty(), |d| {
                    d.child(badge(
                        &format!("当次覆盖: {}", overrides.join(" / ")),
                        on_warning_container(),
                        warning_container(),
                    ))
                }),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .child(
                    compact_pill(
                        "open-rules-drawer",
                        "规则编辑与预览",
                        ButtonVariant::Tonal,
                        locked,
                    )
                    .when(!locked, |d| {
                        d.on_click(cx.listener(|app, _, _, cx| app.toggle_rules_drawer(cx)))
                    }),
                )
                .when(!overrides.is_empty(), |d| {
                    d.child(
                        compact_pill(
                            "console-write-yaml",
                            yaml_write_label,
                            ButtonVariant::Outlined,
                            mount_disabled,
                        )
                        .when(!mount_disabled, |d| {
                            d.on_click(cx.listener(|app, _, _, cx| app.write_back_yaml(cx)))
                        }),
                    )
                    .child(
                        compact_pill(
                            "console-discard-overrides",
                            "放弃改动",
                            ButtonVariant::Outlined,
                            locked,
                        )
                        .when(!locked, |d| {
                            d.on_click(
                                cx.listener(|app, _, _, cx| app.discard_config_overrides(cx)),
                            )
                        }),
                    )
                }),
        )
}

fn strategy_row(
    app: &App,
    cx: &mut Context<App>,
    id: &'static str,
    on: bool,
    planned_disabled: bool,
    label: &'static str,
) -> Stateful<Div> {
    let locked = app.is_form_locked();
    let visually_disabled = planned_disabled || locked;
    let mut row = div()
        .id(id)
        .flex()
        .flex_row()
        .items_center()
        .gap(px(8.))
        .child(toggle(on, visually_disabled))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_size(px(12.))
                .text_color(rgb(if visually_disabled {
                    faint()
                } else {
                    soft_text()
                }))
                .child(label),
        )
        .when(planned_disabled, |d| {
            d.child(
                div()
                    .px(px(8.))
                    .py(px(3.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(border()))
                    .text_size(px(11.))
                    .text_color(rgb(faint()))
                    .child("规划中"),
            )
        });
    if !planned_disabled && !locked {
        row = row
            .cursor_pointer()
            .on_click(cx.listener(move |app, _, _, cx| {
                match id {
                    "vmp" => {
                        app.working_config.vmp_enabled = !app.working_config.vmp_enabled;
                    }
                    "dex" => {
                        app.working_config.dex_encrypt_enabled =
                            !app.working_config.dex_encrypt_enabled;
                    }
                    _ => {}
                }
                app.sync_idle_state();
                cx.notify();
            }));
    }
    row
}

fn bucket_legend_item(dot_color: u32, label: &str, count: usize) -> Div {
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(4.))
        .text_size(px(11.))
        .text_color(rgb(muted()))
        .child(div().w(px(8.)).h(px(8.)).rounded_full().bg(rgb(dot_color)))
        .child(format!("{label} {count}"))
}

fn report_result_card(app: &App, report: &ProtectReport, cx: &mut Context<App>) -> Div {
    let cov = &report.coverage;
    let sizes = &report.sizes;
    let own_pct = cov.own_virtualized_percent_of_own();
    let total_pct = cov.protected_percent_of_total();
    let own_total = cov.own_virtualized_methods + cov.own_extracted_methods + cov.own_plaintext_methods;
    let has_warnings_or_skips = !report.warnings.is_empty() || !cov.skip_reasons.is_empty();
    let top_skips = top_skip_reasons(&cov.skip_reasons, 3);
    let has_output = app.output_path.is_some();
    let reveal_path = app.output_path.clone();

    card()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(8.))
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
                        .child("加固结果报告"),
                )
                .child(badge(
                    report_completion_badge(app.last_report_strict_verified),
                    green(),
                    panel_2(),
                )),
        )
        // 主数字 + 整包参考
        .child(
            div()
                .flex()
                .flex_row()
                .items_end()
                .justify_between()
                .gap(px(8.))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(rgb(muted()))
                                .child("自有代码虚拟化率"),
                        )
                        .child(
                            div()
                                .text_size(px(26.))
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(green()))
                                .child(format!("{own_pct:.1}%")),
                        ),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(rgb(faint()))
                        .child(format!(
                            "整包参考 {total_pct:.1}% · 框架桶 {}",
                            cov.framework_methods
                        )),
                ),
        )
        // 三段式覆盖条（自有虚拟化 / 自有仅加密 / 自有明文）
        .child(
            div()
                .h(px(10.))
                .w_full()
                .rounded_full()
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
                                .bg(rgb(green())),
                        )
                    })
                    .when(cov.own_extracted_methods > 0, |bar| {
                        bar.child(
                            div()
                                .h_full()
                                .flex_grow(cov.own_extracted_methods as f32)
                                .bg(rgb(info())),
                        )
                    })
                    .when(cov.own_plaintext_methods > 0, |bar| {
                        bar.child(
                            div()
                                .h_full()
                                .flex_grow(cov.own_plaintext_methods as f32)
                                .bg(rgb(yellow())),
                        )
                    })
                }),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap(px(10.))
                .child(bucket_legend_item(
                    green(),
                    "自有虚拟化",
                    cov.own_virtualized_methods,
                ))
                .child(bucket_legend_item(
                    info(),
                    "自有仅加密",
                    cov.own_extracted_methods,
                ))
                .child(bucket_legend_item(
                    yellow(),
                    "自有明文",
                    cov.own_plaintext_methods,
                ))
                .child(bucket_legend_item(
                    faint(),
                    "框架桶",
                    cov.framework_methods,
                )),
        )
        // 体积拆分
        .child(
            div()
                .rounded(px(8.))
                .border_1()
                .border_color(rgb(border()))
                .bg(rgb(inset()))
                .p(px(8.))
                .flex()
                .flex_col()
                .gap(px(4.))
                .text_size(px(11.))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_between()
                        .child(div().text_color(rgb(muted())).child("输入 → 输出"))
                        .child(div().text_color(rgb(text())).child(format!(
                            "{} → {} ({})",
                            format_bytes(sizes.input_bytes),
                            format_bytes(sizes.output_bytes),
                            format_bytes_delta(sizes.growth_bytes()),
                        ))),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_between()
                        .child(
                            div()
                                .text_color(rgb(muted()))
                                .child("载荷 assets/shield.dat"),
                        )
                        .child(
                            div()
                                .text_color(rgb(text()))
                                .child(format_bytes(sizes.payload_bytes)),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_between()
                        .child(div().text_color(rgb(muted())).child("注入 native"))
                        .child(
                            div()
                                .text_color(rgb(text()))
                                .child(format_bytes(sizes.injected_native_bytes)),
                        ),
                ),
        )
        // 告警与跳过原因 Top 3（两者皆空时整段隐藏）
        .when(has_warnings_or_skips, |d| {
            d.child(
                div()
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(yellow()))
                    .bg(rgb(warning_container()))
                    .p(px(8.))
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .text_size(px(11.))
                    .text_color(rgb(on_warning_container()))
                    .when(!report.warnings.is_empty(), |box_div| {
                        box_div
                            .child(div().font_weight(FontWeight::SEMIBOLD).child("运行告警"))
                            .children(report.warnings.iter().map(|w| {
                                div().child(format!("• {}", backend::format_gui_elf_warning(w)))
                            }))
                    })
                    .when(!top_skips.is_empty(), |box_div| {
                        box_div
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("跳过原因 Top 3"),
                            )
                            .children(top_skips.iter().map(|sr| {
                                div().child(format!("• {} ({})", sr.reason, sr.count))
                            }))
                    }),
            )
        })
        // 快捷操作
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap(px(6.))
                .child(
                    compact_pill(
                        "report-reveal-output",
                        "显示产物",
                        ButtonVariant::Outlined,
                        !has_output,
                    )
                    .when(has_output, |d| {
                        d.on_click(move |_, _, cx| {
                            if let Some(path) = &reveal_path {
                                cx.reveal_path(path);
                            }
                        })
                    }),
                )
                .child(
                    compact_pill(
                        "report-send-inspect",
                        "送入检查与审计",
                        ButtonVariant::Tonal,
                        !has_output,
                    )
                    .when(has_output, |d| {
                        d.on_click(cx.listener(|app, _, _, cx| app.send_output_to_inspect(cx)))
                    }),
                )
                .child(
                    compact_pill(
                        "report-view-disk",
                        if app.busy.is_some() {
                            "读取中…"
                        } else {
                            "查看磁盘报告"
                        },
                        ButtonVariant::Outlined,
                        app.busy.is_some(),
                    )
                    .when(app.busy.is_none(), |d| {
                        d.on_click(cx.listener(|app, _, _, cx| app.view_report(cx)))
                    }),
                ),
        )
}

pub fn render(app: &App, cx: &mut Context<App>) -> Stateful<Div> {
    let has_apk = app.apk.is_some();
    let locked = app.is_form_locked();
    let can_cancel = app.run_state == RunState::Running;
    let scope_idx = app.scope_index();
    let step_states = derive_step_statuses(app.run_state, has_apk, app.current_step);
    let fraction = match app.run_state {
        RunState::Succeeded => 1.0,
        RunState::Running | RunState::Cancelling | RunState::Failed | RunState::Cancelled => {
            app.current_step
                .map(|i| (i.min(PipelineStep::ALL.len()) as f32) / PipelineStep::ALL.len() as f32)
                .unwrap_or(0.0)
        }
        RunState::Empty | RunState::Ready | RunState::Confirming => 0.0,
    };
    let status = match app.run_state {
        RunState::Running => format!("加固中: {}", app.current_stage_label()),
        RunState::Cancelling => "取消中: 等待阶段边界停机".to_string(),
        RunState::Confirming => "待确认: 请核对执行前汇总弹窗".to_string(),
        RunState::Succeeded => "加固完成".to_string(),
        RunState::Failed if app.current_step.is_none() => "启动前失败: 见下方日志".to_string(),
        RunState::Failed => "加固失败: 见下方日志".to_string(),
        RunState::Cancelled => "已取消（未写出半成品）".to_string(),
        RunState::Ready => "待执行: 配置签名后开始加固".to_string(),
        RunState::Empty => "等待导入应用文件".to_string(),
    };
    let elapsed = format!("已耗时: {}", format_elapsed(app.elapsed_duration()));
    let (primary_label, primary_disabled) = primary_button_spec(app.run_state);

    let scopes = [
        ("core (核心推荐)", "包含本包业务代码，自动排除 UI/生成代码"),
        ("app (应用全量)", "包含本包全部代码含 UI，仍排除框架热路径"),
        ("all (自定义规则)", "按 include/exclude 选，无规则时整包"),
    ];
    let (apk_title, apk_sub) = match &app.apk {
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
                        sum.abis.join(", ")
                    }
                ),
                None => "已选择，后台解析元信息中…".to_string(),
            };
            (
                format!(
                    "{} ({:.1} MB)",
                    backend::file_name(path),
                    *size as f64 / 1_048_576.0
                ),
                sub,
            )
        }
        None => (
            "未选择 APK".to_string(),
            if app.drag_over && !locked {
                "松开导入 APK"
            } else if locked {
                "任务执行或确认中，已锁定拖放与导入"
            } else {
                "选择或拖入 app-release.apk 开始"
            }
            .to_string(),
        ),
    };
    let warn_count = app.logs.iter().filter(|e| e.warn).count();
    let visible_logs: Vec<_> = app
        .logs
        .iter()
        .filter(|e| !app.log_warn_only || e.warn)
        .collect();
    let selected_entry = app
        .selected_log_seq
        .and_then(|seq| visible_logs.iter().copied().find(|e| e.seq == seq));
    let output_display = match (&app.output_path, &app.output_dir) {
        (Some(path), _) => path.display().to_string(),
        (None, Some(dir)) => dir.display().to_string(),
        (None, None) => String::new(),
    };
    let output_placeholder = if app.output_dir.is_some() && app.output_path.is_none() {
        "输出目录（档案）"
    } else {
        "默认: <输入>-protected.apk"
    };
    let has_report = app.last_report.is_some();

    div()
        .id("console-drop")
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .p(px(8.))
        .gap(px(6.))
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
        // 五步流程条
        .child(
            div()
                .h(px(42.))
                .flex_shrink_0()
                .flex()
                .flex_row()
                .rounded(px(8.))
                .bg(rgb(panel_2()))
                .overflow_hidden()
                .children(
                    STEP_TITLES
                        .into_iter()
                        .zip(step_states)
                        .enumerate()
                        .map(|(i, (title, (vis, sub)))| {
                            let (mark, icon_color, bg_opt, title_color, sub_color) = match vis {
                                StepVisual::Done => ("✓", green(), None, soft_text(), green()),
                                StepVisual::Active => (
                                    "●",
                                    on_primary_container(),
                                    Some(primary_container_soft()),
                                    on_primary_container(),
                                    on_primary_container(),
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
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(6.))
                                .px(px(12.))
                                .when(bg_opt.is_some(), |d| d.bg(rgb(bg_opt.unwrap())))
                                .child(
                                    div()
                                        .w(px(24.))
                                        .h(px(24.))
                                        .flex_shrink_0()
                                        .rounded_full()
                                        .border_1()
                                        .border_color(rgb(icon_color))
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_size(px(11.))
                                        .text_color(rgb(icon_color))
                                        .child(mark),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(1.))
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
                                .child(div().flex_1())
                                .when(i < 4, |d| {
                                    d.child(
                                        div()
                                            .text_size(px(12.))
                                            .text_color(rgb(faint()))
                                            .child("›"),
                                    )
                                })
                        }),
                ),
        )
        // 动态依赖与签名状态条
        .child(status_bar(app, cx))
        // 双栏主工作区
        .child(
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .flex_row()
                .gap(px(11.))
                // 左：应用配置
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .min_h_0()
                        .id("console-left-scroll")
                        .overflow_y_scroll()
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child("应用配置 / Configuration"),
                        )
                        // APK 卡片 + 拖放锁定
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
                                        .gap(px(7.))
                                        .child(
                                            div()
                                                .w(px(38.))
                                                .h(px(38.))
                                                .flex_shrink_0()
                                                .rounded(px(12.))
                                                .border_1()
                                                .border_color(rgb(border()))
                                                .bg(rgb(panel_2()))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .child(icon(
                                                    "upload",
                                                    if app.drag_over && !locked {
                                                        blue()
                                                    } else {
                                                        muted()
                                                    },
                                                    20.,
                                                )),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .flex_col()
                                                .gap(px(3.))
                                                .child(
                                                    div()
                                                        .text_size(px(12.))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .whitespace_nowrap()
                                                        .overflow_hidden()
                                                        .child(apk_title),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(11.))
                                                        .text_color(rgb(muted()))
                                                        .child(apk_sub),
                                                ),
                                        )
                                        .child(
                                            pill_button(
                                                "pick-apk",
                                                if has_apk { "更换文件" } else { "选择 APK" },
                                                ButtonVariant::Outlined,
                                                locked,
                                            )
                                            .when(!locked, |d| {
                                                d.on_click(
                                                    cx.listener(|app, _, _, cx| app.pick_apk(cx)),
                                                )
                                            }),
                                        )
                                        .child(
                                            pill_button(
                                                "check-config",
                                                if app.busy.is_some() {
                                                    "检查中…"
                                                } else {
                                                    "配置检查"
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
                                                .px(px(9.))
                                                .py(px(6.))
                                                .rounded(px(8.))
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
                        // 加固范围与 YAML/mapping 卡片
                        .child(
                            card()
                                .flex()
                                .flex_col()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child("加固范围 (--scope)"),
                                )
                                .child(div().flex().flex_row().gap(px(7.)).children(
                                    scopes.into_iter().enumerate().map(|(i, (t, s))| {
                                        let sel = i == scope_idx;
                                        div()
                                            .id(SharedString::from(format!("scope-{i}")))
                                            .flex_1()
                                            .min_w_0()
                                            .flex()
                                            .flex_col()
                                            .gap(px(4.))
                                            .p(px(8.))
                                            .rounded(px(12.))
                                            .border_2()
                                            .border_color(rgb(if locked {
                                                border()
                                            } else if sel {
                                                blue()
                                            } else {
                                                border()
                                            }))
                                            .when(sel && !locked, |d| {
                                                d.bg(rgb(primary_container_soft()))
                                            })
                                            .when(sel && locked, |d| d.bg(rgb(panel_2())))
                                            .when(!locked, |d| {
                                                d.cursor_pointer()
                                                    .hover(|s| s.bg(rgb(panel_2())))
                                                    .on_click(cx.listener(
                                                        move |app, _, _, cx| {
                                                            app.working_config.scope =
                                                                Some(scope_from_index(i));
                                                            app.sync_idle_state();
                                                            cx.notify();
                                                        },
                                                    ))
                                            })
                                            .child(
                                                div()
                                                    .flex()
                                                    .flex_row()
                                                    .justify_between()
                                                    .child(
                                                        div()
                                                            .text_size(px(12.))
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(rgb(if locked {
                                                                faint()
                                                            } else {
                                                                text()
                                                            }))
                                                            .child(t),
                                                    )
                                                    .when(sel, |d| {
                                                        d.child(
                                                            div()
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
                                                    .text_size(px(11.))
                                                    .text_color(rgb(if locked {
                                                        faint()
                                                    } else {
                                                        muted()
                                                    }))
                                                    .child(s),
                                            )
                                    }),
                                ))
                                .child(mount_rows(app, cx)),
                        )
                        .when(!app.diagnostics.is_empty(), |d| {
                            d.child(
                                card()
                                    .flex()
                                    .flex_col()
                                    .gap(px(6.))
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
                                            .gap(px(8.))
                                            .text_size(px(12.))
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
                        .when(!app.report_lines.is_empty(), |d| {
                            d.child(
                                card()
                                    .flex()
                                    .flex_col()
                                    .gap(px(6.))
                                    .child(
                                        div()
                                            .text_size(px(12.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child("磁盘报告摘要（三桶口径）"),
                                    )
                                    .children(app.report_lines.iter().map(|line| {
                                        div()
                                            .text_size(px(12.))
                                            .text_color(rgb(soft_text()))
                                            .child(line.clone())
                                    })),
                            )
                        })
                        // 核心防护策略卡片
                        .child(
                            card()
                                .flex()
                                .flex_col()
                                .gap(px(5.))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child("核心防护策略"),
                                )
                                .child(strategy_row(
                                    app,
                                    cx,
                                    "vmp",
                                    app.working_config.vmp_enabled,
                                    false,
                                    "Dex-VMP 虚拟机保护: 抽取核心方法为 VMP 字节码 (SHLD TLV, Stub 桩生成)",
                                ))
                                .child(strategy_row(
                                    app,
                                    cx,
                                    "dex",
                                    app.working_config.dex_encrypt_enabled,
                                    false,
                                    "DEX 整包加密 (--dex-encrypt): 全部 classes*.dex 抽入加密载荷，默认关",
                                ))
                                .child(strategy_row(
                                    app,
                                    cx,
                                    "obf",
                                    false,
                                    true,
                                    "代码混淆 (类名重命名、控制流平坦化)",
                                ))
                                .child(strategy_row(
                                    app,
                                    cx,
                                    "rasp",
                                    false,
                                    true,
                                    "运行时 RASP 保护 (反调试、反注入、防Hook)",
                                )),
                        )
                        // 签名与输出配置卡片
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
                                                .child("签名与输出配置"),
                                        )
                                        .child(div().flex_1())
                                        .children(
                                            ["密钥库 JKS/P12", "PEM 证书+私钥"]
                                                .into_iter()
                                                .enumerate()
                                                .map(|(i, label)| {
                                                    let sel = i == app.sign_mode;
                                                    compact_pill(
                                                        SharedString::from(format!(
                                                            "sign-mode-{i}"
                                                        )),
                                                        label,
                                                        if sel {
                                                            ButtonVariant::Tonal
                                                        } else {
                                                            ButtonVariant::Outlined
                                                        },
                                                        locked,
                                                    )
                                                    .when(!locked, |d| {
                                                        d.on_click(cx.listener(
                                                            move |app, _, _, cx| {
                                                                app.sign_mode = i;
                                                                cx.notify();
                                                            },
                                                        ))
                                                    })
                                                }),
                                        ),
                                )
                                .child(profile_row(app, cx))
                                .child(signing_body(app, cx))
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(6.))
                                        .text_size(px(11.))
                                        .child(
                                            div()
                                                .flex_shrink_0()
                                                .text_color(rgb(faint()))
                                                .child("V2+V3 · 16KB 对齐"),
                                        )
                                        .child(path_field(
                                            "output-path",
                                            &output_display,
                                            output_placeholder,
                                            30,
                                        ))
                                        .child(
                                            compact_pill(
                                                "pick-output-dir",
                                                "选输出目录",
                                                ButtonVariant::Outlined,
                                                locked,
                                            )
                                            .when(!locked, |d| {
                                                d.on_click(cx.listener(|app, _, _, cx| {
                                                    app.pick_output_dir(cx)
                                                }))
                                            }),
                                        )
                                        .when(app.output_dir.is_some(), |d| {
                                            d.child(
                                                compact_pill(
                                                    "clear-output-dir",
                                                    "清除",
                                                    ButtonVariant::Outlined,
                                                    locked,
                                                )
                                                .when(!locked, |d| {
                                                    d.on_click(cx.listener(|app, _, _, cx| {
                                                        app.output_dir = None;
                                                        cx.notify();
                                                    }))
                                                }),
                                            )
                                        }),
                                ),
                        ),
                )
                // 右：执行与监控
                .child(
                    div()
                        .w(px(408.))
                        .flex_shrink_0()
                        .min_h_0()
                        .id("console-right-scroll")
                        .overflow_y_scroll()
                        .flex()
                        .flex_col()
                        .gap(px(8.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child("加固执行与监控 / Progress & Log"),
                        )
                        // 进度圆环 + 六阶段列表 + 可滚动日志控制台
                        .child(
                            card()
                                .when(!has_report, |d| d.flex_1().min_h_0())
                                .flex()
                                .flex_col()
                                .gap(px(7.))
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(8.))
                                        .child(ring(fraction))
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .flex_col()
                                                .gap(px(4.))
                                                .child(
                                                    div()
                                                        .text_size(px(28.))
                                                        .font_weight(FontWeight::BOLD)
                                                        .child(format!(
                                                            "{}%",
                                                            (fraction * 100.0) as u32
                                                        )),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(12.))
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .child(status),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(12.))
                                                        .text_color(rgb(muted()))
                                                        .child(elapsed),
                                                ),
                                        ),
                                )
                                .child(div().h(px(1.)).bg(rgb(border())))
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(6.))
                                        .text_size(px(12.))
                                        .children(PipelineStep::ALL.iter().enumerate().map(
                                            |(i, step)| {
                                                let (mark, tag, color) =
                                                    derive_pipeline_stage_status(
                                                        app.run_state,
                                                        app.current_step,
                                                        i,
                                                    );
                                                div()
                                                    .flex()
                                                    .flex_row()
                                                    .gap(px(8.))
                                                    .child(div().text_color(rgb(color)).child(mark))
                                                    .child(
                                                        div()
                                                            .text_color(rgb(if color == faint() {
                                                                muted()
                                                            } else {
                                                                color
                                                            }))
                                                            .child(format!(
                                                                "{tag} {}",
                                                                step.label()
                                                            )),
                                                    )
                                            },
                                        )),
                                )
                                // 日志工具栏
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(5.))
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
                                        .child(div().flex_1())
                                        .child(
                                            compact_pill(
                                                "log-copy-all",
                                                "复制日志",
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
                                                d.on_click(cx.listener(|app, _, _, cx| {
                                                    app.clear_logs(cx)
                                                }))
                                            }),
                                        ),
                                )
                                // 可滚动日志容器（渲染全部过滤后日志，最多 2000 条）
                                .child(
                                    div()
                                        .rounded(px(8.))
                                        .border_1()
                                        .border_color(rgb(border()))
                                        .bg(rgb(inset()))
                                        .overflow_hidden()
                                        .when(!has_report, |d| d.flex_1().min_h(px(180.)))
                                        .flex()
                                        .flex_col()
                                        .child(
                                            div()
                                                .id("console-log-scroll")
                                                .track_scroll(&app.log_scroll)
                                                .overflow_y_scroll()
                                                .when(has_report, |d| d.h(px(190.)))
                                                .when(!has_report, |d| d.flex_1().min_h(px(160.)))
                                                .p(px(10.))
                                                .flex()
                                                .flex_col()
                                                .gap(px(3.))
                                                .text_size(px(11.))
                                                .when(visible_logs.is_empty(), |d| {
                                                    d.child(
                                                        div()
                                                            .flex_shrink_0()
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
                                                        .min_h(px(18.))
                                                        .rounded(px(4.))
                                                        .px(px(4.))
                                                        .py(px(1.))
                                                        .when(selected_row, |d| {
                                                            d.bg(rgb(selected()))
                                                        })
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
                                                        .on_click(cx.listener(
                                                            move |app, _, _, cx| {
                                                                app.selected_log_seq =
                                                                    if app.selected_log_seq
                                                                        == Some(seq)
                                                                    {
                                                                        None
                                                                    } else {
                                                                        Some(seq)
                                                                    };
                                                                cx.notify();
                                                            },
                                                        ))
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
                                                    .border_color(rgb(border()))
                                                    .bg(rgb(panel_2()))
                                                    .p(px(8.))
                                                    .flex()
                                                    .flex_col()
                                                    .gap(px(5.))
                                                    .child(
                                                        div()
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
                                                        div()
                                                            .flex()
                                                            .flex_row()
                                                            .justify_end()
                                                            .gap(px(6.))
                                                            .child(
                                                                compact_pill(
                                                                    "log-copy-selected",
                                                                    "复制此行",
                                                                    ButtonVariant::Outlined,
                                                                    false,
                                                                )
                                                                .on_click(cx.listener(
                                                                    move |app, _, _, cx| {
                                                                        app.copy_single_log(
                                                                            seq, cx,
                                                                        )
                                                                    },
                                                                )),
                                                            ),
                                                    ),
                                            )
                                        }),
                                )
                                .when(!has_report, |d| {
                                    d.child(badge(
                                        app.result
                                            .as_deref()
                                            .unwrap_or("自有代码虚拟化率: — · 载荷体积: —"),
                                        muted(),
                                        panel_2(),
                                    ))
                                }),
                        )
                        // 结构化 ProtectReport 结果卡
                        .when(has_report, |d| {
                            d.child(report_result_card(
                                app,
                                app.last_report.as_ref().unwrap(),
                                cx,
                            ))
                        })
                        // 底部操作栏（统一 pill_button）
                        .child(
                            div()
                                .flex_shrink_0()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .items_center()
                                .gap(px(7.))
                                .child(
                                    pill_button(
                                        "start-protect",
                                        primary_label,
                                        ButtonVariant::Primary,
                                        primary_disabled,
                                    )
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .when(!primary_disabled, |d| {
                                        d.on_click(cx.listener(|app, _, window, cx| {
                                            app.start(window, cx)
                                        }))
                                    }),
                                )
                                .child(
                                    pill_button(
                                        "cancel-protect",
                                        "终止加固",
                                        ButtonVariant::Danger,
                                        !can_cancel,
                                    )
                                    .when(can_cancel, |d| {
                                        d.on_click(
                                            cx.listener(|app, _, _, cx| app.cancel_run(cx)),
                                        )
                                    }),
                                )
                                .child(
                                    pill_button(
                                        "view-report",
                                        if app.busy.is_some() {
                                            "读取中…"
                                        } else {
                                            "查看报告"
                                        },
                                        ButtonVariant::Tonal,
                                        app.busy.is_some(),
                                    )
                                    .when(app.busy.is_none(), |d| {
                                        d.on_click(
                                            cx.listener(|app, _, _, cx| app.view_report(cx)),
                                        )
                                    }),
                                )
                                .when(app.output_path.is_some() && !has_report, |d| {
                                    d.child(
                                        pill_button(
                                            "send-to-inspect",
                                            "送去审计",
                                            ButtonVariant::Outlined,
                                            false,
                                        )
                                        .on_click(cx.listener(|app, _, _, cx| {
                                            app.send_output_to_inspect(cx)
                                        })),
                                    )
                                }),
                        ),
                ),
        )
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
