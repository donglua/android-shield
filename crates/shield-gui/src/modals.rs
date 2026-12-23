//! 模态弹窗与右侧规则编辑/Effective Rules 预览抽屉。

use gpui_kit::component::input::{Input, InputState};
use gpui_kit::*;
use shield_runner::config::{format_method_pattern, AbiFilter, OptimizeLevel, Scope};

use crate::backend;
use crate::state::{
    detect_package_drift, App, CloseGuardKind, LeaveTarget, RuleKind, RunState,
};
use crate::theme;
use crate::widgets::{badge, card, ellipsize_middle, pill_button, ButtonVariant, WhenExt};

pub fn render_overlay(app: &App, cx: &mut Context<App>) -> Option<AnyElement> {
    match app.close_guard_kind() {
        CloseGuardKind::RunningTask => return Some(close_running_modal(cx).into_any_element()),
        CloseGuardKind::LeaveSettings(target) => {
            return Some(leave_settings_modal(target, cx).into_any_element())
        }
        CloseGuardKind::None => {}
    }
    if app.run_state == RunState::Confirming {
        return Some(confirm_run_modal(app, cx).into_any_element());
    }
    if app.rules_drawer_open {
        return Some(rules_drawer(app, cx).into_any_element());
    }
    None
}

fn summary_row(label: &str, value: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .flex_row()
        .items_start()
        .gap(px(10.))
        .text_size(px(12.))
        .child(
            div()
                .w(px(88.))
                .flex_shrink_0()
                .text_color(rgb(theme::muted()))
                .child(label.to_string()),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_color(rgb(theme::text()))
                .child(value.into()),
        )
}

fn warning_callout(text: impl Into<SharedString>) -> Div {
    div()
        .px(px(10.))
        .py(px(8.))
        .rounded(px(8.))
        .border_1()
        .border_color(rgb(theme::yellow()))
        .bg(rgb(theme::warning_container()))
        .text_size(px(11.))
        .text_color(rgb(theme::on_warning_container()))
        .child(text.into())
}

/// 三选一拦截弹窗（设置未保存改动离开页面或关窗）。
fn leave_settings_modal(target: LeaveTarget, cx: &mut Context<App>) -> Div {
    let (title, body, discard_label, save_label) = match target {
        LeaveTarget::Page(_) => (
            "全局设置尚未保存",
            "离开设置页前，可保存本次改动或直接放弃；选择取消将继续留在设置页。",
            "放弃改动",
            "保存并离开",
        ),
        LeaveTarget::CloseWindow => (
            "退出前有未保存的设置",
            "退出应用前，可保存本次改动或直接放弃；选择取消将继续留在设置页。",
            "放弃并退出",
            "保存并退出",
        ),
    };
    div()
        .absolute()
        .inset_0()
        .occlude()
        .flex()
        .items_center()
        .justify_center()
        .bg(rgba(0x00000085))
        .child(
            card()
                .occlude()
                .rounded(px(28.))
                .bg(rgb(theme::surface_high()))
                .w(px(440.))
                .p(px(22.))
                .flex()
                .flex_col()
                .gap(px(14.))
                .child(
                    div()
                        .text_size(px(16.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(title),
                )
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(rgb(theme::muted()))
                        .child(body),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_end()
                        .gap(px(8.))
                        .pt(px(4.))
                        .child(
                            pill_button("leave-cancel", "取消", ButtonVariant::Outlined, false)
                                .on_click(cx.listener(|app, _, _, cx| {
                                    app.pending_leave_settings = None;
                                    cx.notify();
                                })),
                        )
                        .child(
                            pill_button(
                                "leave-discard",
                                discard_label,
                                ButtonVariant::Outlined,
                                false,
                            )
                            .on_click(cx.listener(|app, _, window, cx| {
                                app.complete_leave_settings(false, window, cx);
                            })),
                        )
                        .child(
                            pill_button("leave-save", save_label, ButtonVariant::Primary, false)
                                .on_click(cx.listener(|app, _, window, cx| {
                                    app.complete_leave_settings(true, window, cx);
                                })),
                        ),
                ),
        )
}

/// 运行中关窗/退出守卫。
fn close_running_modal(cx: &mut Context<App>) -> Div {
    div()
        .absolute()
        .inset_0()
        .occlude()
        .flex()
        .items_center()
        .justify_center()
        .bg(rgba(0x00000085))
        .child(
            card()
                .occlude()
                .rounded(px(28.))
                .bg(rgb(theme::surface_high()))
                .w(px(440.))
                .p(px(22.))
                .flex()
                .flex_col()
                .gap(px(14.))
                .child(
                    div()
                        .text_size(px(16.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("加固任务正在运行"),
                )
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(rgb(theme::muted()))
                        .child("当前加固正在运行。直接关闭将等待当前阶段边界协作取消，且不会留下半成品输出。"),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_end()
                        .gap(px(8.))
                        .pt(px(4.))
                        .child(
                            pill_button(
                                "close-keep-running",
                                "继续运行",
                                ButtonVariant::Outlined,
                                false,
                            )
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.pending_close_running = false;
                                cx.notify();
                            })),
                        )
                        .child(
                            pill_button(
                                "close-cancel-quit",
                                "终止加固并退出",
                                ButtonVariant::Danger,
                                false,
                            )
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.pending_close_running = false;
                                if !app.run_state.is_active_run() {
                                    app.quit_after_cancel = false;
                                    app.allow_immediate_close = true;
                                    cx.quit();
                                    return;
                                }
                                app.quit_after_cancel = true;
                                app.cancel_run(cx);
                                cx.notify();
                            })),
                        ),
                ),
        )
}

/// 执行前汇总确认弹窗（对应 `RunState::Confirming`）。
fn confirm_run_modal(app: &App, cx: &mut Context<App>) -> Div {
    let apk_label = match (&app.apk, &app.apk_summary) {
        (Some((path, _)), Some(summary)) => {
            let pkg = summary
                .package_name
                .as_deref()
                .unwrap_or("包名待解析");
            format!(
                "{} · {} · {} DEX",
                backend::file_name(path),
                pkg,
                summary.dex_count
            )
        }
        (Some((path, _)), None) => backend::file_name(path),
        (None, _) => "无".to_string(),
    };
    let output_label = app
        .apk
        .as_ref()
        .map(|(input, _)| {
            let def = backend::default_output(input);
            let out = match &app.output_dir {
                Some(dir) => dir.join(backend::file_name(&def)),
                None => def,
            };
            ellipsize_middle(&out.display().to_string(), 46)
        })
        .unwrap_or_else(|| "无".to_string());
    let effective = app.effective_config();
    let scope_text = match effective.scope {
        Some(s) => s.as_str(),
        None => "未指定（仅按 rules）",
    };
    let scope_all_empty = effective.scope == Some(Scope::All)
        && effective.rules.include.is_empty()
        && effective.rules.annotations.is_empty();
    let strategy_label = format!(
        "VMP: {} · DEX 加密: {} · optimize: {} · abiFilter: {}",
        if effective.vmp_enabled { "开" } else { "关" },
        if effective.dex_encrypt_enabled {
            "开"
        } else {
            "关"
        },
        effective.optimize.as_str(),
        abi_filter_label(effective.abi_filter),
    );
    let yaml_label = app
        .config_yaml
        .as_ref()
        .map(|p| {
            let name = backend::file_name(p);
            if app.yaml_config.is_some() {
                name
            } else {
                format!("{name}（解析失败）")
            }
        })
        .unwrap_or_else(|| "未挂载".into());
    let mapping_label = app
        .r8_mapping_path
        .as_ref()
        .map(|p| backend::file_name(p))
        .unwrap_or_else(|| "未挂载".into());
    let notes = app.override_notes();
    let profile_name = app
        .settings
        .active_profile()
        .map(|p| p.name.clone())
        .unwrap_or_else(|| "未保存档案".into());
    let signing_label = if app.sign_mode == 1 {
        let cert = app
            .pem_cert
            .as_ref()
            .map(|p| backend::file_name(p))
            .unwrap_or_else(|| "未选证书".into());
        format!("PEM 证书+私钥 · 档案: {profile_name} · {cert}")
    } else {
        let ks = app
            .keystore
            .as_ref()
            .map(|p| backend::file_name(p))
            .unwrap_or_else(|| "未选密钥库".into());
        let alias = app.alias_input.read(cx).value().trim().to_string();
        let alias_desc = if alias.is_empty() {
            "单条目自动".to_string()
        } else {
            alias
        };
        format!("JKS / PKCS#12 · 档案: {profile_name} · {ks}（{alias_desc}）")
    };

    div()
        .absolute()
        .inset_0()
        .occlude()
        .flex()
        .items_center()
        .justify_center()
        .bg(rgba(0x00000085))
        .child(
            card()
                .occlude()
                .rounded(px(28.))
                .bg(rgb(theme::surface_high()))
                .w(px(520.))
                .p(px(22.))
                .flex()
                .flex_col()
                .gap(px(14.))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(4.))
                        .child(
                            div()
                                .text_size(px(16.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child("确认开始加固"),
                        )
                        .child(
                            div()
                                .text_size(px(12.))
                                .text_color(rgb(theme::muted()))
                                .child("请核对以下即将生效的任务参数（口令仅在内存中使用，不展示不落盘）。"),
                        ),
                )
                .child(
                    div()
                        .rounded(px(12.))
                        .border_1()
                        .border_color(rgb(theme::border()))
                        .bg(rgb(theme::panel()))
                        .p(px(12.))
                        .flex()
                        .flex_col()
                        .gap(px(8.))
                        .child(summary_row("输入 APK", apk_label))
                        .child(summary_row("输出路径", output_label))
                        .child(summary_row("生效 scope", scope_text))
                        .child(summary_row("保护策略", strategy_label))
                        .child(summary_row(
                            "挂载配置",
                            format!("YAML: {yaml_label} · R8 mapping: {mapping_label}"),
                        ))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(10.))
                                .text_size(px(12.))
                                .child(
                                    div()
                                        .w(px(88.))
                                        .flex_shrink_0()
                                        .text_color(rgb(theme::muted()))
                                        .child("当次覆盖"),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_row()
                                        .flex_wrap()
                                        .gap(px(4.))
                                        .when(notes.is_empty(), |d| {
                                            d.child(
                                                div()
                                                    .text_color(rgb(theme::muted()))
                                                    .child("无（与基线一致）"),
                                            )
                                        })
                                        .children(notes.iter().map(|item| {
                                            badge(
                                                item,
                                                theme::on_warning_container(),
                                                theme::warning_container(),
                                            )
                                        })),
                                ),
                        )
                        .child(summary_row("签名方式", signing_label)),
                )
                .when(scope_all_empty, |d| {
                    d.child(warning_callout(
                        "提示：当前 scope 为 all 且 include/annotations 均为空，将整包选中 *（仍保留系统强制排除）。",
                    ))
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_end()
                        .gap(px(8.))
                        .pt(px(2.))
                        .child(
                            pill_button(
                                "confirm-cancel",
                                "返回修改",
                                ButtonVariant::Outlined,
                                false,
                            )
                            .on_click(cx.listener(|app, _, _, cx| app.cancel_confirm(cx))),
                        )
                        .child(
                            pill_button(
                                "confirm-start",
                                "确认开始加固",
                                ButtonVariant::Primary,
                                false,
                            )
                            .on_click(cx.listener(|app, _, window, cx| {
                                app.confirm_and_run(window, cx);
                            })),
                        ),
                ),
        )
}

fn abi_filter_label(filter: AbiFilter) -> &'static str {
    match filter {
        AbiFilter::Auto => "auto",
        AbiFilter::Arm64Only => "arm64-only",
    }
}

fn rule_group_section(
    app: &App,
    cx: &mut Context<App>,
    kind: RuleKind,
    title: &'static str,
    hint: &'static str,
    items: Vec<String>,
    input: &Entity<InputState>,
) -> Div {
    let locked = app.is_form_locked();
    let (prefix, add_id) = match kind {
        RuleKind::Include => ("include", "add-rule-include"),
        RuleKind::Exclude => ("exclude", "add-rule-exclude"),
        RuleKind::Annotation => ("annotation", "add-rule-annotation"),
    };
    let inline_error = if app.rules_draft.error_kind == Some(kind) {
        app.rules_draft.error.clone()
    } else {
        None
    };

    card()
        .flex()
        .flex_col()
        .gap(px(8.))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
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
                                .text_color(rgb(theme::text()))
                                .child(title),
                        )
                        .child(badge(
                            &items.len().to_string(),
                            theme::on_secondary_container(),
                            theme::selected(),
                        )),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(rgb(theme::faint()))
                        .child(hint),
                ),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap(px(6.))
                .when(items.is_empty(), |d| {
                    d.child(
                        div()
                            .text_size(px(11.))
                            .text_color(rgb(theme::faint()))
                            .child("暂无自定义规则"),
                    )
                })
                .children(items.into_iter().enumerate().map(|(idx, text)| {
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(4.))
                        .pl(px(9.))
                        .pr(px(3.))
                        .py(px(2.))
                        .rounded_full()
                        .border_1()
                        .border_color(rgb(theme::border()))
                        .bg(rgb(theme::panel_2()))
                        .text_size(px(11.))
                        .text_color(rgb(theme::text()))
                        .child(text)
                        .child(
                            pill_button(
                                SharedString::from(format!("rm-{prefix}-{idx}")),
                                "×",
                                ButtonVariant::Outlined,
                                locked,
                            )
                            .px(px(6.))
                            .py(px(0.))
                            .text_size(px(11.))
                            .when(!locked, |d| {
                                d.on_click(cx.listener(move |app, _, _, cx| {
                                    app.remove_rule(kind, idx, cx);
                                }))
                            }),
                        )
                })),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(6.))
                .child(div().flex_1().min_w_0().child(Input::new(input)))
                .child(
                    pill_button(add_id, "添加", ButtonVariant::Tonal, locked).when(
                        !locked,
                        |d| {
                            d.on_click(cx.listener(move |app, _, window, cx| {
                                app.add_rule_from_draft(kind, window, cx);
                            }))
                        },
                    ),
                ),
        )
        .when(inline_error.is_some(), |d| {
            d.child(
                div()
                    .text_size(px(11.))
                    .text_color(rgb(theme::error()))
                    .child(inline_error.unwrap_or_default()),
            )
        })
}

fn preview_rule_list(label: &str, items: Vec<(String, bool)>) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(4.))
        .child(
            div()
                .text_size(px(11.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(rgb(theme::muted()))
                .child(format!("{label} ({})", items.len())),
        )
        .when(items.is_empty(), |d| {
            d.child(
                div()
                    .text_size(px(11.))
                    .text_color(rgb(theme::faint()))
                    .child("（空）"),
            )
        })
        .when(!items.is_empty(), |d| {
            d.child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .gap(px(4.))
                    .children(items.into_iter().map(|(text, is_baseline)| {
                        div()
                            .px(px(8.))
                            .py(px(2.))
                            .rounded(px(6.))
                            .border_1()
                            .border_color(rgb(if is_baseline {
                                theme::blue()
                            } else {
                                theme::border()
                            }))
                            .bg(rgb(if is_baseline {
                                theme::primary_container_soft()
                            } else {
                                theme::inset()
                            }))
                            .text_size(px(11.))
                            .text_color(rgb(if is_baseline {
                                theme::on_primary_container()
                            } else {
                                theme::soft_text()
                            }))
                            .child(if is_baseline {
                                format!("{text} [基线]")
                            } else {
                                text
                            })
                    })),
            )
        })
}

/// 540px 右侧规则编辑与 Effective Rules 实时预览抽屉。
fn rules_drawer(app: &App, cx: &mut Context<App>) -> Div {
    let locked = app.is_form_locked();
    let notes = app.override_notes();
    let pkg = app
        .apk_summary
        .as_ref()
        .and_then(|s| s.package_name.as_deref());
    let effective_cfg = app.effective_config();
    let effective = effective_cfg.resolve_effective_rules(pkg);
    let drift_warning = detect_package_drift(pkg, &app.working_config);
    let scope_all_empty = effective.scope == Some(Scope::All)
        && app.working_config.rules.include.is_empty()
        && app.working_config.rules.annotations.is_empty();

    let include_items: Vec<String> = app
        .working_config
        .rules
        .include
        .iter()
        .map(format_method_pattern)
        .collect();
    let exclude_items: Vec<String> = app
        .working_config
        .rules
        .exclude
        .iter()
        .map(format_method_pattern)
        .collect();
    let annotation_items = app.working_config.rules.annotations.clone();

    let baseline_label = match effective.scope {
        Some(Scope::Core) | Some(Scope::App) => match pkg {
            Some(p) if !p.trim().is_empty() => format!("{p}.*"),
            _ => "待解析 APK 包名后生成 <pkg>.*".to_string(),
        },
        Some(Scope::All) if scope_all_empty => "*（整包基线）".to_string(),
        Some(Scope::All) => "无包名基线（按自定义 include / annotations）".to_string(),
        None => "无（仅按 rules 生效）".to_string(),
    };
    let scope_label = effective
        .scope
        .map(|s| s.as_str())
        .unwrap_or("未指定 (仅 rules)");
    let source_label = if notes.is_empty() {
        effective_cfg.rules_source.as_str().to_string()
    } else {
        format!(
            "{} + 第 4 层覆盖 ({})",
            effective_cfg.rules_source.as_str(),
            notes.join("/")
        )
    };
    let builtin_excl_note = if effective.use_core_auto_exclude {
        "core 自动排除：运行时 (com.shield.rt.*) + AndroidX/Compose/Flutter + UI 热路径 + 跨 DEX UI 继承树 + 生成代码（annotations 可穿透 UI/生成代码）。"
    } else {
        "仅强制排除：运行时 (com.shield.rt.*) + AndroidX/Compose/Flutter + UI 热路径（不启用 core UI/生成代码自动排除）。"
    };

    let preview_include: Vec<(String, bool)> = effective
        .rules
        .include
        .iter()
        .enumerate()
        .map(|(idx, pat)| (format_method_pattern(pat), idx < effective.baseline_include_len))
        .collect();
    let preview_exclude: Vec<(String, bool)> = effective
        .rules
        .exclude
        .iter()
        .map(|pat| (format_method_pattern(pat), false))
        .collect();
    let preview_annotations: Vec<(String, bool)> = effective
        .rules
        .annotations
        .iter()
        .map(|ann| (ann.clone(), false))
        .collect();

    let yaml_btn_label = if app.config_yaml.is_some() && app.yaml_config.is_some() {
        "写回 YAML"
    } else {
        "另存为 YAML"
    };
    let discard_disabled = locked || notes.is_empty();
    let general_error = if app.rules_draft.error_kind.is_none() {
        app.rules_draft.error.clone()
    } else {
        None
    };

    div()
        .absolute()
        .inset_0()
        .flex()
        .flex_row()
        .justify_end()
        // 遮罩与面板分离：点击遮罩关闭且不穿透；点击面板不会误触关闭。
        .child(
            div()
                .id("rules-drawer-backdrop")
                .absolute()
                .inset_0()
                .occlude()
                .bg(rgba(0x00000060))
                .on_click(cx.listener(|app, _, _, cx| app.close_rules_drawer(cx))),
        )
        .child(
            div()
                .id("rules-drawer-panel")
                .occlude()
                .relative()
                .w(px(540.))
                .h_full()
                .bg(rgb(theme::panel()))
                .border_l_1()
                .border_color(rgb(theme::border()))
                .flex()
                .flex_col()
                // 固定顶部标题栏
                .child(
                    div()
                        .flex_shrink_0()
                        .px(px(16.))
                        .py(px(12.))
                        .border_b_1()
                        .border_color(rgb(theme::border()))
                        .bg(rgb(theme::sidebar()))
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.))
                                .child(
                                    div()
                                        .text_size(px(14.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child("规则编辑与 Effective Rules 预览"),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(rgb(theme::muted()))
                                        .child("改动立即生效于第 4 层覆盖，可随时写回 YAML 或放弃"),
                                ),
                        )
                        .child(
                            pill_button("close-rules-drawer", "×", ButtonVariant::Outlined, false)
                                .px(px(10.))
                                .py(px(4.))
                                .on_click(cx.listener(|app, _, _, cx| app.close_rules_drawer(cx))),
                        ),
                )
                // 中间纵向可滚动区
                .child(
                    div()
                        .id("rules-drawer-scroll")
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll()
                        .px(px(16.))
                        .py(px(12.))
                        .flex()
                        .flex_col()
                        .gap(px(10.))
                        .when(!notes.is_empty(), |d| {
                            d.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(6.))
                                    .child(badge(
                                        &format!("当次覆盖: {}", notes.join(" / ")),
                                        theme::on_warning_container(),
                                        theme::warning_container(),
                                    )),
                            )
                        })
                        .child(rule_group_section(
                            app,
                            cx,
                            RuleKind::Include,
                            "include 包含规则",
                            "回车或点添加 · 类名通配[#方法[(参数)返回]]",
                            include_items,
                            &app.rules_draft.include_input,
                        ))
                        .child(rule_group_section(
                            app,
                            cx,
                            RuleKind::Exclude,
                            "exclude 排除规则",
                            "优先级高于自动排除与 include",
                            exclude_items,
                            &app.rules_draft.exclude_input,
                        ))
                        .child(rule_group_section(
                            app,
                            cx,
                            RuleKind::Annotation,
                            "annotations 注解类名",
                            "在 core 下可穿透 UI/生成代码自动排除",
                            annotation_items,
                            &app.rules_draft.annotation_input,
                        ))
                        // optimize 与 abiFilter 分段选择行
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
                                        .justify_between()
                                        .gap(px(8.))
                                        .child(
                                            div()
                                                .text_size(px(12.))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .child("optimize"),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .gap(px(6.))
                                                .children(
                                                    [
                                                        OptimizeLevel::Off,
                                                        OptimizeLevel::Conservative,
                                                        OptimizeLevel::Strict,
                                                    ]
                                                    .into_iter()
                                                    .map(|level| {
                                                        let active =
                                                            app.working_config.optimize == level;
                                                        pill_button(
                                                            SharedString::from(format!(
                                                                "opt-{}",
                                                                level.as_str()
                                                            )),
                                                            level.as_str(),
                                                            if active {
                                                                ButtonVariant::Tonal
                                                            } else {
                                                                ButtonVariant::Outlined
                                                            },
                                                            locked,
                                                        )
                                                        .px(px(11.))
                                                        .py(px(4.))
                                                        .when(!locked, |d| {
                                                            d.on_click(cx.listener(
                                                                move |app, _, _, cx| {
                                                                    app.set_optimize_level(
                                                                        level, cx,
                                                                    );
                                                                },
                                                            ))
                                                        })
                                                    }),
                                                ),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .justify_between()
                                        .gap(px(8.))
                                        .child(
                                            div()
                                                .text_size(px(12.))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .child("abiFilter"),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .gap(px(6.))
                                                .children(
                                                    [AbiFilter::Auto, AbiFilter::Arm64Only]
                                                        .into_iter()
                                                        .map(|filter| {
                                                            let active =
                                                                app.working_config.abi_filter
                                                                    == filter;
                                                            let label = abi_filter_label(filter);
                                                            pill_button(
                                                                SharedString::from(format!(
                                                                    "abi-{label}"
                                                                )),
                                                                label,
                                                                if active {
                                                                    ButtonVariant::Tonal
                                                                } else {
                                                                    ButtonVariant::Outlined
                                                                },
                                                                locked,
                                                            )
                                                            .px(px(11.))
                                                            .py(px(4.))
                                                            .when(!locked, |d| {
                                                                d.on_click(cx.listener(
                                                                    move |app, _, _, cx| {
                                                                        app.set_abi_filter(
                                                                            filter, cx,
                                                                        );
                                                                    },
                                                                ))
                                                            })
                                                        }),
                                                ),
                                        ),
                                ),
                        )
                        // Effective Rules 实时预览卡片
                        .child(
                            card()
                                .bg(rgb(theme::panel_2()))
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
                                                .child("Effective Rules 实时预览"),
                                        )
                                        .child(badge(
                                            scope_label,
                                            theme::on_primary_container(),
                                            theme::primary_container_soft(),
                                        )),
                                )
                                .child(summary_row("rules_source", source_label))
                                .child(summary_row("包名基线", baseline_label))
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(rgb(theme::muted()))
                                        .child(builtin_excl_note),
                                )
                                .when(scope_all_empty, |d| {
                                    d.child(warning_callout(
                                        "警告：scope: all 且规则为空，当前为整包选中 *（仍受强制排除限制）。",
                                    ))
                                })
                                .when(drift_warning.is_some(), |d| {
                                    d.child(warning_callout(drift_warning.unwrap_or_default()))
                                })
                                .when(effective.missing_manifest_package, |d| {
                                    d.child(warning_callout(
                                        "提示：尚未读取到 APK manifest 包名，导入有效 APK 后将自动补充 <pkg>.* 基线。",
                                    ))
                                })
                                .child(preview_rule_list("生效 include", preview_include))
                                .child(preview_rule_list("生效 exclude", preview_exclude))
                                .child(preview_rule_list("生效 annotations", preview_annotations)),
                        )
                        .when(general_error.is_some(), |d| {
                            d.child(
                                div()
                                    .px(px(10.))
                                    .py(px(8.))
                                    .rounded(px(8.))
                                    .border_1()
                                    .border_color(rgb(theme::error()))
                                    .bg(rgb(theme::error_container()))
                                    .text_size(px(11.))
                                    .text_color(rgb(theme::on_error_container()))
                                    .child(general_error.unwrap_or_default()),
                            )
                        }),
                )
                // 固定底部动作栏
                .child(
                    div()
                        .flex_shrink_0()
                        .px(px(16.))
                        .py(px(12.))
                        .border_t_1()
                        .border_color(rgb(theme::border()))
                        .bg(rgb(theme::sidebar()))
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(
                            pill_button(
                                "drawer-discard-overrides",
                                "放弃改动",
                                ButtonVariant::Outlined,
                                discard_disabled,
                            )
                            .when(!discard_disabled, |d| {
                                d.on_click(cx.listener(|app, _, _, cx| {
                                    app.discard_config_overrides(cx);
                                }))
                            }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(8.))
                                .child(
                                    pill_button(
                                        "drawer-save-yaml",
                                        yaml_btn_label,
                                        ButtonVariant::Tonal,
                                        locked,
                                    )
                                    .when(!locked, |d| {
                                        d.on_click(cx.listener(|app, _, _, cx| {
                                            app.write_back_yaml(cx);
                                        }))
                                    }),
                                )
                                .child(
                                    pill_button(
                                        "drawer-apply-close",
                                        "应用并关闭",
                                        ButtonVariant::Primary,
                                        false,
                                    )
                                    .on_click(cx.listener(|app, _, _, cx| {
                                        app.close_rules_drawer(cx);
                                    })),
                                ),
                        ),
                ),
        )
}
