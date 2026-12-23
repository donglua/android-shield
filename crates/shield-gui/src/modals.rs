//! 模态弹窗与右侧规则抽屉骨架（离开设置守卫、运行中关窗守卫、执行前确认、规则抽屉）。

use gpui_kit::component::input::Input;
use gpui_kit::*;

use crate::backend;
use crate::state::{App, CloseGuardKind, RunState};
use crate::theme;
use crate::widgets::{badge, card, pill_button, ButtonVariant, WhenExt};

pub fn render_overlay(app: &App, cx: &mut Context<App>) -> Option<AnyElement> {
    match app.close_guard_kind() {
        CloseGuardKind::RunningTask => return Some(close_running_modal(cx).into_any_element()),
        CloseGuardKind::LeaveSettings(_) => {
            return Some(leave_settings_modal(cx).into_any_element())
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

/// 三选一拦截弹窗（设置未保存改动离开页面或关窗）。
fn leave_settings_modal(cx: &mut Context<App>) -> Div {
    div()
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .bg(rgba(0x00000085))
        .child(
            card()
                .rounded(px(24.))
                .bg(rgb(theme::surface_high()))
                .w(px(420.))
                .flex()
                .flex_col()
                .gap(px(12.))
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("设置有未保存改动"),
                )
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(rgb(theme::muted()))
                        .child("保存后继续，或放弃本次改动；取消则留在设置页继续编辑。"),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_end()
                        .gap(px(8.))
                        .child(
                            pill_button("leave-cancel", "取消", ButtonVariant::Outlined, false)
                                .on_click(cx.listener(|app, _, _, cx| {
                                    app.pending_leave_settings = None;
                                    cx.notify();
                                })),
                        )
                        .child(
                            pill_button("leave-discard", "放弃改动", ButtonVariant::Outlined, false)
                                .on_click(cx.listener(|app, _, window, cx| {
                                    app.complete_leave_settings(false, window, cx);
                                })),
                        )
                        .child(
                            pill_button("leave-save", "保存并继续", ButtonVariant::Primary, false)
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
        .flex()
        .items_center()
        .justify_center()
        .bg(rgba(0x00000085))
        .child(
            card()
                .rounded(px(24.))
                .bg(rgb(theme::surface_high()))
                .w(px(430.))
                .flex()
                .flex_col()
                .gap(px(12.))
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("加固任务正在运行"),
                )
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(rgb(theme::muted()))
                        .child("可继续在后台运行，或请求在当前阶段边界取消并退出（不写出半成品）。"),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_end()
                        .gap(px(8.))
                        .child(
                            pill_button("close-keep-running", "继续运行", ButtonVariant::Outlined, false)
                                .on_click(cx.listener(|app, _, _, cx| {
                                    app.pending_close_running = false;
                                    cx.notify();
                                })),
                        )
                        .child(
                            pill_button("close-cancel-quit", "取消并退出", ButtonVariant::Danger, false)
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
    let apk_label = app
        .apk
        .as_ref()
        .map(|(p, _)| backend::file_name(p))
        .unwrap_or_else(|| "无".into());
    let yaml_label = app
        .config_yaml
        .as_ref()
        .map(|p| backend::file_name(p))
        .unwrap_or_else(|| "无".into());
    let notes = app.override_notes();
    let override_label = if notes.is_empty() {
        "无".to_string()
    } else {
        notes.join(" / ")
    };
    div()
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .bg(rgba(0x00000085))
        .child(
            card()
                .rounded(px(24.))
                .bg(rgb(theme::surface_high()))
                .w(px(460.))
                .flex()
                .flex_col()
                .gap(px(10.))
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("确认开始加固"),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(5.))
                        .text_size(px(12.))
                        .text_color(rgb(theme::soft_text()))
                        .child(format!("APK: {apk_label}"))
                        .child(format!(
                            "scope: {} · VMP: {} · DEX 加密: {}",
                            ["core", "app", "all"][app.scope_index()],
                            if app.working_config.vmp_enabled { "开" } else { "关" },
                            if app.working_config.dex_encrypt_enabled { "开" } else { "关" },
                        ))
                        .child(format!("项目 YAML: {yaml_label} · 当次覆盖: {override_label}")),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_end()
                        .gap(px(8.))
                        .child(
                            pill_button("confirm-cancel", "返回修改", ButtonVariant::Outlined, false)
                                .on_click(cx.listener(|app, _, _, cx| app.cancel_confirm(cx))),
                        )
                        .child(
                            pill_button("confirm-start", "确认执行", ButtonVariant::Primary, false)
                                .on_click(cx.listener(|app, _, window, cx| {
                                    app.confirm_and_run(window, cx);
                                })),
                        ),
                ),
        )
}

/// 规则编辑与预览右侧抽屉骨架（Task 6 将补齐增删/预览/校验与写回 YAML 交互）。
fn rules_drawer(app: &App, cx: &mut Context<App>) -> Div {
    let notes = app.override_notes();
    div()
        .absolute()
        .inset_0()
        .flex()
        .flex_row()
        .justify_end()
        .bg(rgba(0x00000060))
        .child(
            div()
                .w(px(440.))
                .h_full()
                .bg(rgb(theme::panel()))
                .border_l_1()
                .border_color(rgb(theme::border()))
                .p(px(16.))
                .flex()
                .flex_col()
                .gap(px(10.))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(13.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child("规则编辑与预览"),
                        )
                        .child(
                            pill_button("close-rules-drawer", "关闭", ButtonVariant::Outlined, false)
                                .on_click(cx.listener(|app, _, _, cx| {
                                    app.rules_drawer_open = false;
                                    cx.notify();
                                })),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap(px(6.))
                        .child(badge(
                            &format!("include {}", app.working_config.rules.include.len()),
                            theme::text(),
                            theme::panel_2(),
                        ))
                        .child(badge(
                            &format!("exclude {}", app.working_config.rules.exclude.len()),
                            theme::text(),
                            theme::panel_2(),
                        ))
                        .child(badge(
                            &format!("annotations {}", app.working_config.rules.annotations.len()),
                            theme::text(),
                            theme::panel_2(),
                        ))
                        .when(!notes.is_empty(), |d| {
                            d.child(badge(
                                &format!("覆盖: {}", notes.join("/")),
                                theme::yellow(),
                                theme::panel_2(),
                            ))
                        }),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .text_size(px(12.))
                        .text_color(rgb(theme::muted()))
                        .child("Include 规则草稿")
                        .child(Input::new(&app.rules_draft.include_input))
                        .child("Exclude 规则草稿")
                        .child(Input::new(&app.rules_draft.exclude_input))
                        .child("Annotations 类名草稿")
                        .child(Input::new(&app.rules_draft.annotation_input)),
                )
                .when(app.rules_draft.error.is_some(), |d| {
                    d.child(
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(theme::error()))
                            .child(app.rules_draft.error.clone().unwrap_or_default()),
                    )
                })
                .child(div().flex_1())
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_end()
                        .gap(px(8.))
                        .child(
                            pill_button(
                                "drawer-discard-overrides",
                                "丢弃覆盖",
                                ButtonVariant::Outlined,
                                app.is_form_locked() || notes.is_empty(),
                            )
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.discard_config_overrides(cx);
                            })),
                        )
                        .child(
                            pill_button(
                                "drawer-save-yaml",
                                if app.config_yaml.is_some() {
                                    "写回 YAML"
                                } else {
                                    "另存为 YAML"
                                },
                                ButtonVariant::Primary,
                                app.is_form_locked(),
                            )
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.write_back_yaml(cx);
                            })),
                        ),
                ),
        )
}
