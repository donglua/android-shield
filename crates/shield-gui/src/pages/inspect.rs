//! 检查与审计页基础骨架（Task 7 将补齐完整 SHLD/ELF 明细表与拖放高亮交互）。

use gpui_kit::component::input::Input;
use gpui_kit::*;

use crate::backend;
use crate::state::App;
use crate::theme;
use crate::widgets::{badge, card, pill_button, toggle, ButtonVariant, WhenExt};

pub fn render(app: &App, cx: &mut Context<App>) -> Div {
    let inspect = &app.inspect;
    let apk_label = match &inspect.apk {
        Some((path, size)) => format!(
            "{} ({:.1} MB)",
            backend::file_name(path),
            *size as f64 / 1_048_576.0
        ),
        None => "未选择 APK".to_string(),
    };

    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .p(px(20.))
        .gap(px(12.))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(10.))
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(4.))
                        .child(
                            div()
                                .text_size(px(13.))
                                .font_weight(FontWeight::BOLD)
                                .child("检查与审计 / Inspect & Verify"),
                        )
                        .child(
                            div()
                                .text_size(px(12.))
                                .text_color(rgb(theme::muted()))
                                .child("校验 APK 签名、16KB 对齐、ELF 段与 SHLD 载荷结构"),
                        ),
                )
                .child(
                    pill_button("inspect-pick-apk", "选择 APK", ButtonVariant::Outlined, inspect.running)
                        .on_click(cx.listener(|app, _, _, cx| app.pick_inspect_apk(cx))),
                )
                .child(
                    pill_button(
                        "inspect-run",
                        if inspect.running { "审计中…" } else { "开始审计" },
                        ButtonVariant::Primary,
                        inspect.apk.is_none() || inspect.running,
                    )
                    .on_click(cx.listener(|app, _, _, cx| app.run_inspect(cx))),
                ),
        )
        .child(
            card()
                .flex()
                .flex_col()
                .gap(px(10.))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(10.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(apk_label),
                        )
                        .child(div().flex_1())
                        .child(
                            div()
                                .id("inspect-strict-16kb")
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(6.))
                                .cursor_pointer()
                                .on_click(cx.listener(|app, _, _, cx| {
                                    app.inspect.strict_16kb = !app.inspect.strict_16kb;
                                    cx.notify();
                                }))
                                .child(toggle(inspect.strict_16kb, false))
                                .child(div().text_size(px(12.)).child("严格 16KB 校验")),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .text_color(rgb(theme::muted()))
                                .child("期望证书 SHA-256"),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(Input::new(&inspect.cert_sha256_input)),
                        ),
                ),
        )
        .child(match &inspect.report {
            Some(report) => card()
                .flex_1()
                .min_h_0()
                .flex()
                .flex_col()
                .gap(px(8.))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.))
                        .child(badge(
                            if report.parsed_verify.ok {
                                "校验通过"
                            } else {
                                "校验失败"
                            },
                            if report.parsed_verify.ok {
                                theme::green()
                            } else {
                                theme::error()
                            },
                            theme::panel_2(),
                        ))
                        .child(badge(
                            &format!(
                                "v2:{} v3:{}",
                                report.parsed_verify.v2_signers, report.parsed_verify.v3_signers
                            ),
                            theme::text(),
                            theme::panel_2(),
                        ))
                        .when(report.summary.package_name.is_some(), |d| {
                            d.child(badge(
                                report.summary.package_name.as_deref().unwrap_or_default(),
                                theme::muted(),
                                theme::panel_2(),
                            ))
                        })
                        .child(div().flex_1())
                        .child(
                            pill_button(
                                "inspect-toggle-raw",
                                if inspect.show_raw { "隐藏原文" } else { "显示原文" },
                                ButtonVariant::Outlined,
                                false,
                            )
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.inspect.show_raw = !app.inspect.show_raw;
                                cx.notify();
                            })),
                        ),
                )
                .when(report.parsed_verify.error.is_some(), |d| {
                    d.child(
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(theme::error()))
                            .child(report.parsed_verify.error.clone().unwrap_or_default()),
                    )
                })
                .when(inspect.show_raw, |d| {
                    let raw = format!(
                        "=== inspect ===\n{}\n\n=== verify ===\n{}",
                        match &report.inspect_raw {
                            Ok(s) | Err(s) => s.as_str(),
                        },
                        match &report.verify_raw {
                            Ok(s) | Err(s) => s.as_str(),
                        }
                    );
                    d.child(
                        div()
                            .id("inspect-raw-scroll")
                            .overflow_y_scroll()
                            .flex_1()
                            .min_h_0()
                            .rounded(px(8.))
                            .border_1()
                            .border_color(rgb(theme::border()))
                            .bg(rgb(theme::inset()))
                            .p(px(10.))
                            .text_size(px(12.))
                            .text_color(rgb(theme::soft_text()))
                            .child(raw),
                    )
                })
                .into_any_element(),
            None => card()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(rgb(theme::muted()))
                        .child("选择 APK 后点击「开始审计」查看签名、对齐与载荷检查结果。"),
                )
                .into_any_element(),
        })
}
