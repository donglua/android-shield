//! 窗口外框：36px 极简标题栏与三页侧边栏导航（2026-12-30 定稿）。

use gpui_kit::*;

use crate::state::{App, Page};
use crate::theme;
use crate::widgets::{badge, icon, pill_button, ButtonVariant, WhenExt};

const APP_VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));

pub fn titlebar(app: &App, cx: &mut Context<App>) -> Div {
    div()
        .h(px(36.))
        .flex_shrink_0()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(8.))
        .px(px(12.))
        // 透明标题栏下给 macOS 左上角红绿灯留位（其余平台不留）。
        .when(cfg!(target_os = "macos"), |d| d.pl(px(78.)))
        .border_b_1()
        .border_color(theme::card_border())
        .bg(rgb(theme::sidebar()))
        .text_size(px(12.))
        .text_color(rgb(theme::muted()))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(7.))
                .child(icon("shield", theme::blue_bright(), 14.))
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(theme::text()))
                        .child("android-shield"),
                )
                .child(
                    div()
                        .px(px(6.))
                        .py(px(1.))
                        .rounded(px(6.))
                        .bg(rgb(theme::panel_2()))
                        .border_1()
                        .border_color(theme::card_border())
                        .text_size(px(10.))
                        .text_color(rgb(theme::muted()))
                        .child(APP_VERSION),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(rgb(theme::faint()))
                        .child("Android 应用加固平台"),
                ),
        )
        .when(app.run_state.is_active_run(), |d| {
            d.child(
                div()
                    .px(px(8.))
                    .py(px(2.))
                    .rounded_full()
                    .bg(rgb(theme::primary_container()))
                    .text_size(px(11.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgb(theme::on_primary_container()))
                    .child(format!("运行中 · {}", app.current_stage_label())),
            )
        })
        .when(app.busy.is_some(), |d| {
            d.child(
                div()
                    .px(px(8.))
                    .py(px(2.))
                    .rounded_full()
                    .bg(rgb(theme::selected()))
                    .text_size(px(11.))
                    .text_color(rgb(theme::on_secondary_container()))
                    .child(app.busy.unwrap_or_default()),
            )
        })
        .when(app.settings_dirty(), |d| {
            d.child(badge("未保存", theme::yellow(), theme::warning_container()))
        })
        .child(div().flex_1())
        .when(app.toast.is_some(), |d| {
            d.child(
                div()
                    .px(px(8.))
                    .py(px(2.))
                    .rounded_full()
                    .bg(rgb(theme::success_container()))
                    .text_size(px(11.))
                    .text_color(rgb(theme::on_success_container()))
                    .child(app.toast.clone().unwrap_or_default()),
            )
        })
        .child(
            pill_button(
                "titlebar-copy-cli",
                "复制 CLI 命令",
                ButtonVariant::Outlined,
                false,
            )
            .px(px(10.))
            .py(px(3.))
            .text_size(px(11.))
            .on_click(cx.listener(|app, _, _, cx| app.copy_cli_command(cx))),
        )
}

fn nav_item(
    app: &App,
    cx: &mut Context<App>,
    icon_name: &'static str,
    title: &'static str,
    sub: &'static str,
    page: Page,
) -> Stateful<Div> {
    let active = page == app.page;
    div()
        .id(SharedString::from(format!("nav-{title}")))
        .flex()
        .flex_row()
        .items_center()
        .gap(px(8.))
        .px(px(10.))
        .py(px(7.))
        .rounded(px(8.))
        .when(active, |d| {
            d.bg(rgb(theme::primary_container_soft()))
                .border_1()
                .border_color(theme::rgba_pick(theme::blue(), 0x80))
        })
        .when(!active, |d| {
            d.cursor_pointer()
                .hover(|s| {
                    s.bg(rgb(theme::state_layer(
                        theme::sidebar(),
                        theme::text(),
                        0.06,
                    )))
                })
                .on_click(cx.listener(move |app, _, _, cx| app.navigate(page, cx)))
        })
        .child(icon(
            icon_name,
            if active {
                theme::blue_bright()
            } else {
                theme::muted()
            },
            17.,
        ))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(1.))
                .child(
                    div()
                        .text_size(px(12.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(if active {
                            theme::text()
                        } else {
                            theme::soft_text()
                        }))
                        .child(title),
                )
                .child(
                    div()
                        .text_size(px(10.))
                        .text_color(rgb(if active {
                            theme::muted()
                        } else {
                            theme::faint()
                        }))
                        .child(sub),
                ),
        )
}

pub fn sidebar(app: &App, cx: &mut Context<App>) -> Div {
    div()
        .w(px(196.))
        .flex_shrink_0()
        .flex()
        .flex_col()
        .bg(rgb(theme::sidebar()))
        .border_r_1()
        .border_color(theme::card_border())
        .px(px(10.))
        .py(px(12.))
        .gap(px(4.))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.))
                .px(px(4.))
                .pb(px(12.))
                .child(
                    div()
                        .w(px(32.))
                        .h(px(32.))
                        .flex_shrink_0()
                        .rounded(px(9.))
                        .bg(rgb(theme::blue()))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon("shield", theme::on_blue(), 18.)),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(1.))
                        .child(
                            div()
                                .text_size(px(13.))
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(theme::text()))
                                .child("android-shield"),
                        )
                        .child(
                            div()
                                .text_size(px(10.))
                                .text_color(rgb(theme::faint()))
                                .child("独立 Android 应用加固"),
                        ),
                ),
        )
        .child(nav_item(
            app,
            cx,
            "shield",
            "加固控制台",
            "Protect Workbench",
            Page::Console,
        ))
        .child(nav_item(
            app,
            cx,
            "search",
            "检查与审计",
            "Inspect & Verify",
            Page::Inspect,
        ))
        .child(div().flex_1())
        .child(
            div()
                .pt(px(8.))
                .border_t_1()
                .border_color(theme::card_border())
                .child(nav_item(app, cx, "tune", "设置", "Settings", Page::Settings)),
        )
}
