//! 窗口外框：36px 极简标题栏与三页侧边栏导航。

use gpui_kit::*;

use crate::backend::ProbeSource;
use crate::state::{App, Page};
use crate::theme;
use crate::widgets::{badge, icon, pill_button, ButtonVariant, WhenExt};

pub fn titlebar(app: &App, cx: &mut Context<App>) -> Div {
    let (page_title, page_sub) = match app.page {
        Page::Console => ("加固控制台", "Protect Workbench"),
        Page::Inspect => ("检查与审计", "Inspect & Verify"),
        Page::Settings => ("全局系统设置", "Settings"),
    };
    let theme_choice = if app.page == Page::Settings {
        app.settings_draft.theme
    } else {
        app.settings.theme
    };
    let theme_label = match theme_choice {
        1 => "浅色",
        2 => {
            if theme::is_light() {
                "跟随系统 · 浅色"
            } else {
                "跟随系统 · 深色"
            }
        }
        _ => "深色",
    };
    div()
        .h(px(36.))
        .flex_shrink_0()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(8.))
        .px(px(12.))
        // 透明标题栏下给 macOS 红绿灯留位（其余平台不留）。
        .when(cfg!(target_os = "macos"), |d| d.pl(px(78.)))
        .border_b_1()
        .border_color(rgb(theme::border()))
        .bg(rgb(theme::sidebar()))
        .text_size(px(12.))
        .text_color(rgb(theme::muted()))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(6.))
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(theme::text()))
                        .child(page_title),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(rgb(theme::faint()))
                        .child(page_sub),
                ),
        )
        .when(app.run_state.is_active_run(), |d| {
            d.child(
                div()
                    .px(px(9.))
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
                    .px(px(9.))
                    .py(px(2.))
                    .rounded_full()
                    .bg(rgb(theme::selected()))
                    .text_size(px(11.))
                    .text_color(rgb(theme::on_secondary_container()))
                    .child(app.busy.unwrap_or_default()),
            )
        })
        .when(app.settings_dirty(), |d| {
            d.child(badge("未保存", theme::yellow(), theme::panel_2()))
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
        .when(app.page == Page::Console, |d| {
            d.child(
                pill_button(
                    "titlebar-copy-cli",
                    "复制 CLI 命令",
                    ButtonVariant::Outlined,
                    false,
                )
                .px(px(11.))
                .py(px(3.))
                .text_size(px(11.))
                .on_click(cx.listener(|app, _, _, cx| app.copy_cli_command(cx))),
            )
        })
        .child(
            div()
                .text_size(px(11.))
                .text_color(rgb(theme::faint()))
                .child(theme_label),
        )
}

pub fn sidebar(app: &App, cx: &mut Context<App>) -> Div {
    let nav: [(&str, &str, &str, Page); 3] = [
        ("shield", "加固控制台", "Protect Workbench", Page::Console),
        ("search", "检查与审计", "Inspect & Verify", Page::Inspect),
        ("tune", "全局系统设置", "Settings", Page::Settings),
    ];
    let bridge_status = match &app.runtime_probe.bridge_source {
        ProbeSource::Explicit(_) => "桥接 DEX: 自定义",
        ProbeSource::Env(_) => "桥接 DEX: 环境变量",
        ProbeSource::Dist(_) => "桥接 DEX: 随包",
        ProbeSource::Embedded => "桥接 DEX: 内嵌默认",
        ProbeSource::Missing => "桥接 DEX: 未探测",
    };
    let native_status = match &app.runtime_probe.native_source {
        ProbeSource::Missing => "Native: 未探测".to_string(),
        _ if app.runtime_probe.native_abis.is_empty() => "Native: 空目录".to_string(),
        _ => format!("Native: {}", app.runtime_probe.native_abis.join("/")),
    };
    div()
        .w(px(220.))
        .flex_shrink_0()
        .flex()
        .flex_col()
        .bg(rgb(theme::sidebar()))
        .border_r_1()
        .border_color(rgb(theme::border()))
        .px(px(9.))
        .py(px(11.))
        .gap(px(4.))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(7.))
                .px(px(6.))
                .pb(px(10.))
                .child(
                    div()
                        .w(px(38.))
                        .h(px(32.))
                        .rounded(px(12.))
                        .bg(rgb(theme::primary_container()))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon("shield", theme::on_primary_container(), 20.)),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::BOLD)
                                .child("android-shield"),
                        )
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(rgb(theme::muted()))
                                .child("Android 应用加固平台"),
                        ),
                ),
        )
        .children(nav.into_iter().map(|(icon_name, title, sub, page)| {
            let active = page == app.page;
            div()
                .id(SharedString::from(format!("nav-{title}")))
                .flex()
                .flex_row()
                .items_center()
                .gap(px(7.))
                .px(px(9.))
                .py(px(7.))
                .rounded_full()
                .when(active, |d| d.bg(rgb(theme::selected())))
                .when(!active, |d| {
                    d.cursor_pointer()
                        .hover(|s| {
                            s.bg(rgb(theme::state_layer(theme::panel(), theme::text(), 0.08)))
                        })
                        .on_click(cx.listener(move |app, _, _, cx| app.navigate(page, cx)))
                })
                .child(icon(
                    icon_name,
                    if active {
                        theme::on_secondary_container()
                    } else {
                        theme::muted()
                    },
                    20.,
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
                                    theme::on_secondary_container()
                                } else {
                                    theme::soft_text()
                                }))
                                .child(title),
                        )
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(rgb(if active {
                                    theme::on_secondary_container()
                                } else {
                                    theme::faint()
                                }))
                                .child(sub),
                        ),
                )
        }))
        .child(div().flex_1())
        .child(
            div()
                .px(px(6.))
                .pt(px(12.))
                .border_t_1()
                .border_color(rgb(theme::border()))
                .flex()
                .flex_col()
                .gap(px(4.))
                .text_size(px(11.))
                .text_color(rgb(theme::faint()))
                .child("运行环境: Rust + C++17")
                .child(bridge_status)
                .child(native_status)
                .child(div().pt(px(4.)).text_color(rgb(theme::muted())).child(
                    if cfg!(target_os = "macos") {
                        "⌘1/2/3 切页 · ⌘E 规则 · ⌘R 加固"
                    } else {
                        "Ctrl+1/2/3 切页 · Ctrl+E 规则 · Ctrl+R 加固"
                    },
                )),
        )
}
