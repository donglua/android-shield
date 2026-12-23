//! 窗口外框：透明标题栏与三页侧边栏导航。

use gpui_kit::*;

use crate::state::{App, Page};
use crate::theme;
use crate::widgets::{badge, icon, WhenExt};

pub fn titlebar(app: &App, cx: &mut Context<App>) -> Div {
    let page_title = match app.page {
        Page::Console => "加固控制台",
        Page::Inspect => "检查与审计",
        Page::Settings => "全局系统设置",
    };
    let quick: [(&str, usize); 4] = [
        ("打开 APK", 0),
        ("配置检查", 1),
        ("复制 CLI", 2),
        (if app.log_warn_only { "显示全部日志" } else { "仅看警告" }, 3),
    ];
    div()
        .h(px(40.))
        .flex_shrink_0()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(10.))
        .px(px(14.))
        // 透明标题栏下给 macOS 红绿灯留位（其余平台不留）。
        .when(cfg!(target_os = "macos"), |d| d.pl(px(78.)))
        .border_b_1()
        .border_color(rgb(theme::border()))
        .bg(rgb(theme::sidebar()))
        .text_size(px(12.))
        .text_color(rgb(theme::muted()))
        .child(
            div()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(theme::text()))
                .child(format!("android-shield · {page_title}")),
        )
        .child(div().flex_1())
        .children(quick.into_iter().map(|(label, idx)| {
            div()
                .id(("titlebar-quick", idx))
                .px(px(8.))
                .py(px(3.))
                .rounded(px(6.))
                .cursor_pointer()
                .hover(|s| s.bg(rgb(theme::selected())))
                .on_click(cx.listener(move |app, _, _, cx| match idx {
                    0 => app.pick_apk(cx),
                    1 => app.check_config(cx),
                    2 => app.copy_cli_command(cx),
                    _ => {
                        app.log_warn_only = !app.log_warn_only;
                        cx.notify();
                    }
                }))
                .child(label)
        }))
        .when(app.settings_dirty(), |d| {
            d.child(badge("未保存", theme::yellow(), theme::panel_2()))
        })
}

pub fn sidebar(app: &App, cx: &mut Context<App>) -> Div {
    let nav: [(&str, &str, &str, Page); 3] = [
        ("shield", "加固控制台", "Protect Workbench", Page::Console),
        ("search", "检查与审计", "Inspect & Verify", Page::Inspect),
        ("tune", "全局系统设置", "Settings", Page::Settings),
    ];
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
                .child("主机端不用 Java · 稳定优先"),
        )
}
