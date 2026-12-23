//! 全局系统设置页面（从旧 main.rs 拆分迁移）。

use gpui_kit::*;

use crate::backend;
use crate::settings::{self, GuiSettings};
use crate::state::App;
use crate::theme::{
    blue, blue_bright, border, faint, green, muted, on_blue, panel_2, selected, text, yellow,
};
use crate::widgets::{badge, card, field, toggle, WhenExt};

fn path_row(
    app: &App,
    cx: &mut Context<App>,
    kind: &'static str,
    label: &str,
    value: &str,
    state: &str,
    color: u32,
) -> Div {
    let mut row = div()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(7.))
        .child(div().flex_1().min_w_0().child(field(value)));
    if kind != "ndk" {
        row = row.child(
            div()
                .id(SharedString::from(format!("pick-{kind}")))
                .cursor_pointer()
                .on_click(cx.listener(move |app, _, _, cx| app.pick_settings_path(kind, cx)))
                .child(badge("浏览", text(), panel_2())),
        );
        let has_value = match kind {
            "bridge" => app.settings_draft.bridge_dex.is_some(),
            _ => app.settings_draft.native_lib_dir.is_some(),
        };
        if has_value {
            row = row.child(
                div()
                    .id(SharedString::from(format!("clear-{kind}")))
                    .cursor_pointer()
                    .on_click(cx.listener(move |app, _, _, cx| {
                        match kind {
                            "bridge" => app.settings_draft.bridge_dex = None,
                            _ => app.settings_draft.native_lib_dir = None,
                        }
                        cx.notify();
                    }))
                    .child(badge("清除", muted(), panel_2())),
            );
        }
    }
    div()
        .flex()
        .flex_col()
        .gap(px(7.))
        .child(div().text_size(px(12.)).child(label.to_string()))
        .child(row.child(badge(state, color, panel_2())))
}

fn setting_toggle(cx: &mut Context<App>, id: &'static str, on: bool, label: &'static str) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .flex_row()
        .items_center()
        .gap(px(8.))
        .cursor_pointer()
        .on_click(cx.listener(move |app, _, _, cx| {
            match id {
                "set-dex" => {
                    app.settings_draft.default_dex_encrypt = !app.settings_draft.default_dex_encrypt
                }
                "set-confirm" => {
                    app.settings_draft.confirm_before_run = !app.settings_draft.confirm_before_run
                }
                "set-export" => {
                    app.settings_draft.auto_export_report = !app.settings_draft.auto_export_report
                }
                "set-strict" => app.settings_draft.strict_verify = !app.settings_draft.strict_verify,
                "set-r8" => app.settings_draft.auto_r8_mapping = !app.settings_draft.auto_r8_mapping,
                _ => {}
            }
            cx.notify();
        }))
        .child(toggle(on, false))
        .child(div().text_size(px(12.)).child(label))
}

pub fn render(app: &App, cx: &mut Context<App>) -> Div {
    let themes = ["深色模式", "浅色模式", "跟随系统"];
    let draft = &app.settings_draft;
    let bridge_state = if draft.bridge_dex.as_ref().is_some_and(|p| p.is_file()) {
        ("已指定", green())
    } else if draft.auto_detect_dist && backend::probe_bridge_dex_exists(draft) {
        ("已探测到", green())
    } else {
        ("未就绪", yellow())
    };
    let native_state = if draft.native_lib_dir.as_ref().is_some_and(|p| p.is_dir()) {
        ("已指定", green())
    } else if draft.auto_detect_dist && backend::probe_native_libraries_exist(draft) {
        ("已探测到", green())
    } else {
        ("未就绪", yellow())
    };
    let ndk = std::env::var("ANDROID_NDK_HOME")
        .ok()
        .filter(|v| !v.is_empty());
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .p(px(20.))
        .gap(px(11.))
        .child(
            div()
                .flex()
                .flex_row()
                .items_start()
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(5.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::BOLD)
                                .child("全局系统设置 / Settings"),
                        )
                        .child(
                            div()
                                .text_size(px(12.))
                                .text_color(rgb(muted()))
                                .child("新建任务默认值与界面偏好；口令不落盘"),
                        )
                        .child(
                            div()
                                .text_size(px(12.))
                                .text_color(rgb(if app.settings_dirty() {
                                    yellow()
                                } else {
                                    faint()
                                }))
                                .child(match &app.settings_status {
                                    Some(status) => status.clone(),
                                    None if app.settings_dirty() => {
                                        "有未保存改动，离开页面将确认".to_string()
                                    }
                                    None => format!(
                                        "设置文件: {}",
                                        settings::settings_path()
                                            .map(|p| p.display().to_string())
                                            .unwrap_or_else(|| "无法确定配置目录".into())
                                    ),
                                }),
                        ),
                )
                .child(
                    div()
                        .id("settings-restore")
                        .px(px(16.))
                        .py(px(10.))
                        .rounded_full()
                        .border_1()
                        .border_color(rgb(border()))
                        .bg(rgb(panel_2()))
                        .text_size(px(12.))
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(selected())))
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.settings_draft = GuiSettings::default();
                            app.settings_status =
                                Some("已恢复为内置默认，点击保存设置生效".into());
                            cx.notify();
                        }))
                        .child("恢复默认"),
                )
                .child(div().w(px(10.)))
                .child(
                    div()
                        .id("settings-save")
                        .px(px(18.))
                        .py(px(10.))
                        .rounded_full()
                        .bg(rgb(blue()))
                        .text_size(px(12.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(on_blue()))
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(blue_bright())))
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.save_settings(cx);
                        }))
                        .child("保存设置"),
                ),
        )
        .child(
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .flex_row()
                .gap(px(11.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .min_h_0()
                        .id("settings-left-scroll")
                        .overflow_y_scroll()
                        .flex()
                        .flex_col()
                        .gap(px(11.))
                        .child(
                            card()
                                .flex()
                                .flex_col()
                                .gap(px(9.))
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .justify_between()
                                        .items_center()
                                        .child(
                                            div()
                                                .text_size(px(12.))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .child("工具链与运行时路径"),
                                        )
                                        .child(
                                            div()
                                                .id("settings-reprobe")
                                                .cursor_pointer()
                                                .on_click(cx.listener(|app, _, _, cx| {
                                                    app.refresh_runtime_probe(cx);
                                                    cx.notify();
                                                }))
                                                .child(badge("重新检测", muted(), panel_2())),
                                        ),
                                )
                                .child(path_row(
                                    app,
                                    cx,
                                    "bridge",
                                    "桥接 DEX (vmp-bridge.dex)",
                                    &draft
                                        .bridge_dex
                                        .as_ref()
                                        .map(|p| p.display().to_string())
                                        .unwrap_or_else(|| {
                                            "未指定（随包 dist/ 自动探测）".into()
                                        }),
                                    bridge_state.0,
                                    bridge_state.1,
                                ))
                                .child(path_row(
                                    app,
                                    cx,
                                    "native",
                                    "native 库目录",
                                    &draft
                                        .native_lib_dir
                                        .as_ref()
                                        .map(|p| p.display().to_string())
                                        .unwrap_or_else(|| {
                                            "未指定（随包 dist/native 自动探测）".into()
                                        }),
                                    native_state.0,
                                    native_state.1,
                                ))
                                .child(path_row(
                                    app,
                                    cx,
                                    "ndk",
                                    "ANDROID_NDK_HOME",
                                    ndk.as_deref().unwrap_or("未配置 (仅重编 native 时需要)"),
                                    if ndk.is_some() { "已配置" } else { "可选" },
                                    if ndk.is_some() { green() } else { faint() },
                                ))
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(8.))
                                        .child(
                                            div()
                                                .id("set-detect")
                                                .cursor_pointer()
                                                .on_click(cx.listener(|app, _, _, cx| {
                                                    app.settings_draft.auto_detect_dist =
                                                        !app.settings_draft.auto_detect_dist;
                                                    cx.notify();
                                                }))
                                                .child(toggle(
                                                    app.settings_draft.auto_detect_dist,
                                                    false,
                                                )),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(12.))
                                                .child("自动探测 dist/ 预编译产物"),
                                        ),
                                ),
                        )
                        .child(
                            card()
                                .flex()
                                .flex_col()
                                .gap(px(9.))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child("默认加固策略"),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(muted()))
                                        .child("默认加固范围 (--scope)"),
                                )
                                .child(div().flex().flex_row().gap(px(7.)).children(
                                    ["core (推荐)", "app", "all"]
                                        .into_iter()
                                        .enumerate()
                                        .map(|(i, t)| {
                                            let sel = i == app.settings_draft.default_scope;
                                            div()
                                                .id(SharedString::from(format!("set-scope-{i}")))
                                                .flex_1()
                                                .h(px(40.))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .rounded(px(8.))
                                                .border_1()
                                                .border_color(rgb(if sel {
                                                    blue_bright()
                                                } else {
                                                    border()
                                                }))
                                                .when(sel, |d| d.bg(rgb(selected())))
                                                .text_size(px(12.))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |app, _, _, cx| {
                                                    app.settings_draft.default_scope = i;
                                                    cx.notify();
                                                }))
                                                .child(t)
                                        }),
                                ))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(muted()))
                                        .child("默认配置文件 (--config)"),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .gap(px(7.))
                                        .child(
                                            div().flex_1().min_w_0().child(field(
                                                &draft
                                                    .default_config
                                                    .as_ref()
                                                    .map(|p| p.display().to_string())
                                                    .unwrap_or_else(|| {
                                                        "未指定（控制台可挂载项目 YAML）".into()
                                                    }),
                                            )),
                                        )
                                        .child(
                                            div()
                                                .id("pick-default-config")
                                                .cursor_pointer()
                                                .on_click(cx.listener(|app, _, _, cx| {
                                                    app.pick_settings_path("config", cx)
                                                }))
                                                .child(badge("浏览", text(), panel_2())),
                                        )
                                        .when(draft.default_config.is_some(), |d| {
                                            d.child(
                                                div()
                                                    .id("clear-default-config")
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|app, _, _, cx| {
                                                        app.settings_draft.default_config = None;
                                                        cx.notify();
                                                    }))
                                                    .child(badge("清除", muted(), panel_2())),
                                            )
                                        }),
                                )
                                .child(setting_toggle(
                                    cx,
                                    "set-dex",
                                    app.settings_draft.default_dex_encrypt,
                                    "默认开启 DEX 整包加密 (--dex-encrypt)",
                                ))
                                .child(setting_toggle(
                                    cx,
                                    "set-r8",
                                    app.settings_draft.auto_r8_mapping,
                                    "选 APK 后自动关联同目录 mapping.txt (--r8-mapping)",
                                )),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(11.))
                        .child(
                            card()
                                .flex()
                                .flex_col()
                                .gap(px(9.))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child("外观与交互"),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(muted()))
                                        .child("界面主题 (Theme)"),
                                )
                                .child(div().flex().flex_row().gap(px(7.)).children(
                                    themes.into_iter().enumerate().map(|(i, t)| {
                                        let sel = i == app.settings_draft.theme;
                                        div()
                                            .id(SharedString::from(format!("theme-{i}")))
                                            .flex_1()
                                            .h(px(42.))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .rounded(px(8.))
                                            .border_1()
                                            .border_color(rgb(if sel {
                                                blue_bright()
                                            } else {
                                                border()
                                            }))
                                            .when(sel, |d| d.bg(rgb(selected())))
                                            .text_size(px(12.))
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |app, _, _, cx| {
                                                app.settings_draft.theme = i;
                                                cx.notify();
                                            }))
                                            .child(t)
                                    }),
                                ))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(muted()))
                                        .child("界面语言 (Language)"),
                                )
                                .child(field("简体中文"))
                                .child(setting_toggle(
                                    cx,
                                    "set-confirm",
                                    app.settings_draft.confirm_before_run,
                                    "执行加固前汇总确认",
                                )),
                        )
                        .child(
                            card()
                                .flex()
                                .flex_col()
                                .gap(px(9.))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child("输出与审计报告"),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(muted()))
                                        .child("输出文件命名规则"),
                                )
                                .child(field("<输入>-protected.apk"))
                                .child(setting_toggle(
                                    cx,
                                    "set-export",
                                    app.settings_draft.auto_export_report,
                                    "加固完成自动导出 report.json 与 vmp-mapping.txt",
                                ))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(muted()))
                                        .child("控制台日志级别 (Log Level)"),
                                )
                                .child(field("INFO"))
                                .child(setting_toggle(
                                    cx,
                                    "set-strict",
                                    app.settings_draft.strict_verify,
                                    "严格校验生成产物与防二次加固",
                                )),
                        ),
                ),
        )
}
