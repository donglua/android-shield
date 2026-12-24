//! 全局系统设置页面：展示真实异步 `runtime_probe` 探测详情与来源、
//! 长路径 `path_field`（省略 + Tooltip + 复制）、草稿差异提示与底部「恢复内置默认」/「保存设置」。

use gpui_kit::*;

use crate::backend::ProbeSource;
use crate::embedded_runtime;
use crate::settings::{self, GuiSettings};
use crate::state::App;
use crate::theme::{
    blue_bright, border, faint, green, muted, on_warning_container, panel_2, selected, text,
    warning_container, yellow,
};
use crate::widgets::{badge, card, field, path_field, pill_button, toggle, ButtonVariant, WhenExt};

pub(crate) fn probe_source_display(source: &ProbeSource) -> (&'static str, String, u32) {
    match source {
        ProbeSource::Explicit(path) => ("显式配置", path.display().to_string(), green()),
        ProbeSource::Env(path) => ("环境变量", path.display().to_string(), green()),
        ProbeSource::Dist(path) => ("随包 dist", path.display().to_string(), green()),
        ProbeSource::Embedded => (
            "内嵌默认",
            embedded_runtime::ZERO_PEPPER_NOTE.to_string(),
            green(),
        ),
        ProbeSource::Missing => ("未就绪", String::new(), yellow()),
    }
}

pub(crate) fn probe_draft_differs(draft: &GuiSettings, saved: &GuiSettings) -> bool {
    draft.bridge_dex != saved.bridge_dex
        || draft.native_lib_dir != saved.native_lib_dir
        || draft.auto_detect_dist != saved.auto_detect_dist
}

fn compact_pill(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    variant: ButtonVariant,
    disabled: bool,
) -> Stateful<Div> {
    pill_button(id, label, variant, disabled)
        .px(px(10.))
        .py(px(4.))
        .text_size(px(11.))
}

struct PathRowSpec<'a> {
    id: &'static str,
    kind: &'static str,
    label: &'a str,
    full_path: &'a str,
    placeholder: &'a str,
    state: &'a str,
    color: u32,
}

fn path_row(app: &App, cx: &mut Context<App>, spec: PathRowSpec<'_>) -> Div {
    let kind = spec.kind;
    let has_value = match kind {
        "bridge" => app.settings_draft.bridge_dex.is_some(),
        "native" => app.settings_draft.native_lib_dir.is_some(),
        "config" => app.settings_draft.default_config.is_some(),
        _ => false,
    };
    let mut row = div()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(6.))
        .child(path_field(spec.id, spec.full_path, spec.placeholder, 34));
    if kind != "ndk" {
        row = row.child(
            compact_pill(
                SharedString::from(format!("pick-{kind}")),
                "浏览",
                ButtonVariant::Outlined,
                false,
            )
            .on_click(cx.listener(move |app, _, _, cx| app.pick_settings_path(kind, cx))),
        );
        if has_value {
            row = row.child(
                compact_pill(
                    SharedString::from(format!("clear-{kind}")),
                    "清除",
                    ButtonVariant::Outlined,
                    false,
                )
                .on_click(cx.listener(move |app, _, _, cx| {
                    match kind {
                        "bridge" => app.settings_draft.bridge_dex = None,
                        "native" => app.settings_draft.native_lib_dir = None,
                        _ => app.settings_draft.default_config = None,
                    }
                    cx.notify();
                })),
            );
        }
    }
    div()
        .flex()
        .flex_col()
        .gap(px(6.))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(div().text_size(px(12.)).child(spec.label.to_string()))
                .child(badge(spec.state, spec.color, panel_2())),
        )
        .child(row)
}

fn setting_toggle(
    cx: &mut Context<App>,
    id: &'static str,
    on: bool,
    label: &'static str,
) -> Stateful<Div> {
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
    let probe = &app.runtime_probe;
    let (bridge_label, bridge_resolved, bridge_color) = probe_source_display(&probe.bridge_source);
    let (native_label, native_resolved, native_color) = probe_source_display(&probe.native_source);
    let native_state = if matches!(probe.native_source, ProbeSource::Missing) {
        ("未就绪".to_string(), yellow())
    } else if probe.native_abis.is_empty() {
        (format!("{native_label} · 无 ABI"), yellow())
    } else {
        (native_label.to_string(), native_color)
    };
    let draft_differs = probe_draft_differs(draft, &app.settings);

    let ndk = std::env::var("ANDROID_NDK_HOME")
        .ok()
        .filter(|v| !v.is_empty());
    let default_config_full = draft
        .default_config
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let bridge_draft_full = draft
        .bridge_dex
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let native_draft_full = draft
        .native_lib_dir
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let settings_file_label = settings::settings_path()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "无法确定配置目录".into());

    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .p(px(20.))
        .gap(px(11.))
        // 页头
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.))
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(FontWeight::BOLD)
                        .child("全局系统设置 / Settings"),
                )
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(rgb(muted()))
                        .child("新建任务默认值与界面偏好；口令不落盘"),
                ),
        )
        // 主体双栏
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
                        // 工具链探测状态卡（读取异步缓存，渲染期不做同步 IO）
                        .child(
                            card()
                                .flex()
                                .flex_col()
                                .gap(px(8.))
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
                                                .child("工具链探测状态（已保存配置）"),
                                        )
                                        .child(
                                            compact_pill(
                                                "settings-reprobe",
                                                "重新检测",
                                                ButtonVariant::Outlined,
                                                false,
                                            )
                                            .on_click(cx.listener(|app, _, _, cx| {
                                                app.refresh_runtime_probe(cx);
                                                cx.notify();
                                            })),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(4.))
                                        .child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .items_center()
                                                .justify_between()
                                                .text_size(px(11.))
                                                .child(
                                                    div()
                                                        .text_color(rgb(muted()))
                                                        .child("桥接 DEX 探测结果"),
                                                )
                                                .child(badge(bridge_label, bridge_color, panel_2())),
                                        )
                                        .child(path_field(
                                            "settings-probe-bridge-path",
                                            &bridge_resolved,
                                            "未探测到可用 vmp-bridge.dex",
                                            40,
                                        )),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(4.))
                                        .child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .items_center()
                                                .justify_between()
                                                .text_size(px(11.))
                                                .child(
                                                    div()
                                                        .text_color(rgb(muted()))
                                                        .child("native 库目录探测结果"),
                                                )
                                                .child(badge(
                                                    &native_state.0,
                                                    native_state.1,
                                                    panel_2(),
                                                )),
                                        )
                                        .child(path_field(
                                            "settings-probe-native-path",
                                            &native_resolved,
                                            "未探测到含 libshield.so 的目录",
                                            40,
                                        ))
                                        .child(
                                            div()
                                                .text_size(px(11.))
                                                .text_color(rgb(if probe.native_abis.is_empty() {
                                                    faint()
                                                } else {
                                                    muted()
                                                }))
                                                .child(if probe.native_abis.is_empty() {
                                                    "可用 ABI: 无".to_string()
                                                } else {
                                                    format!(
                                                        "可用 ABI: {}",
                                                        probe.native_abis.join(", ")
                                                    )
                                                }),
                                        ),
                                )
                                .when(draft_differs, |d| {
                                    d.child(
                                        div()
                                            .px(px(9.))
                                            .py(px(6.))
                                            .rounded(px(8.))
                                            .border_1()
                                            .border_color(rgb(yellow()))
                                            .bg(rgb(warning_container()))
                                            .text_size(px(11.))
                                            .text_color(rgb(on_warning_container()))
                                            .child("草稿中的路径或自动探测选项与已保存设置不同，请点击「保存设置」后自动重新探测。"),
                                    )
                                }),
                        )
                        // 工具链与运行时路径配置卡
                        .child(
                            card()
                                .flex()
                                .flex_col()
                                .gap(px(9.))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child("工具链与运行时路径"),
                                )
                                .child(path_row(
                                    app,
                                    cx,
                                    PathRowSpec {
                                        id: "settings-bridge-path",
                                        kind: "bridge",
                                        label: "桥接 DEX (vmp-bridge.dex)",
                                        full_path: &bridge_draft_full,
                                        placeholder: "未指定（随包 dist/ 自动探测）",
                                        state: if draft.bridge_dex.is_some() {
                                            "显式配置"
                                        } else {
                                            "自动探测"
                                        },
                                        color: if draft.bridge_dex.is_some() {
                                            text()
                                        } else {
                                            muted()
                                        },
                                    },
                                ))
                                .child(path_row(
                                    app,
                                    cx,
                                    PathRowSpec {
                                        id: "settings-native-path",
                                        kind: "native",
                                        label: "native 库目录",
                                        full_path: &native_draft_full,
                                        placeholder: "未指定（随包 dist/native 自动探测）",
                                        state: if draft.native_lib_dir.is_some() {
                                            "显式配置"
                                        } else {
                                            "自动探测"
                                        },
                                        color: if draft.native_lib_dir.is_some() {
                                            text()
                                        } else {
                                            muted()
                                        },
                                    },
                                ))
                                .child(path_row(
                                    app,
                                    cx,
                                    PathRowSpec {
                                        id: "settings-ndk-path",
                                        kind: "ndk",
                                        label: "ANDROID_NDK_HOME",
                                        full_path: ndk.as_deref().unwrap_or(""),
                                        placeholder: "未配置 (仅重编 native 时需要)",
                                        state: if ndk.is_some() { "已配置" } else { "可选" },
                                        color: if ndk.is_some() { green() } else { faint() },
                                    },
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
                        // 默认加固策略卡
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
                                .child(path_row(
                                    app,
                                    cx,
                                    PathRowSpec {
                                        id: "settings-default-config-path",
                                        kind: "config",
                                        label: "默认配置文件 (--config)",
                                        full_path: &default_config_full,
                                        placeholder: "未指定（控制台可挂载项目 YAML）",
                                        state: if draft.default_config.is_some() {
                                            "已指定"
                                        } else {
                                            "可选"
                                        },
                                        color: if draft.default_config.is_some() {
                                            text()
                                        } else {
                                            faint()
                                        },
                                    },
                                ))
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
                        .min_h_0()
                        .id("settings-right-scroll")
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
                                    "严格校验生成产物（签名与对齐）",
                                )),
                        ),
                ),
        )
        // 底部按钮栏
        .child(
            div()
                .flex_shrink_0()
                .pt(px(10.))
                .border_t_1()
                .border_color(rgb(border()))
                .flex()
                .flex_row()
                .items_center()
                .gap(px(10.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(12.))
                        .text_color(rgb(if app.settings_dirty() {
                            yellow()
                        } else {
                            faint()
                        }))
                        .whitespace_nowrap()
                        .overflow_hidden()
                        .child(match &app.settings_status {
                            Some(status) => status.clone(),
                            None if app.settings_dirty() => {
                                "有未保存改动，离开页面将确认".to_string()
                            }
                            None => format!("设置文件: {settings_file_label}"),
                        }),
                )
                .child(
                    pill_button(
                        "settings-restore",
                        "恢复内置默认",
                        ButtonVariant::Outlined,
                        false,
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.settings_draft = GuiSettings::default();
                        app.settings_status =
                            Some("已恢复为内置默认，点击「保存设置」后落盘生效".into());
                        cx.notify();
                    })),
                )
                .child(
                    pill_button("settings-save", "保存设置", ButtonVariant::Primary, false)
                        .font_weight(FontWeight::SEMIBOLD)
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.save_settings(cx);
                        })),
                ),
        )
}

#[cfg(test)]
mod tests {
    use super::{probe_draft_differs, probe_source_display};
    use crate::backend::ProbeSource;
    use crate::settings::GuiSettings;
    use crate::theme::{green, yellow};
    use std::path::PathBuf;

    #[test]
    fn probe_source_display_reports_source_and_path() {
        assert_eq!(
            probe_source_display(&ProbeSource::Explicit(PathBuf::from("/opt/vmp-bridge.dex"))),
            ("显式配置", "/opt/vmp-bridge.dex".to_string(), green())
        );
        assert_eq!(
            probe_source_display(&ProbeSource::Env(PathBuf::from("/env/native"))),
            ("环境变量", "/env/native".to_string(), green())
        );
        assert_eq!(
            probe_source_display(&ProbeSource::Dist(PathBuf::from("/app/dist/native"))),
            ("随包 dist", "/app/dist/native".to_string(), green())
        );
        assert_eq!(
            probe_source_display(&ProbeSource::Embedded).0,
            "内嵌默认"
        );
        assert_eq!(
            probe_source_display(&ProbeSource::Missing),
            ("未就绪", String::new(), yellow())
        );
    }

    #[test]
    fn probe_draft_differs_tracks_only_probe_relevant_fields() {
        let saved = GuiSettings::default();
        let mut draft = saved.clone();
        draft.theme = 1;
        assert!(!probe_draft_differs(&draft, &saved));

        draft.bridge_dex = Some(PathBuf::from("/tmp/bridge.dex"));
        assert!(probe_draft_differs(&draft, &saved));

        draft.bridge_dex = None;
        draft.native_lib_dir = Some(PathBuf::from("/tmp/native"));
        assert!(probe_draft_differs(&draft, &saved));

        draft.native_lib_dir = None;
        draft.auto_detect_dist = false;
        assert!(probe_draft_differs(&draft, &saved));
    }
}
