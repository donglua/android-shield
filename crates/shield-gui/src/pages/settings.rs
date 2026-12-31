//! 全局系统设置页面（2026-12-30 定稿）：
//! 上半区收敛低频配置（签名档案列表与详情、默认输出、桥接运行时来源）；
//! 下半区滚动保留主题偏好、新建任务默认值、审计选项与显式路径兼容。

use gpui_kit::component::input::Input;
use gpui_kit::*;

use crate::backend::{self, ProbeSource};
use crate::embedded_runtime;
use crate::settings::{self, GuiSettings};
use crate::state::App;
use crate::theme::{
    blue, blue_bright, border, card_border, faint, green, inset, muted, on_primary_container,
    on_success_container, on_warning_container, panel_2, primary_container, primary_container_soft,
    selected, soft_text, success_container, text, warning_container, yellow,
};
use crate::widgets::{
    badge, card, field, path_field, pill_button, segmented_control, toggle, ButtonVariant, WhenExt,
};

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

fn form_row(label: &'static str, control: impl IntoElement) -> Div {
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(10.))
        .child(
            div()
                .w(px(68.))
                .flex_shrink_0()
                .text_size(px(11.))
                .text_color(rgb(muted()))
                .child(label),
        )
        .child(div().flex_1().min_w_0().child(control))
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
        .gap(px(5.))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(div().text_size(px(11.)).child(spec.label.to_string()))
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

fn profile_list_card(app: &App, cx: &mut Context<App>) -> Div {
    let locked = app.is_form_locked();
    let active_name = app
        .settings
        .active_profile()
        .map(|p| p.name.clone())
        .unwrap_or_default();

    card()
        .flex()
        .flex_col()
        .gap(px(8.))
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(8.))
                .child(
                    div()
                        .text_size(px(12.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(text()))
                        .child("签名档案"),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(11.))
                        .text_color(rgb(faint()))
                        .child("控制台只显示当前档案摘要，档案管理在这里"),
                )
                .child(
                    compact_pill("new-profile", "+ 新建档案", ButtonVariant::Outlined, locked)
                        .when(!locked, |d| {
                            d.on_click(cx.listener(|app, _, window, cx| {
                                app.new_profile(window, cx)
                            }))
                        }),
                )
                .child(
                    compact_pill(
                        "new-pem-profile",
                        "导入 PEM 证书+私钥",
                        ButtonVariant::Outlined,
                        locked,
                    )
                    .when(!locked, |d| {
                        d.on_click(cx.listener(|app, _, window, cx| {
                            app.new_pem_profile(window, cx)
                        }))
                    }),
                ),
        )
        .when(app.settings.signing_profiles.is_empty(), |d| {
            d.child(
                div()
                    .px(px(10.))
                    .py(px(8.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(card_border())
                    .bg(rgb(inset()))
                    .text_size(px(11.))
                    .text_color(rgb(faint()))
                    .child("暂无签名档案：在下方「档案详情」填好签名文件与档案名后保存，下次无需重配。"),
            )
        })
        .children(app.settings.signing_profiles.iter().map(|profile| {
            let name = profile.name.clone();
            let select_name = name.clone();
            let edit_name = name.clone();
            let is_active = name == active_name;
            let mode_label = if profile.mode == 1 {
                "PEM 证书+私钥"
            } else {
                "keystore"
            };
            let alias_part = if profile.mode == 1 {
                profile
                    .pem_cert
                    .as_ref()
                    .map(|p| backend::file_name(p))
                    .unwrap_or_else(|| "未选证书".into())
            } else if profile.alias.is_empty() {
                "别名待枚举".to_string()
            } else {
                format!("别名 {}", profile.alias)
            };
            let secret_part = if profile.mode == 1 {
                "加密私钥需口令".to_string()
            } else if profile.keychain_saved {
                "口令已存系统钥匙串".to_string()
            } else if profile.has_legacy_env() {
                "旧版环境变量口令".to_string()
            } else {
                "口令未记住，运行时输入".to_string()
            };
            let missing = profile.missing_paths();
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.))
                .px(px(10.))
                .py(px(7.))
                .rounded(px(8.))
                .border_1()
                .border_color(if is_active {
                    rgb(blue())
                } else {
                    card_border()
                })
                .bg(rgb(if is_active {
                    primary_container_soft()
                } else {
                    inset()
                }))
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
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(text()))
                                        .child(name.clone()),
                                )
                                .when(is_active, |d| {
                                    d.child(badge(
                                        "当前使用",
                                        on_primary_container(),
                                        primary_container(),
                                    ))
                                })
                                .when(!missing.is_empty(), |d| {
                                    d.child(badge(
                                        &format!("缺失: {}", missing.join("/")),
                                        on_warning_container(),
                                        warning_container(),
                                    ))
                                }),
                        )
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(rgb(faint()))
                                .child(format!("{mode_label} · {alias_part} · {secret_part}")),
                        ),
                )
                .child(
                    compact_pill(
                        SharedString::from(format!("settings-edit-profile-{name}")),
                        "编辑",
                        ButtonVariant::Outlined,
                        locked,
                    )
                    .when(!locked, |d| {
                        d.on_click(cx.listener(move |app, _, window, cx| {
                            app.select_profile(edit_name.clone(), window, cx)
                        }))
                    }),
                )
                .when(!is_active, |d| {
                    d.child(
                        compact_pill(
                            SharedString::from(format!("settings-activate-profile-{name}")),
                            "设为当前",
                            ButtonVariant::Tonal,
                            locked,
                        )
                        .when(!locked, |d| {
                            d.on_click(cx.listener(move |app, _, window, cx| {
                                app.select_profile(select_name.clone(), window, cx)
                            }))
                        }),
                    )
                })
        }))
}

fn alias_picker(app: &App, cx: &mut Context<App>) -> Div {
    let locked = app.is_form_locked();
    let mut area = div().flex().flex_col().gap(px(5.));
    if let Some(status) = &app.alias_status {
        area = area.child(
            div()
                .text_size(px(11.))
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
                .children(app.aliases.iter().map(|alias| {
                    let is_sel = app.selected_alias.as_deref() == Some(alias.as_str());
                    let fill = alias.clone();
                    compact_pill(
                        SharedString::from(format!("settings-alias-{alias}")),
                        alias.clone(),
                        if is_sel {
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
    } else if let Some(selected_alias) = &app.selected_alias {
        area = area.child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .child(badge(selected_alias, on_primary_container(), primary_container()))
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(rgb(faint()))
                        .child("选文件后输入口令点「列出别名」可更换"),
                ),
        );
    } else {
        area = area.child(
            div()
                .text_size(px(11.))
                .text_color(rgb(faint()))
                .child("尚未枚举别名（单条目自动选中，多条目可点选）"),
        );
    }
    area
}

fn profile_detail_card(app: &App, cx: &mut Context<App>) -> Div {
    let locked = app.is_form_locked();
    let list_disabled = locked || app.busy.is_some();
    let editing_name = app.profile_name_input.read(cx).value().trim().to_string();
    let title = if editing_name.is_empty() {
        "档案详情 · 新建档案".to_string()
    } else {
        format!("档案详情 · {editing_name}")
    };
    let view = cx.entity();
    let ks_full = app
        .keystore
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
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
    let has_legacy = app
        .settings
        .active_profile()
        .map(|p| p.has_legacy_env() && !p.keychain_saved)
        .unwrap_or(false);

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
                        .text_color(rgb(text()))
                        .child(title),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.))
                        .child(
                            compact_pill(
                                "delete-profile",
                                "删除档案",
                                ButtonVariant::Danger,
                                locked || editing_name.is_empty(),
                            )
                            .when(!locked && !editing_name.is_empty(), |d| {
                                d.on_click(cx.listener(|app, _, window, cx| {
                                    app.delete_profile(window, cx)
                                }))
                            }),
                        )
                        .child(
                            compact_pill(
                                "save-profile",
                                "保存档案",
                                ButtonVariant::Primary,
                                locked,
                            )
                            .when(!locked, |d| {
                                d.on_click(cx.listener(|app, _, _, cx| app.save_profile(cx)))
                            }),
                        ),
                ),
        )
        .child(form_row(
            "档案名称",
            Input::new(&app.profile_name_input).disabled(locked),
        ))
        .child(form_row(
            "类型",
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.))
                .child(segmented_control(
                    "settings-sign-mode",
                    ["keystore (JKS / PKCS#12)", "PEM 证书+私钥"],
                    app.sign_mode.min(1),
                    locked,
                    move |idx, _window, cx| {
                        view.update(cx, |app, cx| {
                            app.sign_mode = idx;
                            cx.notify();
                        });
                    },
                )),
        ))
        .when(app.sign_mode == 0, |d| {
            d.child(form_row(
                "文件路径",
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(6.))
                    .child(path_field(
                        "settings-keystore-path",
                        &ks_full,
                        "未选择（JKS / PKCS#12）",
                        42,
                    ))
                    .child(
                        compact_pill(
                            "pick-keystore",
                            "浏览",
                            ButtonVariant::Outlined,
                            locked,
                        )
                        .when(!locked, |b| {
                            b.on_click(cx.listener(|app, _, _, cx| app.pick_keystore(cx)))
                        }),
                    ),
            ))
            .child(form_row(
                "密钥库口令",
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
                        .when(!list_disabled, |b| {
                            b.on_click(cx.listener(|app, _, _, cx| app.list_aliases(cx)))
                        }),
                    ),
            ))
            .when(!app.key_pass_same_as_ks, |sub| {
                sub.child(form_row(
                    "私钥口令",
                    Input::new(&app.key_pass_input).disabled(locked),
                ))
            })
            .child(form_row("证书别名", alias_picker(app, cx)))
            .child(form_row(
                "记住口令",
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .gap(px(10.))
                    .when(app.secret_store_supported(), |row| {
                        row.child(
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
                                        .text_size(px(11.))
                                        .text_color(rgb(text()))
                                        .child("保存到系统钥匙串"),
                                )
                                .when(!locked, |t| {
                                    t.on_click(cx.listener(|app, _, _, cx| {
                                        app.toggle_remember_secret(cx)
                                    }))
                                }),
                        )
                    })
                    .when(!app.secret_store_supported(), |row| {
                        row.child(
                            div()
                                .text_size(px(11.))
                                .text_color(rgb(faint()))
                                .child("当前平台不支持系统钥匙串，口令仅本次会话有效"),
                        )
                    })
                    .when(app.secret_ready, |row| {
                        row.child(badge(
                            "✓ 已存入系统钥匙串",
                            on_success_container(),
                            success_container(),
                        ))
                        .child(
                            compact_pill(
                                "clear-profile-secret",
                                "清除已存口令",
                                ButtonVariant::Outlined,
                                locked,
                            )
                            .when(!locked, |b| {
                                b.on_click(cx.listener(|app, _, window, cx| {
                                    app.clear_profile_secret(window, cx)
                                }))
                            }),
                        )
                    })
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
                                    .text_size(px(11.))
                                    .text_color(rgb(muted()))
                                    .child("私钥口令与库相同"),
                            )
                            .when(!locked, |t| {
                                t.on_click(cx.listener(|app, _, window, cx| {
                                    app.toggle_key_pass_same_as_ks(window, cx)
                                }))
                            }),
                    ),
            ))
            .child(
                div()
                    .pl(px(78.))
                    .text_size(px(10.))
                    .text_color(rgb(faint()))
                    .child("关掉则每次运行时输入、仅本次会话有效；删除档案时同步删除钥匙串条目。"),
            )
        })
        .when(app.sign_mode == 1, |d| {
            d.child(form_row(
                "证书文件",
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(6.))
                    .child(path_field(
                        "settings-pem-cert-path",
                        &cert_full,
                        "未选择（PEM CERTIFICATE）",
                        42,
                    ))
                    .child(
                        compact_pill(
                            "pick-pem-cert",
                            "浏览",
                            ButtonVariant::Outlined,
                            locked,
                        )
                        .when(!locked, |b| {
                            b.on_click(cx.listener(|app, _, _, cx| app.pick_pem(true, cx)))
                        }),
                    ),
            ))
            .child(form_row(
                "私钥文件",
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(6.))
                    .child(path_field(
                        "settings-pem-key-path",
                        &key_full,
                        "未选择（PEM PRIVATE KEY）",
                        42,
                    ))
                    .child(
                        compact_pill(
                            "pick-pem-key",
                            "浏览",
                            ButtonVariant::Outlined,
                            locked,
                        )
                        .when(!locked, |b| {
                            b.on_click(cx.listener(|app, _, _, cx| app.pick_pem(false, cx)))
                        }),
                    ),
            ))
            .child(form_row(
                "私钥口令",
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&app.key_pass_input).disabled(locked)),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(rgb(faint()))
                            .child("仅加密 PKCS#8 需要，未加密留空"),
                    ),
            ))
        })
        .when(app.secret_error.is_some(), |d| {
            d.child(
                div()
                    .px(px(9.))
                    .py(px(6.))
                    .rounded(px(7.))
                    .border_1()
                    .border_color(rgb(yellow()))
                    .bg(rgb(warning_container()))
                    .text_size(px(11.))
                    .text_color(rgb(on_warning_container()))
                    .child(app.secret_error.clone().unwrap_or_default()),
            )
        })
        .when(app.profile_status.is_some(), |d| {
            d.child(
                div()
                    .text_size(px(11.))
                    .text_color(rgb(muted()))
                    .child(app.profile_status.clone().unwrap_or_default()),
            )
        })
        .when(has_legacy || app.signing_advanced_open, |d| {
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
                    .when(has_legacy && !app.migration_dismissed, |m| {
                        m.child(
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
                                        .child("此档案使用旧版环境变量口令。建议迁移到系统钥匙串；若读不到环境变量，可在上方手输口令后再点迁移。"),
                                )
                                .child(
                                    compact_pill(
                                        "migrate-to-keychain",
                                        "迁移到钥匙串",
                                        ButtonVariant::Tonal,
                                        locked,
                                    )
                                    .when(!locked, |b| {
                                        b.on_click(cx.listener(|app, _, window, cx| {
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
                                    .when(!locked, |b| {
                                        b.on_click(cx.listener(|app, _, _, cx| {
                                            app.dismiss_migration(cx)
                                        }))
                                    }),
                                ),
                        )
                    }),
            )
        })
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
    let using_embedded = draft.bridge_dex.is_none() && draft.native_lib_dir.is_none();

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
    let output_dir_full = app
        .output_dir
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let settings_file_label = settings::settings_path()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "无法确定配置目录".into());
    let locked = app.is_form_locked();

    div()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .flex()
        .flex_col()
        .p(px(14.))
        .gap(px(10.))
        // 页头
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap(px(2.))
                .child(
                    div()
                        .text_size(px(15.))
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(text()))
                        .child("设置"),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(rgb(muted()))
                        .child("签名档案配一次、长期复用；日常加固在控制台完成，这里只改低频配置"),
                ),
        )
        // 主体可滚动区
        .child(
            div()
                .flex_1()
                .min_h_0()
                .id("settings-main-scroll")
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap(px(10.))
                .child(profile_list_card(app, cx))
                .child(profile_detail_card(app, cx))
                // 默认输出 + 桥接运行时双卡
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap(px(10.))
                        .child(
                            card()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child("默认输出"),
                                )
                                .child(form_row(
                                    "输出目录",
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(6.))
                                        .child(path_field(
                                            "settings-output-dir",
                                            &output_dir_full,
                                            "与输入 APK 同目录",
                                            24,
                                        ))
                                        .child(
                                            compact_pill(
                                                "settings-pick-output",
                                                "浏览",
                                                ButtonVariant::Outlined,
                                                locked,
                                            )
                                            .when(!locked, |b| {
                                                b.on_click(cx.listener(|app, _, _, cx| {
                                                    app.pick_output_dir(cx)
                                                }))
                                            }),
                                        )
                                        .when(app.output_dir.is_some(), |d| {
                                            d.child(
                                                compact_pill(
                                                    "settings-clear-output",
                                                    "同目录",
                                                    ButtonVariant::Outlined,
                                                    locked,
                                                )
                                                .when(!locked, |b| {
                                                    b.on_click(cx.listener(|app, _, _, cx| {
                                                        app.output_dir = None;
                                                        cx.notify();
                                                    }))
                                                }),
                                            )
                                        }),
                                ))
                                .child(form_row("文件命名", field("<输入>-protected.apk")))
                                .child(
                                    div()
                                        .text_size(px(10.))
                                        .text_color(rgb(faint()))
                                        .child("控制台仅显示当前口径摘要；变更默认目录后点「保存档案」可写入当前档案。"),
                                ),
                        )
                        .child(
                            card()
                                .flex_1()
                                .min_w_0()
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
                                                .child("桥接运行时"),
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
                                        .id("runtime-mode-embedded")
                                        .flex()
                                        .flex_row()
                                        .items_start()
                                        .gap(px(7.))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|app, _, _, cx| {
                                            app.use_embedded_runtime(cx)
                                        }))
                                        .child(
                                            div()
                                                .text_size(px(12.))
                                                .text_color(rgb(if using_embedded {
                                                    green()
                                                } else {
                                                    faint()
                                                }))
                                                .child(if using_embedded { "✓" } else { "○" }),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .flex_col()
                                                .gap(px(1.))
                                                .child(
                                                    div()
                                                        .text_size(px(12.))
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(rgb(text()))
                                                        .child("使用内嵌运行时"),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(10.))
                                                        .text_color(rgb(faint()))
                                                        .child(
                                                            embedded_runtime::ZERO_PEPPER_NOTE,
                                                        ),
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
                                                .text_size(px(12.))
                                                .text_color(rgb(if !using_embedded {
                                                    blue_bright()
                                                } else {
                                                    faint()
                                                }))
                                                .child(if !using_embedded { "●" } else { "○" }),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .flex_col()
                                                .gap(px(5.))
                                                .child(
                                                    div()
                                                        .text_size(px(12.))
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(rgb(text()))
                                                        .child("自定义 pepper / 自备 dist"),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(10.))
                                                        .text_color(rgb(faint()))
                                                        .child(
                                                            "选择含 bridge/vmp-bridge.dex 与 native/ 的目录",
                                                        ),
                                                )
                                                .child(
                                                    compact_pill(
                                                        "settings-pick-dist",
                                                        "选择 dist 运行时目录",
                                                        ButtonVariant::Outlined,
                                                        false,
                                                    )
                                                    .on_click(cx.listener(|app, _, _, cx| {
                                                        app.pick_dist_dir(cx)
                                                    })),
                                                ),
                                        ),
                                )
                                .when(draft_differs, |d| {
                                    d.child(
                                        div()
                                            .px(px(8.))
                                            .py(px(5.))
                                            .rounded(px(6.))
                                            .border_1()
                                            .border_color(rgb(yellow()))
                                            .bg(rgb(warning_container()))
                                            .text_size(px(10.))
                                            .text_color(rgb(on_warning_container()))
                                            .child("运行时路径草稿已修改，点底部「保存设置」后重新探测。"),
                                    )
                                }),
                        ),
                )
                // 外观与交互 + 默认加固策略
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap(px(10.))
                        .child(
                            card()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child("外观与交互"),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(rgb(muted()))
                                        .child("界面主题 (Theme)"),
                                )
                                .child(div().flex().flex_row().gap(px(6.)).children(
                                    themes.into_iter().enumerate().map(|(i, t)| {
                                        let sel = i == app.settings_draft.theme;
                                        div()
                                            .id(SharedString::from(format!("theme-{i}")))
                                            .flex_1()
                                            .h(px(34.))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .rounded(px(7.))
                                            .border_1()
                                            .border_color(if sel {
                                                rgb(blue())
                                            } else {
                                                card_border()
                                            })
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
                                .child(setting_toggle(
                                    cx,
                                    "set-confirm",
                                    app.settings_draft.confirm_before_run,
                                    "执行加固前汇总确认",
                                ))
                                .child(setting_toggle(
                                    cx,
                                    "set-export",
                                    app.settings_draft.auto_export_report,
                                    "加固完成自动导出 report.json 与 vmp-mapping.txt",
                                ))
                                .child(setting_toggle(
                                    cx,
                                    "set-strict",
                                    app.settings_draft.strict_verify,
                                    "严格校验生成产物（签名与对齐）",
                                )),
                        )
                        .child(
                            card()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child("默认加固策略"),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(rgb(muted()))
                                        .child("默认加固范围 (--scope)"),
                                )
                                .child(div().flex().flex_row().gap(px(6.)).children(
                                    ["core (推荐)", "app", "all"]
                                        .into_iter()
                                        .enumerate()
                                        .map(|(i, t)| {
                                            let sel = i == app.settings_draft.default_scope;
                                            div()
                                                .id(SharedString::from(format!("set-scope-{i}")))
                                                .flex_1()
                                                .h(px(34.))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .rounded(px(7.))
                                                .border_1()
                                                .border_color(if sel {
                                                    rgb(blue())
                                                } else {
                                                    card_border()
                                                })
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
                                    "选 APK 后自动关联同目录 mapping.txt",
                                )),
                        ),
                )
                // 工具链探测详情与显式路径（兼容）
                .child(
                    card()
                        .flex()
                        .flex_col()
                        .gap(px(8.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child("工具链探测详情与显式路径（兼容）"),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap(px(10.))
                                .child(
                                    div()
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
                                            36,
                                        ))
                                        .child(path_row(
                                            app,
                                            cx,
                                            PathRowSpec {
                                                id: "settings-bridge-path",
                                                kind: "bridge",
                                                label: "显式桥接 DEX (vmp-bridge.dex)",
                                                full_path: &bridge_draft_full,
                                                placeholder: "未指定（自动探测）",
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
                                        )),
                                )
                                .child(
                                    div()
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
                                            36,
                                        ))
                                        .child(path_row(
                                            app,
                                            cx,
                                            PathRowSpec {
                                                id: "settings-native-path",
                                                kind: "native",
                                                label: "显式 native 库目录",
                                                full_path: &native_draft_full,
                                                placeholder: "未指定（自动探测）",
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
                                        )),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(16.))
                                .child(
                                    div()
                                        .id("set-detect")
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(7.))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|app, _, _, cx| {
                                            app.settings_draft.auto_detect_dist =
                                                !app.settings_draft.auto_detect_dist;
                                            cx.notify();
                                        }))
                                        .child(toggle(app.settings_draft.auto_detect_dist, false))
                                        .child(
                                            div()
                                                .text_size(px(11.))
                                                .text_color(rgb(soft_text()))
                                                .child("自动探测 dist/ 预编译产物"),
                                        ),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(rgb(faint()))
                                        .child(if probe.native_abis.is_empty() {
                                            "可用 ABI: 无".to_string()
                                        } else {
                                            format!(
                                                "可用 ABI: {} · ANDROID_NDK_HOME: {}",
                                                probe.native_abis.join(", "),
                                                ndk.as_deref().unwrap_or("未配置")
                                            )
                                        }),
                                ),
                        ),
                ),
        )
        // 底部保存栏
        .child(
            div()
                .flex_shrink_0()
                .pt(px(8.))
                .border_t_1()
                .border_color(rgb(border()))
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(11.))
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
