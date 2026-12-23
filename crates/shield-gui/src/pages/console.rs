//! 加固控制台页面（从旧 main.rs 拆分迁移，Task 5 将进一步重构布局与日志虚拟化）。

use gpui_kit::component::input::Input;
use gpui_kit::*;
use shield_runner::PipelineStep;

use crate::backend;
use crate::state::{format_elapsed, scope_from_index, App, RunState};
use crate::theme::{
    self, blue, blue_bright, border, disabled_blue, error, faint, green, inset, muted, on_blue,
    on_primary_container, on_secondary_container, panel_2, primary_container_soft, selected,
    soft_text, text, yellow,
};
use crate::widgets::{badge, card, field, icon, ring, toggle, WhenExt};

/// 签名档案行（控制台内管理）：档案 chips 选择切换，
/// 档案名输入 + 保存/新建/删除；口令不落盘，env:VAR 可免输。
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
                    div()
                        .id(SharedString::from(format!("profile-{name}")))
                        .px(px(9.))
                        .py(px(4.))
                        .rounded_full()
                        .border_1()
                        .border_color(rgb(if sel { selected() } else { border() }))
                        .when(sel, |d| d.bg(rgb(selected())))
                        .text_size(px(12.))
                        .when(!locked, |d| {
                            d.cursor_pointer().on_click(cx.listener(
                                move |app, _, window, cx| {
                                    app.select_profile(pick.clone(), window, cx)
                                },
                            ))
                        })
                        .child(name)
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
                        .child(Input::new(&app.profile_name_input)),
                )
                .child(
                    div()
                        .id("save-profile")
                        .cursor_pointer()
                        .on_click(cx.listener(|app, _, _, cx| app.save_profile(cx)))
                        .child(badge("保存档案", text(), panel_2())),
                )
                .child(
                    div()
                        .id("new-profile")
                        .when(!locked, |d| {
                            d.cursor_pointer()
                                .on_click(cx.listener(|app, _, window, cx| app.new_profile(window, cx)))
                        })
                        .child(badge("新建", text(), panel_2())),
                )
                .child(
                    div()
                        .id("delete-profile")
                        .when(!locked, |d| {
                            d.cursor_pointer().on_click(
                                cx.listener(|app, _, window, cx| app.delete_profile(window, cx)),
                            )
                        })
                        .child(badge("删除", text(), panel_2())),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(Input::new(&app.ks_env_input)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(Input::new(&app.key_env_input)),
                ),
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

/// 签名材料区：密钥库模式（选择+alias 枚举+双口令）或 PEM 模式。
fn signing_body(app: &App, cx: &mut Context<App>) -> Div {
    let locked = app.is_form_locked();
    if app.sign_mode == 1 {
        let cert_label = match &app.pem_cert {
            Some(path) => format!("证书: {}", backend::file_name(path)),
            None => "证书: 未选择（PEM CERTIFICATE）".to_string(),
        };
        let key_label = match &app.pem_key {
            Some(path) => format!("私钥: {}", backend::file_name(path)),
            None => "私钥: 未选择（PEM PRIVATE KEY）".to_string(),
        };
        return div()
            .flex()
            .flex_col()
            .gap(px(5.))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(5.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(8.))
                            .child(div().flex_1().min_w_0().child(field(&cert_label)))
                            .child(
                                div()
                                    .id("pick-pem-cert")
                                    .when(!locked, |d| {
                                        d.cursor_pointer().on_click(
                                            cx.listener(|app, _, _, cx| app.pick_pem(true, cx)),
                                        )
                                    })
                                    .child(badge("选择", text(), panel_2())),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(8.))
                            .child(div().flex_1().min_w_0().child(field(&key_label)))
                            .child(
                                div()
                                    .id("pick-pem-key")
                                    .when(!locked, |d| {
                                        d.cursor_pointer().on_click(
                                            cx.listener(|app, _, _, cx| app.pick_pem(false, cx)),
                                        )
                                    })
                                    .child(badge("选择", text(), panel_2())),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(7.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&app.key_pass_input)),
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
    div()
        .flex()
        .flex_col()
        .gap(px(5.))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(5.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(12.))
                        .text_color(rgb(muted()))
                        .whitespace_nowrap()
                        .overflow_hidden()
                        .child(match &app.keystore {
                            Some(path) => format!("签名库: {}", backend::file_name(path)),
                            None => "签名库: 未配置（JKS / PKCS#12）".into(),
                        }),
                )
                .child(
                    div()
                        .id("pick-keystore")
                        .px(px(12.))
                        .py(px(5.))
                        .rounded_full()
                        .border_1()
                        .border_color(rgb(border()))
                        .bg(rgb(panel_2()))
                        .text_size(px(12.))
                        .when(!locked, |d| {
                            d.cursor_pointer()
                                .hover(|s| s.bg(rgb(selected())))
                                .on_click(cx.listener(|app, _, _, cx| app.pick_keystore(cx)))
                        })
                        .child("选择密钥库"),
                )
                .child(
                    div()
                        .id("list-aliases")
                        .px(px(12.))
                        .py(px(5.))
                        .rounded_full()
                        .border_1()
                        .border_color(rgb(border()))
                        .text_size(px(12.))
                        .when(!locked, |d| {
                            d.cursor_pointer()
                                .hover(|s| s.bg(rgb(selected())))
                                .on_click(cx.listener(|app, _, _, cx| app.list_aliases(cx)))
                        })
                        .child(if app.busy.is_some() {
                            "处理中…"
                        } else {
                            "列出别名"
                        }),
                ),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .gap(px(7.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(Input::new(&app.alias_input)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(Input::new(&app.ks_pass_input)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(Input::new(&app.key_pass_input)),
                ),
        )
        .when(
            app.alias_status.is_some() || !app.aliases.is_empty(),
            |d| {
                d.child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap(px(8.))
                        .when(app.alias_status.is_some(), |d| {
                            d.child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(rgb(muted()))
                                    .child(app.alias_status.clone().unwrap_or_default()),
                            )
                        })
                        .children(app.aliases.iter().map(|alias| {
                            let fill = alias.clone();
                            div()
                                .id(SharedString::from(format!("alias-{alias}")))
                                .cursor_pointer()
                                .on_click(cx.listener(move |app, _, window, cx| {
                                    app.alias_input.update(cx, |state, cx| {
                                        state.set_value(fill.clone(), window, cx)
                                    });
                                    cx.notify();
                                }))
                                .child(badge(alias, text(), selected()))
                        })),
                )
            },
        )
}

/// YAML / R8 mapping 挂载行（scope 卡内）。
fn mount_rows(app: &App, cx: &mut Context<App>) -> Div {
    let locked = app.is_form_locked();
    let yaml_label = match &app.config_yaml {
        Some(path) => format!("项目 YAML: {}", backend::file_name(path)),
        None => "项目 YAML: 未挂载".to_string(),
    };
    let mapping_label = match &app.r8_mapping_path {
        Some(path) => format!("R8 mapping: {}", backend::file_name(path)),
        None => "R8 mapping: 未挂载".to_string(),
    };
    let overrides = app.override_notes();
    let note = match &app.yaml_config {
        Some(config) => format!(
            "YAML scope={} · include {} · exclude {} · annotations {}{}",
            config
                .scope
                .map(|s| s.as_str())
                .unwrap_or("未指定(仅rules)"),
            config.rules.include.len(),
            config.rules.exclude.len(),
            config.rules.annotations.len(),
            if overrides.is_empty() {
                String::new()
            } else {
                format!(" · 当次覆盖: {}", overrides.join("/"))
            },
        ),
        None if !overrides.is_empty() => {
            format!("未挂载 YAML · 当次覆盖: {}", overrides.join("/"))
        }
        None => "未挂载 YAML 时按全局默认 + 控制台选择生效".to_string(),
    };
    let scope_all_empty = app.scope_index() == 2
        && app.working_config.rules.include.is_empty()
        && app.working_config.rules.annotations.is_empty();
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
                        .gap(px(8.))
                        .child(div().flex_1().min_w_0().child(field(&yaml_label)))
                        .child(
                            div()
                                .id("pick-yaml")
                                .when(!locked, |d| {
                                    d.cursor_pointer()
                                        .on_click(cx.listener(|app, _, _, cx| app.pick_config_yaml(cx)))
                                })
                                .child(badge(
                                    if app.busy.is_some() {
                                        "处理中…"
                                    } else {
                                        "挂载"
                                    },
                                    text(),
                                    panel_2(),
                                )),
                        )
                        .when(app.config_yaml.is_some(), |d| {
                            d.child(
                                div()
                                    .id("clear-yaml")
                                    .when(!locked, |d| {
                                        d.cursor_pointer()
                                            .on_click(cx.listener(|app, _, _, cx| app.clear_yaml(cx)))
                                    })
                                    .child(badge("清除", muted(), panel_2())),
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
                        .gap(px(8.))
                        .child(div().flex_1().min_w_0().child(field(&mapping_label)))
                        .child(
                            div()
                                .id("pick-mapping")
                                .when(!locked, |d| {
                                    d.cursor_pointer()
                                        .on_click(cx.listener(|app, _, _, cx| app.pick_r8_mapping(cx)))
                                })
                                .child(badge(
                                    if app.busy.is_some() {
                                        "处理中…"
                                    } else {
                                        "挂载"
                                    },
                                    text(),
                                    panel_2(),
                                )),
                        )
                        .when(app.r8_mapping_path.is_some(), |d| {
                            d.child(
                                div()
                                    .id("clear-mapping")
                                    .when(!locked, |d| {
                                        d.cursor_pointer().on_click(cx.listener(|app, _, _, cx| {
                                            app.r8_mapping_path = None;
                                            cx.notify();
                                        }))
                                    })
                                    .child(badge("清除", muted(), panel_2())),
                            )
                        }),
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
                        .flex_1()
                        .min_w_0()
                        .text_size(px(12.))
                        .text_color(rgb(if scope_all_empty { yellow() } else { muted() }))
                        .child(if scope_all_empty {
                            format!("{note} · scope=all 且规则为空 = 整包选中")
                        } else {
                            note
                        }),
                )
                .child(
                    div()
                        .id("open-rules-drawer")
                        .when(!locked, |d| {
                            d.cursor_pointer()
                                .on_click(cx.listener(|app, _, _, cx| app.toggle_rules_drawer(cx)))
                        })
                        .child(badge("规则编辑与预览", text(), panel_2())),
                ),
        )
}

fn strategy_row(
    app: &App,
    cx: &mut Context<App>,
    id: &'static str,
    on: bool,
    disabled: bool,
    label: &'static str,
) -> Stateful<Div> {
    let locked = app.is_form_locked();
    let mut row = div()
        .id(id)
        .flex()
        .flex_row()
        .items_center()
        .gap(px(8.))
        .child(toggle(on, disabled))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_size(px(12.))
                .text_color(rgb(if disabled { faint() } else { soft_text() }))
                .child(label),
        )
        .when(disabled, |d| {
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
    if !disabled && !locked {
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

pub fn render(app: &App, cx: &mut Context<App>) -> Stateful<Div> {
    let has_apk = app.apk.is_some();
    let locked = app.is_form_locked();
    let active_run = app.run_state.is_active_run();
    let scope_idx = app.scope_index();
    let steps = [
        (
            "Step 1: 导入应用文件",
            if has_apk {
                "[已完成]"
            } else {
                "[进行中]"
            },
        ),
        (
            "Step 2: 配置加固策略",
            if has_apk {
                "[进行中]"
            } else {
                "[待执行]"
            },
        ),
        ("Step 3: VMP 核心加固处理", "[待执行]"),
        ("Step 4: v2/v3 自动签名", "[待执行]"),
        ("Step 5: 安全审计与导出", "[待执行]"),
    ];
    let active_step = match app.run_state {
        RunState::Succeeded => 4,
        RunState::Running | RunState::Cancelling => match app.current_step {
            Some(4) => 3,
            Some(5) => 4,
            Some(_) => 2,
            None => 2,
        },
        _ if has_apk => 1,
        _ => 0,
    };
    let fraction = match app.run_state {
        RunState::Succeeded => 1.0,
        _ => app.current_step.map(|i| i as f32 / 6.0).unwrap_or(0.0),
    };
    let status = match app.run_state {
        RunState::Running => "加固中: runner 事件驱动",
        RunState::Cancelling => "取消中: 等待阶段边界停机",
        RunState::Confirming => "待确认: 请核对执行前汇总弹窗",
        RunState::Succeeded => "加固完成",
        RunState::Failed => "加固失败: 见日志",
        RunState::Cancelled => "已取消",
        RunState::Ready => "待执行: 配置签名后开始加固",
        RunState::Empty => "等待导入应用文件",
    };
    let elapsed = format!("已耗时: {}", format_elapsed(app.elapsed_duration()));
    let scopes = [
        ("core (核心推荐)", "排除 UI/AndroidX/Compose"),
        ("app (应用全量)", "本包全量，仅保留运行时"),
        ("all (自定义规则)", "按 YAML include/exclude"),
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
            if app.drag_over {
                "松开导入 APK"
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
    let start_idx = visible_logs.len().saturating_sub(200);

    div()
        .id("console-drop")
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .p(px(8.))
        .gap(px(6.))
        .on_drag_move(cx.listener(|app, event: &DragMoveEvent<ExternalPaths>, _, cx| {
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
                .h(px(40.))
                .flex_shrink_0()
                .flex()
                .flex_row()
                .rounded(px(8.))
                .bg(rgb(panel_2()))
                .overflow_hidden()
                .children(steps.into_iter().enumerate().map(|(i, (title, sub))| {
                    let active = i == active_step;
                    let done = i < active_step;
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(7.))
                        .px(px(16.))
                        .when(active, |d| d.bg(rgb(primary_container_soft())))
                        .child(
                            div()
                                .w(px(26.))
                                .h(px(26.))
                                .flex_shrink_0()
                                .rounded_full()
                                .border_1()
                                .border_color(rgb(if active {
                                    on_primary_container()
                                } else if done {
                                    text()
                                } else {
                                    faint()
                                }))
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_size(px(12.))
                                .text_color(rgb(if active {
                                    on_primary_container()
                                } else if done {
                                    text()
                                } else {
                                    faint()
                                }))
                                .child(if done { "✓" } else { "○" }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.))
                                .min_w_0()
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(if active {
                                            on_primary_container()
                                        } else if done {
                                            soft_text()
                                        } else {
                                            muted()
                                        }))
                                        .whitespace_nowrap()
                                        .child(title),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(rgb(if active {
                                            on_primary_container()
                                        } else {
                                            faint()
                                        }))
                                        .child(sub),
                                ),
                        )
                        .child(div().flex_1())
                        .when(i < 4, |d| {
                            d.child(div().text_size(px(12.)).text_color(rgb(faint())).child("›"))
                        })
                })),
        )
        // 依赖检测条
        .child(
            div()
                .h(px(30.))
                .flex_shrink_0()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(11.))
                .px(px(14.))
                .rounded(px(8.))
                .bg(rgb(panel_2()))
                .text_size(px(12.))
                .child(
                    div()
                        .text_color(rgb(muted()))
                        .child("○ 依赖检测: 桥接 DEX / native 库后台自动探测"),
                )
                .child(div().text_color(rgb(faint())).child("|"))
                .child(
                    div()
                        .text_color(rgb(if app.has_signing_material() {
                            green()
                        } else {
                            yellow()
                        }))
                        .child(if app.has_signing_material() {
                            "✓ 签名材料已配置"
                        } else {
                            "⚠ 签名材料未配置"
                        }),
                )
                .child(div().flex_1())
                .child(
                    div()
                        .text_color(rgb(faint()))
                        .child("进程内 shield-runner · 不套壳 CLI"),
                ),
        )
        // 双栏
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
                        .child(
                            card()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(7.))
                                .when(app.drag_over, |d| {
                                    d.border_2()
                                        .border_color(rgb(blue()))
                                        .bg(rgb(primary_container_soft()))
                                })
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
                                            if app.drag_over { blue() } else { muted() },
                                            20.,
                                        )),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_col()
                                        .gap(px(4.))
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
                                                .text_size(px(12.))
                                                .text_color(rgb(muted()))
                                                .child(apk_sub),
                                        ),
                                )
                                .child(
                                    div()
                                        .id("pick-apk")
                                        .px(px(14.))
                                        .py(px(8.))
                                        .rounded_full()
                                        .border_1()
                                        .border_color(rgb(border()))
                                        .bg(rgb(panel_2()))
                                        .text_size(px(12.))
                                        .when(!locked, |d| {
                                            d.cursor_pointer()
                                                .hover(|s| s.bg(rgb(selected())))
                                                .on_click(cx.listener(|app, _, _, cx| app.pick_apk(cx)))
                                        })
                                        .child(if has_apk { "更换文件" } else { "选择 APK" }),
                                )
                                .child(
                                    div()
                                        .id("check-config")
                                        .px(px(14.))
                                        .py(px(8.))
                                        .rounded_full()
                                        .border_1()
                                        .border_color(rgb(border()))
                                        .bg(rgb(panel_2()))
                                        .text_size(px(12.))
                                        .cursor_pointer()
                                        .hover(|s| s.bg(rgb(selected())))
                                        .on_click(
                                            cx.listener(|app, _, _, cx| app.check_config(cx)),
                                        )
                                        .child(if app.busy.is_some() {
                                            "检查中…"
                                        } else {
                                            "配置检查"
                                        }),
                                ),
                        )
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
                                            .gap(px(5.))
                                            .p(px(8.))
                                            .rounded(px(12.))
                                            .border_2()
                                            .border_color(rgb(if sel { blue() } else { border() }))
                                            .when(sel, |d| d.bg(rgb(primary_container_soft())))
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
                                                            .child(t),
                                                    )
                                                    .when(sel, |d| {
                                                        d.child(
                                                            div()
                                                                .text_color(rgb(blue_bright()))
                                                                .child("✓"),
                                                        )
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(12.))
                                                    .text_color(rgb(muted()))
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
                                            .child("报告摘要（三桶口径）"),
                                    )
                                    .children(app.report_lines.iter().map(|line| {
                                        div()
                                            .text_size(px(12.))
                                            .text_color(rgb(soft_text()))
                                            .child(line.clone())
                                    })),
                            )
                        })
                        .child(
                            card()
                                .flex()
                                .flex_col()
                                .gap(px(4.))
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
                        .child(
                            card()
                                .flex()
                                .flex_col()
                                .gap(px(5.))
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(7.))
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
                                                    div()
                                                        .id(SharedString::from(format!(
                                                            "sign-mode-{i}"
                                                        )))
                                                        .px(px(10.))
                                                        .py(px(5.))
                                                        .rounded_full()
                                                        .border_1()
                                                        .border_color(rgb(if sel {
                                                            blue_bright()
                                                        } else {
                                                            border()
                                                        }))
                                                        .when(sel, |d| d.bg(rgb(selected())))
                                                        .text_size(px(12.))
                                                        .when(!locked, |d| {
                                                            d.cursor_pointer().on_click(
                                                                cx.listener(move |app, _, _, cx| {
                                                                    app.sign_mode = i;
                                                                    cx.notify();
                                                                }),
                                                            )
                                                        })
                                                        .child(label)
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
                                        .gap(px(8.))
                                        .text_size(px(12.))
                                        .child(
                                            div()
                                                .text_color(rgb(faint()))
                                                .child("V2+V3 · 16KB 对齐"),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .text_color(rgb(muted()))
                                                .child(match (&app.output_path, &app.output_dir) {
                                                    (Some(path), _) => {
                                                        format!(
                                                            "输出路径: {}",
                                                            backend::file_name(path)
                                                        )
                                                    }
                                                    (None, Some(dir)) => format!(
                                                        "输出目录: {}（档案）",
                                                        dir.display()
                                                    ),
                                                    (None, None) => {
                                                        "输出路径: <输入>-protected.apk".into()
                                                    }
                                                }),
                                        )
                                        .child(
                                            div()
                                                .id("pick-output-dir")
                                                .when(!locked, |d| {
                                                    d.cursor_pointer().on_click(cx.listener(
                                                        |app, _, _, cx| app.pick_output_dir(cx),
                                                    ))
                                                })
                                                .child(badge("选输出目录", text(), panel_2())),
                                        )
                                        .when(app.output_dir.is_some(), |d| {
                                            d.child(
                                                div()
                                                    .id("clear-output-dir")
                                                    .when(!locked, |d| {
                                                        d.cursor_pointer().on_click(cx.listener(
                                                            |app, _, _, cx| {
                                                                app.output_dir = None;
                                                                cx.notify();
                                                            },
                                                        ))
                                                    })
                                                    .child(badge("清除", text(), panel_2())),
                                            )
                                        }),
                                ),
                        ),
                )
                // 右：执行与监控
                .child(
                    div()
                        .w(px(398.))
                        .flex_shrink_0()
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
                        .child(
                            card()
                                .flex_1()
                                .min_h_0()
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
                                                .flex()
                                                .flex_col()
                                                .gap(px(5.))
                                                .child(
                                                    div()
                                                        .text_size(px(30.))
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
                                                        .child(format!(
                                                            "{elapsed} | 预计剩余: --:--（无校准数据）"
                                                        )),
                                                ),
                                        ),
                                )
                                .child(div().h(px(1.)).bg(rgb(border())))
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(9.))
                                        .text_size(px(12.))
                                        .children(PipelineStep::ALL.iter().enumerate().map(
                                            |(i, step)| {
                                                let (mark, tag, color) = match app.current_step {
                                                    Some(cur) if i < cur => {
                                                        ("✓", "[已完成]", green())
                                                    }
                                                    Some(cur) if i == cur => {
                                                        ("●", "[RUNNING]", blue_bright())
                                                    }
                                                    _ => ("○", "[等待中]", faint()),
                                                };
                                                div()
                                                    .flex()
                                                    .flex_row()
                                                    .gap(px(8.))
                                                    .child(div().text_color(rgb(color)).child(mark))
                                                    .child(
                                                        div()
                                                            .text_color(rgb(muted()))
                                                            .child(format!(
                                                                "{tag} {}",
                                                                step.label()
                                                            )),
                                                    )
                                            },
                                        )),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .gap(px(6.))
                                        .child(
                                            div()
                                                .id("log-filter-all")
                                                .cursor_pointer()
                                                .on_click(cx.listener(|app, _, _, cx| {
                                                    app.log_warn_only = false;
                                                    cx.notify();
                                                }))
                                                .child(badge(
                                                    &format!("全部 {}", app.logs.len()),
                                                    if app.log_warn_only {
                                                        muted()
                                                    } else {
                                                        on_secondary_container()
                                                    },
                                                    if app.log_warn_only {
                                                        panel_2()
                                                    } else {
                                                        selected()
                                                    },
                                                )),
                                        )
                                        .child(
                                            div()
                                                .id("log-filter-warn")
                                                .cursor_pointer()
                                                .on_click(cx.listener(|app, _, _, cx| {
                                                    app.log_warn_only = true;
                                                    cx.notify();
                                                }))
                                                .child(badge(
                                                    &format!("警告 {warn_count}"),
                                                    if app.log_warn_only {
                                                        on_secondary_container()
                                                    } else {
                                                        yellow()
                                                    },
                                                    if app.log_warn_only {
                                                        selected()
                                                    } else {
                                                        panel_2()
                                                    },
                                                )),
                                        ),
                                )
                                .child(
                                    div()
                                        .id("console-log-scroll")
                                        .track_scroll(&app.log_scroll)
                                        .overflow_y_scroll()
                                        .flex_1()
                                        .min_h_0()
                                        .rounded(px(8.))
                                        .border_1()
                                        .border_color(rgb(border()))
                                        .bg(rgb(inset()))
                                        .p(px(12.))
                                        .flex()
                                        .flex_col()
                                        .gap(px(4.))
                                        .text_size(px(12.))
                                        .children(visible_logs[start_idx..].iter().map(|entry| {
                                            let selected_row =
                                                app.selected_log_seq == Some(entry.seq);
                                            let seq = entry.seq;
                                            div()
                                                .id(("log-entry", seq))
                                                .rounded(px(4.))
                                                .px(px(4.))
                                                .when(selected_row, |d| {
                                                    d.bg(rgb(theme::selected()))
                                                })
                                                .text_color(rgb(if entry.warn {
                                                    yellow()
                                                } else {
                                                    muted()
                                                }))
                                                .whitespace_nowrap()
                                                .overflow_hidden()
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |app, _, _, cx| {
                                                    app.selected_log_seq = Some(seq);
                                                    cx.notify();
                                                }))
                                                .child(format!(
                                                    "[{}] {}",
                                                    if entry.warn { "WARN" } else { "INFO" },
                                                    entry.message
                                                ))
                                        })),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .flex_wrap()
                                        .gap(px(8.))
                                        .child(badge(
                                            app.result
                                                .as_deref()
                                                .unwrap_or("自有代码虚拟化率: — · 载荷体积: —"),
                                            muted(),
                                            panel_2(),
                                        )),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .flex_wrap()
                                        .items_center()
                                        .gap(px(7.))
                                        .child(
                                            div()
                                                .id("start-protect")
                                                .px(px(18.))
                                                .py(px(10.))
                                                .rounded_full()
                                                .bg(rgb(if has_apk && !locked {
                                                    blue()
                                                } else {
                                                    disabled_blue()
                                                }))
                                                .when(!locked, |d| {
                                                    d.cursor_pointer().on_click(cx.listener(
                                                        |app, _, window, cx| app.start(window, cx),
                                                    ))
                                                })
                                                .text_size(px(12.))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(rgb(if has_apk && !locked {
                                                    on_blue()
                                                } else {
                                                    muted()
                                                }))
                                                .child(if active_run {
                                                    "加固中…"
                                                } else {
                                                    "开始加固"
                                                }),
                                        )
                                        .child(
                                            div()
                                                .id("cancel-protect")
                                                .px(px(14.))
                                                .py(px(10.))
                                                .rounded_full()
                                                .border_1()
                                                .border_color(rgb(if active_run {
                                                    error()
                                                } else {
                                                    border()
                                                }))
                                                .text_size(px(12.))
                                                .text_color(rgb(if active_run {
                                                    error()
                                                } else {
                                                    faint()
                                                }))
                                                .when(active_run, |d| {
                                                    d.cursor_pointer().on_click(cx.listener(
                                                        |app, _, _, cx| app.cancel_run(cx),
                                                    ))
                                                })
                                                .child("终止加固"),
                                        )
                                        .child(
                                            div()
                                                .id("view-report")
                                                .px(px(14.))
                                                .py(px(10.))
                                                .rounded_full()
                                                .bg(rgb(selected()))
                                                .text_color(rgb(on_secondary_container()))
                                                .text_size(px(12.))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|app, _, _, cx| {
                                                    app.view_report(cx)
                                                }))
                                                .child(if app.busy.is_some() {
                                                    "读取中…"
                                                } else {
                                                    "查看报告"
                                                }),
                                        )
                                        .when(app.output_path.is_some(), |d| {
                                            d.child(
                                                div()
                                                    .id("send-to-inspect")
                                                    .px(px(12.))
                                                    .py(px(10.))
                                                    .rounded_full()
                                                    .border_1()
                                                    .border_color(rgb(border()))
                                                    .bg(rgb(panel_2()))
                                                    .text_size(px(12.))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|app, _, _, cx| {
                                                        if let Some(path) = app.output_path.clone()
                                                        {
                                                            app.send_to_inspect(path, cx);
                                                        }
                                                    }))
                                                    .child("送去审计"),
                                            )
                                        }),
                                ),
                        ),
                ),
        )
}
