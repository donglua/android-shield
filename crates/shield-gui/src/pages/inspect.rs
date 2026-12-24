//! 独立「检查与审计（Inspect & Verify）」工作台页：
//! 支持整页拖放 `.apk`、严格 16KB 开关、预期叶子证书 SHA-256 校验，
//! 并以 4 张结构化卡片 + 可折叠原始输出呈现签名、APK/DEX 结构、SHLD 载荷与 64 位 ELF 审计结果。

use gpui_kit::component::input::Input;
use gpui_kit::*;

use crate::backend::{self, ElfAuditRow, InspectReportView, ParsedInspect};
use crate::state::App;
use crate::theme;
use crate::widgets::{badge, card, icon, path_field, pill_button, toggle, ButtonVariant, WhenExt};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ElfRowStatus {
    Ok,
    Findings,
    AuditFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AlignmentView<'a> {
    Ok { from_inspect: bool },
    Issues { from_inspect: bool, issues: &'a [String] },
    Unknown,
}

pub(crate) fn inspect_button_label(running: bool, has_report: bool) -> &'static str {
    if running {
        "检查中…"
    } else if has_report {
        "重新检查与验签"
    } else {
        "检查与验签"
    }
}

pub(crate) fn payload_is_non_stored(summary: &str) -> bool {
    summary.contains("bytes,") && !summary.contains(", Stored)")
}

pub(crate) fn payload_is_invalid_container(summary: &str) -> bool {
    summary == "not a SHLD container"
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifyCountsDisplay {
    pub v2_signers: String,
    pub v3_signers: String,
    pub cert_count: String,
    pub known: bool,
}

pub(crate) fn resolve_verify_counts(report: &InspectReportView) -> VerifyCountsDisplay {
    if report.verify_raw.is_ok() {
        let verify = &report.parsed_verify;
        VerifyCountsDisplay {
            v2_signers: verify
                .v2_signers
                .map(|n| n.to_string())
                .unwrap_or_else(|| "—".into()),
            v3_signers: verify
                .v3_signers
                .map(|n| n.to_string())
                .unwrap_or_else(|| "—".into()),
            cert_count: verify.cert_sha256.len().to_string(),
            known: verify.v2_signers.is_some() && verify.v3_signers.is_some(),
        }
    } else {
        VerifyCountsDisplay {
            v2_signers: "—".into(),
            v3_signers: "—".into(),
            cert_count: "—".into(),
            known: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StructureView {
    pub is_split: Option<bool>,
    pub signing_block_present: Option<bool>,
    pub entries_label: String,
    pub entries_known: bool,
    pub dex_count_label: String,
    pub abi_count_label: String,
    pub abis_known: bool,
}

pub(crate) fn resolve_structure_view(report: &InspectReportView) -> StructureView {
    let summary = &report.summary;
    let insp = report.parsed_inspect.as_ref();
    let has_clean_summary = summary.parse_error.is_none();

    let is_split = has_clean_summary.then_some(summary.is_split);
    let signing_block_present = insp
        .map(|i| i.signing_block_present)
        .or_else(|| has_clean_summary.then_some(summary.has_signing_block));
    let entries = insp.and_then(|i| i.entries);
    let dex_count = insp
        .map(|i| i.dex_files.len())
        .or_else(|| has_clean_summary.then_some(summary.dex_count));
    let abis_known = insp.is_some() || has_clean_summary;
    let abi_count = insp
        .map(|i| i.abis.len())
        .or_else(|| has_clean_summary.then_some(summary.abis.len()));

    StructureView {
        is_split,
        signing_block_present,
        entries_label: entries
            .map(|n| n.to_string())
            .unwrap_or_else(|| "—".into()),
        entries_known: entries.is_some(),
        dex_count_label: dex_count
            .map(|n| n.to_string())
            .unwrap_or_else(|| "—".into()),
        abi_count_label: abi_count
            .map(|n| n.to_string())
            .unwrap_or_else(|| "—".into()),
        abis_known,
    }
}

pub(crate) fn resolve_alignment_view(report: &InspectReportView) -> AlignmentView<'_> {
    if report.verify_raw.is_ok() {
        let verify = &report.parsed_verify;
        if verify.alignment_ok && verify.alignment_issues.is_empty() {
            AlignmentView::Ok {
                from_inspect: false,
            }
        } else {
            AlignmentView::Issues {
                from_inspect: false,
                issues: &verify.alignment_issues,
            }
        }
    } else if let Some(insp) = &report.parsed_inspect {
        if insp.alignment_ok && insp.alignment_issues.is_empty() {
            AlignmentView::Ok { from_inspect: true }
        } else {
            AlignmentView::Issues {
                from_inspect: true,
                issues: &insp.alignment_issues,
            }
        }
    } else {
        AlignmentView::Unknown
    }
}

pub(crate) fn classify_elf_row(row: &ElfAuditRow) -> (ElfRowStatus, &'static str) {
    if row.ok {
        (ElfRowStatus::Ok, "通过")
    } else if row.detail.starts_with("audit failed:") {
        (ElfRowStatus::AuditFailed, "审计失败")
    } else {
        (ElfRowStatus::Findings, "异常")
    }
}

pub(crate) fn format_combined_raw(report: &InspectReportView) -> String {
    let (inspect_header, inspect_body) = match &report.inspect_raw {
        Ok(s) => ("=== inspect ===", s.as_str()),
        Err(s) => ("=== inspect (错误) ===", s.as_str()),
    };
    let (verify_header, verify_body) = match &report.verify_raw {
        Ok(s) => ("=== verify ===", s.as_str()),
        Err(s) => ("=== verify (错误) ===", s.as_str()),
    };
    format!("{inspect_header}\n{inspect_body}\n\n{verify_header}\n{verify_body}")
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

fn chip(text: impl Into<String>) -> Div {
    div()
        .px(px(8.))
        .py(px(3.))
        .rounded(px(6.))
        .border_1()
        .border_color(rgb(theme::border()))
        .bg(rgb(theme::panel_2()))
        .text_size(px(11.))
        .text_color(rgb(theme::soft_text()))
        .child(text.into())
}

fn kv_stat(label: &'static str, value: impl Into<String>, value_color: u32) -> Div {
    div()
        .min_w(px(112.))
        .px(px(10.))
        .py(px(6.))
        .rounded(px(8.))
        .border_1()
        .border_color(rgb(theme::border()))
        .bg(rgb(theme::inset()))
        .flex()
        .flex_col()
        .gap(px(2.))
        .child(
            div()
                .text_size(px(11.))
                .text_color(rgb(theme::faint()))
                .child(label),
        )
        .child(
            div()
                .text_size(px(12.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(value_color))
                .child(value.into()),
        )
}

fn card_verify(report: &InspectReportView, cx: &mut Context<App>) -> Div {
    let verify = &report.parsed_verify;
    let alignment = resolve_alignment_view(report);
    let (align_label, align_fg, align_bg) = match alignment {
        AlignmentView::Ok { from_inspect: false } => (
            "16KB/ZIP 对齐通过",
            theme::on_success_container(),
            theme::success_container(),
        ),
        AlignmentView::Ok { from_inspect: true } => (
            "对齐通过（来自 inspect）",
            theme::on_success_container(),
            theme::success_container(),
        ),
        AlignmentView::Issues { issues, .. } if !issues.is_empty() => (
            "对齐存在违规",
            theme::on_warning_container(),
            theme::warning_container(),
        ),
        AlignmentView::Issues { .. } | AlignmentView::Unknown => (
            "对齐状态未知",
            theme::muted(),
            theme::panel_2(),
        ),
    };
    let alignment_issues: &[String] = match alignment {
        AlignmentView::Issues { issues, .. } => issues,
        _ => &[],
    };
    let alignment_from_inspect = matches!(alignment, AlignmentView::Issues { from_inspect: true, .. });
    let verify_counts = resolve_verify_counts(report);
    let verify_count_color = if verify_counts.known {
        theme::text()
    } else {
        theme::muted()
    };
    let report_name = backend::file_name(&report.path);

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
                        .child("1. 签名与对齐结论"),
                )
                .child(badge(
                    if verify.ok { "验签通过" } else { "验签失败" },
                    if verify.ok {
                        theme::on_success_container()
                    } else {
                        theme::on_error_container()
                    },
                    if verify.ok {
                        theme::success_container()
                    } else {
                        theme::error_container()
                    },
                ))
                .child(badge(align_label, align_fg, align_bg))
                .child(div().flex_1())
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(rgb(theme::faint()))
                        .child(format!("报告对象: {report_name}")),
                ),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap(px(8.))
                .child(kv_stat("v2 signers", verify_counts.v2_signers, verify_count_color))
                .child(kv_stat("v3 signers", verify_counts.v3_signers, verify_count_color))
                .child(kv_stat(
                    "叶子证书数量",
                    verify_counts.cert_count,
                    verify_count_color,
                )),
        )
        .when(!verify.cert_sha256.is_empty(), |d| {
            d.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(rgb(theme::muted()))
                            .child("叶子证书 SHA-256"),
                    )
                    .children(verify.cert_sha256.iter().enumerate().map(|(i, digest)| {
                        let copy_val = digest.clone();
                        div()
                            .px(px(9.))
                            .py(px(5.))
                            .rounded(px(8.))
                            .border_1()
                            .border_color(rgb(theme::border()))
                            .bg(rgb(theme::inset()))
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(11.))
                                    .text_color(rgb(theme::soft_text()))
                                    .child(digest.clone()),
                            )
                            .child(
                                compact_pill(
                                    SharedString::from(format!("inspect-copy-cert-{i}")),
                                    "复制指纹",
                                    ButtonVariant::Outlined,
                                    false,
                                )
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        copy_val.clone(),
                                    ));
                                    app.show_toast("已复制证书指纹", cx);
                                })),
                            )
                    })),
            )
        })
        .when(!alignment_issues.is_empty(), |d| {
            d.child(
                div()
                    .px(px(9.))
                    .py(px(6.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(theme::yellow()))
                    .bg(rgb(theme::warning_container()))
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .text_size(px(11.))
                    .text_color(rgb(theme::on_warning_container()))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(if alignment_from_inspect {
                                "对齐违规项（来自 inspect）"
                            } else {
                                "对齐违规项"
                            }),
                    )
                    .children(alignment_issues.iter().map(|item| div().child(format!("• {item}")))),
            )
        })
        .when(verify.error.is_some(), |d| {
            let err = verify.error.clone().unwrap_or_default();
            d.child(
                div()
                    .px(px(9.))
                    .py(px(6.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(theme::error()))
                    .bg(rgb(theme::error_container()))
                    .text_size(px(11.))
                    .text_color(rgb(theme::on_error_container()))
                    .child(format!("验签失败: {err}")),
            )
        })
        .when(report.inspect_raw.is_err(), |d| {
            let err = report
                .inspect_raw
                .as_ref()
                .err()
                .cloned()
                .unwrap_or_default();
            d.child(
                div()
                    .px(px(9.))
                    .py(px(6.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(theme::error()))
                    .bg(rgb(theme::error_container()))
                    .text_size(px(11.))
                    .text_color(rgb(theme::on_error_container()))
                    .child(format!("结构解析失败: {err}")),
            )
        })
}

fn card_structure(report: &InspectReportView) -> Div {
    let summary = &report.summary;
    let insp = report.parsed_inspect.as_ref();
    let structure = resolve_structure_view(report);
    let dex_files: Vec<String> = match insp {
        Some(i) => i.dex_files.clone(),
        None => Vec::new(),
    };
    let abis: &[String] = match insp {
        Some(i) => &i.abis,
        None => &summary.abis,
    };
    let (signing_badge_text, signing_badge_color, signing_stat_text) =
        match structure.signing_block_present {
            Some(true) => ("签名块: 存在", theme::green(), "存在"),
            Some(false) => ("签名块: 缺失", theme::yellow(), "缺失"),
            None => ("签名块: 未知", theme::muted(), "未知"),
        };
    let (split_text, split_color) = match structure.is_split {
        Some(true) => ("是", theme::yellow()),
        Some(false) => ("否", theme::text()),
        None => ("未知", theme::muted()),
    };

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
                        .child("2. APK 与 DEX 结构"),
                )
                .when(structure.is_split == Some(true), |d| {
                    d.child(badge(
                        "Split APK",
                        theme::on_warning_container(),
                        theme::warning_container(),
                    ))
                })
                .child(badge(
                    signing_badge_text,
                    signing_badge_color,
                    theme::panel_2(),
                )),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap(px(8.))
                .child(kv_stat(
                    "包名",
                    summary.package_name.as_deref().unwrap_or("未知"),
                    if summary.package_name.is_some() {
                        theme::text()
                    } else {
                        theme::muted()
                    },
                ))
                .child(kv_stat(
                    "minSdk",
                    summary
                        .min_sdk
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "未知".into()),
                    if summary.min_sdk.is_some() {
                        theme::text()
                    } else {
                        theme::muted()
                    },
                ))
                .child(kv_stat("Split APK", split_text, split_color))
                .child(kv_stat(
                    "条目总数",
                    structure.entries_label,
                    if structure.entries_known {
                        theme::text()
                    } else {
                        theme::muted()
                    },
                ))
                .child(kv_stat("签名块状态", signing_stat_text, signing_badge_color)),
        )
        .when(summary.parse_error.is_some(), |d| {
            let err = summary.parse_error.clone().unwrap_or_default();
            d.child(
                div()
                    .px(px(9.))
                    .py(px(6.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(theme::error()))
                    .bg(rgb(theme::error_container()))
                    .text_size(px(11.))
                    .text_color(rgb(theme::on_error_container()))
                    .child(format!("Manifest / ZIP 解析提示: {err}")),
            )
        })
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.))
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(rgb(theme::muted()))
                        .child(format!("DEX 文件列表 ({})", structure.dex_count_label)),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap(px(6.))
                        .when(!dex_files.is_empty(), |d| {
                            d.children(dex_files.into_iter().map(chip))
                        })
                        .when(insp.is_some() && insp.is_some_and(|i| i.dex_files.is_empty()), |d| {
                            d.child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(theme::faint()))
                                    .child("未检测到 classes*.dex"),
                            )
                        })
                        .when(insp.is_none() && summary.parse_error.is_none(), |d| {
                            d.child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(theme::faint()))
                                    .child(format!(
                                        "未获取完整列表（摘要计数 {} 个 DEX）",
                                        summary.dex_count
                                    )),
                            )
                        })
                        .when(insp.is_none() && summary.parse_error.is_some(), |d| {
                            d.child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(theme::muted()))
                                    .child("结构解析失败，无法获取 DEX 列表。"),
                            )
                        }),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.))
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(rgb(theme::muted()))
                        .child(format!("原生 ABI ({})", structure.abi_count_label)),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap(px(6.))
                        .when(structure.abis_known && !abis.is_empty(), |d| {
                            d.children(abis.iter().cloned().map(chip))
                        })
                        .when(structure.abis_known && abis.is_empty(), |d| {
                            d.child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(theme::faint()))
                                    .child("无原生 ABI"),
                            )
                        })
                        .when(!structure.abis_known, |d| {
                            d.child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(theme::muted()))
                                    .child("结构解析失败，无法获取 ABI 列表。"),
                            )
                        }),
                ),
        )
}

fn card_shld_payload(report: &InspectReportView) -> Div {
    let insp: Option<&ParsedInspect> = report.parsed_inspect.as_ref();
    let has_payload = match insp {
        Some(i) => {
            i.payload_summary.is_some()
                || !i.shld_sections.is_empty()
                || i.shld_version.is_some()
        }
        None => report.summary.has_existing_payload,
    };

    if insp.is_none() && report.summary.parse_error.is_some() {
        return card()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .text_size(px(12.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("3. SHLD 载荷与区段明细"),
            )
            .child(badge(
                "载荷状态未知（结构解析失败）",
                theme::muted(),
                theme::panel_2(),
            ));
    }

    if !has_payload {
        return card()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .text_size(px(12.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("3. SHLD 载荷与区段明细"),
            )
            .child(badge(
                "未检测到 SHLD 载荷（未加固 APK）",
                theme::muted(),
                theme::panel_2(),
            ));
    }

    let payload_summary = insp.and_then(|i| i.payload_summary.as_deref());
    let warnings = insp.map(|i| i.warnings.as_slice()).unwrap_or(&[]);
    let non_stored = payload_summary.is_some_and(payload_is_non_stored);
    let invalid_container = payload_summary.is_some_and(payload_is_invalid_container)
        || warnings.iter().any(|w| w.contains("not a SHLD container"));
    let shld_version = insp.and_then(|i| i.shld_version);
    let section_count = insp.and_then(|i| i.shld_section_count);
    let encrypted_dex_sections = insp.and_then(|i| i.encrypted_dex_sections);
    let sections = insp.map(|i| i.shld_sections.as_slice()).unwrap_or(&[]);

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
                        .child("3. SHLD 载荷与区段明细"),
                )
                .when(non_stored, |d| {
                    d.child(badge(
                        "⚠ 非 STORED（mmap 将失败）",
                        theme::on_warning_container(),
                        theme::warning_container(),
                    ))
                })
                .when(invalid_container, |d| {
                    d.child(badge(
                        "⚠ 非 SHLD 容器",
                        theme::on_warning_container(),
                        theme::warning_container(),
                    ))
                })
                .when(!non_stored && !invalid_container && !warnings.is_empty(), |d| {
                    d.child(badge(
                        "⚠ 存在载荷告警",
                        theme::on_warning_container(),
                        theme::warning_container(),
                    ))
                })
                .when(
                    payload_summary.is_some()
                        && !non_stored
                        && !invalid_container
                        && warnings.is_empty(),
                    |d| {
                        d.child(badge(
                            "STORED",
                            theme::on_success_container(),
                            theme::success_container(),
                        ))
                    },
                )
                .when(
                    payload_summary.is_none()
                        && !invalid_container
                        && warnings.is_empty(),
                    |d| d.child(badge("压缩方式未知", theme::muted(), theme::panel_2())),
                ),
        )
        .when(payload_summary.is_some(), |d| {
            d.child(
                div()
                    .px(px(9.))
                    .py(px(6.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(theme::border()))
                    .bg(rgb(theme::inset()))
                    .text_size(px(11.))
                    .text_color(rgb(if non_stored || invalid_container {
                        theme::yellow()
                    } else {
                        theme::soft_text()
                    }))
                    .child(payload_summary.unwrap_or_default().to_string()),
            )
        })
        .when(!warnings.is_empty(), |d| {
            d.child(
                div()
                    .px(px(9.))
                    .py(px(6.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(theme::yellow()))
                    .bg(rgb(theme::warning_container()))
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .text_size(px(11.))
                    .text_color(rgb(theme::on_warning_container()))
                    .children(warnings.iter().map(|w| div().child(format!("• {w}")))),
            )
        })
        .when(
            shld_version.is_some() || section_count.is_some() || encrypted_dex_sections.is_some(),
            |d| {
                d.child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap(px(8.))
                        .when(shld_version.is_some(), |row| {
                            row.child(kv_stat(
                                "SHLD 版本",
                                format!("v{}", shld_version.unwrap_or(0)),
                                theme::text(),
                            ))
                        })
                        .when(section_count.is_some(), |row| {
                            row.child(kv_stat(
                                "目录区段数",
                                section_count.unwrap_or(0).to_string(),
                                theme::text(),
                            ))
                        })
                        .when(encrypted_dex_sections.is_some(), |row| {
                            row.child(kv_stat(
                                "加密 DEX 区段",
                                encrypted_dex_sections.unwrap_or(0).to_string(),
                                theme::text(),
                            ))
                        }),
                )
            },
        )
        .when(!sections.is_empty(), |d| {
            d.child(
                div()
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(theme::border()))
                    .bg(rgb(theme::inset()))
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .px(px(10.))
                            .py(px(6.))
                            .bg(rgb(theme::panel_2()))
                            .border_b_1()
                            .border_color(rgb(theme::border()))
                            .flex()
                            .flex_row()
                            .gap(px(8.))
                            .text_size(px(11.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(theme::muted()))
                            .child(div().w(px(96.)).child("类型"))
                            .child(div().w(px(72.)).child("Crypto"))
                            .child(div().flex_1().min_w_0().child("Offset"))
                            .child(div().flex_1().min_w_0().child("Raw (B)"))
                            .child(div().flex_1().min_w_0().child("Enc (B)")),
                    )
                    .children(sections.iter().enumerate().map(|(i, sec)| {
                        div()
                            .px(px(10.))
                            .py(px(5.))
                            .when(i > 0, |row| {
                                row.border_t_1().border_color(theme::rgba_pick(theme::border(), 0x60))
                            })
                            .flex()
                            .flex_row()
                            .gap(px(8.))
                            .text_size(px(11.))
                            .text_color(rgb(theme::soft_text()))
                            .child(div().w(px(96.)).child(sec.section_type.clone()))
                            .child(div().w(px(72.)).child(sec.crypto.clone()))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(sec.offset.map(|v| v.to_string()).unwrap_or_else(|| "—".into())),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(sec.raw_size.map(|v| v.to_string()).unwrap_or_else(|| "—".into())),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(sec.enc_size.map(|v| v.to_string()).unwrap_or_else(|| "—".into())),
                            )
                    })),
            )
        })
        .when(sections.is_empty(), |d| {
            d.child(
                div()
                    .text_size(px(11.))
                    .text_color(rgb(theme::faint()))
                    .child(if non_stored {
                        "载荷未以 STORED 方式存储，跳过 SHLD 头与区段目录解析。"
                    } else if invalid_container {
                        "载荷头部不符合 SHLD 容器格式，无区段明细可展示。"
                    } else if insp.is_none() {
                        "结构解析失败，无区段明细可展示。"
                    } else {
                        "SHLD 容器未包含区段目录项。"
                    }),
            )
        })
}

fn card_elf_audit(report: &InspectReportView) -> Div {
    let rows = report
        .parsed_inspect
        .as_ref()
        .map(|i| i.elf_rows.as_slice())
        .unwrap_or(&[]);
    let fail_count = rows.iter().filter(|r| !r.ok).count();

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
                        .child("4. 64 位 ELF 16KB 审计"),
                )
                .when(!rows.is_empty() && fail_count == 0, |d| {
                    d.child(badge(
                        &format!("全部通过 ({})", rows.len()),
                        theme::on_success_container(),
                        theme::success_container(),
                    ))
                })
                .when(fail_count > 0, |d| {
                    d.child(badge(
                        &format!("发现问题 ({fail_count}/{})", rows.len()),
                        theme::on_warning_container(),
                        theme::warning_container(),
                    ))
                }),
        )
        .when(rows.is_empty(), |d| {
            d.child(
                div()
                    .text_size(px(11.))
                    .text_color(rgb(theme::muted()))
                    .child(if report.parsed_inspect.is_none() {
                        "结构解析失败，无法执行 64 位 ELF 16KB 审计。"
                    } else {
                        "未发现 64 位 STORED .so 条目，无需执行 16KB ELF 审计。"
                    }),
            )
        })
        .when(!rows.is_empty(), |d| {
            d.child(
                div()
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(theme::border()))
                    .bg(rgb(theme::inset()))
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .children(rows.iter().enumerate().map(|(i, row)| {
                        let (status, label) = classify_elf_row(row);
                        let (fg, bg) = match status {
                            ElfRowStatus::Ok => {
                                (theme::on_success_container(), theme::success_container())
                            }
                            ElfRowStatus::Findings => {
                                (theme::on_warning_container(), theme::warning_container())
                            }
                            ElfRowStatus::AuditFailed => {
                                (theme::on_error_container(), theme::error_container())
                            }
                        };
                        let detail_color = match status {
                            ElfRowStatus::AuditFailed => theme::error(),
                            _ => theme::yellow(),
                        };
                        div()
                            .px(px(10.))
                            .py(px(6.))
                            .when(i > 0, |el| {
                                el.border_t_1().border_color(theme::rgba_pick(theme::border(), 0x60))
                            })
                            .flex()
                            .flex_col()
                            .gap(px(3.))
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
                                            .text_size(px(11.))
                                            .text_color(rgb(theme::soft_text()))
                                            .child(row.entry.clone()),
                                    )
                                    .child(badge(label, fg, bg)),
                            )
                            .when(!row.ok && !row.detail.is_empty(), |el| {
                                el.child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(rgb(detail_color))
                                        .child(row.detail.clone()),
                                )
                            })
                    })),
            )
        })
}

fn card_raw_output(report: &InspectReportView, show_raw: bool, cx: &mut Context<App>) -> Div {
    let raw = format_combined_raw(report);
    let raw_for_copy = raw.clone();

    card()
        .flex()
        .flex_col()
        .gap(px(8.))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.))
                .child(
                    div()
                        .text_size(px(12.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("原始输出"),
                )
                .child(div().flex_1())
                .child(
                    compact_pill(
                        "inspect-copy-raw",
                        "复制原始输出",
                        ButtonVariant::Outlined,
                        false,
                    )
                    .on_click(cx.listener(move |app, _, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(raw_for_copy.clone()));
                        app.show_toast("已复制原始输出", cx);
                    })),
                )
                .child(
                    compact_pill(
                        "inspect-toggle-raw",
                        if show_raw {
                            "收起原始文本"
                        } else {
                            "展开原始文本"
                        },
                        ButtonVariant::Tonal,
                        false,
                    )
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.inspect.show_raw = !app.inspect.show_raw;
                        cx.notify();
                    })),
                ),
        )
        .when(show_raw, |d| {
            d.child(
                div()
                    .id("inspect-raw-scroll")
                    .overflow_y_scroll()
                    .max_h(px(300.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(theme::border()))
                    .bg(rgb(theme::inset()))
                    .p(px(10.))
                    .text_size(px(11.))
                    .text_color(rgb(theme::soft_text()))
                    .child(raw),
            )
        })
}

pub fn render(app: &App, cx: &mut Context<App>) -> Stateful<Div> {
    let inspect = &app.inspect;
    let running = inspect.running;
    let drag_active = inspect.drag_over && !running;
    let apk_path_full = inspect
        .apk
        .as_ref()
        .map(|(path, _)| path.display().to_string())
        .unwrap_or_default();
    let apk_size_label = inspect
        .apk
        .as_ref()
        .map(|(_, size)| format!("{:.2} MB", *size as f64 / 1_048_576.0));
    let console_apk_path = app.apk.as_ref().map(|(path, _)| path.clone());
    let has_console_apk = console_apk_path.is_some();
    let run_disabled = inspect.apk.is_none() || running;
    let run_label = inspect_button_label(running, inspect.report.is_some());

    div()
        .id("inspect-drop")
        .flex_1()
        .min_w_0()
        .min_h_0()
        .flex()
        .flex_col()
        .p(px(16.))
        .gap(px(10.))
        .when(drag_active, |d| {
            d.border_2()
                .border_color(rgb(theme::blue()))
                .bg(rgb(theme::primary_container_soft()))
        })
        .on_drag_move(cx.listener(|app, event: &DragMoveEvent<ExternalPaths>, _, cx| {
            if app.inspect.running {
                if app.inspect.drag_over {
                    app.inspect.drag_over = false;
                    cx.notify();
                }
                return;
            }
            let over = event.bounds.contains(&event.event.position);
            if app.inspect.drag_over != over {
                app.inspect.drag_over = over;
                cx.notify();
            }
        }))
        .on_file_drop_exit(cx.listener(|app, _, _, cx| {
            if app.inspect.drag_over {
                app.inspect.drag_over = false;
                cx.notify();
            }
        }))
        .on_drop(cx.listener(|app, paths: &ExternalPaths, _, cx| {
            app.inspect_drop_paths(paths.paths(), cx)
        }))
        // 页头
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(10.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .child(
                            div()
                                .text_size(px(13.))
                                .font_weight(FontWeight::BOLD)
                                .child("检查与审计 / Inspect & Verify"),
                        )
                        .child(
                            div()
                                .text_size(px(12.))
                                .text_color(rgb(if drag_active {
                                    theme::on_primary_container()
                                } else {
                                    theme::muted()
                                }))
                                .child(if drag_active {
                                    "松开即可导入 APK 并自动开始检查与验签"
                                } else {
                                    "拖入任意 .apk 文件，或从控制台载入产物，校验签名、16KB 对齐、ELF 段与 SHLD 载荷"
                                }),
                        ),
                ),
        )
        // 顶部输入与校验选项卡
        .child(
            card()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap(px(8.))
                .when(drag_active, |d| {
                    d.border_2().border_color(rgb(theme::blue()))
                })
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
                                .flex_shrink_0()
                                .child("目标 APK"),
                        )
                        .child(path_field(
                            "inspect-apk-path",
                            &apk_path_full,
                            "未选择 APK（支持拖放 .apk 到此页面）",
                            54,
                        ))
                        .when(apk_size_label.is_some(), |d| {
                            d.child(
                                div()
                                    .flex_shrink_0()
                                    .text_size(px(11.))
                                    .text_color(rgb(theme::faint()))
                                    .child(apk_size_label.unwrap_or_default()),
                            )
                        })
                        .child(
                            pill_button(
                                "inspect-pick-apk",
                                "选择 APK",
                                ButtonVariant::Outlined,
                                running,
                            )
                            .when(!running, |d| {
                                d.on_click(cx.listener(|app, _, _, cx| app.inspect_pick_apk(cx)))
                            }),
                        )
                        .when(has_console_apk, |d| {
                            let console_apk_path = console_apk_path.clone();
                            d.child(
                                pill_button(
                                    "inspect-load-console",
                                    "载入控制台 APK",
                                    ButtonVariant::Tonal,
                                    running,
                                )
                                .when(!running, |btn| {
                                    btn.on_click(cx.listener(move |app, _, _, cx| {
                                        if let Some(path) = console_apk_path.clone() {
                                            app.inspect_import_apk(path, cx);
                                        }
                                    }))
                                }),
                            )
                        })
                        .child(
                            pill_button(
                                "inspect-run",
                                run_label,
                                ButtonVariant::Primary,
                                run_disabled,
                            )
                            .font_weight(FontWeight::SEMIBOLD)
                            .when(!run_disabled, |d| {
                                d.on_click(cx.listener(|app, _, _, cx| app.run_inspect_page(cx)))
                            }),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(10.))
                        .child(
                            div()
                                .id("inspect-strict-16kb")
                                .flex_shrink_0()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(6.))
                                .when(!running, |d| {
                                    d.cursor_pointer().on_click(cx.listener(|app, _, _, cx| {
                                        app.inspect.strict_16kb = !app.inspect.strict_16kb;
                                        cx.notify();
                                    }))
                                })
                                .child(toggle(inspect.strict_16kb, running))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(if running {
                                            theme::faint()
                                        } else {
                                            theme::text()
                                        }))
                                        .child("strict 16KB"),
                                ),
                        )
                        .child(div().w(px(1.)).h(px(18.)).bg(rgb(theme::border())))
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_size(px(12.))
                                .text_color(rgb(theme::muted()))
                                .child("预期叶子证书 SHA-256（可选）"),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(Input::new(&inspect.cert_sha256_input).disabled(running)),
                        ),
                ),
        )
        // 结果区
        .child(match &inspect.report {
            Some(report) => div()
                .id("inspect-results-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap(px(10.))
                .child(card_verify(report, cx))
                .child(card_structure(report))
                .child(card_shld_payload(report))
                .child(card_elf_audit(report))
                .child(card_raw_output(report, inspect.show_raw, cx))
                .into_any_element(),
            None => card()
                .flex_1()
                .min_h_0()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap(px(8.))
                .child(icon(
                    if running { "search" } else { "upload" },
                    if drag_active {
                        theme::blue()
                    } else {
                        theme::muted()
                    },
                    28.,
                ))
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(theme::text()))
                        .child(if running {
                            "正在后台执行检查与验签…"
                        } else if drag_active {
                            "松开鼠标以导入 APK"
                        } else {
                            "尚未生成检查与审计报告"
                        }),
                )
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(rgb(theme::muted()))
                        .child(if running {
                            "正在解析 ZIP/Manifest、SHLD 载荷、64 位 ELF 段与 v2/v3 签名，界面保持响应。"
                        } else {
                            "拖入 .apk 文件、点击「选择 APK」，或从控制台载入 APK 后查看 4 项结构化审计结果。"
                        }),
                )
                .into_any_element(),
        })
}

#[cfg(test)]
mod tests {
    use super::{
        classify_elf_row, format_combined_raw, inspect_button_label, payload_is_invalid_container,
        payload_is_non_stored, resolve_alignment_view, resolve_structure_view,
        resolve_verify_counts, AlignmentView, ElfRowStatus, StructureView, VerifyCountsDisplay,
    };
    use crate::backend::{ApkSummary, ElfAuditRow, InspectReportView, ParsedInspect, ParsedVerify};
    use std::path::PathBuf;

    fn sample_report(
        inspect_raw: Result<String, String>,
        parsed_inspect: Option<ParsedInspect>,
        verify_raw: Result<String, String>,
        parsed_verify: ParsedVerify,
    ) -> InspectReportView {
        InspectReportView {
            path: PathBuf::from("/tmp/app-protected.apk"),
            summary: ApkSummary::default(),
            inspect_raw,
            parsed_inspect,
            verify_raw,
            parsed_verify,
        }
    }

    #[test]
    fn inspect_button_label_tracks_running_and_report() {
        assert_eq!(inspect_button_label(false, false), "检查与验签");
        assert_eq!(inspect_button_label(false, true), "重新检查与验签");
        assert_eq!(inspect_button_label(true, false), "检查中…");
        assert_eq!(inspect_button_label(true, true), "检查中…");
    }

    #[test]
    fn payload_helpers_detect_compression_and_container_warnings() {
        assert!(!payload_is_non_stored(
            "assets/shield.dat (4096 bytes, Stored)"
        ));
        assert!(payload_is_non_stored(
            "assets/shield.dat (4096 bytes, Deflated)"
        ));
        assert!(payload_is_non_stored(
            "assets/shield.dat (4096 bytes, Other(8))"
        ));
        assert!(!payload_is_non_stored("not a SHLD container"));

        assert!(payload_is_invalid_container("not a SHLD container"));
        assert!(!payload_is_invalid_container(
            "assets/shield.dat (4096 bytes, Stored)"
        ));
    }

    #[test]
    fn resolve_alignment_view_prefers_verify_and_falls_back_to_inspect() {
        let ok_report = sample_report(
            Ok("alignment: ok".into()),
            Some(ParsedInspect {
                alignment_ok: false,
                alignment_issues: vec!["ignored".into()],
                ..ParsedInspect::default()
            }),
            Ok("verify: ok".into()),
            ParsedVerify {
                ok: true,
                alignment_ok: true,
                ..ParsedVerify::default()
            },
        );
        assert_eq!(
            resolve_alignment_view(&ok_report),
            AlignmentView::Ok {
                from_inspect: false
            }
        );

        let fallback_issues = vec!["lib/arm64-v8a/liba.so data offset 4".to_string()];
        let fallback_report = sample_report(
            Ok("alignment: lib/arm64-v8a/liba.so data offset 4".into()),
            Some(ParsedInspect {
                alignment_ok: false,
                alignment_issues: fallback_issues.clone(),
                ..ParsedInspect::default()
            }),
            Err("strict failed".into()),
            ParsedVerify {
                ok: false,
                error: Some("strict failed".into()),
                ..ParsedVerify::default()
            },
        );
        assert_eq!(
            resolve_alignment_view(&fallback_report),
            AlignmentView::Issues {
                from_inspect: true,
                issues: fallback_issues.as_slice(),
            }
        );

        let unknown_report = sample_report(
            Err("read failed".into()),
            None,
            Err("read failed".into()),
            ParsedVerify {
                ok: false,
                error: Some("read failed".into()),
                ..ParsedVerify::default()
            },
        );
        assert_eq!(
            resolve_alignment_view(&unknown_report),
            AlignmentView::Unknown
        );
    }

    #[test]
    fn classify_elf_row_distinguishes_ok_findings_and_audit_error() {
        assert_eq!(
            classify_elf_row(&ElfAuditRow {
                entry: "lib/arm64-v8a/libshield.so".into(),
                ok: true,
                detail: "ok".into(),
            }),
            (ElfRowStatus::Ok, "通过")
        );
        assert_eq!(
            classify_elf_row(&ElfAuditRow {
                entry: "lib/arm64-v8a/libfoo.so".into(),
                ok: false,
                detail: "1 finding(s): [SegmentAlignment]".into(),
            }),
            (ElfRowStatus::Findings, "异常")
        );
        assert_eq!(
            classify_elf_row(&ElfAuditRow {
                entry: "lib/arm64-v8a/libbad.so".into(),
                ok: false,
                detail: "audit failed: truncated header".into(),
            }),
            (ElfRowStatus::AuditFailed, "审计失败")
        );
    }

    #[test]
    fn resolve_verify_counts_shows_dashes_on_verify_error() {
        let ok_report = sample_report(
            Ok("entries: 3".into()),
            None,
            Ok("verify: ok".into()),
            ParsedVerify {
                ok: true,
                v2_signers: Some(1),
                v3_signers: Some(2),
                cert_sha256: vec!["deadbeef".into()],
                ..ParsedVerify::default()
            },
        );
        assert_eq!(
            resolve_verify_counts(&ok_report),
            VerifyCountsDisplay {
                v2_signers: "1".into(),
                v3_signers: "2".into(),
                cert_count: "1".into(),
                known: true,
            }
        );

        let err_report = sample_report(
            Ok("entries: 3".into()),
            None,
            Err("strict 16kb failed".into()),
            ParsedVerify::default(),
        );
        assert_eq!(
            resolve_verify_counts(&err_report),
            VerifyCountsDisplay {
                v2_signers: "—".into(),
                v3_signers: "—".into(),
                cert_count: "—".into(),
                known: false,
            }
        );

        let missing_counts = sample_report(
            Ok("entries: 3".into()),
            None,
            Ok("v2 signers: bad\nverify: ok".into()),
            ParsedVerify::default(),
        );
        assert_eq!(
            resolve_verify_counts(&missing_counts),
            VerifyCountsDisplay {
                v2_signers: "—".into(),
                v3_signers: "—".into(),
                cert_count: "0".into(),
                known: false,
            }
        );
    }

    #[test]
    fn resolve_structure_view_reports_unknown_when_parse_failed() {
        let mut failed = sample_report(
            Err("invalid zip".into()),
            None,
            Err("invalid zip".into()),
            ParsedVerify::default(),
        );
        failed.summary.parse_error = Some("invalid zip".into());
        assert_eq!(
            resolve_structure_view(&failed),
            StructureView {
                is_split: None,
                signing_block_present: None,
                entries_label: "—".into(),
                entries_known: false,
                dex_count_label: "—".into(),
                abi_count_label: "—".into(),
                abis_known: false,
            }
        );

        let mut manifest_err_with_inspect = sample_report(
            Ok("entries: 5".into()),
            Some(ParsedInspect {
                entries: Some(5),
                dex_files: vec!["classes.dex".into()],
                abis: vec!["arm64-v8a".into()],
                signing_block_present: true,
                ..ParsedInspect::default()
            }),
            Ok("verify: ok".into()),
            ParsedVerify::default(),
        );
        manifest_err_with_inspect.summary.parse_error = Some("manifest inflate failed".into());
        assert_eq!(
            resolve_structure_view(&manifest_err_with_inspect),
            StructureView {
                is_split: None,
                signing_block_present: Some(true),
                entries_label: "5".into(),
                entries_known: true,
                dex_count_label: "1".into(),
                abi_count_label: "1".into(),
                abis_known: true,
            }
        );

        let mut clean_summary_only = sample_report(
            Err("inspect failed".into()),
            None,
            Ok("verify: ok".into()),
            ParsedVerify::default(),
        );
        clean_summary_only.summary.is_split = false;
        clean_summary_only.summary.has_signing_block = false;
        clean_summary_only.summary.dex_count = 2;
        clean_summary_only.summary.abis = vec!["arm64-v8a".into()];
        assert_eq!(
            resolve_structure_view(&clean_summary_only),
            StructureView {
                is_split: Some(false),
                signing_block_present: Some(false),
                entries_label: "—".into(),
                entries_known: false,
                dex_count_label: "2".into(),
                abi_count_label: "1".into(),
                abis_known: true,
            }
        );
    }

    #[test]
    fn format_combined_raw_marks_error_sections() {
        let report = sample_report(
            Ok("entries: 3".into()),
            None,
            Err("signature invalid".into()),
            ParsedVerify::default(),
        );
        assert_eq!(
            format_combined_raw(&report),
            "=== inspect ===\nentries: 3\n\n=== verify (错误) ===\nsignature invalid"
        );
    }
}
