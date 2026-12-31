//! 基础 MD3 小组件与通用链式辅助 trait。

use gpui_kit::*;

use crate::theme;

/// 条件链式修饰（GPUI 的 FluentBuilder 未经 gpui-kit 再导出，本地补齐）。
pub trait WhenExt: Sized {
    fn when(self, cond: bool, f: impl FnOnce(Self) -> Self) -> Self {
        if cond {
            f(self)
        } else {
            self
        }
    }
}
impl<T> WhenExt for T {}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ButtonVariant {
    Primary,
    Tonal,
    Outlined,
    Danger,
}

pub fn pill_button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    variant: ButtonVariant,
    disabled: bool,
) -> Stateful<Div> {
    let (bg_color, fg_color, border_col, hover_bg) = if disabled {
        (
            theme::disabled_blue(),
            theme::faint(),
            Some(theme::border()),
            theme::disabled_blue(),
        )
    } else {
        match variant {
            ButtonVariant::Primary => (
                theme::blue(),
                theme::on_blue(),
                None,
                theme::state_layer(theme::blue(), theme::on_blue(), 0.08),
            ),
            ButtonVariant::Tonal => (
                theme::selected(),
                theme::on_secondary_container(),
                None,
                theme::state_layer(theme::selected(), theme::on_secondary_container(), 0.08),
            ),
            ButtonVariant::Outlined => (
                theme::panel_2(),
                theme::text(),
                Some(theme::border()),
                theme::state_layer(theme::panel_2(), theme::text(), 0.08),
            ),
            ButtonVariant::Danger => (
                theme::panel_2(),
                theme::error(),
                Some(theme::error()),
                theme::state_layer(theme::panel_2(), theme::error(), 0.10),
            ),
        }
    };
    let mut btn = div()
        .id(id)
        .px(px(14.))
        .py(px(7.))
        .rounded_full()
        .bg(rgb(bg_color))
        .text_color(rgb(fg_color))
        .text_size(px(12.))
        .font_weight(FontWeight::MEDIUM);
    if let Some(border_color) = border_col {
        btn = btn.border_1().border_color(rgb(border_color));
    }
    btn.when(!disabled, |d| {
        d.cursor_pointer().hover(move |s| s.bg(rgb(hover_bg)))
    })
    .child(label.into())
}

/// 中间省略长路径：保留首尾可读段（总字符数 <= max_chars）。
pub fn ellipsize_middle(raw: &str, max_chars: usize) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= max_chars || max_chars < 5 {
        return raw.to_string();
    }
    let keep = max_chars - 1;
    let tail = (keep * 3) / 5;
    let head = keep - tail;
    let prefix: String = chars[..head].iter().collect();
    let suffix: String = chars[chars.len() - tail..].iter().collect();
    format!("{prefix}…{suffix}")
}

/// 单行路径展示字段：超长中间省略、悬停显示完整路径 Tooltip、右侧提供复制按钮。
pub fn path_field(
    id: impl Into<ElementId>,
    full_path: &str,
    placeholder: &str,
    max_chars: usize,
) -> Div {
    let has_value = !full_path.is_empty();
    let shown = if has_value {
        ellipsize_middle(full_path, max_chars)
    } else {
        placeholder.to_string()
    };
    let full_for_tip = full_path.to_string();
    let full_for_copy = full_path.to_string();
    let id = id.into();
    let copy_id = SharedString::from(format!("copy-{id:?}"));
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(4.))
        .child(
            div()
                .id(id)
                .flex_1()
                .min_w_0()
                .px(px(9.))
                .py(px(6.))
                .rounded(px(8.))
                .border_1()
                .border_color(rgb(theme::border()))
                .bg(rgb(theme::inset()))
                .text_size(px(12.))
                .text_color(rgb(if has_value {
                    theme::soft_text()
                } else {
                    theme::faint()
                }))
                .whitespace_nowrap()
                .overflow_hidden()
                .when(has_value, |d| {
                    d.tooltip(move |window, cx| {
                        gpui_kit::component::tooltip::Tooltip::new(full_for_tip.clone())
                            .build(window, cx)
                    })
                })
                .child(shown),
        )
        .when(has_value, |d| {
            d.child(
                div()
                    .id(copy_id)
                    .px(px(7.))
                    .py(px(5.))
                    .rounded(px(6.))
                    .border_1()
                    .border_color(rgb(theme::border()))
                    .bg(rgb(theme::panel_2()))
                    .text_size(px(11.))
                    .text_color(rgb(theme::muted()))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(theme::selected())))
                    .on_click(move |_, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(full_for_copy.clone()));
                    })
                    .child("复制"),
            )
        })
}

pub fn card() -> Div {
    // 2026-12-30 定稿卡片：提亮中性面板 + 中性透明白描边。
    div()
        .rounded(px(10.))
        .border_1()
        .border_color(theme::card_border())
        .bg(rgb(theme::panel()))
        .p(px(10.))
}

/// 分段选择器（用于 `裁剪模式 (optimize)`、`签名类型` 等 2-3 项互斥选项）。
pub fn segmented_control<const N: usize>(
    id_prefix: &'static str,
    labels: [&'static str; N],
    selected_idx: usize,
    disabled: bool,
    on_select: impl Fn(usize, &mut Window, &mut App) + 'static,
) -> Div {
    let cb = std::rc::Rc::new(on_select);
    div()
        .flex()
        .flex_row()
        .items_center()
        .flex_shrink_0()
        .p(px(2.))
        .rounded(px(7.))
        .border_1()
        .border_color(theme::card_border())
        .bg(rgb(theme::inset()))
        .gap(px(2.))
        .children(labels.into_iter().enumerate().map(|(i, label)| {
            let sel = i == selected_idx;
            let cb = cb.clone();
            div()
                .id(SharedString::from(format!("{id_prefix}-{i}")))
                .px(px(9.))
                .py(px(3.))
                .rounded(px(5.))
                .text_size(px(11.))
                .font_weight(if sel {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                })
                .bg(rgb(if sel {
                    if disabled {
                        theme::disabled_blue()
                    } else {
                        theme::blue()
                    }
                } else {
                    theme::inset()
                }))
                .text_color(rgb(if disabled {
                    theme::faint()
                } else if sel {
                    theme::on_blue()
                } else {
                    theme::muted()
                }))
                .when(!disabled, |d| {
                    d.cursor_pointer()
                        .when(!sel, |h| {
                            h.hover(|s| s.bg(rgb(theme::panel_2())))
                        })
                        .on_click(move |_, window, cx| cb(i, window, cx))
                })
                .child(label)
        }))
}

pub fn toggle(on: bool, disabled: bool) -> Div {
    // MD3 Switch：44x24，ON 轨 primary + onPrimary 滑块带 ✓；
    // OFF 轨 surfaceContainerHigh + outline 描边 + outline 小滑块。
    let track = if disabled {
        theme::toggle_disabled()
    } else if on {
        theme::blue()
    } else {
        theme::toggle_off()
    };
    div()
        .w(px(44.))
        .h(px(24.))
        .flex_shrink_0()
        .rounded_full()
        .bg(rgb(track))
        .when(!on, |d| d.border_1().border_color(rgb(theme::outline())))
        .flex()
        .flex_row()
        .items_center()
        .px(px(3.))
        .when(on, |d| d.justify_end())
        .child(
            div()
                .w(px(if on { 18. } else { 14. }))
                .h(px(if on { 18. } else { 14. }))
                .rounded_full()
                .bg(rgb(if disabled {
                    theme::knob_disabled()
                } else if on {
                    theme::on_blue()
                } else {
                    theme::outline()
                }))
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(10.))
                .text_color(rgb(theme::blue()))
                .when(on && !disabled, |d| d.child("✓")),
        )
}

pub fn badge(text: &str, color: u32, bg: u32) -> Div {
    div()
        .px(px(8.))
        .py(px(2.))
        .rounded(px(6.))
        .border_1()
        .border_color(theme::card_border())
        .bg(rgb(bg))
        .text_size(px(11.))
        .text_color(rgb(color))
        .child(text.to_string())
}

pub fn field(value: &str) -> Div {
    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .h(px(32.))
        .flex()
        .items_center()
        .px(px(10.))
        .rounded(px(4.))
        .border_1()
        .border_color(rgb(theme::border()))
        .bg(rgb(theme::inset()))
        .text_size(px(12.))
        .text_color(rgb(theme::muted()))
        .whitespace_nowrap()
        .overflow_hidden()
        .child(value.to_string())
}

/// Material Symbols 形态静态图标：内嵌 SVG 路径（24 viewBox，currentColor），
/// 不引入图标字体/大依赖；描边风格与 MD3 Rounded 一致的实心剪影。
pub fn icon(name: &str, color: u32, size: f32) -> Svg {
    let path = match name {
        "shield" => "M12 1.8 20 4.8v6.4c0 5-3.4 9.3-8 11-4.6-1.7-8-6-8-11V4.8L12 1.8zm-1.2 14.6 6-6-1.4-1.4-4.6 4.6-2.2-2.2-1.4 1.4 3.6 3.6z",
        "search" => "M15.5 14h-.79l-.28-.27a6.5 6.5 0 1 0-.7.7l.27.28v.79l5 5 1.5-1.5-5-5zm-6 0A4.5 4.5 0 1 1 14 9.5 4.5 4.5 0 0 1 9.5 14z",
        "grid" => "M3 3h8v8H3V3zm10 0h8v8h-8V3zM3 13h8v8H3v-8zm10 0h8v8h-8v-8z",
        "key" => "M12.65 10A6 6 0 1 0 7 18c2.61 0 4.83-1.67 5.65-4H17v4h4v-4h2v-4h-10.35zM7 14a2 2 0 1 1 0-4 2 2 0 0 1 0 4z",
        "chart" => "M4 20V10h3v10H4zm6.5 0V4h3v16h-3zM17 20v-7h3v7h-3zM2 22h20v-2H2v2z",
        "chip" => "M9 2v3H7V2H5v3H2v2h3v2H2v2h3v2H2v2h3v3h2v-3h2v3h2v-3h2v3h2v-3h3v-2h-3v-2h3v-2h-3V9h3V7h-3V4h-2v3h-2V4h-2v3H9V4H7v3h2V4zM8 8h8v8H8V8z",
        "tune" => "M3 6h9v2H3V6zm13 0h5v2h-5V6zM3 11h3v2H3v-2zm7 0h11v2H10v-2zM3 16h11v2H3v-2zm15 0h3v2h-3v-2zM14 4a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM8 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zm12 5a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",
        "upload" => "M11 16V5.8L7.4 9.4 6 8l6-6 6 6-1.4 1.4L13 5.8V16h-2zM5 20h14v2H5v-2z",
        _ => "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z",
    };
    let data = format!(
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'><path fill='currentColor' d='{path}'/></svg>"
    );
    svg()
        .data(data.as_bytes())
        .w(px(size))
        .h(px(size))
        .flex_shrink_0()
        .text_color(rgb(color))
}

pub fn ring(fraction: f32) -> AnyElement {
    canvas(
        |bounds, _window, _cx| bounds,
        move |bounds, _prepaint, window, _cx| {
            let cx0 = f32::from(bounds.origin.x) + f32::from(bounds.size.width) / 2.0;
            let cy0 = f32::from(bounds.origin.y) + f32::from(bounds.size.height) / 2.0;
            let r = f32::from(bounds.size.width) / 2.0 - 7.0;
            let arc = |from: f32, to: f32, color: u32, window: &mut Window| {
                if to <= from {
                    return;
                }
                let mut builder = PathBuilder::stroke(px(7.));
                let steps = 72;
                for i in 0..=steps {
                    let t = from + (to - from) * (i as f32 / steps as f32);
                    let a = -std::f32::consts::FRAC_PI_2 + t * std::f32::consts::TAU;
                    let p = point(px(cx0 + r * a.cos()), px(cy0 + r * a.sin()));
                    if i == 0 {
                        builder.move_to(p);
                    } else {
                        builder.line_to(p);
                    }
                }
                if let Ok(path) = builder.build() {
                    window.paint_path(path, rgb(color));
                }
            };
            arc(0.0, 1.0, theme::ring_track(), window);
            arc(0.0, fraction.clamp(0.0, 1.0), theme::blue_bright(), window);
        },
    )
    .w(px(84.))
    .h(px(84.))
    .flex_shrink_0()
    .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::ellipsize_middle;

    #[test]
    fn ellipsize_middle_returns_short_and_tiny_limits_unchanged() {
        assert_eq!(ellipsize_middle("/tmp/a.apk", 20), "/tmp/a.apk");
        assert_eq!(ellipsize_middle("/tmp/a.apk", 10), "/tmp/a.apk");
        assert_eq!(ellipsize_middle("/tmp/a.apk", 4), "/tmp/a.apk");
    }

    #[test]
    fn ellipsize_middle_keeps_head_and_longer_tail() {
        let raw = "/Users/alice/projects/android-shield/builds/release/app-protected.apk";
        let shortened = ellipsize_middle(raw, 26);
        assert_eq!(shortened.chars().count(), 26);
        assert!(shortened.contains('…'));
        assert_eq!(shortened, "/Users/ali…p-protected.apk");
    }

    #[test]
    fn ellipsize_middle_handles_multibyte_paths_without_panic() {
        let raw = "/用户/开发者/项目目录/加固输出/测试应用-已签名-release.apk";
        let shortened = ellipsize_middle(raw, 18);
        assert_eq!(shortened.chars().count(), 18);
        assert!(shortened.contains('…'));
        assert_eq!(shortened, "/用户/开发者…elease.apk");
    }
}
