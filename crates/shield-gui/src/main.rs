//! shield-gui 冒烟壳：验证 GPUI 窗口、中文渲染、深色主题与 runner 契约引用。
//! 业务页按 docs/rfc-gui.md 分阶段接入；流水线已在 shield-runner 接通。

use gpui_kit::*;

struct Console;
impl Render for Console {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let steps: Vec<_> = shield_runner::PipelineStep::ALL
            .iter()
            .map(|s| s.label())
            .collect();
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(12.))
            .p(px(24.))
            .bg(rgb(0x0f141b))
            .text_color(rgb(0xe6edf3))
            .child(div().text_size(px(22.)).child("android-shield 加固控制台"))
            .child(
                div()
                    .text_size(px(13.))
                    .text_color(rgb(0x8b949e))
                    .child("主机端不用 Java · VMP + DEX 加密 · 稳定优先"),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(8.))
                    .children(steps.into_iter().enumerate().map(|(i, label)| {
                        div()
                            .px(px(10.))
                            .py(px(6.))
                            .rounded(px(6.))
                            .bg(if i == 0 { rgb(0x1f6feb) } else { rgb(0x21262d) })
                            .text_size(px(12.))
                            .child(label)
                    })),
            )
            .child(
                div()
                    .flex_1()
                    .rounded(px(8.))
                    .bg(rgb(0x161b22))
                    .p(px(16.))
                    .text_size(px(13.))
                    .child("选择 APK 开始 · Empty 状态"),
            )
    }
}

fn main() {
    gpui_kit::application().run(|cx| {
        let bounds = Bounds::centered(None, size(px(1100.), px(720.)), cx);
        gpui_kit::open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            cx,
            |_window, cx| cx.new(|_| Console),
        )
        .detach();
        cx.activate(true);
    });
}
