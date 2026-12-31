//! 2026-12-30 定稿色彩角色：深色中性黑灰 + `#1E5DDC` 强调蓝，浅色同布局 AA 加深。
//!
//! 当前是否浅色由 `App::render` 按设置（深/浅/跟随系统）通过 `set_light` 写入，
//! 取色函数据此返回对应 token，避免把 palette 穿过每个组件签名。
//! 原则：底压到近黑、面板靠明度提亮分层、描边用中性透明白、品牌蓝仅作强调位。

use std::sync::atomic::{AtomicBool, Ordering};

static LIGHT: AtomicBool = AtomicBool::new(false);

pub fn set_light(light: bool) {
    LIGHT.store(light, Ordering::Relaxed);
}

pub fn is_light() -> bool {
    LIGHT.load(Ordering::Relaxed)
}

fn pick(dark: u32, light: u32) -> u32 {
    if is_light() {
        light
    } else {
        dark
    }
}

pub fn bg() -> u32 {
    pick(0x060708, 0xf3f5f9)
}

pub fn sidebar() -> u32 {
    pick(0x0a0b0e, 0xeef1f6)
}

pub fn panel() -> u32 {
    pick(0x161920, 0xffffff)
}

pub fn panel_2() -> u32 {
    pick(0x20232b, 0xedf0f6)
}

pub fn surface_high() -> u32 {
    pick(0x272c38, 0xe4e8f1)
}

pub fn inset() -> u32 {
    pick(0x050607, 0xf6f8fb)
}

pub fn border() -> u32 {
    pick(0x343844, 0xc9d0dd)
}

pub fn card_border() -> gpui_kit::Rgba {
    if is_light() {
        gpui_kit::rgba(0x1018281c)
    } else {
        gpui_kit::rgba(0xffffff1c)
    }
}

pub fn outline() -> u32 {
    pick(0x525866, 0x677082)
}

pub fn text() -> u32 {
    pick(0xf2f4f8, 0x161a22)
}

pub fn muted() -> u32 {
    pick(0xacb4c4, 0x454d5e)
}

pub fn faint() -> u32 {
    pick(0x8891a4, 0x5d6577)
}

/// 品牌强调蓝（按钮、开关、选中描边、覆盖条主段）。
pub fn blue() -> u32 {
    pick(0x1e5ddc, 0x1e5ddc)
}

/// 浅底/深面板上作文字或图标使用的亮蓝（确保深底对比度 >= 4.5:1）。
pub fn blue_bright() -> u32 {
    pick(0x6b9cff, 0x174cb5)
}

pub fn primary_container() -> u32 {
    pick(0x17356e, 0xd9e5ff)
}

pub fn on_primary_container() -> u32 {
    pick(0xe4edff, 0x0b2559)
}

/// 五步条/scope 选中浅底。
pub fn primary_container_soft() -> u32 {
    pick(0x142442, 0xe5edff)
}

pub fn selected() -> u32 {
    pick(0x272f40, 0xdde6f8)
}

pub fn on_secondary_container() -> u32 {
    pick(0xedf2fc, 0x12223f)
}

#[allow(dead_code)]
pub fn tertiary_container() -> u32 {
    pick(0x0b3a4a, 0xc9effb)
}

#[allow(dead_code)]
pub fn on_tertiary_container() -> u32 {
    pick(0xc9effb, 0x002633)
}

pub fn yellow() -> u32 {
    pick(0xf0b23e, 0x875600)
}

pub fn warning_container() -> u32 {
    pick(0x36260a, 0xfff0cc)
}

pub fn on_warning_container() -> u32 {
    pick(0xfde09f, 0x3b2400)
}

pub fn soft_text() -> u32 {
    pick(0xcdd3df, 0x313847)
}

pub fn on_blue() -> u32 {
    pick(0xffffff, 0xffffff)
}

pub fn green() -> u32 {
    pick(0x2fbf8f, 0x127350)
}

pub fn success_container() -> u32 {
    pick(0x0d2b22, 0xd1f5e6)
}

pub fn on_success_container() -> u32 {
    pick(0x98ebd0, 0x073b27)
}

pub fn error() -> u32 {
    pick(0xf26076, 0xb8233e)
}

pub fn error_container() -> u32 {
    pick(0x3d141c, 0xffe0e5)
}

pub fn on_error_container() -> u32 {
    pick(0xffcbd2, 0x4f0815)
}

pub fn info() -> u32 {
    pick(0x78b8ff, 0x0f5c99)
}

pub fn ring_track() -> u32 {
    pick(0x272c38, 0xdde2ec)
}

pub fn disabled_blue() -> u32 {
    pick(0x20232b, 0xe3e7ef)
}

pub fn toggle_disabled() -> u32 {
    pick(0x20232b, 0xe3e7ef)
}

pub fn toggle_off() -> u32 {
    pick(0x272c38, 0xdde2ec)
}

pub fn knob_disabled() -> u32 {
    pick(0x636b7c, 0x868e9f)
}

pub fn rgba_pick(color: u32, alpha: u32) -> gpui_kit::Rgba {
    gpui_kit::rgba((color << 8) | alpha)
}

/// state layer：把 overlay 按 alpha 混入底色（hover 8% / focus·pressed 10%）。
pub fn state_layer(base: u32, overlay: u32, alpha: f32) -> u32 {
    let a = alpha.clamp(0.0, 1.0);
    let mix = |shift: u32| {
        let b = ((base >> shift) & 0xff) as f32;
        let o = ((overlay >> shift) & 0xff) as f32;
        (b + (o - b) * a).round() as u32
    };
    (mix(16) << 16) | (mix(8) << 8) | mix(0)
}

/// WCAG 相对亮度与对比度（token 配对回归用，见 md3_tests）。
#[cfg(test)]
fn relative_luminance(color: u32) -> f32 {
    let lin = |shift: u32| {
        let v = ((color >> shift) & 0xff) as f32 / 255.0;
        if v <= 0.03928 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(16) + 0.7152 * lin(8) + 0.0722 * lin(0)
}

#[cfg(test)]
fn contrast_ratio(a: u32, b: u32) -> f32 {
    let (x, y) = (relative_luminance(a), relative_luminance(b));
    let (hi, lo) = if x >= y { (x, y) } else { (y, x) };
    (hi + 0.05) / (lo + 0.05)
}

#[cfg(test)]
mod md3_tests {
    use super::{bg, contrast_ratio, is_light, set_light, state_layer};

    #[test]
    fn wcag_aa_contrast_both_themes() {
        // (前景, 背景) 深/浅成对：正文与语义色须 >= 4.5:1。
        let pairs = [
            // 深色主文本 / 次文本 / 弱文本
            (0xf2f4f8, 0x060708),
            (0xf2f4f8, 0x161920),
            (0xacb4c4, 0x161920),
            (0xacb4c4, 0x20232b),
            (0x8891a4, 0x161920),
            // 浅色主文本 / 次文本 / 弱文本
            (0x161a22, 0xf3f5f9),
            (0x161a22, 0xffffff),
            (0x454d5e, 0xffffff),
            (0x5d6577, 0xffffff),
            // 主按钮
            (0xffffff, 0x1e5ddc),
            // 容器配对
            (0xe4edff, 0x142442),
            (0x0b2559, 0xe5edff),
            (0xedf2fc, 0x272f40),
            (0x12223f, 0xdde6f8),
            // 语义色
            (0x2fbf8f, 0x050607),
            (0x127350, 0xf6f8fb),
            (0xf0b23e, 0x050607),
            (0x875600, 0xf6f8fb),
            (0xf26076, 0x050607),
            (0xb8233e, 0xf6f8fb),
            // 告警与成功容器
            (0xfde09f, 0x36260a),
            (0x3b2400, 0xfff0cc),
            (0x98ebd0, 0x0d2b22),
            (0x073b27, 0xd1f5e6),
            (0xffcbd2, 0x3d141c),
            (0x4f0815, 0xffe0e5),
            // 亮蓝文本
            (0x6b9cff, 0x161920),
            (0x174cb5, 0xffffff),
        ];
        for (fg, bg) in pairs {
            assert!(
                contrast_ratio(fg, bg) >= 4.5,
                "{fg:06x} on {bg:06x} = {:.2}",
                contrast_ratio(fg, bg)
            );
        }
    }

    #[test]
    fn state_layer_blends_monotonically() {
        let base = 0x20232b;
        let hover = state_layer(base, 0xf2f4f8, 0.08);
        let pressed = state_layer(base, 0xf2f4f8, 0.10);
        assert_eq!(state_layer(base, 0xf2f4f8, 0.0), base);
        assert_eq!(state_layer(base, 0xf2f4f8, 1.0), 0xf2f4f8);
        assert!(hover > base && pressed > hover);
    }

    #[test]
    fn set_light_switches_tokens() {
        set_light(true);
        assert!(is_light());
        assert_eq!(bg(), 0xf3f5f9);
        set_light(false);
        assert!(!is_light());
        assert_eq!(bg(), 0x060708);
    }
}
