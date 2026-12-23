//! Material Design 3 色彩角色（种子色 #1B6EF3，深/浅双主题）。
//!
//! 当前是否浅色由 `App::render` 按设置（深/浅/跟随系统）通过 `set_light` 写入，
//! 取色函数据此返回对应 token，避免把 palette 穿过每个组件签名。
//! 旧函数名映射到 MD3 角色：bg=surface、sidebar/panel=surfaceContainerLow、
//! panel_2=surfaceContainer、inset=surfaceContainerLowest、border=outlineVariant、
//! text=onSurface、muted=onSurfaceVariant、faint=outline、blue=primary、
//! selected=secondaryContainer、on_blue=onPrimary（深色浅蓝底深字，严格 MD3）。

use std::sync::atomic::{AtomicBool, Ordering};

static LIGHT: AtomicBool = AtomicBool::new(false);

pub fn set_light(light: bool) {
    LIGHT.store(light, Ordering::Relaxed);
}

#[allow(dead_code)]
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
    pick(0x101318, 0xf8f9fc)
} // surface

pub fn sidebar() -> u32 {
    pick(0x181c23, 0xf2f4f9)
} // surfaceContainerLow

pub fn panel() -> u32 {
    pick(0x181c23, 0xf2f4f9)
} // surfaceContainerLow (Filled Card)

pub fn panel_2() -> u32 {
    pick(0x1c2028, 0xeceff6)
} // surfaceContainer

pub fn surface_high() -> u32 {
    pick(0x262b35, 0xe6eaf2)
} // surfaceContainerHigh

pub fn inset() -> u32 {
    pick(0x0b0e13, 0xffffff)
} // surfaceContainerLowest

pub fn border() -> u32 {
    pick(0x434854, 0xc3c7d5)
} // outlineVariant

pub fn outline() -> u32 {
    pick(0x8d92a0, 0x737885)
}

pub fn text() -> u32 {
    pick(0xe2e5ee, 0x191c22)
} // onSurface

pub fn muted() -> u32 {
    pick(0xc3c7d5, 0x434854)
} // onSurfaceVariant

pub fn faint() -> u32 {
    pick(0x8d92a0, 0x737885)
} // outline

pub fn blue() -> u32 {
    pick(0xadc6ff, 0x1b5fd1)
} // primary

pub fn blue_bright() -> u32 {
    pick(0xadc6ff, 0x1b5fd1)
} // primary

pub fn primary_container() -> u32 {
    pick(0x004498, 0xd8e2ff)
}

pub fn on_primary_container() -> u32 {
    pick(0xd8e2ff, 0x001a43)
}

/// 五步条/scope 选中浅底：primaryContainer 向 surface 稀释，
/// 深色避免饱和蓝底（对齐 MD3 效果图），文字仍 onPrimaryContainer。
pub fn primary_container_soft() -> u32 {
    pick(0x1e3350, 0xd8e2ff)
}

pub fn selected() -> u32 {
    pick(0x3c475b, 0xd7e2f9)
} // secondaryContainer

pub fn on_secondary_container() -> u32 {
    pick(0xd7e2f9, 0x101c2d)
}

#[allow(dead_code)]
pub fn tertiary_container() -> u32 {
    pick(0x004d61, 0xc0ecff)
}

#[allow(dead_code)]
pub fn on_tertiary_container() -> u32 {
    pick(0xc0ecff, 0x001f29)
}

pub fn yellow() -> u32 {
    pick(0xf7bd56, 0x8a5300)
} // warning

#[allow(dead_code)]
pub fn warning_container() -> u32 {
    pick(0x683d00, 0xffdead)
}

#[allow(dead_code)]
pub fn on_warning_container() -> u32 {
    pick(0xffdead, 0x2c1700)
}

pub fn soft_text() -> u32 {
    pick(0xc3c7d5, 0x434854)
} // onSurfaceVariant

pub fn on_blue() -> u32 {
    pick(0x002e6b, 0xffffff)
} // onPrimary

pub fn green() -> u32 {
    pick(0x7fda9e, 0x176b3a)
} // success

#[allow(dead_code)]
pub fn success_container() -> u32 {
    pick(0x00522a, 0xc8f1d5)
}

#[allow(dead_code)]
pub fn on_success_container() -> u32 {
    pick(0xc8f1d5, 0x00210e)
}

pub fn error() -> u32 {
    pick(0xffb4ab, 0xba1a1a)
}

#[allow(dead_code)]
pub fn error_container() -> u32 {
    pick(0x93000a, 0xffdad6)
}

#[allow(dead_code)]
pub fn on_error_container() -> u32 {
    pick(0xffdad6, 0x410002)
}

#[allow(dead_code)]
pub fn info() -> u32 {
    pick(0x93ccff, 0x006399)
}

pub fn ring_track() -> u32 {
    pick(0x434854, 0xe1e4ee)
} // surfaceVariant

pub fn disabled_blue() -> u32 {
    pick(0x313743, 0xe0e5ee)
} // surfaceContainerHighest

pub fn toggle_disabled() -> u32 {
    pick(0x262b35, 0xe6eaf2)
} // surfaceContainerHigh

pub fn toggle_off() -> u32 {
    pick(0x262b35, 0xe6eaf2)
} // surfaceContainerHigh

pub fn knob_disabled() -> u32 {
    pick(0x8d92a0, 0x737885)
} // outline

pub fn rgba_pick(color: u32, alpha: u32) -> gpui_kit::Rgba {
    gpui_kit::rgba((color << 8) | alpha)
}

/// MD3 state layer：把 overlay 按 alpha 混入底色（hover 8% / focus·pressed 10%）。
/// 纯 u32 sRGB 混合，不假设 Hsla 字段公开。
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
            (0xe2e5ee, 0x101318),
            (0x191c22, 0xf8f9fc),
            (0x002e6b, 0xadc6ff),
            (0xffffff, 0x1b5fd1),
            (0xc3c7d5, 0x181c23),
            (0x434854, 0xf2f4f9),
            (0xf7bd56, 0x0b0e13),
            (0x8a5300, 0xffffff),
            (0xd8e2ff, 0x1e3350),
            (0x001a43, 0xd8e2ff),
            (0xd7e2f9, 0x3c475b),
            (0x101c2d, 0xd7e2f9),
            (0xffb4ab, 0x0b0e13),
            (0xba1a1a, 0xffffff),
            (0x7fda9e, 0x181c23),
            (0x176b3a, 0xf2f4f9),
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
        let base = 0x181c23;
        let hover = state_layer(base, 0xe2e5ee, 0.08);
        let pressed = state_layer(base, 0xe2e5ee, 0.10);
        assert_eq!(state_layer(base, 0xe2e5ee, 0.0), base);
        assert_eq!(state_layer(base, 0xe2e5ee, 1.0), 0xe2e5ee);
        assert!(hover > base && pressed > hover);
    }

    #[test]
    fn set_light_switches_tokens() {
        set_light(true);
        assert!(is_light());
        assert_eq!(bg(), 0xf8f9fc);
        set_light(false);
        assert!(!is_light());
        assert_eq!(bg(), 0x101318);
    }
}
