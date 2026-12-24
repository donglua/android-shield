//! 原生菜单与全局快捷键动作定义。

use gpui_kit::*;

actions!(
    shield_gui,
    [
        Quit,
        OpenApk,
        MountYaml,
        MountMapping,
        PickOutputDir,
        StartProtect,
        CancelProtect,
        CheckConfig,
        ToggleRulesDrawer,
        CopyCliCommand,
        GoConsole,
        GoInspect,
        GoSettings,
        ToggleWarnOnly,
        CloseOverlay,
    ]
);

/// `gpui 0.3.0`'s `KeyBinding::new` calls OS-agnostic `Keystroke::parse`,
/// which rejects the `secondary-` alias (only `KeyBinding::load` expands it).
const fn primary_modifier() -> &'static str {
    if cfg!(target_os = "macos") {
        "cmd"
    } else {
        "ctrl"
    }
}

fn build_key_bindings(modifier: &str) -> Vec<KeyBinding> {
    // KeyBinding::new 要求 &'static str，须以 concat! 生成静态字面量，
    // 不能传 format! 临时 String；宏使 cmd/ctrl 两套共用同一绑定表。
    macro_rules! bindings {
        ($prefix:literal) => {
            vec![
                KeyBinding::new(concat!($prefix, "q"), Quit, None),
                KeyBinding::new(concat!($prefix, "o"), OpenApk, None),
                KeyBinding::new(concat!($prefix, "r"), StartProtect, None),
                KeyBinding::new(concat!($prefix, "."), CancelProtect, None),
                KeyBinding::new(concat!($prefix, "shift-k"), CheckConfig, None),
                KeyBinding::new(concat!($prefix, "e"), ToggleRulesDrawer, None),
                KeyBinding::new(concat!($prefix, "shift-c"), CopyCliCommand, None),
                KeyBinding::new(concat!($prefix, "1"), GoConsole, None),
                KeyBinding::new(concat!($prefix, "2"), GoInspect, None),
                KeyBinding::new(concat!($prefix, "3"), GoSettings, None),
                KeyBinding::new(concat!($prefix, ","), GoSettings, None),
                KeyBinding::new("escape", CloseOverlay, None),
            ]
        };
    }
    match modifier {
        "cmd" => bindings!("cmd-"),
        _ => bindings!("ctrl-"),
    }
}

pub fn register_menus_and_keys(cx: &mut gpui_kit::App) {
    cx.bind_keys(build_key_bindings(primary_modifier()));

    cx.set_menus(vec![
        Menu::new("android-shield").items(vec![
            MenuItem::action("全局系统设置…", GoSettings),
            MenuItem::separator(),
            MenuItem::action("退出 android-shield", Quit),
        ]),
        Menu::new("文件").items(vec![
            MenuItem::action("打开 APK…", OpenApk),
            MenuItem::separator(),
            MenuItem::action("挂载项目 YAML…", MountYaml),
            MenuItem::action("挂载 R8 mapping…", MountMapping),
            MenuItem::action("选择输出目录…", PickOutputDir),
        ]),
        Menu::new("操作").items(vec![
            MenuItem::action("开始加固", StartProtect),
            MenuItem::action("终止加固", CancelProtect),
            MenuItem::separator(),
            MenuItem::action("配置检查", CheckConfig),
            MenuItem::action("规则编辑与预览", ToggleRulesDrawer),
            MenuItem::action("复制等价 CLI 命令", CopyCliCommand),
        ]),
        Menu::new("视图").items(vec![
            MenuItem::action("加固控制台", GoConsole),
            MenuItem::action("检查与审计", GoInspect),
            MenuItem::action("全局系统设置", GoSettings),
            MenuItem::separator(),
            MenuItem::action("仅看警告日志", ToggleWarnOnly),
        ]),
    ]);
}

#[cfg(test)]
mod tests {
    // 窄导入：super::* 会带入 gpui_kit::* 的 #[test] 属性宏并遮蔽内置 test。
    use super::{build_key_bindings, primary_modifier};

    #[test]
    fn key_bindings_parse_for_macos_and_non_macos() {
        let mac = build_key_bindings("cmd");
        let other = build_key_bindings("ctrl");
        assert_eq!(mac.len(), 12);
        assert_eq!(other.len(), 12);
        if cfg!(target_os = "macos") {
            assert_eq!(primary_modifier(), "cmd");
        } else {
            assert_eq!(primary_modifier(), "ctrl");
        }
    }
}
