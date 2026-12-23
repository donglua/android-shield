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

pub fn register_menus_and_keys(cx: &mut gpui_kit::App) {
    cx.bind_keys([
        KeyBinding::new("secondary-q", Quit, None),
        KeyBinding::new("secondary-o", OpenApk, None),
        KeyBinding::new("secondary-r", StartProtect, None),
        KeyBinding::new("secondary-.", CancelProtect, None),
        KeyBinding::new("secondary-shift-k", CheckConfig, None),
        KeyBinding::new("secondary-e", ToggleRulesDrawer, None),
        KeyBinding::new("secondary-shift-c", CopyCliCommand, None),
        KeyBinding::new("secondary-1", GoConsole, None),
        KeyBinding::new("secondary-2", GoInspect, None),
        KeyBinding::new("secondary-3", GoSettings, None),
        KeyBinding::new("secondary-,", GoSettings, None),
        KeyBinding::new("escape", CloseOverlay, None),
    ]);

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
