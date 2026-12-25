//! shield-gui：Material Design 3 桌面界面入口（原生菜单、关窗守卫与 `--smoke-protect`）。
//!
//! 流水线执行走进程内 `shield-runner`，口令仅驻留会话内存并立即清零。

mod actions;
mod backend;
mod chrome;
mod cli_cmd;
mod embedded_runtime;
mod modals;
mod pages;
mod secret_store;
mod settings;
mod state;
mod theme;
mod widgets;

use std::path::PathBuf;

use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::*;
use shield_runner::config::Config;
use shield_runner::{run_protect, CancelToken, PipelineEvent, ProtectRequest};

use actions::{
    CancelProtect, CheckConfig, CloseOverlay, CopyCliCommand, GoConsole, GoInspect, GoSettings,
    MountMapping, MountYaml, OpenApk, PickOutputDir, Quit, StartProtect, ToggleRulesDrawer,
    ToggleWarnOnly,
};
use settings::GuiSettings;
use state::{App, Page};
use widgets::WhenExt;

impl Render for App {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.apply_pending_alias(window, cx);
        // 设置页预览草稿主题，其余页面用已保存主题；跟随系统读窗口外观。
        let theme_choice = if self.page == Page::Settings {
            self.settings_draft.theme
        } else {
            self.settings.theme
        };
        let light = match theme_choice {
            1 => true,
            2 => window.appearance() == WindowAppearance::Light,
            _ => false,
        };
        theme::set_light(light);
        if self.applied_light != Some(light) {
            self.applied_light = Some(light);
            Theme::change(
                if light {
                    ThemeMode::Light
                } else {
                    ThemeMode::Dark
                },
                Some(window),
                cx,
            );
        }

        let overlay = modals::render_overlay(self, cx);
        div()
            .key_context("ShieldGui")
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(|app, _: &Quit, _, cx| app.request_quit(cx)))
            .on_action(cx.listener(|app, _: &OpenApk, _, cx| app.pick_apk(cx)))
            .on_action(cx.listener(|app, _: &MountYaml, _, cx| app.pick_config_yaml(cx)))
            .on_action(cx.listener(|app, _: &MountMapping, _, cx| app.pick_r8_mapping(cx)))
            .on_action(cx.listener(|app, _: &PickOutputDir, _, cx| app.pick_output_dir(cx)))
            .on_action(cx.listener(|app, _: &StartProtect, window, cx| app.start(window, cx)))
            .on_action(cx.listener(|app, _: &CancelProtect, _, cx| app.cancel_run(cx)))
            .on_action(cx.listener(|app, _: &CheckConfig, _, cx| app.check_config(cx)))
            .on_action(
                cx.listener(|app, _: &ToggleRulesDrawer, _, cx| app.toggle_rules_drawer(cx)),
            )
            .on_action(cx.listener(|app, _: &CopyCliCommand, _, cx| app.copy_cli_command(cx)))
            .on_action(cx.listener(|app, _: &GoConsole, _, cx| app.navigate(Page::Console, cx)))
            .on_action(cx.listener(|app, _: &GoInspect, _, cx| app.navigate(Page::Inspect, cx)))
            .on_action(cx.listener(|app, _: &GoSettings, _, cx| app.navigate(Page::Settings, cx)))
            .on_action(cx.listener(|app, _: &ToggleWarnOnly, _, cx| {
                app.log_warn_only = !app.log_warn_only;
                cx.notify();
            }))
            .on_action(cx.listener(|app, _: &CloseOverlay, _, cx| app.close_overlay(cx)))
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .font_family(if cfg!(target_os = "macos") {
                ".AppleSystemUIFont"
            } else {
                "sans-serif"
            })
            .bg(rgb(theme::bg()))
            .text_color(rgb(theme::text()))
            .child(chrome::titlebar(self, cx))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_row()
                    .child(chrome::sidebar(self, cx))
                    .child(match self.page {
                        Page::Console => pages::console::render(self, cx).into_any_element(),
                        Page::Inspect => pages::inspect::render(self, cx).into_any_element(),
                        Page::Settings => pages::settings::render(self, cx).into_any_element(),
                    }),
            )
            .when(overlay.is_some(), |d| d.child(overlay.unwrap()))
    }
}

/// 无头冒烟：shield-gui --smoke-protect <apk> <keystore> <alias> <output>
/// 口令只从环境变量 SHIELD_SMOKE_KS_PASS / SHIELD_SMOKE_KEY_PASS 读取，不打开窗口。
fn smoke_protect(args: &[String]) -> i32 {
    let (apk, keystore, alias, output) = (
        PathBuf::from(&args[0]),
        PathBuf::from(&args[1]),
        args[2].clone(),
        PathBuf::from(&args[3]),
    );
    let mut ks_pass = std::env::var("SHIELD_SMOKE_KS_PASS")
        .unwrap_or_default()
        .into_bytes();
    let mut key_pass = std::env::var("SHIELD_SMOKE_KEY_PASS")
        .unwrap_or_default()
        .into_bytes();
    if ks_pass.is_empty() {
        backend::secure_zero(&mut key_pass);
        eprintln!("smoke: SHIELD_SMOKE_KS_PASS 未设置");
        return 2;
    }
    let signing_result = backend::load_signing(&keystore, &mut ks_pass, &mut key_pass, &alias);
    backend::secure_zero(&mut ks_pass);
    backend::secure_zero(&mut key_pass);
    let signing = match signing_result {
        Ok(k) => k,
        Err(e) => {
            eprintln!("smoke: 签名材料加载失败: {e}");
            return 1;
        }
    };
    let settings = GuiSettings::default();
    let dir = output.parent().map(|d| d.to_path_buf());
    let request = ProtectRequest {
        input_apk: apk,
        output_apk: output.clone(),
        report_path: dir.as_ref().map(|d| d.join("report.json")),
        mapping_path: dir.as_ref().map(|d| d.join("vmp-mapping.txt")),
        config: Config::default(),
        r8_mapping: None,
        bridge_dex: backend::probe_bridge_dex(&settings),
        native_libraries: backend::probe_native_libraries(&settings),
    };
    let cancel = CancelToken::default();
    match run_protect(&request, &signing, &cancel, &mut |event| {
        if let PipelineEvent::Log { warn, message } = event {
            eprintln!("{} {message}", if warn { "WARN" } else { "INFO" });
        }
    }) {
        Ok(report) => {
            println!(
                "smoke ok: output={} virtualized={} own_plaintext={}",
                output.display(),
                report.coverage.protected_methods,
                report.coverage.own_plaintext_methods
            );
            if let Some(dir) = dir {
                if let Ok(text) = std::fs::read_to_string(dir.join("report.json")) {
                    for line in backend::summarize_report_json(&text) {
                        println!("report: {line}");
                    }
                }
            }
            0
        }
        Err(e) => {
            eprintln!("smoke: 加固失败: {e}");
            1
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(|a| a == "--smoke-protect").unwrap_or(false) {
        if args.len() != 5 {
            eprintln!("usage: shield-gui --smoke-protect <apk> <keystore> <alias> <output>");
            std::process::exit(2);
        }
        std::process::exit(smoke_protect(&args[1..]));
    }
    gpui_kit::application().run(|cx| {
        gpui_kit::init(cx);
        actions::register_menus_and_keys(cx);
        Theme::change(ThemeMode::Dark, None, cx);
        let bounds = Bounds::centered(None, size(px(1280.), px(800.)), cx);
        gpui_kit::open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_background: WindowBackgroundAppearance::Opaque,
                titlebar: Some(TitlebarOptions {
                    title: Some("android-shield".into()),
                    appears_transparent: true,
                    traffic_light_position: Some(point(px(12.), px(13.))),
                }),
                ..Default::default()
            },
            cx,
            |window, cx| {
                let app = cx.new(|cx| App::new(window, cx));
                let app_close = app.clone();
                window.on_window_should_close(cx, move |_, cx| {
                    app_close.update(cx, |app, cx| app.request_close(cx))
                });
                app
            },
        )
        .detach();
        cx.activate(true);
    });
}
