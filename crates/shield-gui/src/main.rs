//! shield-gui：按深色设计稿（加固控制台 + 全局系统设置两页）实现的 GPUI 界面。
//!
//! 布局、配色与密度对齐设计稿；图面示意数据不照抄：初始为空状态、
//! DEX 加密默认关、未实现能力标「规划中」禁用、无暂停按钮、无虚构
//! 授权/CPU 信息。流水线执行走 shield-runner（进程内），不套壳 CLI。

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::*;
use shield_runner::config::{Config, Scope};
use shield_runner::{run_protect, CancelToken, PipelineEvent, PipelineStep, ProtectRequest};

/// 条件链式修饰（GPUI 的 FluentBuilder 未经 gpui-kit 再导出，本地补齐）。
trait WhenExt: Sized {
    fn when(self, cond: bool, f: impl FnOnce(Self) -> Self) -> Self {
        if cond {
            f(self)
        } else {
            self
        }
    }
}
impl<T> WhenExt for T {}

// ---- 设计稿配色（深蓝灰底 + 品牌蓝，面板靠明度分层）----
const BG: u32 = 0x0a101d;
const SIDEBAR: u32 = 0x0b1220;
const PANEL: u32 = 0x0f1929;
const PANEL_2: u32 = 0x121f33;
const INSET: u32 = 0x0a1322;
const BORDER: u32 = 0x1e2e47;
const TEXT: u32 = 0xe8eef7;
const MUTED: u32 = 0x93a4bc;
const FAINT: u32 = 0x64748f;
const BLUE: u32 = 0x1e5ddc;
const BLUE_BRIGHT: u32 = 0x2b6fe8;
const SELECTED: u32 = 0x1a2a47;
const YELLOW: u32 = 0xe8a33d;

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Console,
    Settings,
}

#[derive(Clone, Copy, PartialEq)]
enum RunState {
    Idle,
    Running,
    Cancelling,
    Succeeded,
    Failed,
    Cancelled,
}

struct App {
    page: Page,
    /// 0=core 1=app 2=all
    scope: usize,
    vmp: bool,
    dex_encrypt: bool,
    apk: Option<(PathBuf, u64)>,
    keystore: Option<PathBuf>,
    alias_input: Entity<InputState>,
    ks_pass_input: Entity<InputState>,
    key_pass_input: Entity<InputState>,
    run_state: RunState,
    current_step: Option<usize>,
    logs: Vec<(bool, String)>,
    cancel: Option<CancelToken>,
    started: Option<Instant>,
    result: Option<String>,
    output_path: Option<PathBuf>,
    // 设置页本地状态（尚未持久化到 gui-settings.toml）
    theme: usize, // 0 深 1 浅 2 跟随系统
    confirm_before_run: bool,
    auto_export_report: bool,
    strict_verify: bool,
    auto_detect_dist: bool,
}

impl App {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let alias_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("别名（单条目可留空）"));
        let ks_pass_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("密钥库口令（仅会话内存）")
                .masked(true)
        });
        let key_pass_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("私钥口令（空=同密钥库）")
                .masked(true)
        });
        let page = if std::env::var("SHIELD_GUI_PAGE").as_deref() == Ok("settings") {
            Page::Settings
        } else {
            Page::Console
        };
        Self {
            page,
            scope: 0,
            vmp: true,
            dex_encrypt: false, // 产品默认关，不照设计稿开启态
            apk: None,
            keystore: None,
            alias_input,
            ks_pass_input,
            key_pass_input,
            run_state: RunState::Idle,
            current_step: None,
            logs: vec![(false, "等待任务开始".into())],
            cancel: None,
            started: None,
            result: None,
            output_path: None,
            theme: 0,
            confirm_before_run: false,
            auto_export_report: false,
            strict_verify: false,
            auto_detect_dist: false,
        }
    }

    fn pick_apk(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("选择要加固的 APK")),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(path) = paths.into_iter().next() {
                    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                    let _ = this.update(cx, |app, cx| {
                        app.apk = Some((path, size));
                        app.run_state = RunState::Idle;
                        app.current_step = None;
                        app.result = None;
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }
    fn pick_keystore(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("选择签名密钥库（JKS / PKCS#12）")),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(path) = paths.into_iter().next() {
                    let _ = this.update(cx, |app, cx| {
                        app.keystore = Some(path);
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }

    fn log(&mut self, warn: bool, message: String) {
        self.logs.push((warn, message));
        if self.logs.len() > 200 {
            self.logs.drain(..self.logs.len() - 200);
        }
    }

    fn start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if matches!(self.run_state, RunState::Running | RunState::Cancelling) {
            return;
        }
        let Some((input, _)) = self.apk.clone() else {
            self.log(true, "未选择 APK".into());
            cx.notify();
            return;
        };
        let Some(keystore) = self.keystore.clone() else {
            self.log(true, "未选择签名密钥库（JKS / PKCS#12）".into());
            cx.notify();
            return;
        };
        let alias = self.alias_input.read(cx).value().trim().to_string();
        let mut ks_pass = self.ks_pass_input.read(cx).value().as_bytes().to_vec();
        let mut key_pass = self.key_pass_input.read(cx).value().as_bytes().to_vec();
        // 口令只进会话内存：取走后立即清空输入框，不落盘、不进日志。
        self.ks_pass_input
            .update(cx, |state, cx| state.set_value("", window, cx));
        self.key_pass_input
            .update(cx, |state, cx| state.set_value("", window, cx));
        if ks_pass.is_empty() {
            self.log(true, "密钥库口令为空".into());
            cx.notify();
            return;
        }
        let output = default_output(&input);
        let config = Config {
            scope: Some([Scope::Core, Scope::App, Scope::All][self.scope]),
            vmp_enabled: self.vmp,
            dex_encrypt_enabled: self.dex_encrypt,
            ..Config::default()
        };
        let auto_export = self.auto_export_report;
        let cancel = CancelToken::default();
        self.cancel = Some(cancel.clone());
        self.run_state = RunState::Running;
        self.current_step = None;
        self.result = None;
        self.output_path = Some(output.clone());
        self.started = Some(Instant::now());
        self.logs.clear();
        self.log(false, format!("开始加固: {}", file_name(&input)));
        cx.notify();

        let (tx, rx) = mpsc::channel::<GuiEvent>();
        std::thread::spawn(move || {
            let send = |event: GuiEvent| {
                let _ = tx.send(event);
            };
            let signing = load_signing(&keystore, &mut ks_pass, &mut key_pass, &alias);
            ks_pass.fill(0);
            key_pass.fill(0);
            let signing = match signing {
                Ok(key) => key,
                Err(e) => {
                    send(GuiEvent::Done(Err(format!("签名材料加载失败: {e}"))));
                    return;
                }
            };
            let bridge_dex = probe_bridge_dex();
            let native_libraries = probe_native_libraries();
            if config.dex_encrypt_enabled && bridge_dex.is_none() {
                send(GuiEvent::Done(Err(
                    "DEX 加密需要桥接 DEX：未在随包 dist/bridge 或 SHIELD_BRIDGE_DEX 找到".into(),
                )));
                return;
            }
            if config.dex_encrypt_enabled && native_libraries.is_empty() {
                send(GuiEvent::Done(Err(
                    "DEX 加密需要 native 库：未在随包 dist/native 或 SHIELD_NATIVE_LIB_DIR 找到"
                        .into(),
                )));
                return;
            }
            let dir = output.parent().map(|d| d.to_path_buf());
            let request = ProtectRequest {
                input_apk: input,
                output_apk: output,
                report_path: if auto_export {
                    dir.as_ref().map(|d| d.join("report.json"))
                } else {
                    None
                },
                mapping_path: if auto_export {
                    dir.as_ref().map(|d| d.join("vmp-mapping.txt"))
                } else {
                    None
                },
                config,
                r8_mapping: None,
                bridge_dex,
                native_libraries,
            };
            let tx_events = tx.clone();
            let result = run_protect(&request, &signing, &cancel, &mut |event| {
                let _ = tx_events.send(GuiEvent::Pipeline(event));
            });
            send(GuiEvent::Done(
                result
                    .map(|report| {
                        let own = report.coverage.own_methods.max(1);
                        format!(
                            "虚拟化 {} · 自有虚拟化率 {:.1}% · 明文 {} · 载荷 {:.1} KB",
                            report.coverage.protected_methods,
                            report.coverage.own_virtualized_methods as f64 * 100.0 / own as f64,
                            report.coverage.own_plaintext_methods,
                            report.sizes.payload_bytes as f64 / 1024.0,
                        )
                    })
                    .map_err(|e| e.to_string()),
            ));
        });

        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(40))
                .await;
            let mut events = Vec::new();
            while let Ok(event) = rx.try_recv() {
                events.push(event);
            }
            let disconnected = events.iter().any(|e| matches!(e, GuiEvent::Done(_)));
            let done = this.update(cx, |app, cx| {
                let mut finished = false;
                for event in events {
                    match event {
                        GuiEvent::Pipeline(PipelineEvent::StepStarted(step)) => {
                            app.current_step = PipelineStep::ALL.iter().position(|s| *s == step);
                            app.log(false, format!("[RUNNING] {}", step.label()));
                        }
                        GuiEvent::Pipeline(PipelineEvent::Progress { step, done, total }) => {
                            app.log(false, format!("{} {done}/{total}", step.label()));
                        }
                        GuiEvent::Pipeline(PipelineEvent::Log { warn, message }) => {
                            app.log(warn, message);
                        }
                        GuiEvent::Pipeline(PipelineEvent::Finished) => {
                            app.log(false, "流水线完成".into());
                        }
                        GuiEvent::Pipeline(PipelineEvent::Failed(message)) => {
                            app.log(true, message);
                        }
                        GuiEvent::Pipeline(PipelineEvent::Cancelled) => {
                            app.log(true, "已取消，未写出半成品".into());
                        }
                        GuiEvent::Done(Ok(summary)) => {
                            app.run_state = RunState::Succeeded;
                            app.current_step = Some(PipelineStep::ALL.len());
                            app.result = Some(summary);
                            finished = true;
                        }
                        GuiEvent::Done(Err(message)) => {
                            if app.run_state == RunState::Cancelling
                                || message.contains("cancelled")
                            {
                                app.run_state = RunState::Cancelled;
                            } else {
                                app.run_state = RunState::Failed;
                                app.log(true, message);
                            }
                            finished = true;
                        }
                    }
                }
                if finished {
                    app.cancel = None;
                }
                cx.notify();
                finished
            });
            match done {
                Ok(true) | Err(_) => break,
                Ok(false) if disconnected => break,
                Ok(false) => continue,
            }
        })
        .detach();
    }

    fn cancel_run(&mut self, cx: &mut Context<Self>) {
        if self.run_state == RunState::Running {
            if let Some(cancel) = &self.cancel {
                cancel.cancel();
            }
            self.run_state = RunState::Cancelling;
            self.log(true, "已请求取消，等待当前阶段边界停机".into());
            cx.notify();
        }
    }
}

// ---- 小组件 ----

fn card() -> Div {
    div()
        .rounded(px(10.))
        .border_1()
        .border_color(rgb(BORDER))
        .bg(rgb(PANEL))
        .p(px(16.))
}

fn toggle(on: bool, disabled: bool) -> Div {
    let track = if disabled {
        0x2a3648
    } else if on {
        BLUE_BRIGHT
    } else {
        0x3a4a63
    };
    div()
        .w(px(42.))
        .h(px(24.))
        .flex_shrink_0()
        .rounded_full()
        .bg(rgb(track))
        .flex()
        .flex_row()
        .items_center()
        .px(px(3.))
        .when(on, |d| d.justify_end())
        .child(
            div()
                .w(px(18.))
                .h(px(18.))
                .rounded_full()
                .bg(rgb(if disabled { 0x8a97ab } else { 0xffffff })),
        )
}

fn badge(text: &str, color: u32, bg: u32) -> Div {
    div()
        .px(px(10.))
        .py(px(5.))
        .rounded(px(6.))
        .bg(rgb(bg))
        .text_size(px(12.))
        .text_color(rgb(color))
        .child(text.to_string())
}

fn field(value: &str) -> Div {
    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .h(px(38.))
        .flex()
        .items_center()
        .px(px(12.))
        .rounded(px(7.))
        .border_1()
        .border_color(rgb(BORDER))
        .bg(rgb(INSET))
        .text_size(px(13.))
        .text_color(rgb(MUTED))
        .whitespace_nowrap()
        .overflow_hidden()
        .child(value.to_string())
}

fn ring(fraction: f32) -> AnyElement {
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
                let mut builder = PathBuilder::stroke(px(11.));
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
            arc(0.0, 1.0, 0x1c2b45, window);
            arc(0.0, fraction.clamp(0.0, 1.0), BLUE_BRIGHT, window);
        },
    )
    .w(px(118.))
    .h(px(118.))
    .flex_shrink_0()
    .into_any_element()
}

enum GuiEvent {
    Pipeline(PipelineEvent),
    Done(Result<String, String>),
}

fn file_name(path: &std::path::Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

fn default_output(input: &std::path::Path) -> PathBuf {
    let stem = input
        .file_stem()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "app".into());
    input.with_file_name(format!("{stem}-protected.apk"))
}

fn load_signing(
    keystore: &std::path::Path,
    ks_pass: &mut [u8],
    key_pass: &mut [u8],
    alias: &str,
) -> Result<shield_apk::keystore::SigningKey, String> {
    let bytes =
        std::fs::read(keystore).map_err(|e| format!("无法读取 {}: {e}", keystore.display()))?;
    let is_jks = bytes.len() >= 4 && bytes[..4] == [0xfe, 0xed, 0xfe, 0xed];
    let key = if key_pass.is_empty() {
        None
    } else {
        Some(&*key_pass)
    };
    let alias = if alias.is_empty() { None } else { Some(alias) };
    let result = if is_jks {
        shield_apk::keystore::load_jks(&bytes, ks_pass, key, alias)
    } else {
        shield_apk::keystore::load_pkcs12(&bytes, ks_pass, key, alias)
    };
    result.map_err(|e| e.to_string())
}

fn probe_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            dirs.push(dir.to_path_buf());
            if let Some(parent) = dir.parent() {
                dirs.push(parent.to_path_buf());
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd);
    }
    dirs
}

fn probe_bridge_dex() -> Option<Vec<u8>> {
    if let Ok(path) = std::env::var("SHIELD_BRIDGE_DEX") {
        return std::fs::read(path).ok();
    }
    probe_dirs()
        .iter()
        .map(|d| d.join("dist/bridge/vmp-bridge.dex"))
        .find(|p| p.is_file())
        .and_then(|p| std::fs::read(p).ok())
}

fn probe_native_libraries() -> Vec<(String, Vec<u8>)> {
    let dir = std::env::var("SHIELD_NATIVE_LIB_DIR")
        .map(PathBuf::from)
        .ok()
        .filter(|p| p.is_dir())
        .or_else(|| {
            probe_dirs()
                .iter()
                .map(|d| d.join("dist/native"))
                .find(|p| p.is_dir())
        });
    let Some(dir) = dir else {
        return Vec::new();
    };
    let mut libraries = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let abi = entry.file_name().to_string_lossy().into_owned();
            let so = entry.path().join("libshield.so");
            if so.is_file() {
                if let Ok(bytes) = std::fs::read(&so) {
                    libraries.push((abi, bytes));
                }
            }
        }
    }
    libraries.sort_by(|a, b| a.0.cmp(&b.0));
    libraries
}

impl App {
    fn sidebar(&self, cx: &mut Context<Self>) -> Div {
        let nav: [(&str, &str, &str, Option<Page>); 7] = [
            (
                "shield",
                "加固控制台",
                "Protect Workbench",
                Some(Page::Console),
            ),
            ("search", "检查与审计", "Inspect & Verify", None),
            ("box", "批量加固任务", "Batch Matrix · 规划中", None),
            ("key", "密钥与签名管理", "Keystores & Signs · 规划中", None),
            ("chart", "报告与映射表", "Reports & Mapping", None),
            ("gear", "运行时与编译构建", "Runtime & Build", None),
            ("wrench", "全局系统设置", "Settings", Some(Page::Settings)),
        ];
        let glyph = |k: &str| match k {
            "shield" => "◆",
            "search" => "◎",
            "box" => "▦",
            "key" => "⚷",
            "chart" => "▥",
            "gear" => "⚙",
            _ => "⚒",
        };
        div()
            .w(px(248.))
            .flex_shrink_0()
            .flex()
            .flex_col()
            .bg(rgb(SIDEBAR))
            .border_r_1()
            .border_color(rgb(BORDER))
            .px(px(12.))
            .py(px(16.))
            .gap(px(4.))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(10.))
                    .px(px(6.))
                    .pb(px(16.))
                    .child(
                        div()
                            .w(px(38.))
                            .h(px(38.))
                            .rounded(px(9.))
                            .border_1()
                            .border_color(rgb(BORDER))
                            .bg(rgb(PANEL_2))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(19.))
                            .text_color(rgb(BLUE_BRIGHT))
                            .child("◆"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_size(px(19.))
                                    .font_weight(FontWeight::BOLD)
                                    .child("android-shield"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(MUTED))
                                    .child("独立 Android 应用安全加固平台"),
                            ),
                    ),
            )
            .children(nav.into_iter().map(|(icon, title, sub, page)| {
                let active = page == Some(self.page);
                let mut item = div()
                    .id(SharedString::from(format!("nav-{title}")))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(10.))
                    .px(px(12.))
                    .py(px(10.))
                    .rounded(px(8.))
                    .when(active, |d| {
                        d.bg(if self.page == Page::Settings {
                            rgb(BLUE)
                        } else {
                            rgb(SELECTED)
                        })
                    })
                    .when(page.is_some() && !active, |d| {
                        d.cursor_pointer().hover(|s| s.bg(rgb(PANEL_2)))
                    })
                    .child(
                        div()
                            .w(px(20.))
                            .text_size(px(16.))
                            .text_color(rgb(if active { TEXT } else { MUTED }))
                            .child(glyph(icon)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(1.))
                            .child(
                                div()
                                    .text_size(px(14.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(if active { TEXT } else { 0xc7d2e2 }))
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(if active && self.page == Page::Settings {
                                        0xcfe0ff
                                    } else {
                                        FAINT
                                    }))
                                    .child(sub),
                            ),
                    );
                if let Some(p) = page {
                    item = item.on_click(cx.listener(move |app, _, _, cx| {
                        app.page = p;
                        cx.notify();
                    }));
                }
                item
            }))
            .child(div().flex_1())
            .child(
                div()
                    .px(px(6.))
                    .pt(px(12.))
                    .border_t_1()
                    .border_color(rgb(BORDER))
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .text_size(px(11.))
                    .text_color(rgb(FAINT))
                    .child("运行环境: Rust + C++17")
                    .child("主机端不用 Java · 稳定优先"),
            )
    }

    fn console(&self, cx: &mut Context<Self>) -> Div {
        let has_apk = self.apk.is_some();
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
        let active_step = match self.run_state {
            RunState::Succeeded => 4,
            RunState::Running | RunState::Cancelling => match self.current_step {
                Some(4) => 3,
                Some(5) => 4,
                Some(_) => 2,
                None => 2,
            },
            _ if has_apk => 1,
            _ => 0,
        };
        let running = matches!(self.run_state, RunState::Running | RunState::Cancelling);
        let fraction = match self.run_state {
            RunState::Succeeded => 1.0,
            _ => self.current_step.map(|i| i as f32 / 6.0).unwrap_or(0.0),
        };
        let status = match self.run_state {
            RunState::Running => "加固中: runner 事件驱动",
            RunState::Cancelling => "取消中: 等待阶段边界停机",
            RunState::Succeeded => "加固完成",
            RunState::Failed => "加固失败: 见日志",
            RunState::Cancelled => "已取消",
            RunState::Idle if has_apk => "待执行: 配置签名后开始加固",
            RunState::Idle => "等待导入应用文件",
        };
        let elapsed = self
            .started
            .map(|t| {
                let secs = t.elapsed().as_secs();
                format!("已耗时: {:02}:{:02}", secs / 60, secs % 60)
            })
            .unwrap_or_else(|| "已耗时: 00:00".into());
        let scopes = [
            (
                "core (核心推荐)",
                "自动排除 UI、AndroidX、Compose、生成代码",
            ),
            ("app (应用全量)", "本包全量加固，仅保留运行时包"),
            ("all (自定义规则)", "按 include/exclude 与 YAML 规则生效"),
        ];
        let (apk_title, apk_sub) = match &self.apk {
            Some((path, size)) => (
                format!("{} ({:.1} MB)", file_name(path), *size as f64 / 1_048_576.0),
                "已选择，运行前将解析包名 / minSdk / DEX 数量".to_string(),
            ),
            None => (
                "未选择 APK".to_string(),
                "选择或拖入 app-release.apk 开始".to_string(),
            ),
        };

        div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .p(px(16.))
            .gap(px(12.))
            // 五步流程条
            .child(
                div()
                    .h(px(64.))
                    .flex_shrink_0()
                    .flex()
                    .flex_row()
                    .rounded(px(10.))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .bg(rgb(PANEL))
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
                            .gap(px(10.))
                            .px(px(16.))
                            .when(active, |d| d.bg(rgb(BLUE)))
                            .child(
                                div()
                                    .w(px(26.))
                                    .h(px(26.))
                                    .flex_shrink_0()
                                    .rounded_full()
                                    .border_1()
                                    .border_color(rgb(if active || done {
                                        TEXT
                                    } else {
                                        FAINT
                                    }))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(13.))
                                    .text_color(rgb(if active || done { TEXT } else { FAINT }))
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
                                            .text_size(px(14.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(if active {
                                                TEXT
                                            } else if done {
                                                0xc7d2e2
                                            } else {
                                                MUTED
                                            }))
                                            .whitespace_nowrap()
                                            .child(title),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .text_color(rgb(if active { 0xcfe0ff } else { FAINT }))
                                            .child(sub),
                                    ),
                            )
                            .child(div().flex_1())
                            .when(i < 4, |d| {
                                d.child(
                                    div()
                                        .text_size(px(18.))
                                        .text_color(rgb(FAINT))
                                        .child("›"),
                                )
                            })
                    })),
            )
            // 依赖检测条
            .child(
                div()
                    .h(px(38.))
                    .flex_shrink_0()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(16.))
                    .px(px(14.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .bg(rgb(PANEL))
                    .text_size(px(12.))
                    .child(
                        div()
                            .text_color(rgb(MUTED))
                            .child("○ 依赖检测: 桥接 DEX / native 库选择 APK 后校验"),
                    )
                    .child(div().text_color(rgb(FAINT)).child("|"))
                    .child(
                        div()
                            .text_color(rgb(if self.keystore.is_some() {
                                0x4cc38a
                            } else {
                                YELLOW
                            }))
                            .child(if self.keystore.is_some() {
                                "✓ 签名密钥库已选择"
                            } else {
                                "⚠ 签名证书未配置"
                            }),
                    )
                    .child(div().flex_1())
                    .child(
                        div()
                            .text_color(rgb(FAINT))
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
                    .gap(px(16.))
                    // 左：应用配置
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .justify_between()
                            .gap(px(12.))
                            .child(
                                div()
                                    .text_size(px(16.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("应用配置 / Configuration"),
                            )
                            .child(
                                card()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(14.))
                                    .child(
                                        div()
                                            .w(px(46.))
                                            .h(px(46.))
                                            .flex_shrink_0()
                                            .rounded(px(9.))
                                            .border_1()
                                            .border_color(rgb(BORDER))
                                            .bg(rgb(PANEL_2))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .text_size(px(20.))
                                            .text_color(rgb(MUTED))
                                            .child("▣"),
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
                                                    .text_size(px(15.))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .whitespace_nowrap()
                                                    .overflow_hidden()
                                                    .child(apk_title),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(12.))
                                                    .text_color(rgb(MUTED))
                                                    .child(apk_sub),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id("pick-apk")
                                            .px(px(14.))
                                            .py(px(8.))
                                            .rounded(px(7.))
                                            .border_1()
                                            .border_color(rgb(BORDER))
                                            .bg(rgb(PANEL_2))
                                            .text_size(px(13.))
                                            .cursor_pointer()
                                            .hover(|s| s.bg(rgb(SELECTED)))
                                            .on_click(cx.listener(|app, _, _, cx| app.pick_apk(cx)))
                                            .child(if has_apk { "更换文件" } else { "选择 APK" }),
                                    )
                                    .child(
                                        div()
                                            .px(px(14.))
                                            .py(px(8.))
                                            .rounded(px(7.))
                                            .border_1()
                                            .border_color(rgb(BORDER))
                                            .text_size(px(13.))
                                            .text_color(rgb(FAINT))
                                            .child("配置检查"),
                                    ),
                            )
                            .child(
                                card()
                                    .flex()
                                    .flex_col()
                                    .gap(px(12.))
                                    .child(
                                        div()
                                            .text_size(px(14.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child("加固范围 (--scope)"),
                                    )
                                    .child(div().flex().flex_row().gap(px(10.)).children(
                                        scopes.into_iter().enumerate().map(|(i, (t, s))| {
                                            let sel = i == self.scope;
                                            div()
                                                .id(SharedString::from(format!("scope-{i}")))
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .flex_col()
                                                .gap(px(5.))
                                                .p(px(12.))
                                                .rounded(px(8.))
                                                .border_1()
                                                .border_color(rgb(if sel {
                                                    BLUE_BRIGHT
                                                } else {
                                                    BORDER
                                                }))
                                                .when(sel, |d| d.bg(rgb(SELECTED)))
                                                .cursor_pointer()
                                                .hover(|s| s.bg(rgb(PANEL_2)))
                                                .on_click(cx.listener(move |app, _, _, cx| {
                                                    app.scope = i;
                                                    cx.notify();
                                                }))
                                                .child(
                                                    div()
                                                        .flex()
                                                        .flex_row()
                                                        .justify_between()
                                                        .child(
                                                            div()
                                                                .text_size(px(14.))
                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                .child(t)
                                                        )
                                                        .when(sel, |d| {
                                                            d.child(
                                                                div()
                                                                    .text_color(rgb(BLUE_BRIGHT))
                                                                    .child("✓"),
                                                            )
                                                        }),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(12.))
                                                        .text_color(rgb(MUTED))
                                                        .child(s),
                                                )
                                        }),
                                    )),
                            )
                            .child(
                                card()
                                    .flex()
                                    .flex_col()
                                    .gap(px(13.))
                                    .child(
                                        div()
                                            .text_size(px(14.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child("核心防护策略"),
                                    )
                                    .child(self.strategy_row(
                                        cx,
                                        "vmp",
                                        self.vmp,
                                        false,
                                        "Dex-VMP 虚拟机保护: 抽取核心方法为 VMP 字节码 (SHLD TLV, Stub 桩生成)",
                                    ))
                                    .child(self.strategy_row(
                                        cx,
                                        "dex",
                                        self.dex_encrypt,
                                        false,
                                        "DEX 整包加密 (--dex-encrypt): 全部 classes*.dex 抽入加密载荷，默认关",
                                    ))
                                    .child(self.strategy_row(
                                        cx,
                                        "obf",
                                        false,
                                        true,
                                        "代码混淆 (类名重命名、控制流平坦化)",
                                    ))
                                    .child(self.strategy_row(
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
                                    .gap(px(7.))
                                    .child(
                                        div()
                                            .text_size(px(14.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child("签名与输出配置 (--keystore)"),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(10.))
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .text_size(px(13.))
                                                    .text_color(rgb(MUTED))
                                                    .whitespace_nowrap()
                                                    .overflow_hidden()
                                                    .child(match &self.keystore {
                                                        Some(path) => format!(
                                                            "签名库: {}",
                                                            file_name(path)
                                                        ),
                                                        None => "签名库: 未配置（JKS / PKCS#12）"
                                                            .into(),
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .id("pick-keystore")
                                                    .px(px(12.))
                                                    .py(px(7.))
                                                    .rounded(px(7.))
                                                    .border_1()
                                                    .border_color(rgb(BORDER))
                                                    .bg(rgb(PANEL_2))
                                                    .text_size(px(13.))
                                                    .cursor_pointer()
                                                    .hover(|s| s.bg(rgb(SELECTED)))
                                                    .on_click(cx.listener(|app, _, _, cx| {
                                                        app.pick_keystore(cx)
                                                    }))
                                                    .child("选择密钥库"),
                                            ),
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
                                                    .child(Input::new(&self.alias_input)),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .child(Input::new(&self.ks_pass_input)),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .child(Input::new(&self.key_pass_input)),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(13.))
                                            .text_color(rgb(MUTED))
                                            .child("方案: V2 + V3 签名 (纯 Rust shield-apk 引擎) | 16 KB 对齐打包"),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .gap(px(8.))
                                            .text_size(px(13.))
                                            .child(
                                                div()
                                                    .text_color(rgb(MUTED))
                                                    .child(match &self.output_path {
                                                        Some(path) => {
                                                            format!("输出路径: {}", file_name(path))
                                                        }
                                                        None => "输出路径: <输入>-protected.apk"
                                                            .into(),
                                                    }),
                                            )

                                    ),
                            ),
                    )
                    // 右：执行与监控
                    .child(
                        div()
                            .w(px(470.))
                            .flex_shrink_0()
                            .flex()
                            .flex_col()
                            .gap(px(12.))
                            .child(
                                div()
                                    .text_size(px(16.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("加固执行与监控 / Progress & Log"),
                            )
                            .child(
                                card()
                                    .flex_1()
                                    .min_h_0()
                                    .flex()
                                    .flex_col()
                                    .gap(px(14.))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(18.))
                                            .child(ring(fraction))
                                            .child(
                                                div()
                                                    .flex()
                                                    .flex_col()
                                                    .gap(px(5.))
                                                    .child(
                                                        div()
                                                            .text_size(px(40.))
                                                            .font_weight(FontWeight::BOLD)
                                                            .child(format!("{}%", (fraction * 100.0) as u32)),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(14.))
                                                            .font_weight(FontWeight::SEMIBOLD)
.child(status),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(12.))
                                                            .text_color(rgb(MUTED))
                                                            .child(format!("{elapsed} | 阶段计数由 runner 事件驱动")),
                                                    ),
                                            ),
                                    )
                                    .child(div().h(px(1.)).bg(rgb(BORDER)))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap(px(9.))
                                            .text_size(px(13.))
                                            .children(
                                                PipelineStep::ALL.iter().enumerate().map(
                                                    |(i, step)| {
                                                        let (mark, tag, color) =
                                                            match self.current_step {
                                                                Some(cur) if i < cur => {
                                                                    ("✓", "[已完成]", 0x4cc38a)
                                                                }
                                                                Some(cur) if i == cur => {
                                                                    ("●", "[RUNNING]", BLUE_BRIGHT)
                                                                }
                                                                _ => ("○", "[等待中]", FAINT),
                                                            };
                                                        div()
                                                            .flex()
                                                            .flex_row()
                                                            .gap(px(8.))
                                                            .child(
                                                                div()
                                                                    .text_color(rgb(color))
                                                                    .child(mark),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_color(rgb(MUTED))
                                                                    .child(format!(
                                                                        "{tag} {}",
                                                                        step.label()
                                                                    )),
                                                            )
                                                    },
                                                ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_h_0()
                                            .rounded(px(8.))
                                            .border_1()
                                            .border_color(rgb(BORDER))
                                            .bg(rgb(INSET))
                                            .p(px(12.))
                                            .flex()
                                            .flex_col()
                                            .gap(px(5.))
                                            .text_size(px(12.))
                                            .children(self.logs.iter().rev().take(8).rev().map(
                                                |(warn, message)| {
                                                    div()
                                                        .text_color(rgb(if *warn {
                                                            YELLOW
                                                        } else {
                                                            MUTED
                                                        }))
                                                        .whitespace_nowrap()
                                                        .overflow_hidden()
                                                        .child(format!(
                                                            "[{}] {message}",
                                                            if *warn { "WARN" } else { "INFO" }
                                                        ))
                                                },
                                            )),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .gap(px(8.))
.child(badge(
                                                self.result
                                                    .as_deref()
                                                    .unwrap_or("自有代码虚拟化率: — · 载荷体积: —"),
                                                MUTED,
                                                PANEL_2,
                                            )),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(10.))
                                            .child(
                                                div()
                                                    .id("start-protect")
                                                    .px(px(20.))
                                                    .py(px(11.))
                                                    .rounded(px(8.))
                                                    .bg(rgb(if has_apk && !running {
                                                        BLUE
                                                    } else {
                                                        0x2a3c5c
                                                    }))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(
                                                        |app, _, window, cx| {
                                                            app.start(window, cx)
                                                        },
                                                    ))
                                                    .text_size(px(14.))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(rgb(if has_apk {
                                                        TEXT
                                                    } else {
                                                        MUTED
                                                    }))
                                                    .child(if running { "加固中…" } else { "开始加固" }),
                                            )
                                            .child(
                                                div()
                                                    .id("cancel-protect")
                                                    .px(px(16.))
                                                    .py(px(11.))
                                                    .rounded(px(8.))
                                                    .border_1()
                                                    .border_color(rgb(BORDER))
                                                    .text_size(px(14.))
                                                    .text_color(rgb(if running {
                                                        TEXT
                                                    } else {
                                                        FAINT
                                                    }))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|app, _, _, cx| {
                                                        app.cancel_run(cx)
                                                    }))
                                                    .child("终止加固"),
                                            )
                                            .child(
                                                div()
                                                    .px(px(16.))
                                                    .py(px(11.))
                                                    .rounded(px(8.))
                                                    .border_1()
                                                    .border_color(rgb(BORDER))
                                                    .text_size(px(14.))
                                                    .text_color(rgb(FAINT))
                                                    .child(if self.result.is_some() {
                                                        "报告见上方摘要"
                                                    } else {
                                                        "查看报告"
                                                    }),
                                            ),
                                    ),
                            ),
                    ),
            )
    }

    fn strategy_row(
        &self,
        cx: &mut Context<Self>,
        id: &'static str,
        on: bool,
        disabled: bool,
        label: &'static str,
    ) -> Stateful<Div> {
        let mut row = div()
            .id(id)
            .flex()
            .flex_row()
            .items_center()
            .gap(px(12.))
            .child(toggle(on, disabled))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_size(px(13.))
                    .text_color(rgb(if disabled { FAINT } else { 0xd6e0ee }))
                    .child(label),
            )
            .when(disabled, |d| {
                d.child(
                    div()
                        .px(px(8.))
                        .py(px(3.))
                        .rounded(px(5.))
                        .border_1()
                        .border_color(rgb(BORDER))
                        .text_size(px(11.))
                        .text_color(rgb(FAINT))
                        .child("规划中"),
                )
            });
        if !disabled {
            row = row
                .cursor_pointer()
                .on_click(cx.listener(move |app, _, _, cx| {
                    match id {
                        "vmp" => app.vmp = !app.vmp,
                        "dex" => app.dex_encrypt = !app.dex_encrypt,
                        _ => {}
                    }
                    cx.notify();
                }));
        }
        row
    }

    fn settings(&self, cx: &mut Context<Self>) -> Div {
        let themes = ["深色模式 ✓", "浅色模式", "跟随系统"];
        div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .p(px(20.))
            .gap(px(16.))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_start()
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .gap(px(5.))
                            .child(
                                div()
                                    .text_size(px(24.))
                                    .font_weight(FontWeight::BOLD)
                                    .child("全局系统设置 / Settings"),
                            )
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .text_color(rgb(MUTED))
                                    .child("配置主机工具链路径、全局加固策略与系统首选项"),
                            ),
                    )
                    .child(
                        div()
                            .px(px(16.))
                            .py(px(10.))
                            .rounded(px(8.))
                            .border_1()
                            .border_color(rgb(BORDER))
                            .bg(rgb(PANEL_2))
                            .text_size(px(13.))
                            .child("恢复默认"),
                    )
                    .child(div().w(px(10.)))
                    .child(
                        div()
                            .px(px(18.))
                            .py(px(10.))
                            .rounded(px(8.))
                            .bg(rgb(BLUE))
                            .text_size(px(13.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("保存设置"),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_row()
                    .gap(px(16.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(16.))
                            .child(
                                card()
                                    .flex()
                                    .flex_col()
                                    .gap(px(13.))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .justify_between()
                                            .items_center()
                                            .child(
                                                div()
                                                    .text_size(px(16.))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .child("工具链与运行时路径"),
                                            )
                                            .child(badge("重新检测", MUTED, PANEL_2)),
                                    )
                                    .child(self.path_row(
                                        "桥接 DEX (vmp-bridge.dex)",
                                        "随包分发 / 自动探测",
                                        "待检测",
                                        MUTED,
                                    ))
                                    .child(self.path_row(
                                        "native 库目录",
                                        "arm64-v8a / armeabi-v7a / x86_64",
                                        "待检测",
                                        MUTED,
                                    ))
                                    .child(self.path_row(
                                        "ANDROID_NDK_HOME",
                                        "未配置 (仅重编 native 时需要)",
                                        "可选",
                                        FAINT,
                                    ))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(12.))
                                            .child(
                                                div()
                                                    .id("set-detect")
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|app, _, _, cx| {
                                                        app.auto_detect_dist =
                                                            !app.auto_detect_dist;
                                                        cx.notify();
                                                    }))
                                                    .child(toggle(self.auto_detect_dist, false)),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(13.))
                                                    .child("自动探测 dist/ 预编译产物"),
                                            ),
                                    ),
                            )
                            .child(
                                card()
                                    .flex()
                                    .flex_col()
                                    .gap(px(13.))
                                    .child(
                                        div()
                                            .text_size(px(16.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child("默认加固策略"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(13.))
                                            .text_color(rgb(MUTED))
                                            .child("默认加固范围 (--scope)"),
                                    )
                                    .child(
                                        div().flex().flex_row().gap(px(10.)).children(
                                            ["core (推荐) ✓", "app", "all"]
                                                .into_iter()
                                                .enumerate()
                                                .map(|(i, t)| {
                                                    let sel = i == self.scope;
                                                    div()
                                                        .id(SharedString::from(format!(
                                                            "set-scope-{i}"
                                                        )))
                                                        .flex_1()
                                                        .h(px(40.))
                                                        .flex()
                                                        .items_center()
                                                        .justify_center()
                                                        .rounded(px(8.))
                                                        .border_1()
                                                        .border_color(rgb(if sel {
                                                            BLUE_BRIGHT
                                                        } else {
                                                            BORDER
                                                        }))
                                                        .when(sel, |d| d.bg(rgb(SELECTED)))
                                                        .text_size(px(13.))
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(
                                                            move |app, _, _, cx| {
                                                                app.scope = i;
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .child(t)
                                                }),
                                        ),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(13.))
                                            .text_color(rgb(MUTED))
                                            .child("默认配置文件 (--config)"),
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
                                                    .child(field("./shield-config.yaml")),
                                            )
                                            .child(badge("浏览", TEXT, PANEL_2)),
                                    )
                                    .child(self.setting_toggle(
                                        cx,
                                        "set-dex",
                                        self.dex_encrypt,
                                        "默认开启 DEX 整包加密 (--dex-encrypt)",
                                    ))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(12.))
                                            .child(toggle(false, false))
                                            .child(
                                                div()
                                                    .text_size(px(13.))
                                                    .child("自动关联混淆映射 (--r8-mapping)"),
                                            ),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(16.))
                            .child(
                                card()
                                    .flex()
                                    .flex_col()
                                    .gap(px(13.))
                                    .child(
                                        div()
                                            .text_size(px(16.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child("外观与交互"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(13.))
                                            .text_color(rgb(MUTED))
                                            .child("界面主题 (Theme)"),
                                    )
                                    .child(div().flex().flex_row().gap(px(10.)).children(
                                        themes.into_iter().enumerate().map(|(i, t)| {
                                            let sel = i == self.theme;
                                            div()
                                                .id(SharedString::from(format!("theme-{i}")))
                                                .flex_1()
                                                .h(px(42.))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .rounded(px(8.))
                                                .border_1()
                                                .border_color(rgb(if sel {
                                                    BLUE_BRIGHT
                                                } else {
                                                    BORDER
                                                }))
                                                .when(sel, |d| d.bg(rgb(SELECTED)))
                                                .text_size(px(13.))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |app, _, _, cx| {
                                                    app.theme = i;
                                                    cx.notify();
                                                }))
                                                .child(t)
                                        }),
                                    ))
                                    .child(
                                        div()
                                            .text_size(px(13.))
                                            .text_color(rgb(MUTED))
                                            .child("界面语言 (Language)"),
                                    )
                                    .child(field("简体中文"))
                                    .child(self.setting_toggle(
                                        cx,
                                        "set-confirm",
                                        self.confirm_before_run,
                                        "执行加固前汇总确认",
                                    )),
                            )
                            .child(
                                card()
                                    .flex()
                                    .flex_col()
                                    .gap(px(13.))
                                    .child(
                                        div()
                                            .text_size(px(16.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child("输出与审计报告"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(13.))
                                            .text_color(rgb(MUTED))
                                            .child("输出文件命名规则"),
                                    )
                                    .child(field("<输入>-protected.apk"))
                                    .child(self.setting_toggle(
                                        cx,
                                        "set-export",
                                        self.auto_export_report,
                                        "加固完成自动导出 report.json 与 vmp-mapping.txt",
                                    ))
                                    .child(
                                        div()
                                            .text_size(px(13.))
                                            .text_color(rgb(MUTED))
                                            .child("控制台日志级别 (Log Level)"),
                                    )
                                    .child(field("INFO"))
                                    .child(self.setting_toggle(
                                        cx,
                                        "set-strict",
                                        self.strict_verify,
                                        "严格校验生成产物与防二次加固",
                                    )),
                            ),
                    ),
            )
    }

    fn path_row(&self, label: &str, value: &str, state: &str, color: u32) -> Div {
        div()
            .flex()
            .flex_col()
            .gap(px(7.))
            .child(div().text_size(px(13.)).child(label.to_string()))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(10.))
                    .child(div().flex_1().min_w_0().child(field(value)))
                    .child(badge("浏览", TEXT, PANEL_2))
                    .child(badge(state, color, PANEL_2)),
            )
    }

    fn setting_toggle(
        &self,
        cx: &mut Context<Self>,
        id: &'static str,
        on: bool,
        label: &'static str,
    ) -> Stateful<Div> {
        div()
            .id(id)
            .flex()
            .flex_row()
            .items_center()
            .gap(px(12.))
            .cursor_pointer()
            .on_click(cx.listener(move |app, _, _, cx| {
                match id {
                    "set-dex" => app.dex_encrypt = !app.dex_encrypt,
                    "set-confirm" => app.confirm_before_run = !app.confirm_before_run,
                    "set-export" => app.auto_export_report = !app.auto_export_report,
                    "set-strict" => app.strict_verify = !app.strict_verify,
                    _ => {}
                }
                cx.notify();
            }))
            .child(toggle(on, false))
            .child(div().text_size(px(13.)).child(label))
    }
}

impl Render for App {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let menus = [
            "文件 (File)",
            "配置 (Config)",
            "检查与验证 (Inspect)",
            "工具箱 (Tools)",
            "日志 (Logs)",
            "帮助 (Help)",
        ];
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .child(
                div()
                    .h(px(38.))
                    .flex_shrink_0()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(22.))
                    .px(px(16.))
                    .border_b_1()
                    .border_color(rgb(BORDER))
                    .bg(rgb(SIDEBAR))
                    .text_size(px(13.))
                    .text_color(rgb(MUTED))
                    .children(menus.into_iter().map(|m| div().child(m))),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_row()
                    .child(self.sidebar(cx))
                    .child(match self.page {
                        Page::Console => self.console(cx),
                        Page::Settings => self.settings(cx),
                    }),
            )
    }
}

fn main() {
    gpui_kit::application().run(|cx| {
        gpui_kit::init(cx);
        Theme::change(ThemeMode::Dark, None, cx);
        let bounds = Bounds::centered(None, size(px(1440.), px(900.)), cx);
        gpui_kit::open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            cx,
            |window, cx| cx.new(|cx| App::new(window, cx)),
        )
        .detach();
        cx.activate(true);
    });
}
