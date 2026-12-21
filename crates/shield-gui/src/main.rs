//! shield-gui：按 Material Design 3 设计稿（加固控制台 + 全局系统设置两页）
//! 实现的 GPUI 界面。
//!
//! 布局、MD3 色彩角色与紧凑密度对齐设计稿；图面示意数据不照抄：初始为空状态、
//! DEX 加密默认关、未实现能力标「规划中」禁用、无暂停按钮、无虚构
//! 授权/CPU 信息。流水线执行走 shield-runner（进程内），不套壳 CLI。

mod settings;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::*;
use settings::{GuiSettings, SigningProfile};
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

// ---- Material Design 3 色彩角色（种子色 #1B6EF3，深/浅双主题）----
// 当前是否浅色由 App::render 按设置（深/浅/跟随系统）写入，
// 取色函数据此返回对应 token，避免把 palette 穿过每个组件签名。
// 旧函数名映射到 MD3 角色：bg=surface、sidebar/panel=surfaceContainerLow、
// panel_2=surfaceContainer、inset=surfaceContainerLowest、border=outlineVariant、
// text=onSurface、muted=onSurfaceVariant、faint=outline、blue=primary、
// selected=secondaryContainer、on_blue=onPrimary（深色浅蓝底深字，严格 MD3）。
static LIGHT: AtomicBool = AtomicBool::new(false);

fn pick(dark: u32, light: u32) -> u32 {
    if LIGHT.load(Ordering::Relaxed) {
        light
    } else {
        dark
    }
}

fn bg() -> u32 {
    pick(0x101318, 0xf8f9fc)
} // surface
fn sidebar() -> u32 {
    pick(0x181c23, 0xf2f4f9)
} // surfaceContainerLow
fn panel() -> u32 {
    pick(0x181c23, 0xf2f4f9)
} // surfaceContainerLow (Filled Card)
fn panel_2() -> u32 {
    pick(0x1c2028, 0xeceff6)
} // surfaceContainer
fn surface_high() -> u32 {
    pick(0x262b35, 0xe6eaf2)
} // surfaceContainerHigh
fn inset() -> u32 {
    pick(0x0b0e13, 0xffffff)
} // surfaceContainerLowest
fn border() -> u32 {
    pick(0x434854, 0xc3c7d5)
} // outlineVariant
#[allow(dead_code)]
fn outline() -> u32 {
    pick(0x8d92a0, 0x737885)
}
fn text() -> u32 {
    pick(0xe2e5ee, 0x191c22)
} // onSurface
fn muted() -> u32 {
    pick(0xc3c7d5, 0x434854)
} // onSurfaceVariant
fn faint() -> u32 {
    pick(0x8d92a0, 0x737885)
} // outline
fn blue() -> u32 {
    pick(0xadc6ff, 0x1b5fd1)
} // primary
fn blue_bright() -> u32 {
    pick(0xadc6ff, 0x1b5fd1)
} // primary
fn primary_container() -> u32 {
    pick(0x004498, 0xd8e2ff)
}
fn on_primary_container() -> u32 {
    pick(0xd8e2ff, 0x001a43)
}
/// 五步条/scope 选中浅底：primaryContainer 向 surface 稀释，
/// 深色避免饱和蓝底（对齐 MD3 效果图），文字仍 onPrimaryContainer。
fn primary_container_soft() -> u32 {
    pick(0x1e3350, 0xd8e2ff)
}
fn selected() -> u32 {
    pick(0x3c475b, 0xd7e2f9)
} // secondaryContainer
fn on_secondary_container() -> u32 {
    pick(0xd7e2f9, 0x101c2d)
}
#[allow(dead_code)]
fn tertiary_container() -> u32 {
    pick(0x004d61, 0xc0ecff)
}
#[allow(dead_code)]
fn on_tertiary_container() -> u32 {
    pick(0xc0ecff, 0x001f29)
}
fn yellow() -> u32 {
    pick(0xf7bd56, 0x8a5300)
} // warning
#[allow(dead_code)]
fn warning_container() -> u32 {
    pick(0x683d00, 0xffdead)
}
#[allow(dead_code)]
fn on_warning_container() -> u32 {
    pick(0xffdead, 0x2c1700)
}
fn soft_text() -> u32 {
    pick(0xc3c7d5, 0x434854)
} // onSurfaceVariant
fn on_blue() -> u32 {
    pick(0x002e6b, 0xffffff)
} // onPrimary
fn green() -> u32 {
    pick(0x7fda9e, 0x176b3a)
} // success
#[allow(dead_code)]
fn success_container() -> u32 {
    pick(0x00522a, 0xc8f1d5)
}
#[allow(dead_code)]
fn on_success_container() -> u32 {
    pick(0xc8f1d5, 0x00210e)
}
fn error() -> u32 {
    pick(0xffb4ab, 0xba1a1a)
}
#[allow(dead_code)]
fn error_container() -> u32 {
    pick(0x93000a, 0xffdad6)
}
#[allow(dead_code)]
fn on_error_container() -> u32 {
    pick(0xffdad6, 0x410002)
}
#[allow(dead_code)]
fn info() -> u32 {
    pick(0x93ccff, 0x006399)
}
fn ring_track() -> u32 {
    pick(0x434854, 0xe1e4ee)
} // surfaceVariant
fn disabled_blue() -> u32 {
    pick(0x313743, 0xe0e5ee)
} // surfaceContainerHighest
fn toggle_disabled() -> u32 {
    pick(0x262b35, 0xe6eaf2)
} // surfaceContainerHigh
fn toggle_off() -> u32 {
    pick(0x262b35, 0xe6eaf2)
} // surfaceContainerHigh
fn rgba_pick(color: u32, alpha: u32) -> gpui_kit::Rgba {
    rgba((color << 8) | alpha)
}

/// MD3 state layer：把 overlay 按 alpha 混入底色（hover 8% / focus·pressed 10%）。
/// 纯 u32 sRGB 混合，不假设 Hsla 字段公开。
fn state_layer(base: u32, overlay: u32, alpha: f32) -> u32 {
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

fn knob_disabled() -> u32 {
    pick(0x8d92a0, 0x737885)
} // outline

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Console,
    Settings,
    /// 未实现导航页占位说明（标题/副标题/说明），不假装可用。
    Placeholder(&'static str, &'static str, &'static str),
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
    /// 挂载的项目 YAML 与其解析结果（优先级第 3 层）。
    config_yaml: Option<PathBuf>,
    yaml_config: Option<Config>,
    /// 控制台当次覆盖标记（优先级第 4 层）：手动改过才覆盖 YAML。
    scope_touched: bool,
    vmp_touched: bool,
    dex_touched: bool,
    r8_mapping_path: Option<PathBuf>,
    /// 0 密钥库（JKS/PKCS#12） 1 PEM 证书+私钥。
    sign_mode: usize,
    keystore: Option<PathBuf>,
    pem_cert: Option<PathBuf>,
    pem_key: Option<PathBuf>,
    aliases: Vec<String>,
    alias_status: Option<String>,
    alias_input: Entity<InputState>,
    ks_pass_input: Entity<InputState>,
    key_pass_input: Entity<InputState>,
    /// 签名档案名（控制台内管理：选择/新建/改名/删除/保存）。
    profile_name_input: Entity<InputState>,
    /// 口令环境变量名输入（仅名字，可写 env:VAR；口令不落盘）。
    ks_env_input: Entity<InputState>,
    key_env_input: Entity<InputState>,
    output_dir: Option<PathBuf>,
    profile_status: Option<String>,
    run_state: RunState,
    current_step: Option<usize>,
    logs: Vec<(bool, String)>,
    /// 日志过滤：false=全部，true=仅警告（runner 事件只分 INFO/WARN 两级）。
    log_warn_only: bool,
    cancel: Option<CancelToken>,
    started: Option<Instant>,
    result: Option<String>,
    output_path: Option<PathBuf>,
    /// 已保存的全局设置（新建任务默认值，优先级第 2 层）。
    settings: GuiSettings,
    /// 设置页编辑草稿；与 `settings` 不等即为未保存改动。
    settings_draft: GuiSettings,
    settings_status: Option<String>,
    /// 设置页有未保存改动时离开页面，等待三选一确认。
    pending_leave_settings: bool,
    /// 「执行前汇总确认」已展示、等待再次点击开始。
    confirm_pending: bool,
    applied_light: Option<bool>,
    /// 配置检查诊断：(0 通过 / 1 警告 / 2 错误, 文案)。
    diagnostics: Vec<(u8, String)>,
    /// 查看报告解析出的三桶摘要行。
    report_lines: Vec<String>,
    /// 后台耗时操作（解析/检查/枚举）进行中标签；Some 时相关按钮禁用，
    /// UI 线程不做文件解析，导航/滚动/主题切换不受阻塞。
    busy: Option<&'static str>,
    busy_gen: u64,
    /// 文件拖入窗口悬停中（APK 投放区高亮）。
    drag_over: bool,
}

/// 后台线程完成事件：耗时操作在后台执行，结果回 UI 线程应用。
enum BgResult {
    Yaml {
        path: PathBuf,
        result: Result<Config, String>,
    },
    Mapping {
        path: PathBuf,
        result: Result<(), String>,
    },
    ApkPicked {
        path: PathBuf,
        size: u64,
        auto_mapping: Option<PathBuf>,
    },
    Aliases(Result<Vec<String>, String>),
    Diagnostics(Vec<(u8, String)>),
    Report {
        lines: Vec<String>,
        log: (bool, String),
    },
}

impl App {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let alias_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("别名（单条目可留空）"));
        // 口令框恒掩码：不启用 mask_toggle 显隐开关，无回掩码窗口。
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
        let profile_name_input = cx.new(|cx| InputState::new(window, cx).placeholder("档案名"));
        let ks_env_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("ks env:VAR（可选）"));
        let key_env_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("key env:VAR（可选）"));
        let page = if std::env::var("SHIELD_GUI_PAGE").as_deref() == Ok("settings") {
            Page::Settings
        } else {
            Page::Console
        };
        let (mut settings, settings_error) = GuiSettings::load();
        // 截图/冒烟用环境覆盖只影响本次进程，不写回设置文件。
        match std::env::var("SHIELD_GUI_THEME").as_deref() {
            Ok("light") => settings.theme = 1,
            Ok("dark") => settings.theme = 0,
            _ => {}
        }
        let mut logs = vec![(false, "等待任务开始".into())];
        // 全局默认 YAML 作为新建任务的项目配置挂载（可清除/更换）。
        let (config_yaml, yaml_config) = match &settings.default_config {
            Some(path) if path.is_file() => match load_yaml_config(path) {
                Ok(config) => {
                    logs.push((false, format!("已挂载默认项目 YAML: {}", file_name(path))));
                    (Some(path.clone()), Some(config))
                }
                Err(e) => {
                    logs.push((true, format!("默认项目 YAML 解析失败: {e}")));
                    (Some(path.clone()), None)
                }
            },
            _ => (None, None),
        };
        let (init_scope, init_vmp, init_dex) = match &yaml_config {
            Some(config) => (
                config
                    .scope
                    .map(|scope| match scope {
                        Scope::Core => 0,
                        Scope::App => 1,
                        Scope::All => 2,
                    })
                    .unwrap_or(settings.default_scope),
                config.vmp_enabled,
                config.dex_encrypt_enabled,
            ),
            None => (settings.default_scope, true, settings.default_dex_encrypt),
        };
        if let Some(error) = settings_error {
            logs.push((true, error));
        }
        // 上次选中的签名档案启动自动带出；路径失效明示不崩溃。
        let init_profile = settings.active_profile().cloned();
        let mut profile_status = None;
        if let Some(profile) = &init_profile {
            let missing = profile.missing_paths();
            if missing.is_empty() {
                logs.push((false, format!("已带出签名档案: {}", profile.name)));
            } else {
                let msg = format!(
                    "签名档案 {} 路径失效: {}，请重新选择后保存档案",
                    profile.name,
                    missing.join("、")
                );
                logs.push((true, msg.clone()));
                profile_status = Some(msg);
            }
            alias_input.update(cx, |state, cx| {
                state.set_value(profile.alias.clone(), window, cx)
            });
            profile_name_input.update(cx, |state, cx| {
                state.set_value(profile.name.clone(), window, cx)
            });
            ks_env_input.update(cx, |state, cx| {
                state.set_value(
                    profile
                        .ks_pass_env
                        .as_deref()
                        .map(|n| format!("env:{n}"))
                        .unwrap_or_default(),
                    window,
                    cx,
                )
            });
            key_env_input.update(cx, |state, cx| {
                state.set_value(
                    profile
                        .key_pass_env
                        .as_deref()
                        .map(|n| format!("env:{n}"))
                        .unwrap_or_default(),
                    window,
                    cx,
                )
            });
        }
        Self {
            page,
            // 控制台初始值来自全局设置（新建任务默认值）。
            scope: init_scope,
            vmp: init_vmp,
            dex_encrypt: init_dex,
            apk: None,
            config_yaml,
            yaml_config,
            scope_touched: false,
            vmp_touched: false,
            dex_touched: false,
            r8_mapping_path: None,
            sign_mode: init_profile.as_ref().map(|p| p.mode).unwrap_or(0),
            keystore: init_profile.as_ref().and_then(|p| p.keystore.clone()),
            pem_cert: init_profile.as_ref().and_then(|p| p.pem_cert.clone()),
            pem_key: init_profile.as_ref().and_then(|p| p.pem_key.clone()),
            aliases: Vec::new(),
            alias_status: None,
            alias_input,
            ks_pass_input,
            key_pass_input,
            profile_name_input,
            ks_env_input,
            key_env_input,
            output_dir: init_profile.as_ref().and_then(|p| p.output_dir.clone()),
            profile_status,
            run_state: RunState::Idle,
            current_step: None,
            logs,
            log_warn_only: false,
            cancel: None,
            started: None,
            result: None,
            output_path: None,
            settings_draft: settings.clone(),
            settings,
            settings_status: None,
            pending_leave_settings: false,
            confirm_pending: false,
            applied_light: None,
            diagnostics: Vec::new(),
            report_lines: Vec::new(),
            busy: None,
            busy_gen: 0,
            drag_over: false,
        }
    }

    fn settings_dirty(&self) -> bool {
        self.settings_draft != self.settings
    }

    /// 耗时操作统一走后台线程 + 40ms 节流回收结果（同流水线事件模式）。
    /// 已有后台操作时拒绝新操作（返回 false），避免结果乱序覆盖。
    fn run_bg(
        &mut self,
        label: &'static str,
        cx: &mut Context<Self>,
        work: impl FnOnce() -> BgResult + Send + 'static,
    ) -> bool {
        if self.busy.is_some() {
            self.log(true, format!("{}，请等当前操作完成", self.busy.unwrap()));
            cx.notify();
            return false;
        }
        self.busy_gen += 1;
        let gen = self.busy_gen;
        self.busy = Some(label);
        cx.notify();
        let (tx, rx) = mpsc::channel::<BgResult>();
        std::thread::spawn(move || {
            let _ = tx.send(work());
        });
        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(40))
                .await;
            match rx.try_recv() {
                Ok(result) => {
                    let _ = this.update(cx, |app, cx| {
                        if app.busy_gen == gen {
                            app.busy = None;
                            app.apply_bg(result);
                        }
                        cx.notify();
                    });
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    let _ = this.update(cx, |app, cx| {
                        if app.busy_gen == gen {
                            app.busy = None;
                            app.log(true, "后台操作异常结束".into());
                        }
                        cx.notify();
                    });
                    break;
                }
            }
        })
        .detach();
        true
    }

    fn apply_bg(&mut self, result: BgResult) {
        match result {
            BgResult::Yaml { path, result } => self.apply_yaml_result(path, result),
            BgResult::Mapping { path, result } => match result {
                Ok(()) => {
                    self.log(false, format!("已挂载 R8 mapping: {}", file_name(&path)));
                    self.r8_mapping_path = Some(path);
                }
                Err(e) => self.log(true, format!("R8 mapping 解析失败，未挂载: {e}")),
            },
            BgResult::ApkPicked {
                path,
                size,
                auto_mapping,
            } => {
                if let Some(candidate) = auto_mapping {
                    if self.r8_mapping_path.is_none() {
                        self.log(
                            false,
                            format!("已自动关联 R8 mapping: {}", candidate.display()),
                        );
                        self.r8_mapping_path = Some(settings::absolutize(&candidate));
                    }
                }
                self.apk = Some((path, size));
                self.run_state = RunState::Idle;
                self.current_step = None;
                self.result = None;
            }
            BgResult::Aliases(result) => match result {
                Ok(aliases) if aliases.is_empty() => {
                    self.aliases = aliases;
                    self.alias_status = Some("密钥库中没有私钥条目".into());
                }
                Ok(aliases) => {
                    self.alias_status = Some(format!("{} 个私钥别名，点击填入", aliases.len()));
                    self.aliases = aliases;
                }
                Err(e) => {
                    self.aliases.clear();
                    self.alias_status = Some(format!("枚举失败: {e}"));
                }
            },
            BgResult::Diagnostics(d) => {
                let errors = d.iter().filter(|(sev, _)| *sev == 2).count();
                let warnings = d.iter().filter(|(sev, _)| *sev == 1).count();
                self.log(
                    errors > 0,
                    format!(
                        "配置检查完成: {errors} 错误 · {warnings} 警告 · {} 通过",
                        d.len() - errors - warnings
                    ),
                );
                self.diagnostics = d;
            }
            BgResult::Report { lines, log } => {
                self.report_lines = lines;
                self.log(log.0, log.1);
            }
        }
    }

    fn navigate(&mut self, page: Page, cx: &mut Context<Self>) {
        if self.page == Page::Settings && page != Page::Settings && self.settings_dirty() {
            self.pending_leave_settings = true;
            cx.notify();
            return;
        }
        if page == Page::Settings {
            self.settings_draft = self.settings.clone();
            self.settings_status = None;
        }
        self.page = page;
        cx.notify();
    }

    fn save_settings(&mut self, cx: &mut Context<Self>) -> bool {
        // 路径类设置保存时归一化为绝对路径。
        for path in [
            &mut self.settings_draft.default_config,
            &mut self.settings_draft.bridge_dex,
            &mut self.settings_draft.native_lib_dir,
        ]
        .into_iter()
        .flatten()
        {
            *path = settings::absolutize(path);
        }
        for profile in &mut self.settings_draft.signing_profiles {
            for path in [
                &mut profile.keystore,
                &mut profile.pem_cert,
                &mut profile.pem_key,
                &mut profile.output_dir,
            ]
            .into_iter()
            .flatten()
            {
                *path = settings::absolutize(path);
            }
        }
        match self.settings_draft.save() {
            Ok(path) => {
                self.settings = self.settings_draft.clone();
                self.settings_status = Some(format!("已保存到 {}", path.display()));
                cx.notify();
                true
            }
            Err(e) => {
                self.settings_status = Some(e);
                cx.notify();
                false
            }
        }
    }

    fn pick_settings_path(&mut self, kind: &'static str, cx: &mut Context<Self>) {
        let directories = kind == "native";
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: !directories,
            directories,
            multiple: false,
            prompt: Some(SharedString::from(match kind {
                "bridge" => "选择桥接 DEX（vmp-bridge.dex）",
                "native" => "选择 native 库目录",
                _ => "选择默认项目配置（shield-config.yaml）",
            })),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(path) = paths.into_iter().next() {
                    let _ = this.update(cx, |app, cx| app.import_apk(path, cx));
                }
            }
        })
        .detach();
    }
    fn apply_profile(
        &mut self,
        profile: &SigningProfile,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.sign_mode = profile.mode;
        self.keystore = profile.keystore.clone();
        self.pem_cert = profile.pem_cert.clone();
        self.pem_key = profile.pem_key.clone();
        self.output_dir = profile.output_dir.clone();
        self.aliases.clear();
        self.alias_status = None;
        self.alias_input.update(cx, |state, cx| {
            state.set_value(profile.alias.clone(), window, cx)
        });
        self.profile_name_input.update(cx, |state, cx| {
            state.set_value(profile.name.clone(), window, cx)
        });
        self.ks_env_input.update(cx, |state, cx| {
            state.set_value(
                profile
                    .ks_pass_env
                    .as_deref()
                    .map(|n| format!("env:{n}"))
                    .unwrap_or_default(),
                window,
                cx,
            )
        });
        self.key_env_input.update(cx, |state, cx| {
            state.set_value(
                profile
                    .key_pass_env
                    .as_deref()
                    .map(|n| format!("env:{n}"))
                    .unwrap_or_default(),
                window,
                cx,
            )
        });
        let missing = profile.missing_paths();
        self.profile_status = if missing.is_empty() {
            Some(format!(
                "已选择签名档案: {}（口令不落盘，运行时输入或 env:VAR）",
                profile.name
            ))
        } else {
            Some(format!(
                "档案 {} 路径失效: {}，重新选择后点保存档案",
                profile.name,
                missing.join("、")
            ))
        };
    }

    fn select_profile(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        if self.settings.select_profile(&name) {
            // 选中态持久化；保存失败明示但不阻塞当次使用。
            if let Err(e) = self.settings.save() {
                self.profile_status = Some(format!("档案选中态保存失败: {e}"));
            }
            self.settings_draft.signing_profiles = self.settings.signing_profiles.clone();
            self.settings_draft.active_signing_profile =
                self.settings.active_signing_profile.clone();
            if let Some(profile) = self.settings.active_profile().cloned() {
                self.apply_profile(&profile, window, cx);
            }
        }
        cx.notify();
    }

    /// 控制台当次签名配置保存回档案（同名更新，改名即新档案；
    /// 口令永不写入，只存环境变量名）。
    fn save_profile(&mut self, cx: &mut Context<Self>) {
        let name = self.profile_name_input.read(cx).value().trim().to_string();
        if name.is_empty() {
            self.profile_status = Some("先填档案名再保存".into());
            cx.notify();
            return;
        }
        let ks_env_raw = self.ks_env_input.read(cx).value().to_string();
        let key_env_raw = self.key_env_input.read(cx).value().to_string();
        let ks_pass_env = settings::normalize_env_name(&ks_env_raw);
        let key_pass_env = settings::normalize_env_name(&key_env_raw);
        if (ks_pass_env.is_none() && !ks_env_raw.trim().is_empty())
            || (key_pass_env.is_none() && !key_env_raw.trim().is_empty())
        {
            self.profile_status = Some("口令环境变量名非法（应为 env:VAR 形式）".into());
            cx.notify();
            return;
        }
        let profile = SigningProfile {
            name: name.clone(),
            mode: self.sign_mode,
            keystore: self.keystore.clone(),
            alias: self.alias_input.read(cx).value().trim().to_string(),
            pem_cert: self.pem_cert.clone(),
            pem_key: self.pem_key.clone(),
            output_dir: self.output_dir.clone(),
            ks_pass_env,
            key_pass_env,
        };
        self.settings.upsert_profile(profile);
        match self.settings.save() {
            Ok(_) => {
                self.settings_draft.signing_profiles = self.settings.signing_profiles.clone();
                self.settings_draft.active_signing_profile =
                    self.settings.active_signing_profile.clone();
                self.profile_status = Some(format!(
                    "已保存签名档案: {name}（口令不落盘，下次启动自动带出）"
                ));
            }
            Err(e) => self.profile_status = Some(format!("签名档案保存失败: {e}")),
        }
        cx.notify();
    }

    fn new_profile(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.sign_mode = 0;
        self.keystore = None;
        self.pem_cert = None;
        self.pem_key = None;
        self.output_dir = None;
        self.aliases.clear();
        self.alias_status = None;
        for input in [
            &self.alias_input,
            &self.profile_name_input,
            &self.ks_env_input,
            &self.key_env_input,
        ] {
            input.update(cx, |state, cx| state.set_value("", window, cx));
        }
        self.profile_status = Some("新建档案：填好签名配置与档案名后点保存档案".into());
        cx.notify();
    }

    fn delete_profile(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.profile_name_input.read(cx).value().trim().to_string();
        if name.is_empty() || !self.settings.remove_profile(&name) {
            self.profile_status = Some("没有可删除的同名档案".into());
            cx.notify();
            return;
        }
        match self.settings.save() {
            Ok(_) => {
                self.settings_draft.signing_profiles = self.settings.signing_profiles.clone();
                self.settings_draft.active_signing_profile =
                    self.settings.active_signing_profile.clone();
                match self.settings.active_profile().cloned() {
                    Some(profile) => self.apply_profile(&profile, window, cx),
                    None => self.new_profile(window, cx),
                }
                self.profile_status = Some(format!("已删除签名档案: {name}"));
            }
            Err(e) => self.profile_status = Some(format!("签名档案删除保存失败: {e}")),
        }
        cx.notify();
    }

    fn pick_output_dir(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(SharedString::from("选择输出目录（存入签名档案）")),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(path) = paths.into_iter().next() {
                    let _ = this.update(cx, |app, cx| {
                        app.output_dir = Some(settings::absolutize(&path));
                        app.profile_status = Some("输出目录已改，点保存档案后下次自动带出".into());
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }

    /// 口令解析：输入框优先；为空时按档案环境变量名读取（env:VAR，
    /// 与 CLI 同口径）。只返回字节，不记录来源值。
    fn resolve_pass(
        &self,
        input: &Entity<InputState>,
        env_input: &Entity<InputState>,
        cx: &Context<Self>,
    ) -> Vec<u8> {
        let typed = input.read(cx).value().as_bytes().to_vec();
        if !typed.is_empty() {
            return typed;
        }
        match settings::normalize_env_name(&env_input.read(cx).value()) {
            Some(name) => std::env::var_os(&name)
                .map(|v| v.to_string_lossy().as_bytes().to_vec())
                .unwrap_or_default(),
            None => Vec::new(),
        }
    }

    /// 导入 APK（选择器与拖放共用）：文件信息与自动关联 mapping 走后台。
    fn import_apk(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let auto = self.settings.auto_r8_mapping && self.r8_mapping_path.is_none();
        self.run_bg("加载 APK 信息中…", cx, move || {
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let auto_mapping = if auto {
                path.parent().and_then(|dir| {
                    [dir.join("mapping.txt"), dir.join("../mapping.txt")]
                        .into_iter()
                        .find(|c| c.is_file() && load_r8_mapping(c).is_ok())
                })
            } else {
                None
            };
            BgResult::ApkPicked {
                path,
                size,
                auto_mapping,
            }
        });
    }

    /// 窗口文件拖放：只接受 .apk，其余明示拒绝不静默吞。
    fn drop_paths(&mut self, paths: &[PathBuf], cx: &mut Context<Self>) {
        self.drag_over = false;
        match paths
            .iter()
            .find(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("apk")))
        {
            Some(path) => self.import_apk(path.clone(), cx),
            None => {
                self.log(true, "拖入的文件不是 APK，已忽略".into());
                cx.notify();
            }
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
                    let _ = this.update(cx, |app, cx| app.import_apk(path, cx));
                }
            }
        })
        .detach();
    }
    fn pick_config_yaml(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("选择项目配置（shield-config.yaml）")),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(path) = paths.into_iter().next() {
                    let path = settings::absolutize(&path);
                    let _ = this.update(cx, |app, cx| {
                        app.run_bg("解析项目 YAML 中…", cx, move || BgResult::Yaml {
                            result: load_yaml_config(&path),
                            path,
                        });
                    });
                }
            }
        })
        .detach();
    }

    /// 应用后台解析好的 YAML：同步控制台 scope/VMP/DEX 显示，
    /// 当次覆盖标记清零（之后手动改动才覆盖 YAML）。
    fn apply_yaml_result(&mut self, path: PathBuf, result: Result<Config, String>) {
        match result {
            Ok(config) => {
                if let Some(scope) = config.scope {
                    self.scope = match scope {
                        Scope::Core => 0,
                        Scope::App => 1,
                        Scope::All => 2,
                    };
                }
                self.vmp = config.vmp_enabled;
                self.dex_encrypt = config.dex_encrypt_enabled;
                self.scope_touched = false;
                self.vmp_touched = false;
                self.dex_touched = false;
                self.log(
                    false,
                    format!(
                        "已挂载项目 YAML: {}（include {} · exclude {} · annotations {}）",
                        file_name(&path),
                        config.rules.include.len(),
                        config.rules.exclude.len(),
                        config.rules.annotations.len(),
                    ),
                );
                self.yaml_config = Some(config);
                self.config_yaml = Some(path);
            }
            Err(e) => {
                self.log(true, format!("项目 YAML 解析失败，未挂载: {e}"));
            }
        }
        self.confirm_pending = false;
    }

    fn clear_yaml(&mut self, cx: &mut Context<Self>) {
        self.config_yaml = None;
        self.yaml_config = None;
        self.scope = self.settings.default_scope;
        self.vmp = true;
        self.dex_encrypt = self.settings.default_dex_encrypt;
        self.scope_touched = false;
        self.vmp_touched = false;
        self.dex_touched = false;
        self.log(false, "已清除项目 YAML，回到全局默认".into());
        cx.notify();
    }

    fn pick_r8_mapping(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("选择 R8 mapping.txt")),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(path) = paths.into_iter().next() {
                    let path = settings::absolutize(&path);
                    // 大 mapping 解析在后台线程，UI 保持可交互。
                    let _ = this.update(cx, |app, cx| {
                        app.run_bg("解析 R8 mapping 中…", cx, move || BgResult::Mapping {
                            result: load_r8_mapping(&path).map(|_| ()),
                            path,
                        });
                    });
                }
            }
        })
        .detach();
    }

    fn pick_pem(&mut self, cert: bool, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from(if cert {
                "选择 PEM 证书（CERTIFICATE）"
            } else {
                "选择 PEM 私钥（PRIVATE KEY）"
            })),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                if let Some(path) = paths.into_iter().next() {
                    let path = settings::absolutize(&path);
                    let _ = this.update(cx, |app, cx| {
                        if cert {
                            app.pem_cert = Some(path);
                        } else {
                            app.pem_key = Some(path);
                        }
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }

    /// 用当前输入的密钥库口令枚举 alias。口令副本用后清零，
    /// 输入框保留（掩码）以便随后开始加固时取走清空。
    fn list_aliases(&mut self, cx: &mut Context<Self>) {
        let Some(keystore) = self.keystore.clone() else {
            self.alias_status = Some("先选择密钥库".into());
            cx.notify();
            return;
        };
        let mut ks_pass = self.resolve_pass(&self.ks_pass_input, &self.ks_env_input, cx);
        let mut key_pass = self.resolve_pass(&self.key_pass_input, &self.key_env_input, cx);
        if ks_pass.is_empty() {
            self.alias_status =
                Some("先输入密钥库口令（或填口令环境变量 env:VAR）再列出别名".into());
            cx.notify();
            return;
        }
        self.alias_status = Some("枚举别名中…".into());
        // 密钥库解密枚举走后台；口令副本在后台用后清零，不落盘不进日志。
        self.run_bg("枚举别名中…", cx, move || {
            let result = list_keystore_aliases(&keystore, &ks_pass, &key_pass);
            ks_pass.fill(0);
            key_pass.fill(0);
            BgResult::Aliases(result)
        });
    }

    /// 生效配置：内置默认 < 全局默认 < 项目 YAML < 控制台当次覆盖。
    fn effective_config(&self) -> Config {
        let mut config = match &self.yaml_config {
            Some(yaml) => yaml.clone(),
            None => Config {
                scope: Some([Scope::Core, Scope::App, Scope::All][self.scope]),
                vmp_enabled: self.vmp,
                dex_encrypt_enabled: self.dex_encrypt,
                ..Config::default()
            },
        };
        if self.yaml_config.is_some() {
            if self.scope_touched {
                config.scope = Some([Scope::Core, Scope::App, Scope::All][self.scope]);
            }
            if self.vmp_touched {
                config.vmp_enabled = self.vmp;
            }
            if self.dex_touched {
                config.dex_encrypt_enabled = self.dex_encrypt;
            }
        }
        config
    }

    fn override_notes(&self) -> Vec<&'static str> {
        let mut notes = Vec::new();
        if self.yaml_config.is_some() {
            if self.scope_touched {
                notes.push("scope");
            }
            if self.vmp_touched {
                notes.push("VMP");
            }
            if self.dex_touched {
                notes.push("DEX加密");
            }
        }
        notes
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
                        app.keystore = Some(settings::absolutize(&path));
                        app.aliases.clear();
                        app.alias_status = None;
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }

    /// 配置检查：快照输入后在后台校验与探测，不执行加固、不读口令。
    fn check_config(&mut self, cx: &mut Context<Self>) {
        let snapshot = CheckSnapshot {
            apk: self.apk.clone(),
            config_yaml: self.config_yaml.clone(),
            yaml_parsed: self.yaml_config.is_some(),
            yaml_include_empty: self
                .yaml_config
                .as_ref()
                .map(|c| c.rules.include.is_empty())
                .unwrap_or(true),
            r8_mapping_path: self.r8_mapping_path.clone(),
            scope: self.scope,
            sign_mode: self.sign_mode,
            keystore: self.keystore.clone(),
            pem_cert: self.pem_cert.clone(),
            pem_key: self.pem_key.clone(),
            dex_encrypt: self.dex_encrypt,
            vmp: self.vmp,
            settings: self.settings.clone(),
        };
        self.run_bg("配置检查中…", cx, move || {
            BgResult::Diagnostics(compute_diagnostics(&snapshot))
        });
    }

    /// 查看报告：后台读取输出目录旁的 report.json，展示三桶摘要。
    fn view_report(&mut self, cx: &mut Context<Self>) {
        let candidates: Vec<PathBuf> = [
            self.output_path
                .as_ref()
                .and_then(|p| p.parent().map(|d| d.join("report.json"))),
            self.apk
                .as_ref()
                .and_then(|(p, _)| p.parent().map(|d| d.join("report.json"))),
            self.output_dir.as_ref().map(|d| d.join("report.json")),
        ]
        .into_iter()
        .flatten()
        .collect();
        self.run_bg("读取报告中…", cx, move || {
            let found = candidates.iter().find(|p| p.is_file());
            match found {
                Some(path) => match std::fs::read_to_string(path) {
                    Ok(text) => BgResult::Report {
                        lines: summarize_report_json(&text),
                        log: (false, format!("已读取报告: {}", path.display())),
                    },
                    Err(e) => BgResult::Report {
                        lines: vec![format!("报告读取失败: {e}")],
                        log: (true, format!("报告读取失败: {e}")),
                    },
                },
                None => BgResult::Report {
                    lines: vec!["未找到 report.json：先完成一次加固并开启自动导出".into()],
                    log: (true, "未找到 report.json".into()),
                },
            }
        });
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
        if let Some(label) = self.busy {
            self.log(true, format!("{label}，请等当前操作完成再开始加固"));
            cx.notify();
            return;
        }
        let Some((input, _)) = self.apk.clone() else {
            self.log(true, "未选择 APK".into());
            cx.notify();
            return;
        };
        let keystore = self.keystore.clone();
        let pem_cert = self.pem_cert.clone();
        let pem_key = self.pem_key.clone();
        if self.sign_mode == 0 && keystore.is_none() {
            self.log(true, "未选择签名密钥库（JKS / PKCS#12）".into());
            cx.notify();
            return;
        }
        if self.sign_mode == 1 && (pem_cert.is_none() || pem_key.is_none()) {
            self.log(true, "PEM 签名需要同时选择证书与私钥文件".into());
            cx.notify();
            return;
        }
        let sign_mode = self.sign_mode;
        if self.settings.confirm_before_run && !self.confirm_pending {
            self.confirm_pending = true;
            self.log(
                false,
                format!(
                    "运行前确认: scope={} VMP={} DEX加密={} YAML={} mapping={} 当次覆盖={} 输出={}；再次点击开始加固执行",
                    ["core", "app", "all"][self.scope],
                    if self.vmp { "开" } else { "关" },
                    if self.dex_encrypt { "开" } else { "关" },
                    self.config_yaml
                        .as_ref()
                        .map(|p| file_name(p))
                        .unwrap_or_else(|| "无".into()),
                    self.r8_mapping_path
                        .as_ref()
                        .map(|p| file_name(p))
                        .unwrap_or_else(|| "无".into()),
                    if self.override_notes().is_empty() {
                        "无".to_string()
                    } else {
                        self.override_notes().join("/")
                    },
                    file_name(&match &self.output_dir { Some(dir) => dir.join(file_name(&default_output(&input))), None => default_output(&input) }),
                ),
            );
            cx.notify();
            return;
        }
        self.confirm_pending = false;
        let alias = self.alias_input.read(cx).value().trim().to_string();
        let mut ks_pass = self.resolve_pass(&self.ks_pass_input, &self.ks_env_input, cx);
        let mut key_pass = self.resolve_pass(&self.key_pass_input, &self.key_env_input, cx);
        // 口令只进会话内存：取走后立即清空输入框，不落盘、不进日志。
        self.ks_pass_input
            .update(cx, |state, cx| state.set_value("", window, cx));
        self.key_pass_input
            .update(cx, |state, cx| state.set_value("", window, cx));
        if sign_mode == 0 && ks_pass.is_empty() {
            self.log(
                true,
                "密钥库口令为空（输入口令或填环境变量 env:VAR）".into(),
            );
            cx.notify();
            return;
        }
        let output = match &self.output_dir {
            Some(dir) => dir.join(file_name(&default_output(&input))),
            None => default_output(&input),
        };
        let config = self.effective_config();
        let r8_mapping_path = self.r8_mapping_path.clone();
        let auto_export = self.settings.auto_export_report;
        let strict_verify = self.settings.strict_verify;
        let run_settings = self.settings.clone();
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
            let signing = if sign_mode == 1 {
                load_signing_pem(
                    pem_cert.as_deref().unwrap(),
                    pem_key.as_deref().unwrap(),
                    &key_pass,
                )
            } else {
                load_signing(
                    keystore.as_deref().unwrap(),
                    &mut ks_pass,
                    &mut key_pass,
                    &alias,
                )
            };
            ks_pass.fill(0);
            key_pass.fill(0);
            let signing = match signing {
                Ok(key) => key,
                Err(e) => {
                    send(GuiEvent::Done(Err(format!("签名材料加载失败: {e}"))));
                    return;
                }
            };
            let bridge_dex = probe_bridge_dex(&run_settings);
            let native_libraries = probe_native_libraries(&run_settings);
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
                r8_mapping: match &r8_mapping_path {
                    Some(path) => match load_r8_mapping(path) {
                        Ok(mapping) => Some(mapping),
                        Err(e) => {
                            send(GuiEvent::Done(Err(format!("R8 mapping 解析失败: {e}"))));
                            return;
                        }
                    },
                    None => None,
                },
                bridge_dex,
                native_libraries,
            };
            let tx_events = tx.clone();
            let result = run_protect(&request, &signing, &cancel, &mut |event| {
                let _ = tx_events.send(GuiEvent::Pipeline(event));
            });
            let result = result.and_then(|report| {
                if strict_verify {
                    shield_runner::verify_file(&request.output_apk, None, false).map_err(|e| {
                        shield_runner::RunnerError::Pipeline(
                            shield_runner::pipeline::PipelineError::Message(format!(
                                "严格校验失败: {e}"
                            )),
                        )
                    })?;
                }
                Ok(report)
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
                        ) + if strict_verify {
                            " · 严格校验通过"
                        } else {
                            ""
                        }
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
    // MD3 Filled Card：surfaceContainerLow + outlineVariant，L0 无阴影。
    div()
        .rounded(px(12.))
        .border_1()
        .border_color(rgb(border()))
        .bg(rgb(panel()))
        .p(px(10.))
}

fn toggle(on: bool, disabled: bool) -> Div {
    // MD3 Switch：44x24，ON 轨 primary + onPrimary 滑块带 ✓；
    // OFF 轨 surfaceContainerHigh + outline 描边 + outline 小滑块。
    let track = if disabled {
        toggle_disabled()
    } else if on {
        blue()
    } else {
        toggle_off()
    };
    div()
        .w(px(44.))
        .h(px(24.))
        .flex_shrink_0()
        .rounded_full()
        .bg(rgb(track))
        .when(!on, |d| d.border_1().border_color(rgb(outline())))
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
                    knob_disabled()
                } else if on {
                    on_blue()
                } else {
                    outline()
                }))
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(10.))
                .text_color(rgb(blue()))
                .when(on && !disabled, |d| d.child("✓")),
        )
}

fn badge(text: &str, color: u32, bg: u32) -> Div {
    div()
        .px(px(10.))
        .py(px(4.))
        .rounded(px(8.))
        .border_1()
        .border_color(rgba_pick(border(), 0x80))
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
        .h(px(32.))
        .flex()
        .items_center()
        .px(px(10.))
        .rounded(px(4.))
        .border_1()
        .border_color(rgb(border()))
        .bg(rgb(inset()))
        .text_size(px(12.))
        .text_color(rgb(muted()))
        .whitespace_nowrap()
        .overflow_hidden()
        .child(value.to_string())
}

/// Material Symbols 形态静态图标：内嵌 SVG 路径（24 viewBox，currentColor），
/// 不引入图标字体/大依赖；描边风格与 MD3 Rounded 一致的实心剪影。
fn icon(name: &str, color: u32, size: f32) -> Svg {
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
            arc(0.0, 1.0, ring_track(), window);
            arc(0.0, fraction.clamp(0.0, 1.0), blue_bright(), window);
        },
    )
    .w(px(84.))
    .h(px(84.))
    .flex_shrink_0()
    .into_any_element()
}

enum GuiEvent {
    Pipeline(PipelineEvent),
    Done(Result<String, String>),
}

/// 从 report.json 提取三桶口径摘要（框架 / 自有虚拟化 / 自有明文）。
/// 只取 coverage 段的计数字段，不依赖完整 JSON 解析。
fn summarize_report_json(text: &str) -> Vec<String> {
    fn num(text: &str, key: &str) -> Option<f64> {
        let pat = format!("\"{key}\"");
        let start = text.find(&pat)? + pat.len();
        let rest = text[start..].trim_start_matches([' ', ':', '\t']);
        let end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-'))
            .unwrap_or(rest.len());
        rest[..end].parse().ok()
    }
    let total = num(text, "total_methods");
    let framework = num(text, "framework_methods");
    let own = num(text, "own_methods");
    let own_virt = num(text, "own_virtualized_methods");
    let own_plain = num(text, "own_plaintext_methods");
    let own_extracted = num(text, "own_extracted_methods");
    let pct = num(text, "own_virtualized_percent_of_own");
    match (total, framework, own, own_virt, own_plain) {
        (Some(t), Some(f), Some(o), Some(v), Some(pl)) => vec![
            format!("总方法 {t:.0} · 框架桶 {f:.0} · 自有 {o:.0}"),
            format!(
                "自有虚拟化 {v:.0}（{:.1}%）· 自有仅 DEX 加密 {:.0} · 自有明文 {pl:.0}",
                pct.unwrap_or(0.0),
                own_extracted.unwrap_or(0.0)
            ),
            if pl == 0.0 {
                "自有明文为 0".into()
            } else {
                "自有仍有明文方法，效果看自有明文剩多少".into()
            },
        ],
        _ => vec!["report.json 缺少 coverage 三桶字段，无法摘要".into()],
    }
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

/// 配置检查输入快照（后台线程用，避免借用 UI 状态）。
struct CheckSnapshot {
    apk: Option<(PathBuf, u64)>,
    config_yaml: Option<PathBuf>,
    yaml_parsed: bool,
    yaml_include_empty: bool,
    r8_mapping_path: Option<PathBuf>,
    scope: usize,
    sign_mode: usize,
    keystore: Option<PathBuf>,
    pem_cert: Option<PathBuf>,
    pem_key: Option<PathBuf>,
    dex_encrypt: bool,
    vmp: bool,
    settings: GuiSettings,
}

/// 配置检查诊断（后台执行）：mapping 解析与桥接/native 探测
/// 只做存在性检查，不整读文件内容。
fn compute_diagnostics(snap: &CheckSnapshot) -> Vec<(u8, String)> {
    let mut d: Vec<(u8, String)> = Vec::new();
    match &snap.apk {
        Some((path, size)) if path.is_file() => d.push((
            0,
            format!(
                "APK 已选择: {} ({:.1} MB)",
                file_name(path),
                *size as f64 / 1_048_576.0
            ),
        )),
        Some((path, _)) => d.push((2, format!("APK 文件不存在: {}", path.display()))),
        None => d.push((2, "未选择 APK".into())),
    }
    match (&snap.config_yaml, snap.yaml_parsed) {
        (Some(path), true) => d.push((0, format!("项目 YAML 已挂载并解析: {}", file_name(path)))),
        (Some(path), false) => d.push((2, format!("项目 YAML 解析失败: {}", file_name(path)))),
        (None, _) => d.push((1, "未挂载项目 YAML，按全局默认 + 控制台选择生效".into())),
    }
    match &snap.r8_mapping_path {
        Some(path) if path.is_file() => match load_r8_mapping(path) {
            Ok(_) => d.push((0, format!("R8 mapping 可解析: {}", file_name(path)))),
            Err(e) => d.push((2, format!("R8 mapping 解析失败: {e}"))),
        },
        Some(path) => d.push((2, format!("R8 mapping 不存在: {}", path.display()))),
        None => d.push((1, "未挂载 R8 mapping，混淆类名按包名前缀规则匹配".into())),
    }
    if snap.scope == 2 {
        if snap.yaml_include_empty {
            d.push((1, "scope=all 且 include 规则为空，将选中整包方法".into()));
        } else {
            d.push((0, "scope=all 已配置 include 规则".into()));
        }
    }
    if snap.sign_mode == 0 {
        match &snap.keystore {
            Some(path) if path.is_file() => {
                d.push((0, format!("签名密钥库已选择: {}", file_name(path))))
            }
            Some(path) => d.push((2, format!("密钥库不存在: {}", path.display()))),
            None => d.push((2, "未选择签名密钥库（JKS / PKCS#12）".into())),
        }
    } else {
        match (&snap.pem_cert, &snap.pem_key) {
            (Some(c), Some(k)) if c.is_file() && k.is_file() => {
                d.push((0, "PEM 证书与私钥已选择".into()))
            }
            _ => d.push((2, "PEM 签名需要同时选择证书与私钥文件".into())),
        }
    }
    if snap.dex_encrypt {
        if probe_bridge_dex_exists(&snap.settings) {
            d.push((0, "桥接 DEX 已探测到".into()));
        } else {
            d.push((2, "DEX 加密已开但未探测到桥接 DEX".into()));
        }
        if probe_native_libraries_exist(&snap.settings) {
            d.push((0, "native 库已探测到".into()));
        } else {
            d.push((2, "DEX 加密已开但未探测到 native 库".into()));
        }
    } else {
        d.push((
            0,
            "DEX 加密关（默认），未被虚拟化覆盖的方法仍为明文 dex".into(),
        ));
    }
    if !snap.vmp {
        d.push((1, "VMP 已关，本次仅做 DEX 加密/重打包/签名".into()));
    }
    d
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

fn load_yaml_config(path: &std::path::Path) -> Result<Config, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("无法读取 {}: {e}", path.display()))?;
    Config::parse(&text).map_err(|e| e.to_string())
}

fn load_r8_mapping(path: &std::path::Path) -> Result<shield_dex::rules::R8Mapping, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("无法读取 {}: {e}", path.display()))?;
    shield_dex::rules::R8Mapping::parse(&text).map_err(|e| e.to_string())
}

fn load_signing_pem(
    cert: &std::path::Path,
    key: &std::path::Path,
    key_pass: &[u8],
) -> Result<shield_apk::keystore::SigningKey, String> {
    let cert_pem = std::fs::read_to_string(cert)
        .map_err(|e| format!("无法读取证书 {}: {e}", cert.display()))?;
    let key_pem =
        std::fs::read_to_string(key).map_err(|e| format!("无法读取私钥 {}: {e}", key.display()))?;
    let password = if key_pass.is_empty() {
        None
    } else {
        Some(key_pass)
    };
    shield_apk::keystore::load_pem_with_password(&cert_pem, &key_pem, password)
        .map_err(|e| e.to_string())
}

/// 枚举密钥库私钥 alias（JKS 私钥条目 / PKCS#12 key bag
/// friendlyName）。需要密钥库口令校验完整性；口令副本由
/// 调用方清零，本函数不保存任何口令。
fn list_keystore_aliases(
    keystore: &std::path::Path,
    ks_pass: &[u8],
    key_pass: &[u8],
) -> Result<Vec<String>, String> {
    let bytes =
        std::fs::read(keystore).map_err(|e| format!("无法读取 {}: {e}", keystore.display()))?;
    let is_jks = bytes.len() >= 4 && bytes[..4] == [0xfe, 0xed, 0xfe, 0xed];
    if is_jks {
        let entries =
            shield_apk::keystore::parse_jks(&bytes, ks_pass).map_err(|e| e.to_string())?;
        Ok(entries
            .iter()
            .filter_map(|entry| match entry {
                shield_apk::keystore::JksEntry::PrivateKey(private) => Some(private.alias.clone()),
                shield_apk::keystore::JksEntry::TrustedCert(_) => None,
            })
            .collect())
    } else {
        let key = if key_pass.is_empty() {
            None
        } else {
            Some(key_pass)
        };
        let contents =
            shield_apk::pkcs12::parse_pkcs12(&bytes, ks_pass, key).map_err(|e| e.to_string())?;
        Ok(contents
            .key_bags
            .into_iter()
            .filter_map(|bag| bag.alias)
            .collect())
    }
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

fn probe_bridge_dex_path(settings: &GuiSettings) -> Option<PathBuf> {
    if let Some(path) = &settings.bridge_dex {
        return path.is_file().then(|| path.clone());
    }
    if let Ok(path) = std::env::var("SHIELD_BRIDGE_DEX") {
        let path = PathBuf::from(path);
        return path.is_file().then_some(path);
    }
    if !settings.auto_detect_dist {
        return None;
    }
    probe_dirs()
        .iter()
        .map(|d| d.join("dist/bridge/vmp-bridge.dex"))
        .find(|p| p.is_file())
}

/// 只查存在性（渲染/诊断用，不整读文件，避免每帧 IO）。
fn probe_bridge_dex_exists(settings: &GuiSettings) -> bool {
    probe_bridge_dex_path(settings).is_some()
}

fn probe_bridge_dex(settings: &GuiSettings) -> Option<Vec<u8>> {
    probe_bridge_dex_path(settings).and_then(|p| std::fs::read(p).ok())
}

fn probe_native_dir(settings: &GuiSettings) -> Option<PathBuf> {
    settings
        .native_lib_dir
        .clone()
        .filter(|p| p.is_dir())
        .or_else(|| {
            std::env::var("SHIELD_NATIVE_LIB_DIR")
                .map(PathBuf::from)
                .ok()
                .filter(|p| p.is_dir())
        })
        .or_else(|| {
            if settings.auto_detect_dist {
                probe_dirs()
                    .iter()
                    .map(|d| d.join("dist/native"))
                    .find(|p| p.is_dir())
            } else {
                None
            }
        })
}

/// 只查存在性（渲染/诊断用，不整读 .so）。
fn probe_native_libraries_exist(settings: &GuiSettings) -> bool {
    let Some(dir) = probe_native_dir(settings) else {
        return false;
    };
    std::fs::read_dir(&dir)
        .map(|entries| {
            entries
                .flatten()
                .any(|entry| entry.path().join("libshield.so").is_file())
        })
        .unwrap_or(false)
}

fn probe_native_libraries(settings: &GuiSettings) -> Vec<(String, Vec<u8>)> {
    let Some(dir) = probe_native_dir(settings) else {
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
            (
                "search",
                "检查与审计",
                "Inspect & Verify · 规划中",
                Some(Page::Placeholder(
                    "检查与审计",
                    "Inspect & Verify",
                    "独立的 APK 检查与审计页规划中。当前可用：控制台「配置检查」与「查看报告」，严格校验在全局设置中开启。",
                )),
            ),
            (
                "grid",
                "批量加固任务",
                "Batch Matrix · 规划中",
                Some(Page::Placeholder(
                    "批量加固任务",
                    "Batch Matrix",
                    "批量加固暂未开放。当前请在控制台逐个导入 APK 加固，签名档案可复用、不用重复配置。",
                )),
            ),
            (
                "key",
                "密钥与签名管理",
                "Keystores & Signs · 规划中",
                Some(Page::Placeholder(
                    "密钥与签名管理",
                    "Keystores & Signs",
                    "独立密钥管理页规划中。当前签名档案在控制台「签名与输出配置」内管理，口令不落盘、可用 env:VAR 免输。",
                )),
            ),
            (
                "chart",
                "报告与映射表",
                "Reports & Mapping · 规划中",
                Some(Page::Placeholder(
                    "报告与映射表",
                    "Reports & Mapping",
                    "独立报告页规划中。当前加固后在控制台点「查看报告」看三桶摘要，report.json 与 vmp-mapping.txt 随输出自动导出。",
                )),
            ),
            (
                "chip",
                "运行时与编译构建",
                "Runtime & Build · 规划中",
                Some(Page::Placeholder(
                    "运行时与编译构建",
                    "Runtime & Build",
                    "运行时构建页规划中。bridge DEX 与 native 库路径、自动探测在全局系统设置中配置。",
                )),
            ),
            ("tune", "全局系统设置", "Settings", Some(Page::Settings)),
        ];
        div()
            .w(px(232.))
            .flex_shrink_0()
            .flex()
            .flex_col()
            .bg(rgb(sidebar()))
            .border_r_1()
            .border_color(rgb(border()))
            .px(px(9.))
            .py(px(11.))
            .gap(px(4.))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(7.))
                    .px(px(6.))
                    .pb(px(10.))
                    .child(
                        div()
                            .w(px(38.))
                            .h(px(32.))
                            .rounded(px(12.))
                            .bg(rgb(primary_container()))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(icon("shield", on_primary_container(), 20.)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::BOLD)
                                    .child("android-shield"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(muted()))
                                    .child("Android 应用加固平台"),
                            ),
                    ),
            )
            .children(nav.into_iter().map(|(icon_name, title, sub, page)| {
                let active = page == Some(self.page);
                let mut item = div()
                    .id(SharedString::from(format!("nav-{title}")))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(7.))
                    .px(px(9.))
                    .py(px(6.))
                    .rounded_full()
                    .when(active, |d| d.bg(rgb(selected())))
                    .when(!active, |d| {
                        d.cursor_pointer()
                            .hover(|s| s.bg(rgb(state_layer(panel(), text(), 0.08))))
                    })
                    .child(icon(
                        icon_name,
                        if active {
                            on_secondary_container()
                        } else {
                            muted()
                        },
                        20.,
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(1.))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(if active {
                                        on_secondary_container()
                                    } else {
                                        soft_text()
                                    }))
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(if active {
                                        on_secondary_container()
                                    } else {
                                        faint()
                                    }))
                                    .child(sub),
                            ),
                    );
                if let Some(p) = page {
                    item = item.on_click(cx.listener(move |app, _, _, cx| {
                        app.navigate(p, cx);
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
                    .border_color(rgb(border()))
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .text_size(px(11.))
                    .text_color(rgb(faint()))
                    .child("运行环境: Rust + C++17")
                    .child("主机端不用 Java · 稳定优先"),
            )
    }

    /// 未实现导航页占位说明：明示规划中与当前可用替代入口。
    fn placeholder(&self, title: &str, sub: &str, desc: &str, cx: &mut Context<Self>) -> Div {
        div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap(px(10.))
            .p(px(24.))
            .child(icon("shield", faint(), 44.))
            .child(
                div()
                    .text_size(px(16.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(title.to_string()),
            )
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(rgb(faint()))
                    .child(sub.to_string()),
            )
            .child(badge("规划中", yellow(), panel_2()))
            .child(
                div()
                    .max_w(px(520.))
                    .text_size(px(12.))
                    .text_color(rgb(muted()))
                    .child(desc.to_string()),
            )
            .child(
                div()
                    .id("placeholder-to-console")
                    .px(px(16.))
                    .py(px(8.))
                    .rounded_full()
                    .bg(rgb(selected()))
                    .text_color(rgb(on_secondary_container()))
                    .text_size(px(12.))
                    .cursor_pointer()
                    .on_click(cx.listener(|app, _, _, cx| app.navigate(Page::Console, cx)))
                    .child("回到加固控制台"),
            )
    }

    /// 签名档案行（控制台内管理，保持简单）：档案 chips 选择切换，
    /// 档案名输入 + 保存/新建/删除；口令不落盘，env:VAR 可免输。
    fn profile_row(&self, cx: &mut Context<Self>) -> Div {
        let active = self
            .settings
            .active_profile()
            .map(|p| p.name.clone())
            .unwrap_or_default();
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
                    .when(self.settings.signing_profiles.is_empty(), |d| {
                        d.child(
                            div()
                                .text_size(px(12.))
                                .text_color(rgb(faint()))
                                .child("暂无档案，填好下方配置后保存，下次不用重配"),
                        )
                    })
                    .children(self.settings.signing_profiles.iter().map(|profile| {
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
                            .cursor_pointer()
                            .on_click(cx.listener(move |app, _, window, cx| {
                                app.select_profile(pick.clone(), window, cx)
                            }))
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
                            .child(Input::new(&self.profile_name_input)),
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
                            .cursor_pointer()
                            .on_click(cx.listener(|app, _, window, cx| app.new_profile(window, cx)))
                            .child(badge("新建", text(), panel_2())),
                    )
                    .child(
                        div()
                            .id("delete-profile")
                            .cursor_pointer()
                            .on_click(
                                cx.listener(|app, _, window, cx| app.delete_profile(window, cx)),
                            )
                            .child(badge("删除", text(), panel_2())),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&self.ks_env_input)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&self.key_env_input)),
                    ),
            )
            .when(self.profile_status.is_some(), |d| {
                d.child(
                    div()
                        .text_size(px(11.))
                        .text_color(rgb(muted()))
                        .child(self.profile_status.clone().unwrap_or_default()),
                )
            })
    }

    /// 签名材料区：密钥库模式（选择+alias 枚举+双口令）或
    /// PEM 模式（证书+私钥+私钥口令）。
    fn signing_body(&self, cx: &mut Context<Self>) -> Div {
        if self.sign_mode == 1 {
            let cert_label = match &self.pem_cert {
                Some(path) => format!("证书: {}", file_name(path)),
                None => "证书: 未选择（PEM CERTIFICATE）".to_string(),
            };
            let key_label = match &self.pem_key {
                Some(path) => format!("私钥: {}", file_name(path)),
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
                                        .cursor_pointer()
                                        .on_click(
                                            cx.listener(|app, _, _, cx| app.pick_pem(true, cx)),
                                        )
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
                                        .cursor_pointer()
                                        .on_click(
                                            cx.listener(|app, _, _, cx| app.pick_pem(false, cx)),
                                        )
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
                                .child(Input::new(&self.key_pass_input)),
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
                            .child(match &self.keystore {
                                Some(path) => format!("签名库: {}", file_name(path)),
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
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(selected())))
                            .on_click(cx.listener(|app, _, _, cx| app.pick_keystore(cx)))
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
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(selected())))
                            .on_click(cx.listener(|app, _, _, cx| app.list_aliases(cx)))
                            .child(if self.busy.is_some() {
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
            .when(
                self.alias_status.is_some() || !self.aliases.is_empty(),
                |d| {
                    d.child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap(px(8.))
                            .when(self.alias_status.is_some(), |d| {
                                d.child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(muted()))
                                        .child(self.alias_status.clone().unwrap_or_default()),
                                )
                            })
                            .children(self.aliases.iter().map(|alias| {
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
    fn mount_rows(&self, cx: &mut Context<Self>) -> Div {
        let yaml_label = match &self.config_yaml {
            Some(path) => format!("项目 YAML: {}", file_name(path)),
            None => "项目 YAML: 未挂载".to_string(),
        };
        let mapping_label = match &self.r8_mapping_path {
            Some(path) => format!("R8 mapping: {}", file_name(path)),
            None => "R8 mapping: 未挂载".to_string(),
        };
        let overrides = self.override_notes();
        let note = match &self.yaml_config {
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
            None => "未挂载 YAML 时按全局默认 + 控制台选择生效".to_string(),
        };
        let scope_all_empty = self.scope == 2
            && self
                .yaml_config
                .as_ref()
                .is_none_or(|c| c.rules.include.is_empty() && c.rules.annotations.is_empty());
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
                                    .cursor_pointer()
                                    .on_click(cx.listener(|app, _, _, cx| app.pick_config_yaml(cx)))
                                    .child(badge(
                                        if self.busy.is_some() {
                                            "处理中…"
                                        } else {
                                            "挂载"
                                        },
                                        text(),
                                        panel_2(),
                                    )),
                            )
                            .when(self.config_yaml.is_some(), |d| {
                                d.child(
                                    div()
                                        .id("clear-yaml")
                                        .cursor_pointer()
                                        .on_click(cx.listener(|app, _, _, cx| app.clear_yaml(cx)))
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
                                    .cursor_pointer()
                                    .on_click(cx.listener(|app, _, _, cx| app.pick_r8_mapping(cx)))
                                    .child(badge(
                                        if self.busy.is_some() {
                                            "处理中…"
                                        } else {
                                            "挂载"
                                        },
                                        text(),
                                        panel_2(),
                                    )),
                            )
                            .when(self.r8_mapping_path.is_some(), |d| {
                                d.child(
                                    div()
                                        .id("clear-mapping")
                                        .cursor_pointer()
                                        .on_click(cx.listener(|app, _, _, cx| {
                                            app.r8_mapping_path = None;
                                            cx.notify();
                                        }))
                                        .child(badge("清除", muted(), panel_2())),
                                )
                            }),
                    ),
            )
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(rgb(if scope_all_empty { yellow() } else { muted() }))
                    .child(if scope_all_empty {
                        format!("{note} · scope=all 且规则为空 = 整包选中")
                    } else {
                        note
                    }),
            )
    }

    fn console(&self, cx: &mut Context<Self>) -> Stateful<Div> {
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
            ("core (核心推荐)", "排除 UI/AndroidX/Compose"),
            ("app (应用全量)", "本包全量，仅保留运行时"),
            ("all (自定义规则)", "按 YAML include/exclude"),
        ];
        let (apk_title, apk_sub) = match &self.apk {
            Some((path, size)) => (
                format!("{} ({:.1} MB)", file_name(path), *size as f64 / 1_048_576.0),
                "已选择，运行前将解析包名 / minSdk / DEX 数量".to_string(),
            ),
            None => (
                "未选择 APK".to_string(),
                if self.drag_over {
                    "松开导入 APK"
                } else {
                    "选择或拖入 app-release.apk 开始"
                }
                .to_string(),
            ),
        };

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
                                            .text_color(rgb(if active { on_primary_container() } else { faint() }))
                                            .child(sub),
                                    ),
                            )
                            .child(div().flex_1())
                            .when(i < 4, |d| {
                                d.child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(faint()))
                                        .child("›"),
                                )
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
                            .child("○ 依赖检测: 桥接 DEX / native 库选择 APK 后校验"),
                    )
                    .child(div().text_color(rgb(faint())).child("|"))
                    .child(
                        div()
                            .text_color(rgb(if self.keystore.is_some() {
                                green()
                            } else {
                                yellow()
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
                                    .when(self.drag_over, |d| {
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
                                                if self.drag_over { blue() } else { muted() },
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
                                            .cursor_pointer()
                                            .hover(|s| s.bg(rgb(selected())))
                                            .on_click(cx.listener(|app, _, _, cx| app.pick_apk(cx)))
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
                                            .on_click(cx.listener(|app, _, _, cx| {
                                                app.check_config(cx)
                                            }))
                                            .child(if self.busy.is_some() { "检查中…" } else { "配置检查" }),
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
                                            let sel = i == self.scope;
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
                                                .border_color(rgb(if sel {
                                                    blue()
                                                } else {
                                                    border()
                                                }))
                                                .when(sel, |d| d.bg(rgb(primary_container_soft())))
                                                .cursor_pointer()
                                                .hover(|s| s.bg(rgb(panel_2())))
                                                .on_click(cx.listener(move |app, _, _, cx| {
                                                    app.scope = i;
                                                    app.scope_touched = true;
                                                    app.confirm_pending = false;
                                                    cx.notify();
                                                }))
                                                .child(
                                                    div()
                                                        .flex()
                                                        .flex_row()
                                                        .justify_between()
                                                        .child(
                                                            div()
                                                                .text_size(px(12.))
                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                .child(t)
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
                                    .child(self.mount_rows(cx)),
                            )
                            .when(!self.diagnostics.is_empty(), |d| {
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
                                        .children(self.diagnostics.iter().map(|(sev, msg)| {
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
                                                .child(
                                                    div()
                                                        .text_color(rgb(color))
                                                        .child(tag),
                                                )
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
                            .when(!self.report_lines.is_empty(), |d| {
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
                                        .children(self.report_lines.iter().map(|line| {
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
                                                        let sel = i == self.sign_mode;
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
                                                            .when(sel, |d| {
                                                                d.bg(rgb(selected()))
                                                            })
                                                            .text_size(px(12.))
                                                            .cursor_pointer()
                                                            .on_click(cx.listener(
                                                                move |app, _, _, cx| {
                                                                    app.sign_mode = i;
                                                                    cx.notify();
                                                                },
                                                            ))
                                                            .child(label)
                                                    }),
                                            ),
                                    )
                                    .child(self.profile_row(cx))
                                    .child(self.signing_body(cx))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .gap(px(8.))
                                            .text_size(px(12.))
                                            .child(
                                                div()
                                                    .text_color(rgb(faint()))
                                                    .child("V2+V3 · 16KB 对齐"),
                                            )
                                            .child(
                                                div()
                                                    .text_color(rgb(muted()))
                                                    .child(match (&self.output_path, &self.output_dir) {
                                                        (Some(path), _) => {
                                                            format!("输出路径: {}", file_name(path))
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
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|app, _, _, cx| {
                                                        app.pick_output_dir(cx)
                                                    }))
                                                    .child(badge("选输出目录", text(), panel_2())),
                                            )
                                            .when(self.output_dir.is_some(), |d| {
                                                d.child(
                                                    div()
                                                        .id("clear-output-dir")
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(|app, _, _, cx| {
                                                            app.output_dir = None;
                                                            cx.notify();
                                                        }))
                                                        .child(badge("清除", text(), panel_2())),
                                                )
                                            })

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
                                                            .child(format!("{}%", (fraction * 100.0) as u32)),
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
                                                            .child(format!("{elapsed} | 预计剩余: --:--（无校准数据）")),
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
                                            .children(
                                                PipelineStep::ALL.iter().enumerate().map(
                                                    |(i, step)| {
                                                        let (mark, tag, color) =
                                                            match self.current_step {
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
                                                            .child(
                                                                div()
                                                                    .text_color(rgb(color))
                                                                    .child(mark),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_color(rgb(muted()))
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
                                                        &format!("全部 {}", self.logs.len()),
                                                        if self.log_warn_only {
                                                            muted()
                                                        } else {
                                                            on_secondary_container()
                                                        },
                                                        if self.log_warn_only {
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
                                                        &format!(
                                                            "警告 {}",
                                                            self.logs
                                                                .iter()
                                                                .filter(|(w, _)| *w)
                                                                .count()
                                                        ),
                                                        if self.log_warn_only {
                                                            on_secondary_container()
                                                        } else {
                                                            yellow()
                                                        },
                                                        if self.log_warn_only {
                                                            selected()
                                                        } else {
                                                            panel_2()
                                                        },
                                                    )),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_h_0()
                                            .rounded(px(8.))
                                            .border_1()
                                            .border_color(rgb(border()))
                                            .bg(rgb(inset()))
                                            .p(px(12.))
                                            .flex()
                                            .flex_col()
                                            .gap(px(5.))
                                            .text_size(px(12.))
                                            .children({ let visible: Vec<_> = self.logs.iter().filter(|(w, _)| !self.log_warn_only || *w).collect(); let start = visible.len().saturating_sub(8); visible[start..].iter().copied().map(
                                                |(warn, message)| {
                                                    div()
                                                        .text_color(rgb(if *warn {
                                                            yellow()
                                                        } else {
                                                            muted()
                                                        }))
                                                        .whitespace_nowrap()
                                                        .overflow_hidden()
                                                        .child(format!(
                                                            "[{}] {message}",
                                                            if *warn { "WARN" } else { "INFO" }
                                                        ))
                                                },
                                            ).collect::<Vec<_>>() }),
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
                                                muted(),
                                                panel_2(),
                                            )),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(7.))
                                            .child(
                                                div()
                                                    .id("start-protect")
                                                    .px(px(20.))
                                                    .py(px(11.))
                                                    .rounded_full()
                                                    .bg(rgb(if has_apk && !running {
                                                        blue()
                                                    } else {
                                                        disabled_blue()
                                                    }))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(
                                                        |app, _, window, cx| {
                                                            app.start(window, cx)
                                                        },
                                                    ))
                                                    .text_size(px(12.))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(rgb(if has_apk && !running {
                                                        on_blue()
                                                    } else {
                                                        muted()
                                                    }))
                                                    .child(if running { "加固中…" } else { "开始加固" }),
                                            )
                                            .child(
                                                div()
                                                    .id("cancel-protect")
                                                    .px(px(16.))
                                                    .py(px(11.))
                                                    .rounded_full()
                                                    .border_1()
                                                    .border_color(rgb(if running {
                                                        error()
                                                    } else {
                                                        border()
                                                    }))
                                                    .text_size(px(12.))
                                                    .text_color(rgb(if running {
                                                        error()
                                                    } else {
                                                        faint()
                                                    }))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|app, _, _, cx| {
                                                        app.cancel_run(cx)
                                                    }))
                                                    .child("终止加固"),
                                            )
                                            .child(
                                                div()
                                                    .id("view-report")
                                                    .px(px(16.))
                                                    .py(px(11.))
                                                    .rounded_full()
                                                    .bg(rgb(selected()))
                                                    .text_color(rgb(on_secondary_container()))
                                                    .text_size(px(12.))
                                                    .cursor_pointer()
                                                    .hover(|s| s.bg(rgb(selected())))
                                                    .on_click(cx.listener(|app, _, _, cx| {
                                                        app.view_report(cx)
                                                    }))
                                                    .child(if self.busy.is_some() { "读取中…" } else { "查看报告" }),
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
        if !disabled {
            row = row
                .cursor_pointer()
                .on_click(cx.listener(move |app, _, _, cx| {
                    match id {
                        "vmp" => {
                            app.vmp = !app.vmp;
                            app.vmp_touched = true;
                        }
                        "dex" => {
                            app.dex_encrypt = !app.dex_encrypt;
                            app.dex_touched = true;
                        }
                        _ => {}
                    }
                    app.confirm_pending = false;
                    cx.notify();
                }));
        }
        row
    }

    fn settings(&self, cx: &mut Context<Self>) -> Div {
        let themes = ["深色模式", "浅色模式", "跟随系统"];
        let draft = &self.settings_draft;
        let bridge_state = if draft.bridge_dex.as_ref().is_some_and(|p| p.is_file()) {
            ("已指定", green())
        } else if draft.auto_detect_dist && probe_bridge_dex_exists(draft) {
            ("已探测到", green())
        } else {
            ("未就绪", yellow())
        };
        let native_state = if draft.native_lib_dir.as_ref().is_some_and(|p| p.is_dir()) {
            ("已指定", green())
        } else if draft.auto_detect_dist && probe_native_libraries_exist(draft) {
            ("已探测到", green())
        } else {
            ("未就绪", yellow())
        };
        let ndk = std::env::var("ANDROID_NDK_HOME")
            .ok()
            .filter(|v| !v.is_empty());
        div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .p(px(20.))
            .gap(px(11.))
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
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::BOLD)
                                    .child("全局系统设置 / Settings"),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(rgb(muted()))
                                    .child("新建任务默认值与界面偏好；口令不落盘"),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(rgb(if self.settings_dirty() {
                                        yellow()
                                    } else {
                                        faint()
                                    }))
                                    .child(match &self.settings_status {
                                        Some(status) => status.clone(),
                                        None if self.settings_dirty() => {
                                            "有未保存改动，离开页面将确认".to_string()
                                        }
                                        None => format!(
                                            "设置文件: {}",
                                            settings::settings_path()
                                                .map(|p| p.display().to_string())
                                                .unwrap_or_else(|| "无法确定配置目录".into())
                                        ),
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .id("settings-restore")
                            .px(px(16.))
                            .py(px(10.))
                            .rounded_full()
                            .border_1()
                            .border_color(rgb(border()))
                            .bg(rgb(panel_2()))
                            .text_size(px(12.))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(selected())))
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.settings_draft = GuiSettings::default();
                                app.settings_status =
                                    Some("已恢复为内置默认，点击保存设置生效".into());
                                cx.notify();
                            }))
                            .child("恢复默认"),
                    )
                    .child(div().w(px(10.)))
                    .child(
                        div()
                            .id("settings-save")
                            .px(px(18.))
                            .py(px(10.))
                            .rounded_full()
                            .bg(rgb(blue()))
                            .text_size(px(12.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(on_blue()))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(blue_bright())))
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.save_settings(cx);
                            }))
                            .child("保存设置"),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_row()
                    .gap(px(11.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .min_h_0()
                            .id("settings-left-scroll")
                            .overflow_y_scroll()
                            .flex()
                            .flex_col()
                            .gap(px(11.))
                            .child(
                                card()
                                    .flex()
                                    .flex_col()
                                    .gap(px(9.))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .justify_between()
                                            .items_center()
                                            .child(
                                                div()
                                                    .text_size(px(12.))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .child("工具链与运行时路径"),
                                            )
                                            .child(badge("重新检测", muted(), panel_2())),
                                    )
                                    .child(
                                        self.path_row(
                                            cx,
                                            "bridge",
                                            "桥接 DEX (vmp-bridge.dex)",
                                            &draft
                                                .bridge_dex
                                                .as_ref()
                                                .map(|p| p.display().to_string())
                                                .unwrap_or_else(|| {
                                                    "未指定（随包 dist/ 自动探测）".into()
                                                }),
                                            bridge_state.0,
                                            bridge_state.1,
                                        ),
                                    )
                                    .child(
                                        self.path_row(
                                            cx,
                                            "native",
                                            "native 库目录",
                                            &draft
                                                .native_lib_dir
                                                .as_ref()
                                                .map(|p| p.display().to_string())
                                                .unwrap_or_else(|| {
                                                    "未指定（随包 dist/native 自动探测）".into()
                                                }),
                                            native_state.0,
                                            native_state.1,
                                        ),
                                    )
                                    .child(self.path_row(
                                        cx,
                                        "ndk",
                                        "ANDROID_NDK_HOME",
                                        ndk.as_deref().unwrap_or("未配置 (仅重编 native 时需要)"),
                                        if ndk.is_some() { "已配置" } else { "可选" },
                                        if ndk.is_some() { green() } else { faint() },
                                    ))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .gap(px(8.))
                                            .child(
                                                div()
                                                    .id("set-detect")
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|app, _, _, cx| {
                                                        app.settings_draft.auto_detect_dist =
                                                            !app.settings_draft.auto_detect_dist;
                                                        cx.notify();
                                                    }))
                                                    .child(toggle(
                                                        self.settings_draft.auto_detect_dist,
                                                        false,
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(12.))
                                                    .child("自动探测 dist/ 预编译产物"),
                                            ),
                                    ),
                            )
                            .child(
                                card()
                                    .flex()
                                    .flex_col()
                                    .gap(px(9.))
                                    .child(
                                        div()
                                            .text_size(px(12.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child("默认加固策略"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(12.))
                                            .text_color(rgb(muted()))
                                            .child("默认加固范围 (--scope)"),
                                    )
                                    .child(div().flex().flex_row().gap(px(7.)).children(
                                        ["core (推荐)", "app", "all"].into_iter().enumerate().map(
                                            |(i, t)| {
                                                let sel = i == self.settings_draft.default_scope;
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
                                                        blue_bright()
                                                    } else {
                                                        border()
                                                    }))
                                                    .when(sel, |d| d.bg(rgb(selected())))
                                                    .text_size(px(12.))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |app, _, _, cx| {
                                                        app.settings_draft.default_scope = i;
                                                        cx.notify();
                                                    }))
                                                    .child(t)
                                            },
                                        ),
                                    ))
                                    .child(
                                        div()
                                            .text_size(px(12.))
                                            .text_color(rgb(muted()))
                                            .child("默认配置文件 (--config)"),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .gap(px(7.))
                                            .child(
                                                div().flex_1().min_w_0().child(field(
                                                    &draft
                                                        .default_config
                                                        .as_ref()
                                                        .map(|p| p.display().to_string())
                                                        .unwrap_or_else(|| {
                                                            "未指定（控制台可挂载项目 YAML）".into()
                                                        }),
                                                )),
                                            )
                                            .child(
                                                div()
                                                    .id("pick-default-config")
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|app, _, _, cx| {
                                                        app.pick_settings_path("config", cx)
                                                    }))
                                                    .child(badge("浏览", text(), panel_2())),
                                            )
                                            .when(draft.default_config.is_some(), |d| {
                                                d.child(
                                                    div()
                                                        .id("clear-default-config")
                                                        .cursor_pointer()
                                                        .on_click(cx.listener(|app, _, _, cx| {
                                                            app.settings_draft.default_config =
                                                                None;
                                                            cx.notify();
                                                        }))
                                                        .child(badge("清除", muted(), panel_2())),
                                                )
                                            }),
                                    )
                                    .child(self.setting_toggle(
                                        cx,
                                        "set-dex",
                                        self.settings_draft.default_dex_encrypt,
                                        "默认开启 DEX 整包加密 (--dex-encrypt)",
                                    ))
                                    .child(self.setting_toggle(
                                        cx,
                                        "set-r8",
                                        self.settings_draft.auto_r8_mapping,
                                        "选 APK 后自动关联同目录 mapping.txt (--r8-mapping)",
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(11.))
                            .child(
                                card()
                                    .flex()
                                    .flex_col()
                                    .gap(px(9.))
                                    .child(
                                        div()
                                            .text_size(px(12.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child("外观与交互"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(12.))
                                            .text_color(rgb(muted()))
                                            .child("界面主题 (Theme)"),
                                    )
                                    .child(div().flex().flex_row().gap(px(7.)).children(
                                        themes.into_iter().enumerate().map(|(i, t)| {
                                            let sel = i == self.settings_draft.theme;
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
                                                    blue_bright()
                                                } else {
                                                    border()
                                                }))
                                                .when(sel, |d| d.bg(rgb(selected())))
                                                .text_size(px(12.))
                                                .cursor_pointer()
                                                .on_click(cx.listener(move |app, _, _, cx| {
                                                    app.settings_draft.theme = i;
                                                    cx.notify();
                                                }))
                                                .child(t)
                                        }),
                                    ))
                                    .child(
                                        div()
                                            .text_size(px(12.))
                                            .text_color(rgb(muted()))
                                            .child("界面语言 (Language)"),
                                    )
                                    .child(field("简体中文"))
                                    .child(self.setting_toggle(
                                        cx,
                                        "set-confirm",
                                        self.settings_draft.confirm_before_run,
                                        "执行加固前汇总确认",
                                    )),
                            )
                            .child(
                                card()
                                    .flex()
                                    .flex_col()
                                    .gap(px(9.))
                                    .child(
                                        div()
                                            .text_size(px(12.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child("输出与审计报告"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(12.))
                                            .text_color(rgb(muted()))
                                            .child("输出文件命名规则"),
                                    )
                                    .child(field("<输入>-protected.apk"))
                                    .child(self.setting_toggle(
                                        cx,
                                        "set-export",
                                        self.settings_draft.auto_export_report,
                                        "加固完成自动导出 report.json 与 vmp-mapping.txt",
                                    ))
                                    .child(
                                        div()
                                            .text_size(px(12.))
                                            .text_color(rgb(muted()))
                                            .child("控制台日志级别 (Log Level)"),
                                    )
                                    .child(field("INFO"))
                                    .child(self.setting_toggle(
                                        cx,
                                        "set-strict",
                                        self.settings_draft.strict_verify,
                                        "严格校验生成产物与防二次加固",
                                    )),
                            ),
                    ),
            )
    }

    fn path_row(
        &self,
        cx: &mut Context<Self>,
        kind: &'static str,
        label: &str,
        value: &str,
        state: &str,
        color: u32,
    ) -> Div {
        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(7.))
            .child(div().flex_1().min_w_0().child(field(value)));
        if kind != "ndk" {
            row = row.child(
                div()
                    .id(SharedString::from(format!("pick-{kind}")))
                    .cursor_pointer()
                    .on_click(cx.listener(move |app, _, _, cx| app.pick_settings_path(kind, cx)))
                    .child(badge("浏览", text(), panel_2())),
            );
            let has_value = match kind {
                "bridge" => self.settings_draft.bridge_dex.is_some(),
                _ => self.settings_draft.native_lib_dir.is_some(),
            };
            if has_value {
                row = row.child(
                    div()
                        .id(SharedString::from(format!("clear-{kind}")))
                        .cursor_pointer()
                        .on_click(cx.listener(move |app, _, _, cx| {
                            match kind {
                                "bridge" => app.settings_draft.bridge_dex = None,
                                _ => app.settings_draft.native_lib_dir = None,
                            }
                            cx.notify();
                        }))
                        .child(badge("清除", muted(), panel_2())),
                );
            }
        }
        div()
            .flex()
            .flex_col()
            .gap(px(7.))
            .child(div().text_size(px(12.)).child(label.to_string()))
            .child(row.child(badge(state, color, panel_2())))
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
            .gap(px(8.))
            .cursor_pointer()
            .on_click(cx.listener(move |app, _, _, cx| {
                match id {
                    "set-dex" => {
                        app.settings_draft.default_dex_encrypt =
                            !app.settings_draft.default_dex_encrypt
                    }
                    "set-confirm" => {
                        app.settings_draft.confirm_before_run =
                            !app.settings_draft.confirm_before_run
                    }
                    "set-export" => {
                        app.settings_draft.auto_export_report =
                            !app.settings_draft.auto_export_report
                    }
                    "set-strict" => {
                        app.settings_draft.strict_verify = !app.settings_draft.strict_verify
                    }
                    "set-r8" => {
                        app.settings_draft.auto_r8_mapping = !app.settings_draft.auto_r8_mapping
                    }
                    _ => {}
                }
                cx.notify();
            }))
            .child(toggle(on, false))
            .child(div().text_size(px(12.)).child(label))
    }
}

impl App {
    /// 三选一拦截弹窗（设置未保存改动离开页面）。
    fn leave_settings_modal(&self, cx: &mut Context<Self>) -> Div {
        let button = |id: &'static str, label: &'static str, primary: bool| {
            div()
                .id(id)
                .px(px(16.))
                .py(px(9.))
                .rounded_full()
                .when(primary, |d| d.bg(rgb(blue())).text_color(rgb(on_blue())))
                .when(!primary, |d| d.bg(rgb(panel_2())))
                .text_size(px(12.))
                .cursor_pointer()
                .child(label)
        };
        div()
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(rgba(0x00000085))
            .child(
                card()
                    .rounded(px(28.))
                    .bg(rgb(surface_high()))
                    .w(px(420.))
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .child(
                        div()
                            .text_size(px(12.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("设置有未保存改动"),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(muted()))
                            .child("保存后离开，或放弃本次改动；取消则留在设置页继续编辑。"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .justify_end()
                            .gap(px(7.))
                            .child(button("leave-cancel", "取消", false).on_click(cx.listener(
                                |app, _, _, cx| {
                                    app.pending_leave_settings = false;
                                    cx.notify();
                                },
                            )))
                            .child(button("leave-discard", "放弃改动", false).on_click(
                                cx.listener(|app, _, _, cx| {
                                    app.settings_draft = app.settings.clone();
                                    app.pending_leave_settings = false;
                                    app.page = Page::Console;
                                    cx.notify();
                                }),
                            ))
                            .child(
                                button("leave-save", "保存并离开", true).on_click(cx.listener(
                                    |app, _, _, cx| {
                                        if app.save_settings(cx) {
                                            app.pending_leave_settings = false;
                                            app.page = Page::Console;
                                            cx.notify();
                                        }
                                    },
                                )),
                            ),
                    ),
            )
    }
}

impl Render for App {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // 设置页预览草稿主题，其余页面用已保存主题；跟随系统读窗口外观。
        let theme = if self.page == Page::Settings {
            self.settings_draft.theme
        } else {
            self.settings.theme
        };
        let light = match theme {
            1 => true,
            2 => window.appearance() == WindowAppearance::Light,
            _ => false,
        };
        LIGHT.store(light, Ordering::Relaxed);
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
        // 顶栏菜单接真实动作，不做纯文本假入口。
        let menus: [(&str, &str); 6] = [
            ("文件 (File)", "选择 APK"),
            ("配置 (Config)", "全局设置"),
            ("检查与验证 (Inspect)", "配置检查"),
            ("工具箱 (Tools)", "查看报告"),
            ("日志 (Logs)", "仅看警告"),
            ("帮助 (Help)", "使用说明"),
        ];
        div()
            .relative()
            .size_full()
            .flex()
            .flex_col()
            // MD3 字体栈：macOS 系统字体，其余平台回退无衬线（PingFang/YaHei/Noto）。
            .font_family(if cfg!(target_os = "macos") {
                ".AppleSystemUIFont"
            } else {
                "sans-serif"
            })
            .bg(rgb(bg()))
            .text_color(rgb(text()))
            .child(
                div()
                    .h(px(40.))
                    .flex_shrink_0()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(14.))
                    .px(px(14.))
                    // 透明标题栏下给 macOS 红绿灯留位（其余平台不留）。
                    .when(cfg!(target_os = "macos"), |d| d.pl(px(78.)))
                    .border_b_1()
                    .border_color(rgb(border()))
                    .bg(rgb(sidebar()))
                    .text_size(px(12.))
                    .text_color(rgb(muted()))
                    .children(menus.into_iter().enumerate().map(|(i, (m, hint))| {
                        div()
                            .id(("top-menu", i))
                            .px(px(6.))
                            .py(px(3.))
                            .rounded(px(6.))
                            .cursor_pointer()
                            .hover(|d| d.bg(rgb(selected())))
                            .child(format!("{m} · {hint}"))
                            .on_click(cx.listener(move |this, _, _, cx| match i {
                                0 => this.pick_apk(cx),
                                1 => this.navigate(Page::Settings, cx),
                                2 => this.check_config(cx),
                                3 => this.view_report(cx),
                                4 => {
                                    this.log_warn_only = !this.log_warn_only;
                                    cx.notify();
                                }
                                _ => this.navigate(
                                    Page::Placeholder(
                                        "帮助",
                                        "使用说明",
                                        "控制台选择或拖入 APK，选签名档案后点「开始加固」；「配置检查」先查问题，「查看报告」看三桶摘要。口令只进会话内存或 env:VAR，不落盘。",
                                    ),
                                    cx,
                                ),
                            }))
                    })),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_row()
                    .child(self.sidebar(cx))
                    .child(match self.page {
                        Page::Console => self.console(cx).into_any_element(),
                        Page::Settings => self.settings(cx).into_any_element(),
                        Page::Placeholder(title, sub, desc) => {
                            self.placeholder(title, sub, desc, cx).into_any_element()
                        }
                    }),
            )
            .when(self.pending_leave_settings, |d| {
                d.child(self.leave_settings_modal(cx))
            })
    }
}

/// 无头冒烟：shield-gui --smoke-protect <apk> <keystore> <alias> <output>
/// 口令只从环境变量 SHIELD_SMOKE_KS_PASS / SHIELD_SMOKE_KEY_PASS 读，
/// 复用 GUI 的 load_signing/probe/run_protect/报告摘要路径，供 CI 与
/// 真实 APK+密钥库点完一轮的等价验证；不打开窗口。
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
        eprintln!("smoke: SHIELD_SMOKE_KS_PASS 未设置");
        return 2;
    }
    let signing = match load_signing(&keystore, &mut ks_pass, &mut key_pass, &alias) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("smoke: 签名材料加载失败: {e}");
            return 1;
        }
    };
    ks_pass.fill(0);
    key_pass.fill(0);
    let settings = GuiSettings::default();
    let dir = output.parent().map(|d| d.to_path_buf());
    let request = ProtectRequest {
        input_apk: apk,
        output_apk: output.clone(),
        report_path: dir.as_ref().map(|d| d.join("report.json")),
        mapping_path: dir.as_ref().map(|d| d.join("vmp-mapping.txt")),
        config: Config::default(),
        r8_mapping: None,
        bridge_dex: probe_bridge_dex(&settings),
        native_libraries: probe_native_libraries(&settings),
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
                    for line in summarize_report_json(&text) {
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
    if args
        .first()
        .map(|a| a == "--smoke-protect")
        .unwrap_or(false)
    {
        if args.len() != 5 {
            eprintln!("usage: shield-gui --smoke-protect <apk> <keystore> <alias> <output>");
            std::process::exit(2);
        }
        std::process::exit(smoke_protect(&args[1..]));
    }
    gpui_kit::application().run(|cx| {
        gpui_kit::init(cx);
        Theme::change(ThemeMode::Dark, None, cx);
        let bounds = Bounds::centered(None, size(px(1280.), px(800.)), cx);
        gpui_kit::open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                // MD3 tonal container 表面层级优先，不用窗口毛玻璃，
                // 避免模糊破坏 surface container 明度阶梯。
                window_background: WindowBackgroundAppearance::Opaque,
                titlebar: Some(TitlebarOptions {
                    title: Some("android-shield".into()),
                    appears_transparent: true,
                    traffic_light_position: Some(point(px(12.), px(13.))),
                }),
                ..Default::default()
            },
            cx,
            |window, cx| cx.new(|cx| App::new(window, cx)),
        )
        .detach();
        cx.activate(true);
    });
}

#[cfg(test)]
mod md3_tests {
    use super::{contrast_ratio, state_layer};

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
}

#[cfg(test)]
mod report_tests {
    use super::summarize_report_json;

    #[test]
    fn three_bucket_summary() {
        let text = r#"{"coverage":{"total_methods":100,"framework_methods":20,"own_methods":80,"own_virtualized_methods":40,"own_extracted_methods":40,"own_plaintext_methods":0,"own_virtualized_percent_of_own":50.0}}"#;
        let lines = summarize_report_json(text);
        assert!(lines[0].contains("框架桶 20"));
        assert!(lines[2].contains("自有明文为 0"));
    }
}
