//! `gui-settings.toml` 持久化（`docs/rfc-gui.md` §2.4）。
//!
//! 文件固定存放在平台配置目录 `dirs::config_dir()/android-shield/`，
//! 禁止相对路径与工作目录依赖。只保存新建任务默认值与界面偏好；
//! 口令、密钥库路径与当次运行覆盖永不写入本文件。格式为扁平
//! TOML 子集（`key = value`），未知键忽略以便向前兼容，非法值
//! 回退到内置默认并由调用方提示。

use std::path::{Path, PathBuf};

/// 全局设置：仅作为新建任务的初始值（配置优先级第 2 层）。
#[derive(Clone, Debug, PartialEq)]
pub struct GuiSettings {
    /// 0 深色 1 浅色 2 跟随系统。
    pub theme: usize,
    /// 新建任务默认 scope：0 core 1 app 2 all。
    pub default_scope: usize,
    /// 新建任务默认是否开启 DEX 加密（产品默认关）。
    pub default_dex_encrypt: bool,
    pub confirm_before_run: bool,
    pub auto_export_report: bool,
    pub strict_verify: bool,
    /// 是否自动探测随包 `dist/` 预编译产物。
    pub auto_detect_dist: bool,
    /// 选 APK 后自动关联同目录 `mapping.txt`（存在且可解析时）。
    pub auto_r8_mapping: bool,
    /// 默认项目 YAML（绝对路径）。
    pub default_config: Option<PathBuf>,
    /// 显式指定的桥接 DEX（绝对路径），优先于自动探测。
    pub bridge_dex: Option<PathBuf>,
    /// 显式指定的 native 库目录（绝对路径），优先于自动探测。
    pub native_lib_dir: Option<PathBuf>,
}

impl Default for GuiSettings {
    fn default() -> Self {
        Self {
            theme: 0,
            default_scope: 0,
            default_dex_encrypt: false,
            confirm_before_run: false,
            auto_export_report: false,
            strict_verify: false,
            auto_detect_dist: true,
            auto_r8_mapping: false,
            default_config: None,
            bridge_dex: None,
            native_lib_dir: None,
        }
    }
}

/// 设置文件路径：`dirs::config_dir()/android-shield/gui-settings.toml`。
/// `SHIELD_GUI_SETTINGS` 环境变量可显式覆盖（测试与便携运行），
/// 覆盖值同样归一化为绝对路径。
pub fn settings_path() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("SHIELD_GUI_SETTINGS") {
        if !path.trim().is_empty() {
            return Some(absolutize(Path::new(path.trim())));
        }
    }
    dirs::config_dir().map(|dir| dir.join("android-shield").join("gui-settings.toml"))
}

/// 路径归一化为绝对路径：存在则 canonicalize（解析符号链接），
/// 不存在则以当前目录为基准拼接并折叠 `.` / `..`。
pub fn absolutize(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut out = PathBuf::new();
    for part in joined.components() {
        match part {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn toml_string(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn parse_toml_string(value: &str) -> Option<String> {
    let inner = value.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next()? {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'u' => {
                let hex: String = chars.by_ref().take(4).collect();
                out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
            }
            _ => return None,
        }
    }
    Some(out)
}

impl GuiSettings {
    /// 序列化为扁平 TOML。路径类字段写出前归一化为绝对路径。
    pub fn to_toml(&self) -> String {
        let mut out = String::from(
            "# android-shield GUI 全局设置（新建任务默认值与界面偏好）\n\
             # 口令与当次运行覆盖不写入本文件。\n",
        );
        out.push_str(&format!("theme = {}\n", self.theme.min(2)));
        out.push_str(&format!("default_scope = {}\n", self.default_scope.min(2)));
        out.push_str(&format!(
            "default_dex_encrypt = {}\n",
            self.default_dex_encrypt
        ));
        out.push_str(&format!(
            "confirm_before_run = {}\n",
            self.confirm_before_run
        ));
        out.push_str(&format!(
            "auto_export_report = {}\n",
            self.auto_export_report
        ));
        out.push_str(&format!("strict_verify = {}\n", self.strict_verify));
        out.push_str(&format!("auto_detect_dist = {}\n", self.auto_detect_dist));
        out.push_str(&format!("auto_r8_mapping = {}\n", self.auto_r8_mapping));
        for (key, path) in [
            ("default_config", &self.default_config),
            ("bridge_dex", &self.bridge_dex),
            ("native_lib_dir", &self.native_lib_dir),
        ] {
            if let Some(path) = path {
                out.push_str(&format!("{key} = {}\n", toml_string(&absolutize(path))));
            }
        }
        out
    }

    /// 解析扁平 TOML 子集。未知键忽略；非法行/非法值返回错误，
    /// 调用方回退默认并提示，不静默吞掉损坏的设置文件。
    pub fn parse_toml(text: &str) -> Result<Self, String> {
        let mut settings = Self::default();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(format!("第 {} 行不是 key = value", index + 1));
            };
            let key = key.trim();
            let value = value.trim();
            let bool_value = |v: &str| match v {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            };
            let bad = || format!("第 {} 行 {key} 值非法: {value}", index + 1);
            match key {
                "theme" => {
                    settings.theme = value
                        .parse::<usize>()
                        .ok()
                        .filter(|v| *v <= 2)
                        .ok_or_else(bad)?
                }
                "default_scope" => {
                    settings.default_scope = value
                        .parse::<usize>()
                        .ok()
                        .filter(|v| *v <= 2)
                        .ok_or_else(bad)?
                }
                "default_dex_encrypt" => {
                    settings.default_dex_encrypt = bool_value(value).ok_or_else(bad)?
                }
                "confirm_before_run" => {
                    settings.confirm_before_run = bool_value(value).ok_or_else(bad)?
                }
                "auto_export_report" => {
                    settings.auto_export_report = bool_value(value).ok_or_else(bad)?
                }
                "strict_verify" => settings.strict_verify = bool_value(value).ok_or_else(bad)?,
                "auto_detect_dist" => {
                    settings.auto_detect_dist = bool_value(value).ok_or_else(bad)?
                }
                "auto_r8_mapping" => {
                    settings.auto_r8_mapping = bool_value(value).ok_or_else(bad)?
                }
                "default_config" | "bridge_dex" | "native_lib_dir" => {
                    let parsed = parse_toml_string(value).ok_or_else(bad)?;
                    let path = if parsed.trim().is_empty() {
                        None
                    } else {
                        Some(absolutize(Path::new(parsed.trim())))
                    };
                    match key {
                        "default_config" => settings.default_config = path,
                        "bridge_dex" => settings.bridge_dex = path,
                        _ => settings.native_lib_dir = path,
                    }
                }
                // 未知键忽略：旧版本读新文件不报错。
                _ => {}
            }
        }
        Ok(settings)
    }

    /// 从设置文件加载。文件不存在返回默认；读取/解析失败返回
    /// `(默认, Some(错误说明))`，由界面明示而不是静默回退。
    pub fn load() -> (Self, Option<String>) {
        let Some(path) = settings_path() else {
            return (Self::default(), Some("无法确定平台配置目录".into()));
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => match Self::parse_toml(&text) {
                Ok(settings) => (settings, None),
                Err(e) => (
                    Self::default(),
                    Some(format!("设置文件解析失败（{}）: {e}", path.display())),
                ),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Self::default(), None),
            Err(e) => (
                Self::default(),
                Some(format!("设置文件读取失败（{}）: {e}", path.display())),
            ),
        }
    }

    /// 原子写回设置文件（同目录临时文件 + rename），避免写一半
    /// 损坏既有设置。返回实际写入路径。
    pub fn save(&self) -> Result<PathBuf, String> {
        let path = settings_path().ok_or("无法确定平台配置目录")?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("无法创建配置目录 {}: {e}", dir.display()))?;
        }
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, self.to_toml())
            .map_err(|e| format!("无法写入 {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &path)
            .map_err(|e| format!("无法保存设置到 {}: {e}", path.display()))?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let settings = GuiSettings {
            theme: 1,
            default_scope: 2,
            default_dex_encrypt: true,
            confirm_before_run: true,
            auto_export_report: true,
            strict_verify: true,
            auto_detect_dist: false,
            default_config: Some(PathBuf::from("/tmp/a b/shield-config.yaml")),
            bridge_dex: Some(PathBuf::from("/tmp/dist/bridge/vmp-bridge.dex")),
            native_lib_dir: None,
            auto_r8_mapping: true,
        };
        let parsed = GuiSettings::parse_toml(&settings.to_toml()).unwrap();
        assert_eq!(parsed, settings);
    }

    #[test]
    fn defaults_are_conservative() {
        let settings = GuiSettings::default();
        assert!(!settings.default_dex_encrypt);
        assert_eq!(settings.default_scope, 0);
        assert_eq!(settings.theme, 0);
    }

    #[test]
    fn unknown_keys_ignored_and_bad_values_rejected() {
        let parsed = GuiSettings::parse_toml("theme = 2\nfuture_key = true\n# comment\n").unwrap();
        assert_eq!(parsed.theme, 2);
        assert!(GuiSettings::parse_toml("theme = 9\n").is_err());
        assert!(GuiSettings::parse_toml("strict_verify = yes\n").is_err());
        assert!(GuiSettings::parse_toml("not a pair\n").is_err());
    }

    #[test]
    fn relative_paths_become_absolute() {
        let parsed =
            GuiSettings::parse_toml("default_config = \"./shield-config.yaml\"\n").unwrap();
        let path = parsed.default_config.unwrap();
        assert!(path.is_absolute(), "{path:?}");
        assert!(path.ends_with("shield-config.yaml"));
    }

    #[test]
    fn no_password_fields_in_serialized_form() {
        let text = GuiSettings::default().to_toml().to_lowercase();
        for forbidden in ["password", "passwd", "keystore", "alias"] {
            assert!(!text.contains(forbidden), "{forbidden} in {text}");
        }
    }
}
