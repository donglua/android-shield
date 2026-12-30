//! `gui-settings.toml` 持久化（`docs/adr/ADR-0002-gui.md` §2.4）。
//!
//! 文件固定存放在平台配置目录 `dirs::config_dir()/android-shield/`，
//! 禁止相对路径与工作目录依赖。保存新建任务默认值、界面偏好与
//! 签名档案（路径/alias/口令环境变量名）；口令本身与当次运行
//! 覆盖永不写入本文件。格式为 TOML 子集（扁平键 +
//! `[[signing_profiles]]` 数组表），未知键忽略以便向前兼容，
//! 非法值回退到内置默认并由调用方提示。

use std::path::{Path, PathBuf};

/// 签名档案：只存元数据（路径、alias、稳定 ID、钥匙串标记与兼容环境变量名），绝不存口令明文。
#[derive(Clone, Debug, PartialEq)]
pub struct SigningProfile {
    /// 稳定档案 ID（作为系统钥匙串 account 前缀，重命名档案时不丢失绑定）。
    pub id: Option<String>,
    pub name: String,
    /// 0 密钥库（JKS/PKCS#12） 1 PEM 证书+私钥。
    pub mode: usize,
    pub keystore: Option<PathBuf>,
    pub alias: String,
    pub pem_cert: Option<PathBuf>,
    pub pem_key: Option<PathBuf>,
    pub output_dir: Option<PathBuf>,
    /// 是否已将口令写入系统钥匙串（仅布尔标记，绝不含密文或明文）。
    pub keychain_saved: bool,
    /// 私钥口令是否与密钥库口令相同（默认 true，简化为单口令交互）。
    pub key_pass_same_as_ks: bool,
    /// 旧版兼容：密钥库口令环境变量名（仅名字，值不落盘）。
    pub ks_pass_env: Option<String>,
    /// 旧版兼容：私钥口令环境变量名（仅名字）。
    pub key_pass_env: Option<String>,
}

impl Default for SigningProfile {
    fn default() -> Self {
        Self {
            id: None,
            name: String::new(),
            mode: 0,
            keystore: None,
            alias: String::new(),
            pem_cert: None,
            pem_key: None,
            output_dir: None,
            keychain_saved: false,
            key_pass_same_as_ks: true,
            ks_pass_env: None,
            key_pass_env: None,
        }
    }
}

/// 生成不依赖外部 UUID crate 的稳定档案 ID。
pub fn generate_profile_id(seed_name: &str) -> String {
    use std::hash::{Hash, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    seed_name.hash(&mut hasher);
    nanos.hash(&mut hasher);
    std::process::id().hash(&mut hasher);
    SEQ.fetch_add(1, Ordering::Relaxed).hash(&mut hasher);
    let digest = hasher.finish();
    format!("p-{digest:016x}")
}

impl SigningProfile {
    /// 档案引用的路径中已失效（不存在）的项，供界面明示警告。
    pub fn missing_paths(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        for (label, path, dir) in [
            ("密钥库", &self.keystore, false),
            ("PEM 证书", &self.pem_cert, false),
            ("PEM 私钥", &self.pem_key, false),
            ("输出目录", &self.output_dir, true),
        ] {
            if let Some(path) = path {
                let ok = if dir { path.is_dir() } else { path.is_file() };
                if !ok {
                    missing.push(label);
                }
            }
        }
        missing
    }

    /// 返回稳定 ID；若缺失则按档案名就地生成。
    pub fn ensure_id(&mut self) -> &str {
        if self
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
        {
            self.id = Some(generate_profile_id(&self.name));
        }
        self.id.as_deref().unwrap_or("")
    }

    /// 旧版兼容：是否存在未迁移的环境变量引用。
    pub fn has_legacy_env(&self) -> bool {
        self.ks_pass_env.is_some() || self.key_pass_env.is_some()
    }
}

/// 环境变量名合法性：字母/下划线开头，字母数字下划线组成。
pub fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// 归一化口令环境变量输入：接受 `env:VAR` 或 `VAR`，空返回 None。
pub fn normalize_env_name(raw: &str) -> Option<String> {
    let name = raw.trim().strip_prefix("env:").unwrap_or(raw.trim()).trim();
    if name.is_empty() {
        None
    } else if valid_env_name(name) {
        Some(name.to_string())
    } else {
        None
    }
}

/// 全局设置：新建任务初始值（配置优先级第 2 层）+ 签名档案。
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
    /// 签名档案列表（不含口令）。
    pub signing_profiles: Vec<SigningProfile>,
    /// 上次选中的签名档案名，启动自动带出。
    pub active_signing_profile: Option<String>,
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
            signing_profiles: Vec::new(),
            active_signing_profile: None,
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

fn toml_string(raw: &str) -> String {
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
                out.push_str(&format!(
                    "{key} = {}\n",
                    toml_string(&absolutize(path).to_string_lossy())
                ));
            }
        }
        if let Some(active) = &self.active_signing_profile {
            out.push_str(&format!(
                "active_signing_profile = {}\n",
                toml_string(active)
            ));
        }
        for profile in &self.signing_profiles {
            out.push_str("\n[[signing_profiles]]\n");
            if let Some(id) = profile.id.as_deref().filter(|s| !s.trim().is_empty()) {
                out.push_str(&format!("id = {}\n", toml_string(id)));
            }
            out.push_str(&format!("name = {}\n", toml_string(&profile.name)));
            out.push_str(&format!("mode = {}\n", profile.mode.min(1)));
            out.push_str(&format!("keychain_saved = {}\n", profile.keychain_saved));
            out.push_str(&format!(
                "key_pass_same_as_ks = {}\n",
                profile.key_pass_same_as_ks
            ));
            if !profile.alias.is_empty() {
                out.push_str(&format!("alias = {}\n", toml_string(&profile.alias)));
            }
            for (key, path) in [
                ("keystore", &profile.keystore),
                ("pem_cert", &profile.pem_cert),
                ("pem_key", &profile.pem_key),
                ("output_dir", &profile.output_dir),
            ] {
                if let Some(path) = path {
                    out.push_str(&format!(
                        "{key} = {}\n",
                        toml_string(&absolutize(path).to_string_lossy())
                    ));
                }
            }
            for (key, env) in [
                ("ks_pass_env", &profile.ks_pass_env),
                ("key_pass_env", &profile.key_pass_env),
            ] {
                if let Some(env) = env {
                    out.push_str(&format!("{key} = {}\n", toml_string(env)));
                }
            }
        }
        out
    }

    /// 当前选中的签名档案（名字失效时回退第一个，无档案为 None）。
    pub fn active_profile(&self) -> Option<&SigningProfile> {
        self.active_signing_profile
            .as_deref()
            .and_then(|name| self.signing_profiles.iter().find(|p| p.name == name))
            .or_else(|| self.signing_profiles.first())
    }

    /// 按名选择档案；不存在返回 false 且不改选中态。
    pub fn select_profile(&mut self, name: &str) -> bool {
        if self.signing_profiles.iter().any(|p| p.name == name) {
            self.active_signing_profile = Some(name.to_string());
            true
        } else {
            false
        }
    }

    /// 新增或更新档案（同名覆盖，保留既有稳定 id）并设为当前选中。
    pub fn upsert_profile(&mut self, mut profile: SigningProfile) {
        if profile.id.is_none() {
            if let Some(existing_id) = self
                .signing_profiles
                .iter()
                .find(|p| p.name == profile.name)
                .and_then(|p| p.id.clone())
            {
                profile.id = Some(existing_id);
            } else {
                profile.ensure_id();
            }
        }
        match self
            .signing_profiles
            .iter_mut()
            .find(|p| p.name == profile.name)
        {
            Some(slot) => *slot = profile.clone(),
            None => self.signing_profiles.push(profile.clone()),
        }
        self.active_signing_profile = Some(profile.name);
    }

    /// 删除档案；删的是当前选中时选中态移到剩余第一个。
    pub fn remove_profile(&mut self, name: &str) -> bool {
        let before = self.signing_profiles.len();
        self.signing_profiles.retain(|p| p.name != name);
        if self.signing_profiles.len() == before {
            return false;
        }
        if self.active_signing_profile.as_deref() == Some(name) {
            self.active_signing_profile = self.signing_profiles.first().map(|p| p.name.clone());
        }
        true
    }

    /// 解析 TOML 子集（扁平键 + `[[signing_profiles]]`）。未知键忽略；非法行/非法值返回错误，
    /// 调用方回退默认并提示，不静默吞掉损坏的设置文件。
    pub fn parse_toml(text: &str) -> Result<Self, String> {
        let mut settings = Self::default();
        let mut profile: Option<SigningProfile> = None;
        let flush =
            |settings: &mut Self, profile: &mut Option<SigningProfile>| -> Result<(), String> {
                if let Some(done) = profile.take() {
                    if done.name.trim().is_empty() {
                        return Err("签名档案缺少 name".into());
                    }
                    if settings
                        .signing_profiles
                        .iter()
                        .any(|p| p.name == done.name)
                    {
                        return Err(format!("签名档案重名: {}", done.name));
                    }
                    let mut done = done;
                    done.ensure_id();
                    settings.signing_profiles.push(done);
                }
                Ok(())
            };
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') {
                flush(&mut settings, &mut profile)?;
                if line == "[[signing_profiles]]" {
                    profile = Some(SigningProfile::default());
                }
                // 未知表头忽略，其下键按未知键处理（不误入档案）。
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
            if let Some(profile) = profile.as_mut() {
                match key {
                    "id" => {
                        let parsed = parse_toml_string(value).ok_or_else(bad)?;
                        profile.id = if parsed.trim().is_empty() {
                            None
                        } else {
                            Some(parsed.trim().to_string())
                        };
                    }
                    "name" => profile.name = parse_toml_string(value).ok_or_else(bad)?,
                    "keychain_saved" => {
                        profile.keychain_saved = bool_value(value).ok_or_else(bad)?
                    }
                    "key_pass_same_as_ks" => {
                        profile.key_pass_same_as_ks = bool_value(value).ok_or_else(bad)?
                    }
                    "mode" => {
                        profile.mode = value
                            .parse::<usize>()
                            .ok()
                            .filter(|v| *v <= 1)
                            .ok_or_else(bad)?
                    }
                    "alias" => profile.alias = parse_toml_string(value).ok_or_else(bad)?,
                    "keystore" | "pem_cert" | "pem_key" | "output_dir" => {
                        let parsed = parse_toml_string(value).ok_or_else(bad)?;
                        let path = if parsed.trim().is_empty() {
                            None
                        } else {
                            Some(absolutize(Path::new(parsed.trim())))
                        };
                        match key {
                            "keystore" => profile.keystore = path,
                            "pem_cert" => profile.pem_cert = path,
                            "pem_key" => profile.pem_key = path,
                            _ => profile.output_dir = path,
                        }
                    }
                    "ks_pass_env" | "key_pass_env" => {
                        let parsed = parse_toml_string(value).ok_or_else(bad)?;
                        let env = normalize_env_name(&parsed);
                        if env.is_none() && !parsed.trim().is_empty() {
                            return Err(bad());
                        }
                        if key == "ks_pass_env" {
                            profile.ks_pass_env = env;
                        } else {
                            profile.key_pass_env = env;
                        }
                    }
                    // 档案内未知键忽略（向前兼容）；口令类键永不接受。
                    _ => {}
                }
                continue;
            }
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
                "active_signing_profile" => {
                    let parsed = parse_toml_string(value).ok_or_else(bad)?;
                    settings.active_signing_profile = if parsed.trim().is_empty() {
                        None
                    } else {
                        Some(parsed)
                    };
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
        flush(&mut settings, &mut profile)?;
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
            signing_profiles: vec![SigningProfile {
                id: Some("p-test-release".into()),
                name: "release".into(),
                mode: 0,
                keystore: Some(PathBuf::from("/tmp/keys/release.jks")),
                alias: "app".into(),
                pem_cert: None,
                pem_key: None,
                output_dir: Some(PathBuf::from("/tmp/out")),
                keychain_saved: true,
                key_pass_same_as_ks: false,
                ks_pass_env: Some("SHIELD_KS_PASS".into()),
                key_pass_env: None,
            }],
            active_signing_profile: Some("release".into()),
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
        // 档案只存元数据与布尔标记，口令明文永不落盘。
        let mut settings = GuiSettings::default();
        settings.upsert_profile(SigningProfile {
            id: Some("p-release".into()),
            name: "release".into(),
            keystore: Some(PathBuf::from("/tmp/release.jks")),
            alias: "app".into(),
            keychain_saved: true,
            key_pass_same_as_ks: true,
            ..SigningProfile::default()
        });
        let text = settings.to_toml().to_lowercase();
        for forbidden in ["password", "passwd", "pass:", "secret"] {
            assert!(!text.contains(forbidden), "{forbidden} in {text}");
        }
        assert!(text.contains("keychain_saved = true"));
        assert!(text.contains("key_pass_same_as_ks = true"));
    }

    #[test]
    fn legacy_toml_loads_with_generated_id_and_defaults() {
        let legacy = "\
[[signing_profiles]]
name = \"legacy\"
mode = 0
keystore = \"/tmp/legacy.jks\"
alias = \"app\"
ks_pass_env = \"LEGACY_KS_PASS\"
";
        let parsed = GuiSettings::parse_toml(legacy).unwrap();
        let profile = &parsed.signing_profiles[0];
        assert_eq!(profile.name, "legacy");
        assert!(profile.id.as_deref().unwrap().starts_with("p-"));
        assert!(!profile.keychain_saved);
        assert!(profile.key_pass_same_as_ks);
        assert_eq!(profile.ks_pass_env.as_deref(), Some("LEGACY_KS_PASS"));
        assert!(profile.has_legacy_env());
        // 往返后稳定 id 保持不变。
        let reparsed = GuiSettings::parse_toml(&parsed.to_toml()).unwrap();
        assert_eq!(reparsed.signing_profiles[0].id, profile.id);
    }

    #[test]
    fn profiles_switch_remove_and_bad_values() {
        let mut settings = GuiSettings::default();
        settings.upsert_profile(SigningProfile {
            name: "a".into(),
            ..SigningProfile::default()
        });
        settings.upsert_profile(SigningProfile {
            name: "b".into(),
            mode: 1,
            ..SigningProfile::default()
        });
        assert_eq!(settings.active_profile().unwrap().name, "b");
        assert!(settings.select_profile("a"));
        assert_eq!(settings.active_profile().unwrap().name, "a");
        assert!(!settings.select_profile("missing"));
        // 往返后选中态与多档案保留。
        let parsed = GuiSettings::parse_toml(&settings.to_toml()).unwrap();
        assert_eq!(parsed.signing_profiles.len(), 2);
        assert_eq!(parsed.active_profile().unwrap().name, "a");
        let mut parsed = parsed;
        assert!(parsed.remove_profile("a"));
        assert_eq!(parsed.active_profile().unwrap().name, "b");
        assert!(!parsed.remove_profile("a"));
        // 非法 mode / 环境变量名 / 重名 / 缺 name 均报错回退。
        assert!(GuiSettings::parse_toml("[[signing_profiles]]\nname=\"x\"\nmode=9\n").is_err());
        assert!(GuiSettings::parse_toml(
            "[[signing_profiles]]\nname=\"x\"\nks_pass_env=\"1BAD\"\n"
        )
        .is_err());
        assert!(GuiSettings::parse_toml(
            "[[signing_profiles]]\nname=\"x\"\n[[signing_profiles]]\nname=\"x\"\n"
        )
        .is_err());
        assert!(GuiSettings::parse_toml("[[signing_profiles]]\nmode=0\n").is_err());
        // env: 前缀归一化为纯变量名。
        let parsed = GuiSettings::parse_toml(
            "[[signing_profiles]]\nname=\"x\"\nks_pass_env=\"env:MY_PASS\"\n",
        )
        .unwrap();
        assert_eq!(
            parsed.signing_profiles[0].ks_pass_env.as_deref(),
            Some("MY_PASS")
        );
    }
}
