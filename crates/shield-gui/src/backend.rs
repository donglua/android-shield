//! 后台能力模块：APK 元信息解析、运行时探测、配置诊断、
//! Inspect/Verify 结构化解析、原子 YAML 写回与签名材料加载。

use std::path::{Path, PathBuf};

use shield_apk::axml::manifest_info;
use shield_apk::deflate::inflate;
use shield_apk::workspace::SHIELD_DAT_PATH;
use shield_apk::{CompressionMethod, ZipArchive};
use shield_dex::rules::R8Mapping;
use shield_runner::config::Config;
use shield_runner::{inspect_file, verify_file};

use crate::embedded_runtime;
use crate::settings::GuiSettings;

const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_APK_BYTES: u64 = 512 * 1024 * 1024;

/// 使用 volatile 写与编译器屏障清零敏感缓冲，避免 release 构建死存储消除。
pub fn secure_zero(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` 为有效且独占可写的对齐 `&mut u8`。
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// 导入 APK 后提取的轻量元信息（不解压整包）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApkSummary {
    pub package_name: Option<String>,
    pub min_sdk: Option<u32>,
    pub dex_count: usize,
    pub abis: Vec<String>,
    pub is_split: bool,
    pub has_signing_block: bool,
    pub has_existing_payload: bool,
    pub parse_error: Option<String>,
}

/// 桥接 DEX / native 库探测来源。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ProbeSource {
    Explicit(PathBuf),
    Env(PathBuf),
    Dist(PathBuf),
    Embedded,
    #[default]
    Missing,
}

/// 运行时依赖探测缓存。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeProbeStatus {
    pub bridge_source: ProbeSource,
    pub native_source: ProbeSource,
    pub native_abis: Vec<String>,
}

/// SHLD 载荷区段目录明细行。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShldSectionRow {
    pub section_type: String,
    pub crypto: String,
    pub offset: Option<u64>,
    pub raw_size: Option<u64>,
    pub enc_size: Option<u64>,
}

/// 64 位 ELF 16KB 审计行。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ElfAuditRow {
    pub entry: String,
    pub ok: bool,
    pub detail: String,
}

/// `shield_runner::inspect_file` 输出的结构化视图。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedInspect {
    pub entries: Option<usize>,
    pub dex_files: Vec<String>,
    pub abis: Vec<String>,
    pub signing_block_present: bool,
    pub alignment_ok: bool,
    pub alignment_issues: Vec<String>,
    pub payload_summary: Option<String>,
    pub warnings: Vec<String>,
    pub shld_version: Option<u32>,
    pub shld_section_count: Option<usize>,
    pub shld_sections: Vec<ShldSectionRow>,
    pub encrypted_dex_sections: Option<usize>,
    pub elf_rows: Vec<ElfAuditRow>,
}

/// `shield_runner::verify_file` 输出的结构化视图。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedVerify {
    pub ok: bool,
    pub v2_signers: Option<usize>,
    pub v3_signers: Option<usize>,
    pub cert_sha256: Vec<String>,
    pub alignment_ok: bool,
    pub alignment_issues: Vec<String>,
    pub error: Option<String>,
}

/// 检查与审计页一次完整执行的结果快照。
#[derive(Clone, Debug)]
pub struct InspectReportView {
    pub path: PathBuf,
    pub summary: ApkSummary,
    pub inspect_raw: Result<String, String>,
    pub parsed_inspect: Option<ParsedInspect>,
    pub verify_raw: Result<String, String>,
    pub parsed_verify: ParsedVerify,
}

/// 读取 APK 容器并仅按需解压 `AndroidManifest.xml`，解析失败填充 `parse_error`，不 panic。
pub fn inspect_apk_summary(path: &Path) -> ApkSummary {
    match std::fs::metadata(path) {
        Ok(meta) if meta.len() > MAX_APK_BYTES => {
            return ApkSummary {
                parse_error: Some(format!(
                    "APK 体积超过 GUI 检查上限 ({} > {} 字节)，超大包请改用 CLI 检查",
                    meta.len(),
                    MAX_APK_BYTES
                )),
                ..ApkSummary::default()
            };
        }
        Ok(_) => {}
        Err(err) => {
            return ApkSummary {
                parse_error: Some(format!("无法读取 APK: {err}")),
                ..ApkSummary::default()
            };
        }
    }
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) => {
            return ApkSummary {
                parse_error: Some(format!("无法读取 APK: {err}")),
                ..ApkSummary::default()
            };
        }
    };
    let archive = match ZipArchive::parse(&bytes) {
        Ok(archive) => archive,
        Err(err) => {
            return ApkSummary {
                parse_error: Some(err.to_string()),
                ..ApkSummary::default()
            };
        }
    };
    let mut summary = ApkSummary {
        dex_count: archive.dex_entries().len(),
        abis: archive.native_abis().into_iter().map(str::to_string).collect(),
        has_signing_block: archive.signing_block.is_some(),
        has_existing_payload: archive.entry(SHIELD_DAT_PATH).is_some(),
        ..ApkSummary::default()
    };
    if let Some(entry) = archive.entry("AndroidManifest.xml") {
        let decoded = match bytes.get(entry.data_range()) {
            None => Err("AndroidManifest.xml 数据范围越界".to_string()),
            Some(_) if u64::from(entry.uncompressed_size) > MAX_MANIFEST_BYTES => Err(format!(
                "AndroidManifest.xml 体积超过上限 ({} > {} 字节)",
                entry.uncompressed_size, MAX_MANIFEST_BYTES
            )),
            Some(raw) => match entry.method {
                CompressionMethod::Stored => Ok(raw.to_vec()),
                CompressionMethod::Deflated => inflate(raw, entry.uncompressed_size as usize)
                    .map_err(|err| format!("AndroidManifest.xml 解压失败: {err}")),
                CompressionMethod::Other(method) => Err(format!(
                    "AndroidManifest.xml 使用不支持的压缩方式: {method}"
                )),
            },
        };
        match decoded {
            Ok(manifest_bytes) => {
                let info = manifest_info(&manifest_bytes);
                summary.is_split = info.is_split();
                summary.package_name = info.package;
                summary.min_sdk = info.min_sdk_version;
            }
            Err(err) => {
                summary.parse_error = Some(err);
            }
        }
    }
    summary
}

/// 探测桥接 DEX 与 native 库来源及可用 ABI 列表（仅查目录与文件存在性，不整读内容）。
pub fn probe_runtime_status(settings: &GuiSettings) -> RuntimeProbeStatus {
    let bridge_source = probe_bridge_source(settings);
    let native_source = probe_native_source(settings);
    let native_abis = match &native_source {
        ProbeSource::Explicit(dir) | ProbeSource::Env(dir) | ProbeSource::Dist(dir) => {
            scan_native_abis(dir)
        }
        ProbeSource::Embedded => embedded_runtime::native_abis(),
        ProbeSource::Missing => Vec::new(),
    };
    RuntimeProbeStatus {
        bridge_source,
        native_source,
        native_abis,
    }
}

/// 扫描 native 目录下含 `libshield.so` 的 ABI 子目录（按名称排序）。
fn scan_native_abis(dir: &Path) -> Vec<String> {
    let mut abis = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let so = entry.path().join("libshield.so");
            if so.is_file() {
                abis.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }
    abis.sort();
    abis
}

/// 解析 `shield_runner::inspect_file` 输出的多行文本。
pub fn parse_inspect_output(raw: &str) -> ParsedInspect {
    let mut parsed = ParsedInspect::default();
    for line in raw.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "entries" => parsed.entries = value.parse().ok(),
            "dex" => {
                parsed.dex_files = value
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(str::to_string)
                    .collect();
            }
            "abis" => {
                if value != "(none)" {
                    parsed.abis = value
                        .split(',')
                        .map(str::trim)
                        .filter(|item| !item.is_empty())
                        .map(str::to_string)
                        .collect();
                }
            }
            "signing_block" => parsed.signing_block_present = value == "present",
            "alignment" => {
                if value == "ok" {
                    parsed.alignment_ok = parsed.alignment_issues.is_empty();
                } else {
                    parsed.alignment_ok = false;
                    parsed.alignment_issues.push(value.to_string());
                }
            }
            "payload" => {
                if value == "absent" {
                    parsed.payload_summary = None;
                } else if value == "not a SHLD container" {
                    parsed.warnings.push(value.to_string());
                    if parsed.payload_summary.is_none() {
                        parsed.payload_summary = Some(value.to_string());
                    }
                } else {
                    parsed.payload_summary = Some(value.to_string());
                }
            }
            "warning" => parsed.warnings.push(value.to_string()),
            "shld" => parse_shld_line(value, &mut parsed),
            "elf" => parsed.elf_rows.push(parse_elf_line(value)),
            _ => {}
        }
    }
    parsed
}

fn parse_shld_line(value: &str, parsed: &mut ParsedInspect) {
    if let Some(rest) = value.strip_prefix("version ") {
        let mut parts = rest.split(',');
        if let Some(ver) = parts.next() {
            parsed.shld_version = ver.trim().parse().ok();
        }
        if let Some(sec) = parts.next() {
            parsed.shld_section_count = sec.split_whitespace().next().and_then(|n| n.parse().ok());
        }
    } else if let Some(rest) = value.strip_prefix("section type ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() >= 9
            && tokens[1] == "crypto"
            && tokens[3] == "offset"
            && tokens[5] == "raw_size"
            && tokens[7] == "enc_size"
        {
            parsed.shld_sections.push(ShldSectionRow {
                section_type: tokens[0].to_string(),
                crypto: tokens[2].to_string(),
                offset: tokens[4].parse().ok(),
                raw_size: tokens[6].parse().ok(),
                enc_size: tokens[8].parse().ok(),
            });
        }
    } else if let Some(rest) = value.strip_prefix("encrypted dex section(s):") {
        parsed.encrypted_dex_sections = rest.trim().parse().ok();
    } else if value == "section directory truncated" {
        parsed.warnings.push(format!("shld: {value}"));
    }
}

fn parse_elf_line(value: &str) -> ElfAuditRow {
    if let Some(entry) = value.strip_suffix(" ok") {
        return ElfAuditRow {
            entry: entry.trim().to_string(),
            ok: true,
            detail: "ok".into(),
        };
    }
    let (entry, detail) = value.split_once(' ').unwrap_or((value, ""));
    ElfAuditRow {
        entry: entry.trim().to_string(),
        ok: false,
        detail: detail.trim().to_string(),
    }
}

/// 解析 `shield_runner::verify_file` 的成功文本或错误消息。
pub fn parse_verify_output(result: &Result<String, String>) -> ParsedVerify {
    let raw = match result {
        Ok(raw) => raw,
        Err(err) => {
            return ParsedVerify {
                ok: false,
                error: Some(err.clone()),
                ..ParsedVerify::default()
            };
        }
    };
    let mut parsed = ParsedVerify::default();
    let mut saw_ok = false;
    for line in raw.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "v2 signers" => parsed.v2_signers = value.parse().ok(),
            "v3 signers" => parsed.v3_signers = value.parse().ok(),
            "leaf certificate sha256" => {
                if !value.is_empty() {
                    parsed.cert_sha256.push(value.to_string());
                }
            }
            "alignment" => {
                if value == "ok" {
                    parsed.alignment_ok = parsed.alignment_issues.is_empty();
                } else {
                    parsed.alignment_ok = false;
                    parsed.alignment_issues.push(value.to_string());
                }
            }
            "verify" if value == "ok" => saw_ok = true,
            _ => {}
        }
    }
    parsed.ok = saw_ok;
    parsed
}

/// 顺序执行 APK 元信息解析、`inspect_file` 与 `verify_file`，返回统一视图。
pub fn run_inspect_and_verify(
    path: &Path,
    expect_cert_sha256: Option<&str>,
    strict_16kb: bool,
) -> InspectReportView {
    let summary = inspect_apk_summary(path);
    let path_buf = path.to_path_buf();
    let inspect_raw = inspect_file(&path_buf).map_err(|err| err.to_string());
    let parsed_inspect = inspect_raw.as_deref().ok().map(parse_inspect_output);
    let expect = expect_cert_sha256
        .map(str::trim)
        .filter(|sha| !sha.is_empty());
    let verify_raw = verify_file(&path_buf, expect, strict_16kb).map_err(|err| err.to_string());
    let parsed_verify = parse_verify_output(&verify_raw);
    InspectReportView {
        path: path_buf,
        summary,
        inspect_raw,
        parsed_inspect,
        verify_raw,
        parsed_verify,
    }
}

/// 原子写回项目 YAML（同目录 `.yaml.tmp` 临时文件 + `rename`）。
pub fn save_yaml_atomic(path: &Path, config: &Config) -> Result<(), String> {
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)
            .map_err(|err| format!("无法创建目录 {}: {err}", dir.display()))?;
    }
    let tmp = path.with_extension("yaml.tmp");
    std::fs::write(&tmp, config.to_yaml())
        .map_err(|err| format!("无法写入临时文件 {}: {err}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .map_err(|err| format!("无法保存到 {}: {err}", path.display()))?;
    Ok(())
}

/// 从 report.json 提取三桶口径摘要（框架 / 自有虚拟化 / 自有明文）。
/// 复用 `shield_runner::parse_report_coverage_json`，缺失字段如实显示 `—`。
pub fn summarize_report_json(text: &str) -> Vec<String> {
    let Some(cov) = shield_runner::parse_report_coverage_json(text) else {
        return vec!["report.json 缺少 coverage 三桶字段，无法摘要".into()];
    };
    let pct_str = cov
        .own_virtualized_percent_of_own
        .map(|p| format!("{p:.1}%"))
        .unwrap_or_else(|| "—".into());
    let extracted_str = cov
        .own_extracted_methods
        .map(|n| format!("{n:.0}"))
        .unwrap_or_else(|| "—".into());
    match (
        cov.total_methods,
        cov.framework_methods,
        cov.own_methods,
        cov.own_virtualized_methods,
        cov.own_plaintext_methods,
    ) {
        (Some(t), Some(f), Some(o), Some(v), Some(pl)) => vec![
            format!("总方法 {t:.0} · 框架桶 {f:.0} · 自有 {o:.0}"),
            format!("自有虚拟化 {v:.0}（{pct_str}）· 自有仅 DEX 加密 {extracted_str} · 自有明文 {pl:.0}"),
            if pl == 0.0 {
                "自有明文为 0".into()
            } else {
                "自有仍有明文方法，效果看自有明文剩多少".into()
            },
        ],
        _ => vec!["report.json 缺少 coverage 三桶字段，无法摘要".into()],
    }
}

pub fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

pub fn default_output(input: &Path) -> PathBuf {
    let stem = input
        .file_stem()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "app".into());
    input.with_file_name(format!("{stem}-protected.apk"))
}

/// 配置检查输入快照（后台线程用，避免借用 UI 状态）。
pub struct CheckSnapshot {
    pub apk: Option<(PathBuf, u64)>,
    pub config_yaml: Option<PathBuf>,
    pub yaml_parsed: bool,
    pub yaml_include_empty: bool,
    pub r8_mapping_path: Option<PathBuf>,
    pub scope: usize,
    pub sign_mode: usize,
    pub keystore: Option<PathBuf>,
    pub pem_cert: Option<PathBuf>,
    pub pem_key: Option<PathBuf>,
    pub dex_encrypt: bool,
    pub vmp: bool,
    pub settings: GuiSettings,
    pub apk_abis: Vec<String>,
}

/// 配置检查诊断（后台执行）：mapping 解析与桥接/native 探测
/// 只做存在性检查，不整读文件内容。
pub fn compute_diagnostics(snap: &CheckSnapshot) -> Vec<(u8, String)> {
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
            (Some(c), Some(_)) if !c.is_file() => {
                d.push((2, format!("PEM 证书文件不存在: {}", c.display())))
            }
            (Some(_), Some(k)) if !k.is_file() => {
                d.push((2, format!("PEM 私钥文件不存在: {}", k.display())))
            }
            (Some(_), None) => d.push((2, "PEM 签名缺少私钥文件".into())),
            (None, Some(_)) => d.push((2, "PEM 签名缺少证书文件".into())),
            _ => d.push((2, "PEM 签名需要同时选择证书与私钥文件".into())),
        }
    }
    if snap.dex_encrypt {
        let runtime = probe_runtime_status(&snap.settings);
        if matches!(runtime.bridge_source, ProbeSource::Missing) {
            d.push((2, "DEX 加密已开但未探测到桥接 DEX".into()));
        } else {
            d.push((0, "桥接 DEX 已探测到".into()));
        }
        if matches!(runtime.native_source, ProbeSource::Missing) || runtime.native_abis.is_empty() {
            d.push((2, "DEX 加密已开但未探测到 native 库".into()));
        } else {
            d.push((
                0,
                format!("native 库已探测到（{}）", runtime.native_abis.join(", ")),
            ));
            for abi in &snap.apk_abis {
                if !runtime.native_abis.iter().any(|found| found == abi) {
                    d.push((1, format!("缺少 {abi} native 库（libshield.so）")));
                }
            }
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

pub fn load_signing(
    keystore: &Path,
    ks_pass: &mut [u8],
    key_pass: &mut [u8],
    alias: &str,
) -> Result<shield_apk::keystore::SigningKey, String> {
    let result = (|| {
        let bytes =
            std::fs::read(keystore).map_err(|e| format!("无法读取 {}: {e}", keystore.display()))?;
        let is_jks = bytes.len() >= 4 && bytes[..4] == [0xfe, 0xed, 0xfe, 0xed];
        let key = if key_pass.is_empty() {
            None
        } else {
            Some(&*key_pass)
        };
        let alias = if alias.is_empty() { None } else { Some(alias) };
        let loaded = if is_jks {
            shield_apk::keystore::load_jks(&bytes, ks_pass, key, alias)
        } else {
            shield_apk::keystore::load_pkcs12(&bytes, ks_pass, key, alias)
        };
        loaded.map_err(|e| e.to_string())
    })();
    secure_zero(ks_pass);
    secure_zero(key_pass);
    result
}

pub fn load_yaml_config(path: &Path) -> Result<Config, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("无法读取 {}: {e}", path.display()))?;
    Config::parse(&text).map_err(|e| e.to_string())
}

pub fn load_r8_mapping(path: &Path) -> Result<R8Mapping, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("无法读取 {}: {e}", path.display()))?;
    R8Mapping::parse(&text).map_err(|e| e.to_string())
}

pub fn load_signing_pem(
    cert: &Path,
    key: &Path,
    key_pass: &mut [u8],
) -> Result<shield_apk::keystore::SigningKey, String> {
    let result = (|| {
        let cert_pem = std::fs::read_to_string(cert)
            .map_err(|e| format!("无法读取证书 {}: {e}", cert.display()))?;
        let key_pem = std::fs::read_to_string(key)
            .map_err(|e| format!("无法读取私钥 {}: {e}", key.display()))?;
        let password = if key_pass.is_empty() {
            None
        } else {
            Some(&*key_pass)
        };
        shield_apk::keystore::load_pem_with_password(&cert_pem, &key_pem, password)
            .map_err(|e| e.to_string())
    })();
    secure_zero(key_pass);
    result
}

/// 密钥库私钥条目枚举结果：区分具名别名列表与未设置 `friendlyName`
/// 的匿名私钥袋计数（常见于未传 `-name` 的 OpenSSL PKCS#12 导出）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeystoreAliases {
    pub named: Vec<String>,
    pub unnamed_count: usize,
}

impl KeystoreAliases {
    pub fn total_private_keys(&self) -> usize {
        self.named.len() + self.unnamed_count
    }
}

/// 枚举密钥库私钥 alias（JKS 私钥条目 / PKCS#12 key bag
/// friendlyName）及未命名私钥袋数量。需要密钥库口令校验完整性；
/// 无论成功或失败，返回前都会清零 `ks_pass` 与 `key_pass`。
pub fn list_keystore_aliases(
    keystore: &Path,
    ks_pass: &mut [u8],
    key_pass: &mut [u8],
) -> Result<KeystoreAliases, String> {
    let result = (|| {
        let bytes =
            std::fs::read(keystore).map_err(|e| format!("无法读取 {}: {e}", keystore.display()))?;
        let is_jks = bytes.len() >= 4 && bytes[..4] == [0xfe, 0xed, 0xfe, 0xed];
        if is_jks {
            let entries =
                shield_apk::keystore::parse_jks(&bytes, ks_pass).map_err(|e| e.to_string())?;
            let named = entries
                .iter()
                .filter_map(|entry| match entry {
                    shield_apk::keystore::JksEntry::PrivateKey(private) => {
                        Some(private.alias.clone())
                    }
                    shield_apk::keystore::JksEntry::TrustedCert(_) => None,
                })
                .collect();
            Ok(KeystoreAliases {
                named,
                unnamed_count: 0,
            })
        } else {
            let key = if key_pass.is_empty() {
                None
            } else {
                Some(&*key_pass)
            };
            let contents =
                shield_apk::pkcs12::parse_pkcs12(&bytes, ks_pass, key).map_err(|e| e.to_string())?;
            let mut named = Vec::new();
            let mut unnamed_count = 0;
            for bag in contents.key_bags {
                match bag.alias.filter(|a| !a.is_empty()) {
                    Some(alias) => named.push(alias),
                    None => unnamed_count += 1,
                }
            }
            Ok(KeystoreAliases {
                named,
                unnamed_count,
            })
        }
    })();
    secure_zero(ks_pass);
    secure_zero(key_pass);
    result
}

/// 保存签名档案前的完整口令校验：
/// - 已选定 `alias` 时直接经 [`load_signing`] 校验 store 口令、别名存在性与私钥解密；
/// - 未选 `alias` 时先枚举条目：0 条目拒绝保存；唯一条目经 [`load_signing`] 完整校验到
///   私钥解密（可拦截 JKS 私钥口令与库口令不一致或私钥口令填错）；多条目时若填了独立
///   私钥口令则要求先点选目标别名再保存。
///
/// 返回前始终清零 `ks_pass` 与 `key_pass`。
pub fn verify_keystore_credentials(
    keystore: &Path,
    ks_pass: &mut [u8],
    key_pass: &mut [u8],
    alias: &str,
) -> Result<(), String> {
    let result = (|| {
        if !alias.is_empty() {
            return load_signing(keystore, ks_pass, key_pass, alias).map(|_| ());
        }
        let mut list_ks = ks_pass.to_vec();
        let mut list_key = key_pass.to_vec();
        let entries = list_keystore_aliases(keystore, &mut list_ks, &mut list_key)?;
        match entries.total_private_keys() {
            0 => Err("bad keystore: keystore contains no private key entry".into()),
            1 => load_signing(keystore, ks_pass, key_pass, "").map(|_| ()),
            _ if !key_pass.is_empty() => Err(
                "bad keystore: keystore contains multiple private key entries; an alias is required"
                    .into(),
            ),
            _ => Ok(()),
        }
    })();
    secure_zero(ks_pass);
    secure_zero(key_pass);
    result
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

fn probe_bridge_source_inner(
    settings: &GuiSettings,
    env_path: Option<PathBuf>,
    dist_dirs: &[PathBuf],
    has_embedded: bool,
) -> ProbeSource {
    if let Some(path) = &settings.bridge_dex {
        return if path.is_file() {
            ProbeSource::Explicit(path.clone())
        } else {
            ProbeSource::Missing
        };
    }
    if let Some(path) = env_path {
        return if path.is_file() {
            ProbeSource::Env(path)
        } else {
            ProbeSource::Missing
        };
    }
    if settings.auto_detect_dist {
        if let Some(path) = dist_dirs
            .iter()
            .map(|d| d.join("dist/bridge/vmp-bridge.dex"))
            .find(|p| p.is_file())
        {
            return ProbeSource::Dist(path);
        }
    }
    if has_embedded {
        ProbeSource::Embedded
    } else {
        ProbeSource::Missing
    }
}

fn probe_bridge_source(settings: &GuiSettings) -> ProbeSource {
    let env_path = std::env::var("SHIELD_BRIDGE_DEX").ok().map(PathBuf::from);
    probe_bridge_source_inner(
        settings,
        env_path,
        &probe_dirs(),
        embedded_runtime::has_bridge_dex(),
    )
}

pub fn probe_bridge_dex(settings: &GuiSettings) -> Option<Vec<u8>> {
    match probe_bridge_source(settings) {
        ProbeSource::Explicit(path) | ProbeSource::Env(path) | ProbeSource::Dist(path) => {
            std::fs::read(path).ok()
        }
        ProbeSource::Embedded => embedded_runtime::bridge_dex().map(|b| b.to_vec()),
        ProbeSource::Missing => None,
    }
}

fn probe_native_source_inner(
    settings: &GuiSettings,
    env_dir: Option<PathBuf>,
    dist_dirs: &[PathBuf],
    has_embedded: bool,
) -> ProbeSource {
    if let Some(dir) = &settings.native_lib_dir {
        return if dir.is_dir() {
            ProbeSource::Explicit(dir.clone())
        } else {
            ProbeSource::Missing
        };
    }
    if let Some(dir) = env_dir {
        return if dir.is_dir() {
            ProbeSource::Env(dir)
        } else {
            ProbeSource::Missing
        };
    }
    if settings.auto_detect_dist {
        if let Some(dir) = dist_dirs
            .iter()
            .map(|d| d.join("dist/native"))
            .find(|p| p.is_dir())
        {
            return ProbeSource::Dist(dir);
        }
    }
    if has_embedded {
        ProbeSource::Embedded
    } else {
        ProbeSource::Missing
    }
}

fn probe_native_source(settings: &GuiSettings) -> ProbeSource {
    let env_dir = std::env::var("SHIELD_NATIVE_LIB_DIR")
        .ok()
        .map(PathBuf::from);
    probe_native_source_inner(
        settings,
        env_dir,
        &probe_dirs(),
        embedded_runtime::has_native_libs(),
    )
}

pub fn probe_native_libraries(settings: &GuiSettings) -> Vec<(String, Vec<u8>)> {
    match probe_native_source(settings) {
        ProbeSource::Explicit(dir) | ProbeSource::Env(dir) | ProbeSource::Dist(dir) => {
            let mut libraries = Vec::new();
            for abi in scan_native_abis(&dir) {
                let so = dir.join(&abi).join("libshield.so");
                if let Ok(bytes) = std::fs::read(&so) {
                    libraries.push((abi, bytes));
                }
            }
            libraries
        }
        ProbeSource::Embedded => embedded_runtime::native_libs()
            .iter()
            .map(|(abi, bytes)| ((*abi).to_string(), bytes.to_vec()))
            .collect(),
        ProbeSource::Missing => Vec::new(),
    }
}

/// 将底层 runner/CLI 运行时错误转为适合 GUI 展示的简体中文提示（不暴露 CLI 参数或脚本命令）。
pub fn format_gui_runtime_error(raw: &str) -> String {
    if raw.contains("SHLD_KSLOT_V1") {
        return "native 运行库（libshield.so）缺少有效密钥槽标记（SHLD_KSLOT_V1），无法安全注入密钥。请在“全局系统设置”中清空无效自定义路径以改用内嵌默认，或替换为兼容版本。".to_string();
    }
    if raw.contains("SHIELD_PRIVATE_PEPPER mismatch") {
        return "native 运行库（libshield.so）的构建 pepper 指纹与当前环境不一致，已阻止加固。请在“全局系统设置”中切换为匹配的运行库或改用内嵌默认。".to_string();
    }
    if raw.contains("SHLD_PFP_V1") {
        return "native 运行库（libshield.so）缺少 pepper 指纹标记（SHLD_PFP_V1），无法校验构建一致性。请在“全局系统设置”中替换为兼容版本或改用内嵌默认。".to_string();
    }
    if raw.contains("injected libshield.so is not 16 KB compliant") {
        return format!(
            "注入的 native 运行库（libshield.so）未满足 16 KB 页对齐要求，已阻止加固。请在“全局系统设置”中清空自定义路径以改用内嵌默认，或替换为合规版本（{raw}）"
        );
    }
    raw.to_string()
}

/// 将 runner 发出的预存库 ELF 16 KB 审计告警转为中文说明（保留 WARN 等级，不改动 CLI 英文输出）。
pub fn format_gui_elf_warning(raw: &str) -> String {
    if raw.contains("ELF 16 KB audit finding(s):")
        && raw.contains("(pre-existing library, preserved as-is)")
    {
        let lib = raw.split(':').next().unwrap_or(raw).trim();
        let findings = raw
            .split('[')
            .nth(1)
            .and_then(|s| s.split(']').next())
            .unwrap_or("unknown");
        return format!(
            "原包自带库 {lib} 存在 16 KB 页审计提示（{findings}）；加固未修改该库（非本次引入），但在 16 KB 页设备上可能受影响，如需兼容请升级该第三方库"
        );
    }
    raw.to_string()
}

/// 加固前纯函数运行时预检：校验桥接 DEX、native ABI 覆盖、密钥槽与 pepper 指纹。
pub fn preflight_runtime(
    needs_runtime: bool,
    bridge_dex: Option<&[u8]>,
    native_libraries: &[(String, Vec<u8>)],
    apk_abis: &[String],
    settings: &GuiSettings,
    expected_pepper_digest: &[u8; 32],
) -> Result<Vec<String>, String> {
    if !needs_runtime {
        return Ok(Vec::new());
    }
    if bridge_dex.is_none() {
        let msg = if let Some(p) = &settings.bridge_dex {
            format!(
                "无法开始加固：全局系统设置中的桥接 DEX 路径无效或不可读（{}），已阻止加固。请前往“全局系统设置”清空该路径以使用内嵌默认，或选择有效的 vmp-bridge.dex。",
                p.display()
            )
        } else {
            "无法开始加固：未找到可用的桥接 DEX（vmp-bridge.dex），无法注入运行时入口。请前往“全局系统设置”配置有效路径或使用带内嵌默认运行时的发行包。".to_string()
        };
        return Err(msg);
    }
    if native_libraries.is_empty() {
        let msg = if let Some(p) = &settings.native_lib_dir {
            format!(
                "无法开始加固：全局系统设置中的 native 目录无效或不包含 libshield.so（{}），已阻止加固。请前往“全局系统设置”清空该路径以使用内嵌默认，或选择包含 ABI 子目录的有效目录。",
                p.display()
            )
        } else {
            "无法开始加固：未找到可用的 native 运行库（libshield.so），无法完成 DEX 解密与 VMP 加载。请前往“全局系统设置”配置有效目录或使用带内嵌默认运行时的发行包。".to_string()
        };
        return Err(msg);
    }
    for (abi, bytes) in native_libraries {
        if !shield_runner::pipeline::has_patchable_key_slot(bytes) {
            return Err(format!(
                "无法开始加固：native 运行库（{abi}/libshield.so）缺少有效密钥槽标记（SHLD_KSLOT_V1）。请前往“全局系统设置”清空自定义路径以使用内嵌默认，或替换为兼容版本。"
            ));
        }
        if let Err(err) = shield_runner::pipeline::verify_pepper_fingerprint(
            abi,
            bytes,
            expected_pepper_digest,
        ) {
            return Err(format_gui_runtime_error(&err.to_string()));
        }
    }
    let mut warnings = Vec::new();
    let available: Vec<&str> = native_libraries.iter().map(|(abi, _)| abi.as_str()).collect();
    let missing_abis: Vec<&str> = apk_abis
        .iter()
        .map(String::as_str)
        .filter(|abi| !available.contains(abi))
        .collect();
    if !missing_abis.is_empty() {
        warnings.push(format!(
            "目标 APK 含 ABI [{}]，但当前运行库仅提供 [{}]；缺失 ABI 在对应设备上将无法加载 libshield.so。",
            missing_abis.join(", "),
            available.join(", ")
        ));
    }
    Ok(warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_apk::zip_writer::{write_zip, WriteEntry};
    use shield_dex::rules::MethodPattern;
    use shield_runner::config::{OptimizeLevel, Scope};

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "shield-gui-backend-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parse_inspect_output_extracts_sections_and_elf() {
        let raw = "\
entries: 12
dex: classes.dex, classes2.dex
abis: arm64-v8a, armeabi-v7a
signing_block: present
alignment: lib/arm64-v8a/libshield.so data offset 100 is not 16384-byte aligned
payload: assets/shield.dat (4096 bytes, Deflated)
warning: payload is not STORED; native mmap loading will fail
shld: version 2, 2 section(s)
shld: section type 0x0001 crypto 1 offset 96 raw_size 512 enc_size 540
shld: section type 0x0003 crypto 1 offset 640 raw_size 2048 enc_size 2076
shld: encrypted dex section(s): 1
elf: lib/arm64-v8a/libshield.so ok
elf: lib/arm64-v8a/libfoo.so 1 finding(s): [SegmentAlignment]
";
        let parsed = parse_inspect_output(raw);
        assert_eq!(parsed.entries, Some(12));
        assert_eq!(parsed.dex_files, vec!["classes.dex", "classes2.dex"]);
        assert_eq!(parsed.abis, vec!["arm64-v8a", "armeabi-v7a"]);
        assert!(parsed.signing_block_present);
        assert!(!parsed.alignment_ok);
        assert_eq!(parsed.alignment_issues.len(), 1);
        assert_eq!(
            parsed.payload_summary.as_deref(),
            Some("assets/shield.dat (4096 bytes, Deflated)")
        );
        assert_eq!(
            parsed.warnings,
            vec!["payload is not STORED; native mmap loading will fail"]
        );
        assert_eq!(parsed.shld_version, Some(2));
        assert_eq!(parsed.shld_section_count, Some(2));
        assert_eq!(parsed.encrypted_dex_sections, Some(1));
        assert_eq!(
            parsed.shld_sections,
            vec![
                ShldSectionRow {
                    section_type: "0x0001".into(),
                    crypto: "1".into(),
                    offset: Some(96),
                    raw_size: Some(512),
                    enc_size: Some(540),
                },
                ShldSectionRow {
                    section_type: "0x0003".into(),
                    crypto: "1".into(),
                    offset: Some(640),
                    raw_size: Some(2048),
                    enc_size: Some(2076),
                },
            ]
        );
        assert_eq!(
            parsed.elf_rows,
            vec![
                ElfAuditRow {
                    entry: "lib/arm64-v8a/libshield.so".into(),
                    ok: true,
                    detail: "ok".into(),
                },
                ElfAuditRow {
                    entry: "lib/arm64-v8a/libfoo.so".into(),
                    ok: false,
                    detail: "1 finding(s): [SegmentAlignment]".into(),
                },
            ]
        );
    }

    #[test]
    fn parse_verify_output_handles_ok_and_error() {
        let ok_raw = Ok("\
v2 signers: 1
v3 signers: 2
leaf certificate sha256: abcdef0123456789
leaf certificate sha256: 0011223344556677
alignment: ok
verify: ok
"
        .to_string());
        let ok = parse_verify_output(&ok_raw);
        assert!(ok.ok);
        assert_eq!(ok.v2_signers, Some(1));
        assert_eq!(ok.v3_signers, Some(2));
        assert_eq!(
            ok.cert_sha256,
            vec!["abcdef0123456789", "0011223344556677"]
        );
        assert!(ok.alignment_ok);
        assert!(ok.alignment_issues.is_empty());
        assert!(ok.error.is_none());

        let err = parse_verify_output(&Err("signature mismatch".into()));
        assert!(!err.ok);
        assert_eq!(err.error.as_deref(), Some("signature mismatch"));
    }

    #[test]
    fn save_yaml_atomic_round_trips() {
        let dir = temp_dir("yaml");
        let path = dir.join("nested").join("shield-config.yaml");
        let mut cfg = Config {
            scope: Some(Scope::App),
            dex_encrypt_enabled: true,
            optimize: OptimizeLevel::Conservative,
            ..Config::default()
        };
        cfg.rules
            .include
            .push(MethodPattern::parse("com.demo.core.*").unwrap());

        save_yaml_atomic(&path, &cfg).unwrap();
        let reloaded = load_yaml_config(&path).unwrap();
        assert_eq!(reloaded.scope, cfg.scope);
        assert_eq!(reloaded.dex_encrypt_enabled, cfg.dex_encrypt_enabled);
        assert_eq!(reloaded.optimize, cfg.optimize);
        assert_eq!(reloaded.rules.include, cfg.rules.include);
        assert!(!path.with_extension("yaml.tmp").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn three_bucket_summary() {
        let text = r#"{"coverage":{"total_methods":100,"framework_methods":20,"own_methods":80,"own_virtualized_methods":40,"own_extracted_methods":40,"own_plaintext_methods":0,"own_virtualized_percent_of_own":50.0}}"#;
        let lines = summarize_report_json(text);
        assert!(lines[0].contains("框架桶 20"));
        assert!(lines[2].contains("自有明文为 0"));

        let pretty = "{\n  \"total_methods\": 999,\n  \"coverage\": {\n    \"total_methods\":\n      100,\n    \"framework_methods\": 20,\n    \"own_methods\": 80,\n    \"own_virtualized_methods\": 40,\n    \"own_plaintext_methods\": 40\n  }\n}";
        let lines = summarize_report_json(pretty);
        assert!(lines[0].contains("总方法 100"));
        assert!(lines[1].contains("（—）"));
        assert!(lines[1].contains("自有仅 DEX 加密 —"));
    }

    #[test]
    fn diagnostics_detects_missing_pem_and_abi_gap() {
        let dir = temp_dir("diag");
        let cert = dir.join("cert.pem");
        let bridge = dir.join("vmp-bridge.dex");
        let native_dir = dir.join("native");
        let arm64 = native_dir.join("arm64-v8a");
        std::fs::create_dir_all(&arm64).unwrap();
        std::fs::write(&cert, "CERT").unwrap();
        std::fs::write(&bridge, "DEX").unwrap();
        std::fs::write(arm64.join("libshield.so"), "ELF").unwrap();

        let snap = CheckSnapshot {
            apk: None,
            config_yaml: None,
            yaml_parsed: false,
            yaml_include_empty: true,
            r8_mapping_path: None,
            scope: 0,
            sign_mode: 1,
            keystore: None,
            pem_cert: Some(cert),
            pem_key: None,
            dex_encrypt: true,
            vmp: true,
            settings: GuiSettings {
                auto_detect_dist: false,
                bridge_dex: Some(bridge),
                native_lib_dir: Some(native_dir),
                ..GuiSettings::default()
            },
            apk_abis: vec!["arm64-v8a".into(), "armeabi-v7a".into()],
        };
        let diags = compute_diagnostics(&snap);
        assert!(
            diags
                .iter()
                .any(|(sev, msg)| *sev == 2 && msg.contains("PEM") && msg.contains("私钥")),
            "expected PEM missing key error, got {diags:?}"
        );
        assert!(
            diags
                .iter()
                .any(|(sev, msg)| *sev == 1 && msg.contains("armeabi-v7a")),
            "expected armeabi-v7a warning, got {diags:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inspect_apk_summary_reads_zip_and_handles_missing() {
        let dir = temp_dir("apk-summary");
        let missing = inspect_apk_summary(&dir.join("missing.apk"));
        assert!(missing.parse_error.is_some());

        let apk_path = dir.join("sample.apk");
        let bytes = write_zip(&[
            WriteEntry::new(
                "classes.dex",
                CompressionMethod::Stored,
                b"dex\n035\0".to_vec(),
            ),
            WriteEntry::new(
                "lib/arm64-v8a/libapp.so",
                CompressionMethod::Stored,
                vec![0x7f, b'E', b'L', b'F'],
            ),
            WriteEntry::new(SHIELD_DAT_PATH, CompressionMethod::Stored, b"SHLD".to_vec()),
        ])
        .unwrap();
        std::fs::write(&apk_path, bytes).unwrap();
        let summary = inspect_apk_summary(&apk_path);
        assert!(summary.parse_error.is_none());
        assert_eq!(summary.dex_count, 1);
        assert_eq!(summary.abis, vec!["arm64-v8a"]);
        assert!(!summary.has_signing_block);
        assert!(summary.has_existing_payload);

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn decode_b64(input: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = 0u32;
        let mut bits = 0u32;
        for b in input.bytes() {
            let val = match b {
                b'A'..=b'Z' => (b - b'A') as u32,
                b'a'..=b'z' => (b - b'a' + 26) as u32,
                b'0'..=b'9' => (b - b'0' + 52) as u32,
                b'+' => 62,
                b'/' => 63,
                b'=' | b'\r' | b'\n' | b' ' | b'\t' => continue,
                other => panic!("unexpected base64 byte: {other}"),
            };
            buf = (buf << 6) | val;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((buf >> bits) as u8);
            }
        }
        out
    }

    #[test]
    fn loaders_zeroize_password_buffers_on_ok_and_err() {
        let dir = temp_dir("zeroize");
        let missing = dir.join("missing.jks");

        let mut ks = b"secret-store".to_vec();
        let mut key = b"secret-key".to_vec();
        assert!(load_signing(&missing, &mut ks, &mut key, "").is_err());
        assert!(ks.iter().all(|&b| b == 0));
        assert!(key.iter().all(|&b| b == 0));

        let mut ks = b"secret-store".to_vec();
        let mut key = b"secret-key".to_vec();
        assert!(list_keystore_aliases(&missing, &mut ks, &mut key).is_err());
        assert!(ks.iter().all(|&b| b == 0));
        assert!(key.iter().all(|&b| b == 0));

        let bad_jks = dir.join("bad.jks");
        std::fs::write(&bad_jks, [0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2]).unwrap();
        let mut ks = b"secret-store".to_vec();
        let mut key = b"secret-key".to_vec();
        assert!(load_signing(&bad_jks, &mut ks, &mut key, "").is_err());
        assert!(ks.iter().all(|&b| b == 0));
        assert!(key.iter().all(|&b| b == 0));

        let mut ks = b"secret-store".to_vec();
        let mut key = b"secret-key".to_vec();
        assert!(list_keystore_aliases(&bad_jks, &mut ks, &mut key).is_err());
        assert!(ks.iter().all(|&b| b == 0));
        assert!(key.iter().all(|&b| b == 0));

        let bad_p12 = dir.join("bad.p12");
        std::fs::write(&bad_p12, b"not-a-pkcs12").unwrap();
        let mut ks = b"secret-store".to_vec();
        let mut key = b"secret-key".to_vec();
        assert!(load_signing(&bad_p12, &mut ks, &mut key, "").is_err());
        assert!(ks.iter().all(|&b| b == 0));
        assert!(key.iter().all(|&b| b == 0));

        let mut ks = b"secret-store".to_vec();
        let mut key = b"secret-key".to_vec();
        assert!(list_keystore_aliases(&bad_p12, &mut ks, &mut key).is_err());
        assert!(ks.iter().all(|&b| b == 0));
        assert!(key.iter().all(|&b| b == 0));

        let valid_jks = dir.join("diff-keypass.jks");
        let jks_bytes = decode_b64(include_str!(
            "../../shield-apk/src/test_fixtures/keytool-diff-keypass.jks.b64.txt"
        ));
        std::fs::write(&valid_jks, jks_bytes).unwrap();

        let mut ks = b"shield-store-pass".to_vec();
        let mut key = b"shield-key-pass".to_vec();
        let aliases = list_keystore_aliases(&valid_jks, &mut ks, &mut key).unwrap();
        assert!(!aliases.named.is_empty());
        assert_eq!(aliases.unnamed_count, 0);
        assert!(ks.iter().all(|&b| b == 0));
        assert!(key.iter().all(|&b| b == 0));

        let mut ks = b"shield-store-pass".to_vec();
        let mut key = b"shield-key-pass".to_vec();
        assert!(load_signing(&valid_jks, &mut ks, &mut key, &aliases.named[0]).is_ok());
        assert!(ks.iter().all(|&b| b == 0));
        assert!(key.iter().all(|&b| b == 0));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.extend_from_slice(&[0x81, len as u8]);
        } else {
            out.extend_from_slice(&[0x82, (len >> 8) as u8, (len & 0xff) as u8]);
        }
        out.extend_from_slice(content);
        out
    }

    fn pem_body_der(pem: &str) -> Vec<u8> {
        let body: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        decode_b64(&body)
    }

    fn build_unencrypted_pkcs12(key_aliases: &[Option<&str>]) -> Vec<u8> {
        // OID bytes (DER tag 0x06 + length + value)
        const OID_DATA: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
        const OID_KEY_BAG: &[u8] = &[
            0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x01,
        ];
        const OID_CERT_BAG: &[u8] = &[
            0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x03,
        ];
        const OID_X509_CERT: &[u8] = &[
            0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01,
        ];
        const OID_FRIENDLY_NAME: &[u8] =
            &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x14];

        let key_der = pem_body_der(include_str!(
            "../../shield-apk/src/test_fixtures/key_pkcs8.pem.txt"
        ));
        let cert_der = pem_body_der(include_str!(
            "../../shield-apk/src/test_fixtures/cert.pem.txt"
        ));

        let mut safe_bags = Vec::new();
        for alias in key_aliases {
            let mut bag_inner = Vec::from(OID_KEY_BAG);
            bag_inner.extend_from_slice(&der_tlv(0xa0, &key_der));
            if let Some(name) = alias {
                let bmp: Vec<u8> = name
                    .encode_utf16()
                    .flat_map(|u| u.to_be_bytes())
                    .collect();
                let val_set = der_tlv(0x31, &der_tlv(0x1e, &bmp));
                let mut attr_seq = Vec::from(OID_FRIENDLY_NAME);
                attr_seq.extend_from_slice(&val_set);
                bag_inner.extend_from_slice(&der_tlv(0x31, &der_tlv(0x30, &attr_seq)));
            }
            safe_bags.extend_from_slice(&der_tlv(0x30, &bag_inner));
        }

        let mut cert_bag_val = Vec::from(OID_X509_CERT);
        cert_bag_val.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x04, &cert_der)));
        let mut cert_safe_bag = Vec::from(OID_CERT_BAG);
        cert_safe_bag.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x30, &cert_bag_val)));
        safe_bags.extend_from_slice(&der_tlv(0x30, &cert_safe_bag));

        let safe_contents = der_tlv(0x30, &safe_bags);
        let mut ci_inner = Vec::from(OID_DATA);
        ci_inner.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x04, &safe_contents)));
        let auth_safe = der_tlv(0x30, &der_tlv(0x30, &ci_inner));

        let mut outer_ci = Vec::from(OID_DATA);
        outer_ci.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x04, &auth_safe)));

        let mut pfx = vec![0x02, 0x01, 0x03]; // INTEGER 3
        pfx.extend_from_slice(&der_tlv(0x30, &outer_ci));
        der_tlv(0x30, &pfx)
    }

    #[test]
    fn list_keystore_aliases_counts_unnamed_pkcs12_key_bags() {
        let dir = temp_dir("unnamed-p12");

        // 单匿名私钥袋（OpenSSL 未传 -name 的常见情形）：枚举统计到 1 个匿名条目，且空 alias 可直接签名加载。
        let single_unnamed = dir.join("unnamed.p12");
        std::fs::write(&single_unnamed, build_unencrypted_pkcs12(&[None])).unwrap();
        let mut ks = Vec::new();
        let mut key = Vec::new();
        let listed = list_keystore_aliases(&single_unnamed, &mut ks, &mut key).unwrap();
        assert_eq!(listed.named, Vec::<String>::new());
        assert_eq!(listed.unnamed_count, 1);
        assert_eq!(listed.total_private_keys(), 1);
        assert!(load_signing(&single_unnamed, &mut ks, &mut key, "").is_ok());

        // 1 具名 + 1 匿名：必须同时报出 named 与 unnamed_count，避免误判为唯一条目。
        let mixed = dir.join("mixed.p12");
        std::fs::write(&mixed, build_unencrypted_pkcs12(&[Some("named-key"), None])).unwrap();
        let listed_mixed = list_keystore_aliases(&mixed, &mut ks, &mut key).unwrap();
        assert_eq!(listed_mixed.named, vec!["named-key".to_string()]);
        assert_eq!(listed_mixed.unnamed_count, 1);
        assert_eq!(listed_mixed.total_private_keys(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_keystore_credentials_checks_jks_private_key_decryption() {
        let dir = temp_dir("verify-jks-keypass");
        let jks_path = dir.join("diff-keypass.jks");
        let jks_bytes = decode_b64(include_str!(
            "../../shield-apk/src/test_fixtures/keytool-diff-keypass.jks.b64.txt"
        ));
        std::fs::write(&jks_path, jks_bytes).unwrap();

        // 该 JKS 的私钥口令与 store 口令不同：仅填 store 口令（key_pass 留空）必须在保存校验阶段失败。
        let mut ks = b"shield-store-pass".to_vec();
        let mut empty_key = Vec::new();
        let err = verify_keystore_credentials(&jks_path, &mut ks, &mut empty_key, "").unwrap_err();
        assert!(err.contains("decryption failed"), "unexpected err: {err}");
        assert!(ks.iter().all(|&b| b == 0));

        // 填入错误的独立 key_pass 也必须失败并清零缓冲。
        let mut ks = b"shield-store-pass".to_vec();
        let mut bad_key = b"wrong-key-pass".to_vec();
        assert!(verify_keystore_credentials(&jks_path, &mut ks, &mut bad_key, "").is_err());
        assert!(ks.iter().all(|&b| b == 0));
        assert!(bad_key.iter().all(|&b| b == 0));

        // 填入正确的 store + key 口令校验通过并清零缓冲。
        let mut ks = b"shield-store-pass".to_vec();
        let mut good_key = b"shield-key-pass".to_vec();
        verify_keystore_credentials(&jks_path, &mut ks, &mut good_key, "").unwrap();
        assert!(ks.iter().all(|&b| b == 0));
        assert!(good_key.iter().all(|&b| b == 0));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_native_source_missing_when_explicit_dir_invalid() {
        let dir = temp_dir("probe-native-explicit");
        let missing = dir.join("does-not-exist");
        let settings = GuiSettings {
            auto_detect_dist: true,
            native_lib_dir: Some(missing),
            ..GuiSettings::default()
        };
        assert_eq!(probe_native_source(&settings), ProbeSource::Missing);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_native_source_missing_when_env_dir_invalid() {
        let dir = temp_dir("probe-native-env");
        let missing = dir.join("does-not-exist");
        let settings = GuiSettings {
            auto_detect_dist: true,
            native_lib_dir: None,
            ..GuiSettings::default()
        };
        assert_eq!(
            probe_native_source_inner(&settings, Some(missing), &[], true),
            ProbeSource::Missing
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_precedence_and_no_fallback_on_invalid_sources() {
        let dir = temp_dir("probe-precedence");
        let bridge = dir.join("vmp-bridge.dex");
        std::fs::write(&bridge, b"dex").unwrap();
        let missing = dir.join("missing.dex");

        let explicit_ok = GuiSettings {
            bridge_dex: Some(bridge.clone()),
            auto_detect_dist: true,
            ..GuiSettings::default()
        };
        assert_eq!(
            probe_bridge_source_inner(&explicit_ok, None, &[], true),
            ProbeSource::Explicit(bridge.clone())
        );

        let explicit_bad = GuiSettings {
            bridge_dex: Some(missing.clone()),
            auto_detect_dist: true,
            ..GuiSettings::default()
        };
        assert_eq!(
            probe_bridge_source_inner(&explicit_bad, None, &[], true),
            ProbeSource::Missing
        );

        let default_s = GuiSettings {
            auto_detect_dist: true,
            ..GuiSettings::default()
        };
        assert_eq!(
            probe_bridge_source_inner(&default_s, Some(missing), &[], true),
            ProbeSource::Missing
        );
        assert_eq!(
            probe_bridge_source_inner(&default_s, None, &[], false),
            ProbeSource::Missing
        );
        assert_eq!(
            probe_bridge_source_inner(&default_s, None, &[], true),
            ProbeSource::Embedded
        );
        assert_eq!(
            probe_native_source_inner(&default_s, None, &[], false),
            ProbeSource::Missing
        );
        assert_eq!(
            probe_native_source_inner(&default_s, None, &[], true),
            ProbeSource::Embedded
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn preflight_and_gui_error_wording_are_actionable() {
        let settings = GuiSettings::default();
        let pepper = [0u8; 32];

        let err_bridge = preflight_runtime(true, None, &[], &[], &settings, &pepper).unwrap_err();
        assert!(err_bridge.contains("桥接 DEX"));
        assert!(err_bridge.contains("全局系统设置"));
        assert!(!err_bridge.contains("--native-lib-dir"));
        assert!(!err_bridge.contains("scripts/build-native.sh"));

        let err_native =
            preflight_runtime(true, Some(b"dex"), &[], &[], &settings, &pepper).unwrap_err();
        assert!(err_native.contains("native"));
        assert!(err_native.contains("全局系统设置"));
        assert!(!err_native.contains("--native-lib-dir"));
        assert!(!err_native.contains("scripts/build-native.sh"));

        let explicit_bad = GuiSettings {
            bridge_dex: Some(PathBuf::from("/nope/vmp-bridge.dex")),
            ..GuiSettings::default()
        };
        let err_explicit =
            preflight_runtime(true, None, &[], &[], &explicit_bad, &pepper).unwrap_err();
        assert!(err_explicit.contains("/nope/vmp-bridge.dex"));
        assert!(err_explicit.contains("清空"));

        let slot_msg = format_gui_runtime_error(
            "lib/arm64-v8a/libshield.so is missing a patchable SHLD_KSLOT_V1 key slot; scripts/build-native.sh",
        );
        assert!(slot_msg.contains("SHLD_KSLOT_V1"));
        assert!(slot_msg.contains("全局系统设置"));
        assert!(!slot_msg.contains("scripts/build-native.sh"));
    }

    #[test]
    fn elf_16kb_gui_wording_distinguishes_preexisting_vs_injected() {
        let preexisting = "lib/arm64-v8a/libconscrypt_jni.so: 1 ELF 16 KB audit finding(s): [RelroBoundarySharesPage] (pre-existing library, preserved as-is)";
        let msg = format_gui_elf_warning(preexisting);
        assert!(msg.contains("原包自带库"));
        assert!(msg.contains("lib/arm64-v8a/libconscrypt_jni.so"));
        assert!(msg.contains("RelroBoundarySharesPage"));
        assert!(msg.contains("加固未修改该库"));
        assert!(msg.contains("16 KB 页设备上可能受影响"));

        let other = "ordinary pipeline warning";
        assert_eq!(format_gui_elf_warning(other), other);

        let injected = "lib/arm64-v8a/libshield.so: injected libshield.so is not 16 KB compliant: [LoadAlignTooSmall { segment: 0, align: 4096 }]";
        let err_msg = format_gui_runtime_error(injected);
        assert!(err_msg.contains("16 KB 页对齐"));
        assert!(err_msg.contains("已阻止加固"));
        assert!(err_msg.contains("全局系统设置"));
    }

    #[test]
    fn parsers_preserve_none_on_malformed_numbers() {
        let bad_verify = parse_verify_output(&Ok(
            "v2 signers: bad\nv3 signers: ?\nverify: ok\n".to_string(),
        ));
        assert_eq!(bad_verify.v2_signers, None);
        assert_eq!(bad_verify.v3_signers, None);

        let bad_shld = parse_inspect_output(
            "shld: section type 0x0001 crypto 1 offset bad raw_size na enc_size ?\n",
        );
        assert_eq!(bad_shld.shld_sections.len(), 1);
        assert_eq!(bad_shld.shld_sections[0].offset, None);
        assert_eq!(bad_shld.shld_sections[0].raw_size, None);
        assert_eq!(bad_shld.shld_sections[0].enc_size, None);
    }

    #[test]
    fn load_signing_pem_zeroizes_key_pass_on_err() {
        let dir = temp_dir("pem-zeroize");
        let mut key_pass = b"secret-pem-key".to_vec();
        assert!(
            load_signing_pem(&dir.join("missing.crt"), &dir.join("missing.key"), &mut key_pass)
                .is_err()
        );
        assert!(key_pass.iter().all(|&b| b == 0));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
