#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const GENERATED_COMMENT: &str = "Generated from protocol/shld_spec.toml; do not edit by hand.";

#[derive(Debug, Clone, PartialEq, Eq)]
enum TomlValue {
    Int(i64),
    Str(String),
}

#[derive(Debug, Default)]
struct SpecDoc {
    root: Vec<(String, TomlValue)>,
    sections: Vec<(String, Vec<(String, TomlValue)>)>,
}

impl SpecDoc {
    fn root_int(&self, key: &str) -> Result<i64, String> {
        lookup_int(&self.root, key)
    }

    fn section(&self, name: &str) -> Result<&[(String, TomlValue)], String> {
        self.sections
            .iter()
            .find(|(sec_name, _)| sec_name == name)
            .map(|(_, entries)| entries.as_slice())
            .ok_or_else(|| format!("missing [{name}] section"))
    }
}

fn lookup_value<'a>(entries: &'a [(String, TomlValue)], key: &str) -> Result<&'a TomlValue, String> {
    entries
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .ok_or_else(|| format!("missing key '{key}'"))
}

fn lookup_int(entries: &[(String, TomlValue)], key: &str) -> Result<i64, String> {
    match lookup_value(entries, key)? {
        TomlValue::Int(v) => Ok(*v),
        TomlValue::Str(_) => Err(format!("{key} must be an integer")),
    }
}

fn lookup_str<'a>(entries: &'a [(String, TomlValue)], key: &str) -> Result<&'a str, String> {
    match lookup_value(entries, key)? {
        TomlValue::Str(s) => Ok(s.as_str()),
        TomlValue::Int(_) => Err(format!("{key} must be a string")),
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_quoted_str(raw: &str) -> Result<String, String> {
    if !raw.starts_with('"') || !raw.ends_with('"') || raw.len() < 2 {
        return Err(format!("invalid string literal: {raw}"));
    }
    let inner = &raw[1..raw.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some(other) => return Err(format!("unsupported escape \\{other}")),
                None => return Err("unterminated escape in string".to_owned()),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_int(raw: &str) -> Result<i64, String> {
    let clean: String = raw.chars().filter(|&c| c != '_').collect();
    if let Some(hex) = clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex integer: {raw}"))
    } else {
        clean
            .parse::<i64>()
            .map_err(|_| format!("invalid integer: {raw}"))
    }
}

fn parse_spec_toml(source: &str) -> Result<SpecDoc, String> {
    let mut doc = SpecDoc::default();
    let mut current_section: Option<usize> = None;

    for (line_no, raw_line) in source.lines().enumerate() {
        let trimmed = strip_comment(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let name = trimmed[1..trimmed.len() - 1].trim().to_owned();
            if name.is_empty() {
                return Err(format!("empty section header on line {}", line_no + 1));
            }
            if doc.sections.iter().any(|(s, _)| s == &name) {
                return Err(format!("duplicate section [{name}] on line {}", line_no + 1));
            }
            doc.sections.push((name, Vec::new()));
            current_section = Some(doc.sections.len() - 1);
            continue;
        }

        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            return Err(format!("expected key = value on line {}", line_no + 1));
        };
        let key = raw_key.trim().to_owned();
        let val_str = raw_val.trim();
        let value = if val_str.starts_with('"') {
            TomlValue::Str(parse_quoted_str(val_str)?)
        } else {
            TomlValue::Int(parse_int(val_str)?)
        };

        let target = match current_section {
            Some(idx) => &mut doc.sections[idx].1,
            None => &mut doc.root,
        };
        if target.iter().any(|(k, _)| k == &key) {
            return Err(format!("duplicate key '{key}' on line {}", line_no + 1));
        }
        target.push((key, value));
    }

    Ok(doc)
}

fn validate(doc: &SpecDoc) -> Result<(), String> {
    let container = doc.section("container")?;
    let magic = lookup_str(container, "magic")?;
    if !magic.is_ascii() || magic.len() != 4 {
        return Err("container.magic must contain exactly four ASCII bytes".to_owned());
    }

    for (group, maximum) in [
        ("sections", 0xFFFFi64),
        ("opcodes", 0xFFi64),
        ("value_kind", 0xFFi64),
        ("branch_condition", 0xFFi64),
        ("bin_op", 0xFFi64),
        ("cmp_kind", 0xFFi64),
        ("unary_op", 0xFFi64),
        ("cast_op", 0xFFi64),
    ] {
        let entries = doc.section(group)?;
        let mut seen = HashSet::new();
        for (key, _) in entries {
            let value = lookup_int(entries, key)?;
            if value < 0 || value > maximum {
                return Err(format!("{group}.{key} out of range: {value}"));
            }
            if !seen.insert(value) {
                return Err(format!("{group} values must be unique (duplicate {value})"));
            }
        }
    }
    Ok(())
}

fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct GoldenEntry {
    key: String,
    value: String,
    rust_expr: String,
    cpp_expr: String,
}

impl GoldenEntry {
    fn number(entries: &mut Vec<Self>, key: String, val: i64, rust: &str, cpp: &str) {
        entries.push(Self {
            key,
            value: val.to_string(),
            rust_expr: format!("{rust}.to_string()"),
            cpp_expr: format!("std::to_string({cpp})"),
        });
    }

    fn string(entries: &mut Vec<Self>, key: String, val: &str, rust: &str, cpp: &str) {
        entries.push(Self {
            key,
            value: val.to_owned(),
            rust_expr: format!("{rust}.to_string()"),
            cpp_expr: format!("std::string({cpp})"),
        });
    }
}

fn golden_entries(doc: &SpecDoc) -> Result<Vec<GoldenEntry>, String> {
    let mut entries = Vec::new();

    GoldenEntry::number(
        &mut entries,
        "SPEC_VERSION".to_owned(),
        doc.root_int("spec_version")?,
        "isa::SPEC_VERSION",
        "shld::SPEC_VERSION",
    );

    let container = doc.section("container")?;
    entries.push(GoldenEntry {
        key: "CONTAINER.MAGIC".to_owned(),
        value: lookup_str(container, "magic")?.to_owned(),
        rust_expr: "String::from_utf8(isa::container::MAGIC.to_vec()).expect(\"ASCII magic\")"
            .to_owned(),
        cpp_expr: "std::string(shld::container::MAGIC.data(), shld::container::MAGIC.size())"
            .to_owned(),
    });
    for (field, constant) in [
        ("format_version", "FORMAT_VERSION"),
        ("header_size", "HEADER_SIZE"),
        (
            "section_directory_entry_size",
            "SECTION_DIRECTORY_ENTRY_SIZE",
        ),
    ] {
        GoldenEntry::number(
            &mut entries,
            format!("CONTAINER.{constant}"),
            lookup_int(container, field)?,
            &format!("isa::container::{constant}"),
            &format!("shld::container::{constant}"),
        );
    }

    let crypto = doc.section("crypto")?;
    GoldenEntry::string(
        &mut entries,
        "CRYPTO.ALGORITHM".to_owned(),
        lookup_str(crypto, "algorithm")?,
        "isa::crypto::ALGORITHM",
        "shld::crypto::ALGORITHM",
    );
    for (field, constant) in [
        ("algorithm_id", "ALGORITHM_ID"),
        ("nonce_size", "NONCE_SIZE"),
        ("auth_tag_size", "AUTH_TAG_SIZE"),
    ] {
        GoldenEntry::number(
            &mut entries,
            format!("CRYPTO.{constant}"),
            lookup_int(crypto, field)?,
            &format!("isa::crypto::{constant}"),
            &format!("shld::crypto::{constant}"),
        );
    }

    let sections = doc.section("sections")?;
    for (name, _) in sections {
        let constant = name.to_uppercase();
        let val = lookup_int(sections, name)?;
        GoldenEntry::number(
            &mut entries,
            format!("SECTION.{constant}"),
            val,
            &format!("isa::section::{constant}"),
            &format!("shld::section::{constant}"),
        );
    }

    let bridge = doc.section("bridge")?;
    for name in [
        "class_name",
        "class_descriptor",
        "native_library",
        "payload_path",
        "provider_class_name",
        "provider_class_descriptor",
        "stub_application_class_name",
        "stub_application_class_descriptor",
        "stub_factory_class_name",
        "stub_factory_class_descriptor",
        "meta_original_application",
        "meta_original_factory",
    ] {
        let constant = name.to_uppercase();
        GoldenEntry::string(
            &mut entries,
            format!("BRIDGE.{constant}"),
            lookup_str(bridge, name)?,
            &format!("isa::bridge::{constant}"),
            &format!("shld::bridge::{constant}"),
        );
    }

    for (group, ns, upper_const) in [
        ("value_kind", "value_kind", true),
        ("branch_condition", "branch_condition", false),
        ("bin_op", "bin_op", false),
        ("cmp_kind", "cmp_kind", false),
        ("unary_op", "unary_op", false),
        ("cast_op", "cast_op", false),
        ("opcodes", "opcode", false),
    ] {
        let sec = doc.section(group)?;
        for (name, _) in sec {
            let constant = if upper_const {
                name.to_uppercase()
            } else {
                name.clone()
            };
            let val = lookup_int(sec, name)?;
            GoldenEntry::number(
                &mut entries,
                format!("{}.{}", group.to_uppercase(), constant),
                val,
                &format!("isa::{ns}::{constant}"),
                &format!("shld::{ns}::{constant}"),
            );
        }
    }

    Ok(entries)
}

fn render_rust(doc: &SpecDoc) -> Result<String, String> {
    let container = doc.section("container")?;
    let crypto = doc.section("crypto")?;
    let bridge = doc.section("bridge")?;
    let magic = lookup_str(container, "magic")?;

    let mut out = String::new();
    writeln!(out, "// {GENERATED_COMMENT}").unwrap();
    writeln!(out, "// @generated by scripts/gen-protocol.sh.").unwrap();
    writeln!(out).unwrap();
    writeln!(
        out,
        "pub const SPEC_VERSION: u16 = {};",
        doc.root_int("spec_version")?
    )
    .unwrap();
    writeln!(out).unwrap();
    writeln!(out, "pub mod container {{").unwrap();
    writeln!(out, "    pub const MAGIC: [u8; 4] = *b{};", json_quote(magic)).unwrap();
    writeln!(
        out,
        "    pub const FORMAT_VERSION: u16 = {};",
        lookup_int(container, "format_version")?
    )
    .unwrap();
    writeln!(
        out,
        "    pub const HEADER_SIZE: usize = {};",
        lookup_int(container, "header_size")?
    )
    .unwrap();
    writeln!(
        out,
        "    pub const SECTION_DIRECTORY_ENTRY_SIZE: usize = {};",
        lookup_int(container, "section_directory_entry_size")?
    )
    .unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "pub mod crypto {{").unwrap();
    writeln!(
        out,
        "    pub const ALGORITHM: &str = {};",
        json_quote(lookup_str(crypto, "algorithm")?)
    )
    .unwrap();
    writeln!(
        out,
        "    pub const ALGORITHM_ID: u8 = {};",
        lookup_int(crypto, "algorithm_id")?
    )
    .unwrap();
    writeln!(
        out,
        "    pub const NONCE_SIZE: usize = {};",
        lookup_int(crypto, "nonce_size")?
    )
    .unwrap();
    writeln!(
        out,
        "    pub const AUTH_TAG_SIZE: usize = {};",
        lookup_int(crypto, "auth_tag_size")?
    )
    .unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "pub mod section {{").unwrap();
    for (name, _) in doc.section("sections")? {
        writeln!(
            out,
            "    pub const {}: u16 = {};",
            name.to_uppercase(),
            lookup_int(doc.section("sections")?, name)?
        )
        .unwrap();
    }
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "pub mod bridge {{").unwrap();
    for name in [
        "class_name",
        "class_descriptor",
        "native_library",
        "payload_path",
        "provider_class_name",
        "provider_class_descriptor",
        "stub_application_class_name",
        "stub_application_class_descriptor",
        "stub_factory_class_name",
        "stub_factory_class_descriptor",
        "meta_original_application",
        "meta_original_factory",
    ] {
        writeln!(
            out,
            "    pub const {}: &str = {};",
            name.to_uppercase(),
            json_quote(lookup_str(bridge, name)?)
        )
        .unwrap();
    }
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "pub mod value_kind {{").unwrap();
    for (name, _) in doc.section("value_kind")? {
        writeln!(
            out,
            "    pub const {}: u8 = {};",
            name.to_uppercase(),
            lookup_int(doc.section("value_kind")?, name)?
        )
        .unwrap();
    }
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();
    for (group, module) in [
        ("branch_condition", "branch_condition"),
        ("bin_op", "bin_op"),
        ("cmp_kind", "cmp_kind"),
        ("unary_op", "unary_op"),
        ("cast_op", "cast_op"),
        ("opcodes", "opcode"),
    ] {
        writeln!(out, "pub mod {module} {{").unwrap();
        for (name, _) in doc.section(group)? {
            writeln!(
                out,
                "    pub const {name}: u8 = {};",
                lookup_int(doc.section(group)?, name)?
            )
            .unwrap();
        }
        writeln!(out, "}}").unwrap();
        if module != "opcode" {
            writeln!(out).unwrap();
        }
    }
    Ok(out)
}

fn render_cpp(doc: &SpecDoc) -> Result<String, String> {
    let container = doc.section("container")?;
    let crypto = doc.section("crypto")?;
    let bridge = doc.section("bridge")?;
    let magic_chars: Vec<String> = lookup_str(container, "magic")?
        .chars()
        .map(|c| format!("'{c}'"))
        .collect();

    let mut out = String::new();
    writeln!(out, "// {GENERATED_COMMENT}").unwrap();
    writeln!(out, "// @generated by scripts/gen-protocol.sh.").unwrap();
    writeln!(out, "#pragma once").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "#include <array>").unwrap();
    writeln!(out, "#include <cstddef>").unwrap();
    writeln!(out, "#include <cstdint>").unwrap();
    writeln!(out, "#include <string_view>").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "namespace shld {{").unwrap();
    writeln!(out).unwrap();
    writeln!(
        out,
        "inline constexpr std::uint16_t SPEC_VERSION = {};",
        doc.root_int("spec_version")?
    )
    .unwrap();
    writeln!(out).unwrap();
    writeln!(out, "namespace container {{").unwrap();
    writeln!(
        out,
        "inline constexpr std::array<char, 4> MAGIC = {{{}}};",
        magic_chars.join(", ")
    )
    .unwrap();
    writeln!(
        out,
        "inline constexpr std::uint16_t FORMAT_VERSION = {};",
        lookup_int(container, "format_version")?
    )
    .unwrap();
    writeln!(
        out,
        "inline constexpr std::size_t HEADER_SIZE = {};",
        lookup_int(container, "header_size")?
    )
    .unwrap();
    writeln!(
        out,
        "inline constexpr std::size_t SECTION_DIRECTORY_ENTRY_SIZE = {};",
        lookup_int(container, "section_directory_entry_size")?
    )
    .unwrap();
    writeln!(out, "}}  // namespace container").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "namespace crypto {{").unwrap();
    writeln!(
        out,
        "inline constexpr std::string_view ALGORITHM{{{}}};",
        json_quote(lookup_str(crypto, "algorithm")?)
    )
    .unwrap();
    writeln!(
        out,
        "inline constexpr std::uint8_t ALGORITHM_ID = {};",
        lookup_int(crypto, "algorithm_id")?
    )
    .unwrap();
    writeln!(
        out,
        "inline constexpr std::size_t NONCE_SIZE = {};",
        lookup_int(crypto, "nonce_size")?
    )
    .unwrap();
    writeln!(
        out,
        "inline constexpr std::size_t AUTH_TAG_SIZE = {};",
        lookup_int(crypto, "auth_tag_size")?
    )
    .unwrap();
    writeln!(out, "}}  // namespace crypto").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "namespace section {{").unwrap();
    for (name, _) in doc.section("sections")? {
        writeln!(
            out,
            "inline constexpr std::uint16_t {} = {};",
            name.to_uppercase(),
            lookup_int(doc.section("sections")?, name)?
        )
        .unwrap();
    }
    writeln!(out, "}}  // namespace section").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "namespace bridge {{").unwrap();
    for name in [
        "class_name",
        "class_descriptor",
        "native_library",
        "payload_path",
        "provider_class_name",
        "provider_class_descriptor",
        "stub_application_class_name",
        "stub_application_class_descriptor",
        "stub_factory_class_name",
        "stub_factory_class_descriptor",
        "meta_original_application",
        "meta_original_factory",
    ] {
        writeln!(
            out,
            "inline constexpr std::string_view {}{{{}}};",
            name.to_uppercase(),
            json_quote(lookup_str(bridge, name)?)
        )
        .unwrap();
    }
    writeln!(out, "}}  // namespace bridge").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "namespace value_kind {{").unwrap();
    for (name, _) in doc.section("value_kind")? {
        writeln!(
            out,
            "inline constexpr std::uint8_t {} = {};",
            name.to_uppercase(),
            lookup_int(doc.section("value_kind")?, name)?
        )
        .unwrap();
    }
    writeln!(out, "}}  // namespace value_kind").unwrap();
    writeln!(out).unwrap();
    for (group, ns) in [
        ("branch_condition", "branch_condition"),
        ("bin_op", "bin_op"),
        ("cmp_kind", "cmp_kind"),
        ("unary_op", "unary_op"),
        ("cast_op", "cast_op"),
        ("opcodes", "opcode"),
    ] {
        writeln!(out, "namespace {ns} {{").unwrap();
        for (name, _) in doc.section(group)? {
            writeln!(
                out,
                "inline constexpr std::uint8_t {name} = {};",
                lookup_int(doc.section(group)?, name)?
            )
            .unwrap();
        }
        writeln!(out, "}}  // namespace {ns}").unwrap();
        writeln!(out).unwrap();
    }
    writeln!(out, "}}  // namespace shld").unwrap();
    Ok(out)
}

fn render_golden(entries: &[GoldenEntry]) -> String {
    let mut out = String::new();
    writeln!(out, "# {GENERATED_COMMENT}").unwrap();
    for entry in entries {
        writeln!(out, "{}={}", entry.key, entry.value).unwrap();
    }
    out
}

fn render_rust_test(entries: &[GoldenEntry]) -> String {
    let mut out = String::new();
    writeln!(out, "// {GENERATED_COMMENT}").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "use shield_core::shld::isa;").unwrap();
    writeln!(out, "use std::collections::BTreeMap;").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "#[test]").unwrap();
    writeln!(out, "fn generated_constants_match_golden() {{").unwrap();
    writeln!(out, "    let expected: BTreeMap<&str, String> = include_str!(concat!(").unwrap();
    writeln!(out, "        env!(\"CARGO_MANIFEST_DIR\"),").unwrap();
    writeln!(out, "        \"/../../protocol/golden/isa_v1.txt\"").unwrap();
    writeln!(out, "    ))").unwrap();
    writeln!(out, "    .lines()").unwrap();
    writeln!(out, "    .filter(|line| !line.is_empty() && !line.starts_with('#'))").unwrap();
    writeln!(out, "    .map(|line| {{").unwrap();
    writeln!(
        out,
        "        let (key, value) = line.split_once('=').expect(\"valid Golden entry\");"
    )
    .unwrap();
    writeln!(out, "        (key, value.to_owned())").unwrap();
    writeln!(out, "    }})").unwrap();
    writeln!(out, "    .collect();").unwrap();
    writeln!(out, "    let actual: BTreeMap<&str, String> = [").unwrap();
    for entry in entries {
        writeln!(
            out,
            "        ({}, {}),",
            json_quote(&entry.key),
            entry.rust_expr
        )
        .unwrap();
    }
    writeln!(out, "    ]").unwrap();
    writeln!(out, "    .into_iter()").unwrap();
    writeln!(out, "    .collect();").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "    assert_eq!(actual, expected);").unwrap();
    writeln!(out, "}}").unwrap();
    out
}

fn render_cpp_test(entries: &[GoldenEntry]) -> String {
    let mut out = String::new();
    writeln!(out, "// {GENERATED_COMMENT}").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "#include <shld_isa.h>").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "#include <fstream>").unwrap();
    writeln!(out, "#include <iostream>").unwrap();
    writeln!(out, "#include <map>").unwrap();
    writeln!(out, "#include <string>").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "int main() {{").unwrap();
    writeln!(out, "    std::ifstream input(SHLD_PROTOCOL_GOLDEN_FILE);").unwrap();
    writeln!(out, "    if (!input) {{").unwrap();
    writeln!(
        out,
        "        std::cerr << \"Cannot open Golden file: \" << SHLD_PROTOCOL_GOLDEN_FILE << '\\n';"
    )
    .unwrap();
    writeln!(out, "        return 1;").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "    std::map<std::string, std::string> expected;").unwrap();
    writeln!(out, "    std::string line;").unwrap();
    writeln!(out, "    while (std::getline(input, line)) {{").unwrap();
    writeln!(out, "        if (line.empty() || line.front() == '#') {{").unwrap();
    writeln!(out, "            continue;").unwrap();
    writeln!(out, "        }}").unwrap();
    writeln!(out, "        const auto separator = line.find('=');").unwrap();
    writeln!(out, "        if (separator == std::string::npos) {{").unwrap();
    writeln!(
        out,
        "            std::cerr << \"Invalid Golden entry: \" << line << '\\n';"
    )
    .unwrap();
    writeln!(out, "            return 1;").unwrap();
    writeln!(out, "        }}").unwrap();
    writeln!(
        out,
        "        expected.emplace(line.substr(0, separator), line.substr(separator + 1));"
    )
    .unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "    const std::map<std::string, std::string> actual{{").unwrap();
    for entry in entries {
        writeln!(
            out,
            "        {{{}, {}}},",
            json_quote(&entry.key),
            entry.cpp_expr
        )
        .unwrap();
    }
    writeln!(out, "    }};").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "    if (actual != expected) {{").unwrap();
    writeln!(
        out,
        "        std::cerr << \"Generated constants differ from the Golden file\\n\";"
    )
    .unwrap();
    writeln!(out, "        return 1;").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out).unwrap();
    writeln!(
        out,
        "    std::cout << \"Verified \" << actual.size() << \" protocol constants\\n\";"
    )
    .unwrap();
    writeln!(out, "    return 0;").unwrap();
    writeln!(out, "}}").unwrap();
    out
}

fn find_repo_root() -> Result<PathBuf, String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot resolve repository root".to_owned())
}

fn run() -> Result<(), String> {
    let mut check_only = false;
    for arg in env::args().skip(1) {
        match arg.as_str() {
            "--check" => check_only = true,
            "--help" | "-h" => {
                println!("Usage: gen-protocol [--check]");
                return Ok(());
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let root = find_repo_root()?;
    let spec_path = root.join("protocol").join("shld_spec.toml");
    let source = fs::read_to_string(&spec_path)
        .map_err(|e| format!("failed to read {}: {e}", spec_path.display()))?;
    let doc = parse_spec_toml(&source)?;
    validate(&doc)?;

    let entries = golden_entries(&doc)?;
    let files = [
        (
            root.join("crates/shield-core/src/shld/isa.rs"),
            render_rust(&doc)?,
        ),
        (
            root.join("runtime-native/include/shld_isa.h"),
            render_cpp(&doc)?,
        ),
        (
            root.join("protocol/golden/isa_v1.txt"),
            render_golden(&entries),
        ),
        (
            root.join("crates/shield-core/tests/generated_protocol_golden.rs"),
            render_rust_test(&entries),
        ),
        (
            root.join("runtime-native/tests/generated_protocol_golden.cpp"),
            render_cpp_test(&entries),
        ),
    ];

    if check_only {
        let mut stale = Vec::new();
        for (path, expected) in &files {
            let current = fs::read_to_string(path).ok();
            if current.as_deref() != Some(expected.as_str()) {
                stale.push(path.strip_prefix(&root).unwrap_or(path).to_path_buf());
            }
        }
        if !stale.is_empty() {
            for path in stale {
                eprintln!("out of date: {}", path.display());
            }
            eprintln!("Run scripts/gen-protocol.sh to regenerate them.");
            return Err("protocol generated files are out of date".to_owned());
        }
        println!("Protocol generated files are current ({} files).", files.len());
        return Ok(());
    }

    for (path, content) in &files {
        let rel = path.strip_prefix(&root).unwrap_or(path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        if fs::read_to_string(path).ok().as_deref() == Some(content.as_str()) {
            println!("unchanged: {}", rel.display());
            continue;
        }
        fs::write(path, content).map_err(|e| e.to_string())?;
        println!("generated: {}", rel.display());
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("gen-protocol error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_and_strings() {
        let doc = parse_spec_toml(
            r#"
spec_version = 1
[sections]
vmp_isa = 0x0001 # inline comment
[bridge]
class_name = "com.shield.rt.VmpRuntime"
"#,
        )
        .unwrap();
        assert_eq!(doc.root_int("spec_version").unwrap(), 1);
        assert_eq!(lookup_int(doc.section("sections").unwrap(), "vmp_isa").unwrap(), 1);
        assert_eq!(
            lookup_str(doc.section("bridge").unwrap(), "class_name").unwrap(),
            "com.shield.rt.VmpRuntime"
        );
    }
}
