use super::*;

/// `inspect` output for an APK (section 7): structure, alignment,
/// payload, and signing summary as plain text.
pub fn inspect(bytes: &[u8]) -> Result<String, PipelineError> {
    let archive = ZipArchive::parse(bytes)?;
    let mut out = String::new();
    out.push_str(&format!("entries: {}\n", archive.entries.len()));
    let dex: Vec<&str> = archive
        .dex_entries()
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    out.push_str(&format!("dex: {}\n", dex.join(", ")));
    let abis = archive.native_abis();
    out.push_str(&format!(
        "abis: {}\n",
        if abis.is_empty() {
            "(none)".to_string()
        } else {
            abis.join(", ")
        }
    ));
    out.push_str(&format!(
        "signing_block: {}\n",
        if archive.signing_block.is_some() {
            "present"
        } else {
            "absent"
        }
    ));
    let violations = audit_alignment(&archive.entries);
    if violations.is_empty() {
        out.push_str("alignment: ok\n");
    } else {
        for violation in &violations {
            out.push_str(&format!(
                "alignment: {} data offset {} is not {}-byte aligned\n",
                violation.name, violation.data_offset, violation.required_alignment
            ));
        }
    }
    match archive.entry(SHIELD_DAT_PATH) {
        Some(entry) => {
            out.push_str(&format!(
                "payload: {} ({} bytes, {:?})\n",
                SHIELD_DAT_PATH, entry.uncompressed_size, entry.method
            ));
            if entry.method != CompressionMethod::Stored {
                out.push_str("warning: payload is not STORED; native mmap loading will fail\n");
            }
            let raw = &bytes[entry.data_range()];
            if entry.method == CompressionMethod::Stored {
                out.push_str(&inspect_shld_header(raw));
            }
        }
        None => out.push_str("payload: absent\n"),
    }
    for entry in &archive.entries {
        if let Some(abi) = shield_apk::zip_reader::native_lib_abi(&entry.name) {
            if shield_apk::align::is_64bit_abi(abi) && entry.method == CompressionMethod::Stored {
                let raw = &bytes[entry.data_range()];
                match audit_elf64(raw, entry.name.ends_with("/libshield.so")) {
                    Ok(findings) if findings.is_empty() => {
                        out.push_str(&format!("elf: {} ok\n", entry.name));
                    }
                    Ok(findings) => {
                        out.push_str(&format!(
                            "elf: {} {} finding(s): {:?}\n",
                            entry.name,
                            findings.len(),
                            findings
                        ));
                    }
                    Err(e) => out.push_str(&format!("elf: {} audit failed: {e}\n", entry.name)),
                }
            }
        }
    }
    Ok(out)
}

/// Summarize the plaintext SHLD header and section directory without
/// decrypting (inspect contract, section 7).
fn inspect_shld_header(raw: &[u8]) -> String {
    let mut out = String::new();
    if raw.len() < 32 || &raw[..4] != b"SHLD" {
        out.push_str("payload: not a SHLD container\n");
        return out;
    }
    let u16_at = |offset: usize| u16::from_le_bytes([raw[offset], raw[offset + 1]]);
    let u32_at = |offset: usize| {
        u32::from_le_bytes([
            raw[offset],
            raw[offset + 1],
            raw[offset + 2],
            raw[offset + 3],
        ])
    };
    let version = u16_at(4);
    let section_count = u16_at(8) as usize;
    out.push_str(&format!(
        "shld: version {version}, {section_count} section(s)\n"
    ));
    let mut encrypted_dex_sections = 0usize;
    for i in 0..section_count {
        let offset = 32 + i * 32;
        if offset + 32 > raw.len() {
            out.push_str("shld: section directory truncated\n");
            break;
        }
        if u16_at(offset) == isa::section::DEX_ENCRYPTED {
            encrypted_dex_sections += 1;
        }
        out.push_str(&format!(
            "shld: section type {:#06x} crypto {} offset {} raw_size {} enc_size {}\n",
            u16_at(offset),
            raw[offset + 2],
            u32_at(offset + 4),
            u32_at(offset + 8),
            u32_at(offset + 12),
        ));
    }
    if encrypted_dex_sections > 0 {
        out.push_str(&format!(
            "shld: encrypted dex section(s): {encrypted_dex_sections}\n"
        ));
    }
    out
}

/// `verify` output: signature and alignment verification summary.
pub fn verify(
    bytes: &[u8],
    expect_certificate_sha256: Option<&str>,
    strict_16kb: bool,
) -> Result<String, PipelineError> {
    let report = verify_apk(bytes, expect_certificate_sha256)?;
    let mut out = String::new();
    out.push_str(&format!("v2 signers: {}\n", report.v2_signers));
    out.push_str(&format!("v3 signers: {}\n", report.v3_signers));
    for digest in &report.leaf_certificate_sha256 {
        out.push_str(&format!("leaf certificate sha256: {digest}\n"));
    }
    if report.alignment_violations.is_empty() {
        out.push_str("alignment: ok\n");
    } else {
        for violation in &report.alignment_violations {
            out.push_str(&format!(
                "alignment: {} data offset {} is not {}-byte aligned\n",
                violation.name, violation.data_offset, violation.required_alignment
            ));
        }
        if strict_16kb {
            return Err(message(format!(
                "{} alignment violation(s) under --strict-16kb",
                report.alignment_violations.len()
            )));
        }
    }
    if strict_16kb {
        let archive = ZipArchive::parse(bytes)?;
        for entry in &archive.entries {
            if let Some(abi) = shield_apk::zip_reader::native_lib_abi(&entry.name) {
                if shield_apk::align::is_64bit_abi(abi) && entry.method == CompressionMethod::Stored
                {
                    let findings = audit_elf64(
                        &bytes[entry.data_range()],
                        entry.name.ends_with("/libshield.so"),
                    )?;
                    if !findings.is_empty() {
                        return Err(message(format!(
                            "{}: {} ELF 16 KB finding(s) under --strict-16kb: {:?}",
                            entry.name,
                            findings.len(),
                            findings
                        )));
                    }
                }
            }
        }
    }
    out.push_str("verify: ok\n");
    Ok(out)
}
