#![forbid(unsafe_code)]

use shield_core::crypto::KEY_SIZE;
use shield_core::shld::container::{encode_container, SectionInput, ShldHeader};
use shield_core::shld::isa;
use shield_core::shld::vmp::build_m1_1_golden_sections;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

fn parse_hex_key(hex: &str) -> Result<[u8; KEY_SIZE], String> {
    if hex.len() != KEY_SIZE * 2 {
        return Err(format!(
            "expected {} hex chars for 32-byte key, got {}",
            KEY_SIZE * 2,
            hex.len()
        ));
    }
    let mut key = [0u8; KEY_SIZE];
    for (idx, slot) in key.iter_mut().enumerate() {
        let pair = &hex[idx * 2..idx * 2 + 2];
        *slot = u8::from_str_radix(pair, 16)
            .map_err(|_| format!("invalid hex byte '{pair}' at offset {}", idx * 2))?;
    }
    Ok(key)
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        return Err(format!(
            "usage: {} <output-file> <64-hex-test-key>",
            args.first().map(String::as_str).unwrap_or("emit_golden")
        ));
    }

    let output_path = PathBuf::from(&args[1]);
    let key = parse_hex_key(&args[2])?;

    let base_nonce = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    let header = ShldHeader::new(base_nonce, *b"GOLD", 0, 1);

    let golden = build_m1_1_golden_sections(0x5348_4c44_0001_0001).map_err(|e| e.to_string())?;

    let sections = vec![
        SectionInput {
            section_type: isa::section::VMP_ISA,
            flags: 0,
            plaintext: golden.isa_bytes,
        },
        SectionInput {
            section_type: isa::section::VMP_POOLS,
            flags: 0,
            plaintext: golden.pools_bytes,
        },
        SectionInput {
            section_type: isa::section::VMP_METHODS,
            flags: 0,
            plaintext: golden.methods_bytes,
        },
    ];

    let payload = encode_container(header, &sections, &key).map_err(|e| e.to_string())?;
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    fs::write(&output_path, &payload).map_err(|e| e.to_string())?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("emit_golden error: {err}");
            ExitCode::FAILURE
        }
    }
}
