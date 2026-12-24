use super::crypto::{derive_payload_key, vmp_section};
use super::*;
use shield_apk::keystore::load_pem;
use shield_apk::zip_writer::{write_zip, WriteEntry};

// Test-only signing fixtures shared with shield-apk. Never use
// for real signing.
const TEST_CERT_PEM: &str = include_str!("../../../shield-apk/src/test_fixtures/cert.pem.txt");
const TEST_KEY_PEM: &str = include_str!("../../../shield-apk/src/test_fixtures/key_pkcs8.pem.txt");

fn uleb(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Hand-built minimal DEX: `com.example.Calc` with static
/// `add(II)I` and instance `twice(I)I`. Constructed byte-wise
/// because the model constructor is crate-private to shield-dex;
/// the pipeline parses it exactly like a real input.
fn fixture_dex() -> Vec<u8> {
    fixture_dex_with_descriptor("Lcom/example/Calc;")
}

fn fixture_dex_with_descriptor(descriptor: &str) -> Vec<u8> {
    fixture_dex_with_superclass(descriptor, None)
}

fn fixture_dex_with_superclass(descriptor: &str, superclass: Option<&str>) -> Vec<u8> {
    // DEX requires string_ids sorted; sort explicitly and
    // resolve every index by lookup so arbitrary test
    // descriptors cannot produce an illegal DEX.
    let mut strings: Vec<&str> = vec!["I", "II", "III", descriptor, "add", "twice"];
    if let Some(superclass) = superclass {
        strings.push(superclass);
    }
    strings.sort_unstable();
    strings.dedup();
    let string_idx = |value: &str| strings.iter().position(|s| *s == value).unwrap() as u32;
    // type_ids sorted by descriptor.
    let mut types: Vec<&str> = vec!["I", descriptor];
    if let Some(superclass) = superclass {
        types.push(superclass);
    }
    types.sort_unstable();
    types.dedup();
    let type_idx = |value: &str| types.iter().position(|t| *t == value).unwrap() as u32;
    let header_size = 0x70usize;
    let string_ids_off = header_size;
    let type_ids_off = string_ids_off + strings.len() * 4;
    let type_count = types.len();
    let proto_ids_off = type_ids_off + type_count * 4;
    let method_ids_off = proto_ids_off + 2 * 12;
    let class_defs_off = method_ids_off + 2 * 8;
    let data_off = class_defs_off + 32;

    let mut data: Vec<u8> = Vec::new();
    let mut string_data_offsets = Vec::new();
    for value in &strings {
        string_data_offsets.push(data_off + data.len());
        uleb(&mut data, value.len() as u32);
        data.extend_from_slice(value.as_bytes());
        data.push(0);
    }
    let align4 = |data: &mut Vec<u8>| {
        while !(data_off + data.len()).is_multiple_of(4) {
            data.push(0);
        }
    };
    align4(&mut data);
    let params_i_off = data_off + data.len();
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&(type_idx("I") as u16).to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    let params_ii_off = data_off + data.len();
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&(type_idx("I") as u16).to_le_bytes());
    data.extend_from_slice(&(type_idx("I") as u16).to_le_bytes());

    let code_item = |registers: u16, ins: u16, insns: &[u16]| {
        let mut out = Vec::new();
        out.extend_from_slice(&registers.to_le_bytes());
        out.extend_from_slice(&ins.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(insns.len() as u32).to_le_bytes());
        for unit in insns {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    };
    align4(&mut data);
    let add_code_off = data_off + data.len();
    data.extend_from_slice(&code_item(4, 2, &[0x0090, 0x0302, 0x000f]));
    align4(&mut data);
    let twice_code_off = data_off + data.len();
    data.extend_from_slice(&code_item(2, 2, &[0x0090, 0x0101, 0x000f]));

    // class_data: 1 direct (add), 1 virtual (twice);
    // method_ids sorted by name, so add=0, twice=1.
    let class_data_off = data_off + data.len();
    uleb(&mut data, 0);
    uleb(&mut data, 0);
    uleb(&mut data, 1);
    uleb(&mut data, 1);
    uleb(&mut data, 0);
    uleb(&mut data, 0x9);
    uleb(&mut data, add_code_off as u32);
    uleb(&mut data, 1);
    uleb(&mut data, 0x1);
    uleb(&mut data, twice_code_off as u32);

    align4(&mut data);
    let map_off = data_off + data.len();
    let map_entries: [(u16, u32, u32); 8] = [
        (0x0000, 1, 0),
        (0x0001, strings.len() as u32, string_ids_off as u32),
        (0x0002, type_count as u32, type_ids_off as u32),
        (0x0003, 2, proto_ids_off as u32),
        (0x0005, 2, method_ids_off as u32),
        (0x0006, 1, class_defs_off as u32),
        (0x1001, 2, params_i_off as u32),
        (0x2002, strings.len() as u32, string_data_offsets[0] as u32),
    ];
    data.extend_from_slice(&(map_entries.len() as u32).to_le_bytes());
    for (type_code, size, offset) in map_entries {
        data.extend_from_slice(&type_code.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&size.to_le_bytes());
        data.extend_from_slice(&offset.to_le_bytes());
    }

    let file_size = data_off + data.len();
    let mut out = vec![0u8; header_size];
    out[..8].copy_from_slice(b"dex\n035\0");
    let put_u32 = |out: &mut Vec<u8>, offset: usize, value: u32| {
        out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    put_u32(&mut out, 32, file_size as u32);
    put_u32(&mut out, 36, header_size as u32);
    put_u32(&mut out, 40, 0x1234_5678);
    put_u32(&mut out, 52, map_off as u32);
    put_u32(&mut out, 56, strings.len() as u32);
    put_u32(&mut out, 60, string_ids_off as u32);
    put_u32(&mut out, 64, type_count as u32);
    put_u32(&mut out, 68, type_ids_off as u32);
    put_u32(&mut out, 72, 2);
    put_u32(&mut out, 76, proto_ids_off as u32);
    put_u32(&mut out, 80, 0);
    put_u32(&mut out, 84, 0);
    put_u32(&mut out, 88, 2);
    put_u32(&mut out, 92, method_ids_off as u32);
    put_u32(&mut out, 96, 1);
    put_u32(&mut out, 100, class_defs_off as u32);
    put_u32(&mut out, 104, data.len() as u32);
    put_u32(&mut out, 108, data_off as u32);

    for offset in &string_data_offsets {
        out.extend_from_slice(&(*offset as u32).to_le_bytes());
    }
    for ty in &types {
        out.extend_from_slice(&string_idx(ty).to_le_bytes());
    }
    // proto_ids sorted: (I)I shorty II, then (II)I shorty III.
    out.extend_from_slice(&string_idx("II").to_le_bytes());
    out.extend_from_slice(&type_idx("I").to_le_bytes());
    out.extend_from_slice(&(params_i_off as u32).to_le_bytes());
    out.extend_from_slice(&string_idx("III").to_le_bytes());
    out.extend_from_slice(&type_idx("I").to_le_bytes());
    out.extend_from_slice(&(params_ii_off as u32).to_le_bytes());
    // method_ids sorted by name: add (proto 1), twice (proto 0).
    out.extend_from_slice(&(type_idx(descriptor) as u16).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&string_idx("add").to_le_bytes());
    out.extend_from_slice(&(type_idx(descriptor) as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&string_idx("twice").to_le_bytes());
    // class_def: public, optional superclass, no interfaces.
    out.extend_from_slice(&type_idx(descriptor).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&superclass.map_or(0xffff_ffff, type_idx).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(class_data_off as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&data);
    assert_eq!(out.len(), file_size);

    let signature = shield_dex::header::sha1(&out[32..]);
    out[12..32].copy_from_slice(&signature);
    let checksum = shield_dex::header::adler32(&out[12..]);
    out[8..12].copy_from_slice(&checksum.to_le_bytes());
    out
}

fn fixture_apk() -> Vec<u8> {
    write_zip(&[
        WriteEntry::new(
            "AndroidManifest.xml",
            CompressionMethod::Deflated,
            [3, 0, 8, 0].repeat(16),
        ),
        WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
        WriteEntry::new(
            "resources.arsc",
            CompressionMethod::Stored,
            [2, 0, 12, 0].repeat(16),
        ),
    ])
    .unwrap()
}

#[test]
fn protect_end_to_end() {
    let config =
        Config::parse("version: 1\nvmp:\n  rules:\n    include:\n      - com.example.Calc#*\n")
            .unwrap();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let options = ProtectOptions {
        config: &config,
        r8_mapping: None,
        signing_key: &key,
        bridge_dex: None,
        native_libraries: fixture_native_libraries(),
        seed: Some(42),
    };
    let (signed, report) = protect(&fixture_apk(), &options).unwrap();
    assert_eq!(report.protected.len(), 2);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert!(report.payload_injected);
    assert_eq!(report.protected[0].method_name, "add");
    assert_eq!(report.protected[1].method_name, "twice");
    // Default (zero) pepper must be disclosed in report warnings,
    // which CLI and GUI both surface.
    if super::crypto::private_pepper_digest() == [0u8; 32] {
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("default pepper in use")),
            "{:?}",
            report.warnings
        );
    }

    // Signed output verifies and inspects with a payload.
    let verify_text = verify(&signed, Some(&report.signer_certificate_sha256), false).unwrap();
    assert!(verify_text.contains("verify: ok"));
    let inspect_text = inspect(&signed).unwrap();
    assert!(
        inspect_text.contains("payload: assets/shield.dat"),
        "{inspect_text}"
    );
    assert!(inspect_text.contains("shld: version"), "{inspect_text}");

    // The rewritten DEX parses and both methods now carry stubs
    // (longer than the original 3-unit bodies).
    let workspace = ApkWorkspace::load(&signed).unwrap();
    let dex = DexFile::parse(&workspace.entry("classes.dex").unwrap().data).unwrap();
    let class_data = dex.class_data[0].as_ref().unwrap();
    for method in class_data
        .direct_methods
        .iter()
        .chain(class_data.virtual_methods.iter())
    {
        let code = method.code.as_ref().unwrap();
        assert!(code.insns.len() > 3, "stub expected, got {:?}", code.insns);
    }

    // Size accounting attributes every output byte.
    let sizes = &report.sizes;
    assert_eq!(sizes.output_bytes, signed.len() as u64);
    assert_eq!(
        sizes.output_dex_bytes
            + sizes.payload_bytes
            + sizes.injected_native_bytes
            + sizes.output_other_bytes
            + sizes.output_overhead_bytes,
        sizes.output_bytes
    );
    assert!(sizes.payload_bytes > 0);
    assert!(size_summary(&report).contains("size:"));
    assert!(report_json(&report).contains("\"sizes\""));

    // Coverage accounting: both defined methods selected and
    // virtualized, nothing skipped or left unselected.
    let cov = &report.coverage;
    assert_eq!(cov.total_methods, 2);
    assert_eq!(cov.selected_methods, 2);
    assert_eq!(cov.protected_methods, 2);
    assert_eq!(cov.skipped_methods, 0);
    assert_eq!(cov.not_selected_methods, 0);
    assert_eq!(cov.protected_percent_of_total(), 100.0);
    // Three buckets: no framework code in the fixture, both
    // own methods virtualized, none left plaintext.
    assert_eq!(cov.framework_methods, 0);
    assert_eq!(cov.own_methods, 2);
    assert_eq!(cov.own_virtualized_methods, 2);
    assert_eq!(cov.own_plaintext_methods, 0);
    assert_eq!(cov.own_virtualized_percent_of_own(), 100.0);
    assert!(coverage_summary(&report).contains("own virtualized 2/2"));
    assert!(report_json(&report).contains("\"own_plaintext_methods\": 0"));
    assert_eq!(cov.hotpath_excluded_methods, 0);
    assert!(coverage_summary(&report).contains("hotpath excluded 0"));
    assert!(report_json(&report).contains("\"hotpath_excluded_methods\": 0"));
    // Effective rules and per-rule hit counts are auditable.
    assert_eq!(report.include_rule_hits, vec![2]);
    assert!(report_json(&report).contains("\"rule_hits\": {\"include\": [2]"));
    assert_eq!(cov.per_dex.len(), 1);
    assert_eq!(cov.per_dex[0].dex_entry, "classes.dex");
    assert!(coverage_summary(&report).contains("virtualized 2/2"));
    assert!(rules_summary(&report).contains("rules ("));
    assert!(rules_summary(&report).contains("include ["));
    assert!(rules_summary(&report).contains("exclude ["));
    let json = report_json(&report);
    assert!(json.contains("\"coverage\""));
    assert!(json.contains("\"per_dex\""));

    // Report and mapping render the protected methods.
    assert!(report_json(&report).contains("\"method_id\": 0"));
    assert!(mapping_text(&report).contains("com.example.Calc#add(II)I"));

    // Same seed, same input: deterministic layout, but the per-APK
    // master key is always CSPRNG-generated, so payload bytes differ
    // between runs while both outputs verify.
    let (signed_again, report_again) = protect(&fixture_apk(), &options).unwrap();
    assert_ne!(signed, signed_again);
    assert_eq!(report.protected.len(), report_again.protected.len());
    assert!(verify(&signed_again, None, false)
        .unwrap()
        .contains("verify: ok"));
}

/// DEX whose `method_ids` table is already at the 65535 limit:
/// same `Calc` class as [`fixture_dex`], plus filler method
/// references so stub injection cannot add bridge symbols.
fn overflow_dex() -> Vec<u8> {
    let filler = 65_535 - 2;
    let mut strings: Vec<String> = vec![
        "I".into(),
        "II".into(),
        "III".into(),
        "Lcom/example/Calc;".into(),
        "add".into(),
        "twice".into(),
    ];
    for i in 0..filler {
        strings.push(format!("f{i:05}"));
    }
    strings.sort();
    let string_positions: std::collections::HashMap<&str, u32> = strings
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_str(), i as u32))
        .collect();
    let string_idx = |value: &str| string_positions[value];
    // Method names in table order: add, f00000.., twice.
    let mut method_names: Vec<String> = vec!["add".into()];
    for i in 0..filler {
        method_names.push(format!("f{i:05}"));
    }
    method_names.push("twice".into());
    let method_count = method_names.len();

    let header_size = 0x70usize;
    let string_ids_off = header_size;
    let type_ids_off = string_ids_off + strings.len() * 4;
    let proto_ids_off = type_ids_off + 2 * 4;
    let method_ids_off = proto_ids_off + 2 * 12;
    let class_defs_off = method_ids_off + method_count * 8;
    let data_off = class_defs_off + 32;

    let mut data: Vec<u8> = Vec::new();
    let mut string_data_offsets = Vec::new();
    for value in &strings {
        string_data_offsets.push(data_off + data.len());
        uleb(&mut data, value.len() as u32);
        data.extend_from_slice(value.as_bytes());
        data.push(0);
    }
    let align4 = |data: &mut Vec<u8>| {
        while !(data_off + data.len()).is_multiple_of(4) {
            data.push(0);
        }
    };
    align4(&mut data);
    let params_i_off = data_off + data.len();
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    let params_ii_off = data_off + data.len();
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    let code_item = |registers: u16, ins: u16, insns: &[u16]| {
        let mut out = Vec::new();
        out.extend_from_slice(&registers.to_le_bytes());
        out.extend_from_slice(&ins.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(insns.len() as u32).to_le_bytes());
        for unit in insns {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    };
    align4(&mut data);
    let add_code_off = data_off + data.len();
    data.extend_from_slice(&code_item(4, 2, &[0x0090, 0x0302, 0x000f]));
    align4(&mut data);
    let twice_code_off = data_off + data.len();
    data.extend_from_slice(&code_item(2, 2, &[0x0090, 0x0101, 0x000f]));
    let class_data_off = data_off + data.len();
    uleb(&mut data, 0);
    uleb(&mut data, 0);
    uleb(&mut data, 1);
    uleb(&mut data, 1);
    uleb(&mut data, 0); // add = method 0
    uleb(&mut data, 0x9);
    uleb(&mut data, add_code_off as u32);
    uleb(&mut data, (method_count - 1) as u32); // twice = last method
    uleb(&mut data, 0x1);
    uleb(&mut data, twice_code_off as u32);
    align4(&mut data);
    let map_off = data_off + data.len();
    let map_entries: [(u16, u32, u32); 8] = [
        (0x0000, 1, 0),
        (0x0001, strings.len() as u32, string_ids_off as u32),
        (0x0002, 2, type_ids_off as u32),
        (0x0003, 2, proto_ids_off as u32),
        (0x0005, method_count as u32, method_ids_off as u32),
        (0x0006, 1, class_defs_off as u32),
        (0x1001, 2, params_i_off as u32),
        (0x2002, strings.len() as u32, string_data_offsets[0] as u32),
    ];
    data.extend_from_slice(&(map_entries.len() as u32).to_le_bytes());
    for (type_code, size, offset) in map_entries {
        data.extend_from_slice(&type_code.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&size.to_le_bytes());
        data.extend_from_slice(&offset.to_le_bytes());
    }
    let file_size = data_off + data.len();
    let mut out = vec![0u8; header_size];
    out[..8].copy_from_slice(b"dex\n035\0");
    let put_u32 = |out: &mut Vec<u8>, offset: usize, value: u32| {
        out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    put_u32(&mut out, 32, file_size as u32);
    put_u32(&mut out, 36, header_size as u32);
    put_u32(&mut out, 40, 0x1234_5678);
    put_u32(&mut out, 52, map_off as u32);
    put_u32(&mut out, 56, strings.len() as u32);
    put_u32(&mut out, 60, string_ids_off as u32);
    put_u32(&mut out, 64, 2);
    put_u32(&mut out, 68, type_ids_off as u32);
    put_u32(&mut out, 72, 2);
    put_u32(&mut out, 76, proto_ids_off as u32);
    put_u32(&mut out, 88, method_count as u32);
    put_u32(&mut out, 92, method_ids_off as u32);
    put_u32(&mut out, 96, 1);
    put_u32(&mut out, 100, class_defs_off as u32);
    put_u32(&mut out, 104, data.len() as u32);
    put_u32(&mut out, 108, data_off as u32);
    for offset in &string_data_offsets {
        out.extend_from_slice(&(*offset as u32).to_le_bytes());
    }
    out.extend_from_slice(&string_idx("I").to_le_bytes());
    out.extend_from_slice(&string_idx("Lcom/example/Calc;").to_le_bytes());
    out.extend_from_slice(&string_idx("II").to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(params_i_off as u32).to_le_bytes());
    out.extend_from_slice(&string_idx("III").to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(params_ii_off as u32).to_le_bytes());
    for (i, name) in method_names.iter().enumerate() {
        out.extend_from_slice(&1u16.to_le_bytes()); // class Calc
        let proto_idx: u16 = if name == "add" { 1 } else { 0 };
        out.extend_from_slice(&proto_idx.to_le_bytes());
        out.extend_from_slice(&string_idx(name).to_le_bytes());
        let _ = i;
    }
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(class_data_off as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&data);
    assert_eq!(out.len(), file_size);
    let signature = shield_dex::header::sha1(&out[32..]);
    out[12..32].copy_from_slice(&signature);
    let checksum = shield_dex::header::adler32(&out[12..]);
    out[8..12].copy_from_slice(&checksum.to_le_bytes());
    out
}

#[test]
fn protect_skips_overflow_dex_and_continues() {
    // classes2.dex is at the method_ids limit: it is skipped
    // wholesale with counts in the report, classes.dex is still
    // protected, and the APK is produced and verifies.
    let apk = write_zip(&[
        WriteEntry::new(
            "AndroidManifest.xml",
            CompressionMethod::Deflated,
            [3, 0, 8, 0].repeat(16),
        ),
        WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
        WriteEntry::new("classes2.dex", CompressionMethod::Deflated, overflow_dex()),
        WriteEntry::new(
            "resources.arsc",
            CompressionMethod::Stored,
            [2, 0, 12, 0].repeat(16),
        ),
    ])
    .unwrap();
    let config =
        Config::parse("version: 1\nvmp:\n  rules:\n    include:\n      - com.example.Calc#*\n")
            .unwrap();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let options = ProtectOptions {
        config: &config,
        r8_mapping: None,
        signing_key: &key,
        bridge_dex: None,
        native_libraries: fixture_native_libraries(),
        seed: Some(42),
    };
    let (signed, report) = protect(&apk, &options).unwrap();
    assert_eq!(report.protected.len(), 2);
    assert!(report
        .protected
        .iter()
        .all(|m| m.dex_entry == "classes.dex"));
    assert_eq!(report.skipped.len(), 2);
    assert!(report
        .skipped
        .iter()
        .all(|m| m.dex_entry == "classes2.dex" && m.reason == SkipReason::DexIndexOverflow));
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("classes2.dex") && w.contains("method_ids has 65535 entries")),
        "{:?}",
        report.warnings
    );
    assert!(report_json(&report).contains("DEX_INDEX_OVERFLOW"));
    // Coverage: 4 defined, 4 selected, 2 virtualized, 2
    // skipped for index overflow in classes2.dex only.
    let cov = &report.coverage;
    assert_eq!(cov.total_methods, 4);
    assert_eq!(cov.selected_methods, 4);
    assert_eq!(cov.protected_methods, 2);
    assert_eq!(cov.skipped_methods, 2);
    assert_eq!(cov.protected_percent_of_total(), 50.0);
    assert_eq!(cov.skip_reasons.len(), 1);
    assert_eq!(cov.skip_reasons[0].reason, "DEX_INDEX_OVERFLOW");
    assert_eq!(cov.skip_reasons[0].count, 2);
    assert_eq!(cov.skip_reasons[0].examples.len(), 2);
    assert_eq!(cov.per_dex.len(), 2);
    assert_eq!(cov.per_dex[1].dex_entry, "classes2.dex");
    assert_eq!(cov.per_dex[1].skipped_methods, 2);
    assert!(coverage_summary(&report).contains("DEX_INDEX_OVERFLOW 2"));
    assert!(verify(&signed, None, false).unwrap().contains("verify: ok"));
}

/// DEX whose string table exceeds 64K entries: a retained
/// constructor const-strings the entry at index 65535, and a
/// virtualizable method const-strings 200 early entries.
/// Bridge-symbol injection alone pushes the retained operand
/// past the 21c limit; reclaiming the strings only the
/// virtualized code references pulls it back under.
fn string_overflow_dex() -> Vec<u8> {
    use shield_dex::header::{DexHeader, ENDIAN_TAG, HEADER_SIZE, NO_INDEX};
    use shield_dex::model::{
        ClassData, ClassDef, CodeItem, EncodedMethod, MethodId, ProtoId, StringId, TypeId,
    };
    let mut values: Vec<String> = [
        "<init>",
        "I",
        "Lcom/example/Calc;",
        "Ljava/lang/Object;",
        "V",
        "add",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    values.extend((0..65_540).map(|i| format!("s{i:06}")));
    let strings: Vec<StringId> = values
        .iter()
        .map(|value| StringId {
            data_offset: 0,
            utf16_size: value.len() as u32,
            mutf8: value.as_bytes().to_vec(),
            value: value.clone(),
        })
        .collect();
    // Fillers start at index 6; the retained operand is 65535.
    let target = 65_535u16;
    let mut add_insns: Vec<u16> = Vec::new();
    for i in 0..200u16 {
        add_insns.extend_from_slice(&[0x001a, 6 + i]); // const-string v0, filler
    }
    add_insns.extend_from_slice(&[0x1012, 0x000f]); // const/4 v0, 1; return v0
    let code = |registers_size, ins_size, insns| CodeItem {
        registers_size,
        ins_size,
        outs_size: 0,
        debug_info_off: 0,
        debug_info: None,
        insns,
        tries: vec![],
        handlers: vec![],
    };
    let dex = DexFile::new(
        DexHeader {
            version: 35,
            checksum: 0,
            signature: [0; 20],
            file_size: 0,
            header_size: HEADER_SIZE as u32,
            endian_tag: ENDIAN_TAG,
            link_size: 0,
            link_off: 0,
            map_off: 0,
            string_ids_size: 0,
            string_ids_off: 0,
            type_ids_size: 0,
            type_ids_off: 0,
            proto_ids_size: 0,
            proto_ids_off: 0,
            field_ids_size: 0,
            field_ids_off: 0,
            method_ids_size: 0,
            method_ids_off: 0,
            class_defs_size: 0,
            class_defs_off: 0,
            data_size: 0,
            data_off: 0,
        },
        vec![],
        strings,
        vec![
            TypeId { descriptor_idx: 1 },
            TypeId { descriptor_idx: 2 },
            TypeId { descriptor_idx: 3 },
            TypeId { descriptor_idx: 4 },
        ],
        vec![
            ProtoId {
                shorty_idx: 1,
                return_type_idx: 0,
                parameters_off: 0,
                parameters: vec![],
            },
            ProtoId {
                shorty_idx: 4,
                return_type_idx: 3,
                parameters_off: 0,
                parameters: vec![],
            },
        ],
        vec![],
        vec![
            MethodId {
                class_idx: 1,
                proto_idx: 1,
                name_idx: 0,
            },
            MethodId {
                class_idx: 1,
                proto_idx: 0,
                name_idx: 5,
            },
        ],
        vec![ClassDef {
            class_idx: 1,
            access_flags: 0x1,
            superclass_idx: 2,
            interfaces_off: 0,
            interfaces: vec![],
            source_file_idx: NO_INDEX,
            annotations_off: 0,
            class_data_off: 1,
            static_values_off: 0,
            static_values: None,
        }],
        vec![Some(ClassData {
            static_fields: vec![],
            instance_fields: vec![],
            direct_methods: vec![
                EncodedMethod {
                    method_idx: 0,
                    access_flags: 0x1_0001,
                    code_off: 1,
                    code: Some(code(1, 1, vec![0x001a, target, 0x000e])),
                },
                EncodedMethod {
                    method_idx: 1,
                    access_flags: 0x9,
                    code_off: 1,
                    code: Some(code(1, 0, add_insns)),
                },
            ],
            virtual_methods: vec![],
        })],
        vec![None],
        vec![],
        vec![],
        vec![],
    );
    write_dex(&dex).unwrap()
}

#[test]
fn protect_recovers_string_overflow_dex_by_reclaiming_strings() {
    // classes2.dex has >64K strings and a retained const-string
    // operand at the 21c boundary: bridge injection alone
    // overflows it, reclaiming strings only virtualized code
    // references recovers the DEX instead of skipping it whole.
    let apk = write_zip(&[
        WriteEntry::new(
            "AndroidManifest.xml",
            CompressionMethod::Deflated,
            [3, 0, 8, 0].repeat(16),
        ),
        WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
        WriteEntry::new(
            "classes2.dex",
            CompressionMethod::Deflated,
            string_overflow_dex(),
        ),
    ])
    .unwrap();
    let config =
        Config::parse("version: 1\nvmp:\n  rules:\n    include:\n      - com.example.Calc#*\n")
            .unwrap();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let options = ProtectOptions {
        config: &config,
        r8_mapping: None,
        signing_key: &key,
        bridge_dex: None,
        native_libraries: fixture_native_libraries(),
        seed: Some(42),
    };
    let (signed, report) = protect(&apk, &options).unwrap();
    assert!(
        report
            .protected
            .iter()
            .any(|m| m.dex_entry == "classes2.dex" && m.method_name == "add"),
        "protected: {:?}, warnings: {:?}",
        report.protected,
        report.warnings
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("classes2.dex") && w.contains("index overflow recovered")),
        "{:?}",
        report.warnings
    );
    assert!(verify(&signed, None, false).unwrap().contains("verify: ok"));
}

fn manifest_with_package(package: &str) -> Vec<u8> {
    let strings = ["manifest", "package", package];
    let mut pool_data = Vec::new();
    let mut offsets = Vec::new();
    for s in &strings {
        offsets.push(pool_data.len() as u32);
        pool_data.push(s.chars().count() as u8);
        pool_data.push(s.len() as u8);
        pool_data.extend_from_slice(s.as_bytes());
        pool_data.push(0);
    }
    while !pool_data.len().is_multiple_of(4) {
        pool_data.push(0);
    }
    let strings_start = 28 + offsets.len() * 4;
    let pool_size = strings_start + pool_data.len();
    let mut pool = Vec::new();
    pool.extend_from_slice(&0x0001u16.to_le_bytes()); // CHUNK_STRING_POOL
    pool.extend_from_slice(&28u16.to_le_bytes());
    pool.extend_from_slice(&(pool_size as u32).to_le_bytes());
    pool.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes());
    pool.extend_from_slice(&(1u32 << 8).to_le_bytes()); // UTF8
    pool.extend_from_slice(&(strings_start as u32).to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes());
    for offset in &offsets {
        pool.extend_from_slice(&offset.to_le_bytes());
    }
    pool.extend_from_slice(&pool_data);

    let mut element = Vec::new();
    element.extend_from_slice(&0x0102u16.to_le_bytes()); // CHUNK_START_ELEMENT
    element.extend_from_slice(&16u16.to_le_bytes());
    element.extend_from_slice(&(16u32 + 20 + 20).to_le_bytes());
    element.extend_from_slice(&0u32.to_le_bytes());
    element.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    element.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    element.extend_from_slice(&0u32.to_le_bytes());
    element.extend_from_slice(&20u16.to_le_bytes());
    element.extend_from_slice(&20u16.to_le_bytes());
    element.extend_from_slice(&1u16.to_le_bytes());
    element.extend_from_slice(&0u16.to_le_bytes());
    element.extend_from_slice(&0u16.to_le_bytes());
    element.extend_from_slice(&0u16.to_le_bytes());
    element.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    element.extend_from_slice(&1u32.to_le_bytes());
    element.extend_from_slice(&2u32.to_le_bytes());
    element.extend_from_slice(&8u16.to_le_bytes());
    element.push(0);
    element.push(0x03); // TYPE_STRING
    element.extend_from_slice(&2u32.to_le_bytes());

    let total = 8 + pool.len() + element.len();
    let mut out = Vec::new();
    out.extend_from_slice(&0x0003u16.to_le_bytes()); // CHUNK_XML
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&pool);
    out.extend_from_slice(&element);
    out
}

fn fixture_apk_with_package(package: &str) -> Vec<u8> {
    write_zip(&[
        WriteEntry::new(
            "AndroidManifest.xml",
            CompressionMethod::Deflated,
            manifest_with_package(package),
        ),
        WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
        WriteEntry::new(
            "resources.arsc",
            CompressionMethod::Stored,
            [2, 0, 12, 0].repeat(16),
        ),
    ])
    .unwrap()
}

#[test]
fn protect_with_default_rules_from_package() {
    // No config file: default `core` scope derives from the
    // manifest package (fixture classes live in com.example).
    let config = Config::default();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let options = ProtectOptions {
        config: &config,
        r8_mapping: None,
        signing_key: &key,
        bridge_dex: None,
        native_libraries: fixture_native_libraries(),
        seed: Some(42),
    };
    let (_signed, report) = protect(&fixture_apk_with_package("com.example"), &options).unwrap();
    assert_eq!(report.protected.len(), 2);
    assert_eq!(report.rules_source, "default");
    assert_eq!(report.scope, "core");
    assert_eq!(report.include_rules, vec!["com.example.*#*(*)"]);
    assert!(report.exclude_rules.is_empty());
    assert!(rules_summary(&report)
        .contains("rules (default, scope=core): include [com.example.*#*(*)]"));
    assert!(report_json(&report).contains("\"rules_source\": \"default\""));
    assert!(report_json(&report).contains("\"scope\": \"core\""));
}

#[test]
fn scope_auto_excludes_generated_and_reports_zero_hit_and_package_drift() {
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let make_opts = |config| ProtectOptions {
        config,
        r8_mapping: None,
        signing_key: &key,
        bridge_dex: None,
        native_libraries: fixture_native_libraries(),
        seed: Some(9),
    };

    // Package drift warning when manifest package doesn't match com.example.Calc
    let default_cfg = Config::default();
    let (_signed, drift_report) = protect(
        &fixture_apk_with_package("com.other.pkg"),
        &make_opts(&default_cfg),
    )
    .unwrap();
    assert!(drift_report.protected.is_empty());
    assert!(drift_report.warnings.iter().any(|w| w
        .contains("manifest package \"com.other.pkg\" matched 0 methods")
        && w.contains("com.example (1)")));

    // scope=all with no rules selects com.example.Calc even with com.other.pkg manifest
    let mut all_cfg = Config::default();
    all_cfg
        .apply_cli_overrides(Some(Scope::All), &[], &[])
        .unwrap();
    let (_signed, all_report) = protect(
        &fixture_apk_with_package("com.other.pkg"),
        &make_opts(&all_cfg),
    )
    .unwrap();
    assert_eq!(all_report.scope, "all");
    assert_eq!(all_report.protected.len(), 2);

    // Zero-hit user include and exclude rules produce warnings
    let zero_cfg = Config::parse(
            "version: 1\nvmp:\n  scope: all\n  skipTrivial: false\n  rules:\n    include:\n      - com.example.Calc#*\n      - com.example.Ghost#*\n    exclude:\n      - com.example.MissingExclude#*\n",
        )
        .unwrap();
    let (_signed, zero_report) = protect(
        &fixture_apk_with_package("com.example"),
        &make_opts(&zero_cfg),
    )
    .unwrap();
    assert_eq!(zero_report.protected.len(), 2);
    assert!(zero_report
        .warnings
        .iter()
        .any(|w| w.contains("include rule \"com.example.Ghost#*(*)\" matched 0 methods")));
    assert!(zero_report
        .warnings
        .iter()
        .any(|w| w.contains("exclude rule \"com.example.MissingExclude#*(*)\" matched 0 methods")));
}

#[test]
fn scope_core_auto_excludes_activity_subclass_and_generated_glue_while_app_keeps_them() {
    // Build a 1-class DEX with `com.example.MainActivity` extending `android.app.Activity`
    // (using a minimal hand-assembled DEX derived from fixture_dex layout) -> actually let's
    // rename `Lcom/example/Calc;` in a clean DEX builder or test with `BuildConfig`:
    // `overflow_dex` / `fixture_dex` puts `Lcom/example/Calc;` (len 18); `Lcom/example/R;`
    // has a different length so we build a small 2-type DEX with `BuildConfig` or `Activity`
    // superclass directly.
    let mut strings: Vec<String> = vec![
        "I".into(),
        "II".into(),
        "III".into(),
        "Landroid/app/Activity;".into(),
        "Lcom/example/MainActivity;".into(),
        "add".into(),
        "twice".into(),
    ];
    strings.sort();
    let pos: std::collections::HashMap<&str, u32> = strings
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_str(), i as u32))
        .collect();
    let sid = |s: &str| pos[s];
    let header_size = 0x70usize;
    let string_ids_off = header_size;
    let type_ids_off = string_ids_off + strings.len() * 4;
    let proto_ids_off = type_ids_off + 3 * 4;
    let method_ids_off = proto_ids_off + 2 * 12;
    let class_defs_off = method_ids_off + 2 * 8;
    let data_off = class_defs_off + 32;

    let mut data: Vec<u8> = Vec::new();
    let mut string_offs = Vec::new();
    for s in &strings {
        string_offs.push(data_off + data.len());
        uleb(&mut data, s.len() as u32);
        data.extend_from_slice(s.as_bytes());
        data.push(0);
    }
    let align4 = |d: &mut Vec<u8>| {
        while !(data_off + d.len()).is_multiple_of(4) {
            d.push(0);
        }
    };
    align4(&mut data);
    let params_i_off = data_off + data.len();
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes()); // type 0 = I
    align4(&mut data);
    let params_ii_off = data_off + data.len();
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());

    let write_code = |d: &mut Vec<u8>, regs: u16, ins: u16, insns: &[u16]| {
        align4(d);
        let off = data_off + d.len();
        d.extend_from_slice(&regs.to_le_bytes());
        d.extend_from_slice(&ins.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&(insns.len() as u32).to_le_bytes());
        for u in insns {
            d.extend_from_slice(&u.to_le_bytes());
        }
        off
    };
    let add_code_off = write_code(&mut data, 3, 2, &[0x0190, 0x0200, 0x000f]);
    let twice_code_off = write_code(&mut data, 2, 2, &[0x11b0, 0x010f]);

    let class_data_off = data_off + data.len();
    uleb(&mut data, 0);
    uleb(&mut data, 0);
    uleb(&mut data, 1);
    uleb(&mut data, 1);
    uleb(&mut data, 0);
    uleb(&mut data, 0x9);
    uleb(&mut data, add_code_off as u32);
    uleb(&mut data, 1);
    uleb(&mut data, 0x1);
    uleb(&mut data, twice_code_off as u32);

    align4(&mut data);
    let map_off = data_off + data.len();
    let map_entries: [(u16, u32, u32); 8] = [
        (0x0000, 1, 0),
        (0x0001, strings.len() as u32, string_ids_off as u32),
        (0x0002, 3, type_ids_off as u32),
        (0x0003, 2, proto_ids_off as u32),
        (0x0005, 2, method_ids_off as u32),
        (0x0006, 1, class_defs_off as u32),
        (0x1001, 2, params_i_off as u32),
        (0x2002, strings.len() as u32, string_offs[0] as u32),
    ];
    data.extend_from_slice(&(map_entries.len() as u32).to_le_bytes());
    for (tc, sz, off) in map_entries {
        data.extend_from_slice(&tc.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&sz.to_le_bytes());
        data.extend_from_slice(&off.to_le_bytes());
    }

    let file_size = data_off + data.len();
    let mut dex_bytes = vec![0u8; header_size];
    dex_bytes[..8].copy_from_slice(b"dex\n035\0");
    let put_u32 = |b: &mut Vec<u8>, o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    put_u32(&mut dex_bytes, 32, file_size as u32);
    put_u32(&mut dex_bytes, 36, header_size as u32);
    put_u32(&mut dex_bytes, 40, 0x1234_5678);
    put_u32(&mut dex_bytes, 52, map_off as u32);
    put_u32(&mut dex_bytes, 56, strings.len() as u32);
    put_u32(&mut dex_bytes, 60, string_ids_off as u32);
    put_u32(&mut dex_bytes, 64, 3);
    put_u32(&mut dex_bytes, 68, type_ids_off as u32);
    put_u32(&mut dex_bytes, 72, 2);
    put_u32(&mut dex_bytes, 76, proto_ids_off as u32);
    put_u32(&mut dex_bytes, 88, 2);
    put_u32(&mut dex_bytes, 92, method_ids_off as u32);
    put_u32(&mut dex_bytes, 96, 1);
    put_u32(&mut dex_bytes, 100, class_defs_off as u32);
    put_u32(&mut dex_bytes, 104, data.len() as u32);
    put_u32(&mut dex_bytes, 108, data_off as u32);
    for off in &string_offs {
        dex_bytes.extend_from_slice(&(*off as u32).to_le_bytes());
    }
    // type_ids: 0=I, 1=Landroid/app/Activity;, 2=Lcom/example/MainActivity;
    // Ensure ascending string_idx order (`I` < `Landroid/app/Activity;` < `Lcom/example/MainActivity;`).
    for t in [
        sid("I"),
        sid("Landroid/app/Activity;"),
        sid("Lcom/example/MainActivity;"),
    ] {
        dex_bytes.extend_from_slice(&t.to_le_bytes());
    }
    // proto_ids: (I)I then (II)I
    dex_bytes.extend_from_slice(&sid("II").to_le_bytes());
    dex_bytes.extend_from_slice(&0u32.to_le_bytes());
    dex_bytes.extend_from_slice(&(params_i_off as u32).to_le_bytes());
    dex_bytes.extend_from_slice(&sid("III").to_le_bytes());
    dex_bytes.extend_from_slice(&0u32.to_le_bytes());
    dex_bytes.extend_from_slice(&(params_ii_off as u32).to_le_bytes());
    // method_ids: add (proto 1), twice (proto 0) on type 2
    dex_bytes.extend_from_slice(&2u16.to_le_bytes());
    dex_bytes.extend_from_slice(&1u16.to_le_bytes());
    dex_bytes.extend_from_slice(&sid("add").to_le_bytes());
    dex_bytes.extend_from_slice(&2u16.to_le_bytes());
    dex_bytes.extend_from_slice(&0u16.to_le_bytes());
    dex_bytes.extend_from_slice(&sid("twice").to_le_bytes());
    // class_def: type 2, superclass type 1 (android.app.Activity)
    dex_bytes.extend_from_slice(&2u32.to_le_bytes());
    dex_bytes.extend_from_slice(&1u32.to_le_bytes());
    dex_bytes.extend_from_slice(&1u32.to_le_bytes());
    dex_bytes.extend_from_slice(&0u32.to_le_bytes());
    dex_bytes.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    dex_bytes.extend_from_slice(&0u32.to_le_bytes());
    dex_bytes.extend_from_slice(&(class_data_off as u32).to_le_bytes());
    dex_bytes.extend_from_slice(&0u32.to_le_bytes());
    dex_bytes.extend_from_slice(&data);
    let sig = shield_dex::header::sha1(&dex_bytes[32..]);
    dex_bytes[12..32].copy_from_slice(&sig);
    let csum = shield_dex::header::adler32(&dex_bytes[12..]);
    dex_bytes[8..12].copy_from_slice(&csum.to_le_bytes());

    let apk = write_zip(&[
        WriteEntry::new(
            "AndroidManifest.xml",
            CompressionMethod::Deflated,
            manifest_with_package("com.example"),
        ),
        WriteEntry::new("classes.dex", CompressionMethod::Deflated, dex_bytes),
    ])
    .unwrap();

    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let core_cfg = Config::default();
    let (_signed, core_rep) = protect(
        &apk,
        &ProtectOptions {
            config: &core_cfg,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: None,
            native_libraries: fixture_native_libraries(),
            seed: Some(11),
        },
    )
    .unwrap();
    assert!(core_rep.protected.is_empty());
    assert_eq!(core_rep.coverage.auto_excluded_methods, 2);
    assert!(report_json(&core_rep).contains("\"auto_excluded_methods\": 2"));

    let mut app_cfg = Config::default();
    app_cfg
        .apply_cli_overrides(Some(Scope::App), &[], &[])
        .unwrap();
    let (_signed, app_rep) = protect(
        &apk,
        &ProtectOptions {
            config: &app_cfg,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: None,
            native_libraries: fixture_native_libraries(),
            seed: Some(11),
        },
    )
    .unwrap();
    assert_eq!(app_rep.protected.len(), 2);
    assert_eq!(app_rep.coverage.auto_excluded_methods, 0);
}

#[test]
fn optimize_removes_dead_private_method_and_off_keeps_it() {
    // Fixture DEX with `twice` turned into an unreferenced
    // private static method; `add` stays public and selected.
    let mut dex = DexFile::parse(&fixture_dex()).unwrap();
    let data = dex.class_data[0].as_mut().unwrap();
    let mut twice = data.virtual_methods.remove(0);
    twice.access_flags = 0x0002 | 0x0008; // private static
    data.direct_methods.push(twice);
    data.direct_methods.sort_by_key(|m| m.method_idx);
    let dex_bytes = write_dex(&dex).unwrap();
    let apk = write_zip(&[
        WriteEntry::new(
            "AndroidManifest.xml",
            CompressionMethod::Deflated,
            manifest_with_package("com.example"),
        ),
        WriteEntry::new("classes.dex", CompressionMethod::Deflated, dex_bytes),
    ])
    .unwrap();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();

    for (cfg_text, expected_level, expect_removed) in [
            ("version: 1\noptimize: conservative\nvmp:\n  rules:\n    include:\n      - com.example.Calc#add(*)I\n", "conservative", 1usize),
            ("version: 1\noptimize: strict\nvmp:\n  rules:\n    include:\n      - com.example.Calc#add(*)I\n", "strict", 1usize),
            ("version: 1\noptimize: off\nvmp:\n  rules:\n    include:\n      - com.example.Calc#add(*)I\n", "off", 0usize),
            ("version: 1\nvmp:\n  rules:\n    include:\n      - com.example.Calc#add(*)I\n", "off", 0usize),
        ] {
            let config = Config::parse(cfg_text).unwrap();
            let options = ProtectOptions {
                config: &config,
                r8_mapping: None,
                signing_key: &key,
                bridge_dex: None,
                native_libraries: fixture_native_libraries(),
                seed: Some(7),
            };
            let (signed, report) = protect(&apk, &options).unwrap();
            assert_eq!(report.optimize.level, expected_level);
            assert_eq!(report.optimize.removed_methods.len(), expect_removed, "kept: {:?}", report.optimize.kept_reasons);
            assert!(report_json(&report).contains("\"optimize\""));
            assert!(optimize_summary(&report).contains("optimize:"));
            let workspace = ApkWorkspace::load(&signed).unwrap();
            let out_dex = DexFile::parse(&workspace.entry("classes.dex").unwrap().data).unwrap();
            let defined: usize = out_dex
                .class_data
                .iter()
                .flatten()
                .map(|d| d.direct_methods.len() + d.virtual_methods.len())
                .sum();
            assert_eq!(defined, 2 - expect_removed);
            if expect_removed == 1 {
                assert_eq!(report.optimize.removed_methods[0].method_name, "twice");
            }
        }
}

#[test]
fn protect_without_matches_still_signs() {
    let config =
        Config::parse("vmp:\n  rules:\n    include:\n      - com.example.Missing#*\n").unwrap();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let options = ProtectOptions {
        config: &config,
        r8_mapping: None,
        signing_key: &key,
        bridge_dex: None,
        native_libraries: Vec::new(),
        seed: Some(7),
    };
    let (signed, report) = protect(&fixture_apk(), &options).unwrap();
    assert!(report.protected.is_empty());
    assert!(!report.payload_injected);
    assert!(verify(&signed, None, false).unwrap().contains("verify: ok"));
}

#[test]
fn payload_key_derivation_matches_device_vector() {
    // Cross-language vector: runtime-native derives the same key
    // from the embedded root key and header salt (see
    // runtime-native/tests/root_key_test.cpp).
    let key = derive_payload_key(&[1, 2, 3, 4]);
    assert_eq!(
        to_hex(&key),
        "782308c97b659e47b176faeeaeb2d84a92fe657826fc68b7c094cac1fd505fa1"
    );
}

fn decode_base64_fixture(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0;
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        } as u32;
        acc = (acc << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

#[test]
fn protect_rejects_split_and_missing_manifest() {
    let config = Config::parse("version: 1\n").unwrap();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let options = ProtectOptions {
        config: &config,
        r8_mapping: None,
        signing_key: &key,
        bridge_dex: None,
        native_libraries: Vec::new(),
        seed: Some(42),
    };
    // Real aapt2 binary manifest of a split config APK
    // (split="config.arm64_v8a", minSdkVersion 21).
    let manifest = decode_base64_fixture(include_str!(
        "../../../shield-apk/src/test_fixtures/aapt2-split-manifest.b64.txt"
    ));
    let split_apk = write_zip(&[
        WriteEntry::new("AndroidManifest.xml", CompressionMethod::Deflated, manifest),
        WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
    ])
    .unwrap();
    let error = protect(&split_apk, &options).unwrap_err().to_string();
    assert!(error.contains("split APK"), "{error}");

    let no_manifest = write_zip(&[WriteEntry::new(
        "classes.dex",
        CompressionMethod::Deflated,
        fixture_dex(),
    )])
    .unwrap();
    let error = protect(&no_manifest, &options).unwrap_err().to_string();
    assert!(error.contains("no AndroidManifest.xml"), "{error}");
}

#[test]
fn split_params_handles_references_and_arrays() {
    assert_eq!(split_params("()"), Vec::<String>::new());
    assert_eq!(split_params("(II)"), vec!["I", "I"]);
    assert_eq!(
        split_params("(ILjava/lang/String;[B[[I)"),
        vec!["I", "Ljava/lang/String;", "[B", "[[I"]
    );
}

/// Binary manifest for `com.example` with an `<application>`
/// element and an Android namespace declaration, so manifest
/// rewriting has somewhere to anchor.
fn fixture_manifest_with_application() -> Vec<u8> {
    fixture_manifest_with_application_name(None)
}

fn fixture_manifest_with_application_name(application_name: Option<&str>) -> Vec<u8> {
    let mut strings = vec![
        "manifest",
        "package",
        "com.example",
        "application",
        "android",
        "http://schemas.android.com/apk/res/android",
        "name",
    ];
    if let Some(application_name) = application_name {
        strings.push(application_name);
    }
    let mut pool_data = Vec::new();
    let mut offsets = Vec::new();
    for s in &strings {
        offsets.push(pool_data.len() as u32);
        pool_data.push(s.len() as u8); // char length
        pool_data.push(s.len() as u8); // byte length
        pool_data.extend_from_slice(s.as_bytes());
        pool_data.push(0);
    }
    while pool_data.len() % 4 != 0 {
        pool_data.push(0);
    }
    let strings_start = 28 + strings.len() * 4;
    let mut body = Vec::new();
    let push16 = |out: &mut Vec<u8>, v: u16| out.extend_from_slice(&v.to_le_bytes());
    let push32 = |out: &mut Vec<u8>, v: u32| out.extend_from_slice(&v.to_le_bytes());
    push16(&mut body, 0x0001);
    push16(&mut body, 28);
    push32(&mut body, (strings_start + pool_data.len()) as u32);
    push32(&mut body, strings.len() as u32);
    push32(&mut body, 0);
    push32(&mut body, 1 << 8); // UTF-8 pool
    push32(&mut body, strings_start as u32);
    push32(&mut body, 0);
    for offset in &offsets {
        push32(&mut body, *offset);
    }
    body.extend_from_slice(&pool_data);
    // Start namespace (android -> uri).
    let ns_chunk = |chunk_type: u16| {
        let mut out = Vec::new();
        push16(&mut out, chunk_type);
        push16(&mut out, 16);
        push32(&mut out, 24);
        push32(&mut out, 0);
        push32(&mut out, 0xffff_ffff);
        push32(&mut out, 4);
        push32(&mut out, 5);
        out
    };
    let start_element = |name: u32, attrs: &[(u32, u32)]| {
        let mut out = Vec::new();
        push16(&mut out, 0x0102);
        push16(&mut out, 16);
        push32(&mut out, (36 + attrs.len() * 20) as u32);
        push32(&mut out, 0);
        push32(&mut out, 0xffff_ffff);
        push32(&mut out, 0xffff_ffff);
        push32(&mut out, name);
        push16(&mut out, 20);
        push16(&mut out, 20);
        push16(&mut out, attrs.len() as u16);
        push16(&mut out, 0);
        push16(&mut out, 0);
        push16(&mut out, 0);
        for (attr_name, value) in attrs {
            push32(&mut out, 0xffff_ffff);
            push32(&mut out, *attr_name);
            push32(&mut out, *value);
            push16(&mut out, 8);
            out.push(0);
            out.push(0x03); // TYPE_STRING
            push32(&mut out, *value);
        }
        out
    };
    let end_element = |name: u32| {
        let mut out = Vec::new();
        push16(&mut out, 0x0103);
        push16(&mut out, 16);
        push32(&mut out, 24);
        push32(&mut out, 0);
        push32(&mut out, 0xffff_ffff);
        push32(&mut out, 0xffff_ffff);
        push32(&mut out, name);
        out
    };
    body.extend_from_slice(&ns_chunk(0x0100));
    body.extend_from_slice(&start_element(0, &[(1, 2)]));
    if application_name.is_some() {
        body.extend_from_slice(&start_element(3, &[(6, 7)]));
    } else {
        body.extend_from_slice(&start_element(3, &[]));
    }
    body.extend_from_slice(&end_element(3));
    body.extend_from_slice(&end_element(0));
    body.extend_from_slice(&ns_chunk(0x0101));

    let mut out = Vec::new();
    push16(&mut out, 0x0003);
    push16(&mut out, 8);
    push32(&mut out, (8 + body.len()) as u32);
    out.extend_from_slice(&body);
    out
}

/// Minimal DEX declaring only `com.shield.rt.VmpRuntime`
/// (no methods), standing in for the precompiled bridge DEX.
fn fixture_bridge_dex() -> Vec<u8> {
    let descriptor = "Lcom/shield/rt/VmpRuntime;";
    let header_size = 0x70usize;
    let string_ids_off = header_size;
    let type_ids_off = string_ids_off + 4;
    let class_defs_off = type_ids_off + 4;
    let data_off = class_defs_off + 32;
    let mut data = Vec::new();
    uleb(&mut data, descriptor.len() as u32);
    data.extend_from_slice(descriptor.as_bytes());
    data.push(0);
    let file_size = data_off + data.len();
    let mut out = vec![0u8; header_size];
    out[..8].copy_from_slice(b"dex\n035\0");
    let put_u32 = |out: &mut Vec<u8>, offset: usize, value: u32| {
        out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    put_u32(&mut out, 32, file_size as u32);
    put_u32(&mut out, 36, header_size as u32);
    put_u32(&mut out, 40, 0x1234_5678);
    put_u32(&mut out, 56, 1);
    put_u32(&mut out, 60, string_ids_off as u32);
    put_u32(&mut out, 64, 1);
    put_u32(&mut out, 68, type_ids_off as u32);
    put_u32(&mut out, 96, 1);
    put_u32(&mut out, 100, class_defs_off as u32);
    put_u32(&mut out, 104, data.len() as u32);
    put_u32(&mut out, 108, data_off as u32);
    out.extend_from_slice(&(data_off as u32).to_le_bytes()); // string id
    out.extend_from_slice(&0u32.to_le_bytes()); // type id -> string 0
                                                // class_def: VmpRuntime, public, no superclass/data.
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&data);
    assert_eq!(out.len(), file_size);
    let signature = shield_dex::header::sha1(&out[32..]);
    out[12..32].copy_from_slice(&signature);
    let checksum = shield_dex::header::adler32(&out[12..]);
    out[8..12].copy_from_slice(&checksum.to_le_bytes());
    out
}

/// Minimal 16 KB-aligned ELF64 carrying the native ABI marker,
/// standing in for a precompiled `libshield.so`.
fn fixture_unslotted_native_lib() -> Vec<u8> {
    let mut out = vec![0u8; 64 + 56];
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // little-endian
    out[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
    out[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
    out[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum
    out[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize
    let at = 64;
    out[at..at + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    out[at + 4..at + 8].copy_from_slice(&5u32.to_le_bytes()); // R+X
    out[at + 32..at + 40].copy_from_slice(&4096u64.to_le_bytes()); // filesz
    out[at + 40..at + 48].copy_from_slice(&4096u64.to_le_bytes()); // memsz
    out[at + 48..at + 56].copy_from_slice(&16384u64.to_le_bytes()); // align
    out.extend_from_slice(NATIVE_ABI_MARKER);
    out
}

fn fixture_native_lib() -> Vec<u8> {
    use super::crypto::{
        pepper_fingerprint, private_pepper_digest, KEY_SLOT_SENTINEL, KEY_SLOT_SIZE,
        PEPPER_FP_SENTINEL,
    };
    let mut out = fixture_unslotted_native_lib();
    let mut slot = [0u8; KEY_SLOT_SIZE];
    slot[..16].copy_from_slice(&KEY_SLOT_SENTINEL);
    out.extend_from_slice(&slot);
    out.extend_from_slice(&PEPPER_FP_SENTINEL);
    out.extend_from_slice(&pepper_fingerprint(&private_pepper_digest()));
    out
}

/// Slotted fixture libraries for both ABIs injected under the default
/// `abiFilter: auto`; payload encryption fails closed without them.
fn fixture_native_libraries() -> Vec<(String, Vec<u8>)> {
    vec![
        ("arm64-v8a".to_string(), fixture_native_lib()),
        ("armeabi-v7a".to_string(), fixture_native_lib()),
    ]
}

fn fixture_multi_dex_apk() -> Vec<u8> {
    write_zip(&[
        WriteEntry::new(
            "AndroidManifest.xml",
            CompressionMethod::Deflated,
            fixture_manifest_with_application(),
        ),
        WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
        WriteEntry::new("classes2.dex", CompressionMethod::Deflated, fixture_dex()),
        WriteEntry::new(
            "classes3.dex",
            CompressionMethod::Deflated,
            fixture_dex_with_descriptor("Lcom/example/Other;"),
        ),
        WriteEntry::new(
            "resources.arsc",
            CompressionMethod::Stored,
            [2, 0, 12, 0].repeat(16),
        ),
    ])
    .unwrap()
}

fn dex_encrypt_config() -> Config {
    Config::parse(
            "version: 1\nabiFilter: arm64-only\ndexEncrypt:\n  enabled: true\nvmp:\n  rules:\n    include:\n      - com.example.Calc#*\n",
        )
        .unwrap()
}

#[test]
fn dex_encrypt_without_virtualization_still_extracts() {
    let config = Config::parse(
        "version: 1\nabiFilter: arm64-only\ndexEncrypt:\n  enabled: true\nvmp:\n  enabled: false\n",
    )
    .unwrap();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let options = ProtectOptions {
        config: &config,
        r8_mapping: None,
        signing_key: &key,
        bridge_dex: Some(fixture_standalone_bridge_dex()),
        native_libraries: vec![("arm64-v8a".to_string(), fixture_native_lib())],
        seed: Some(7),
    };
    let (signed, report) = protect(&fixture_multi_dex_apk(), &options).unwrap();
    assert!(report.protected.is_empty());
    assert!(report.payload_injected);
    assert_eq!(report.dex_encrypt.extracted.len(), 3);
    // 6 total = 0 virtualized + 6 extracted + 0 plaintext.
    assert_eq!(report.coverage.extracted_methods, 6);
    assert_eq!(report.coverage.plaintext_methods, 0);
    let workspace = ApkWorkspace::load(&signed).unwrap();
    assert!(workspace.entry("classes2.dex").is_none());
    assert!(workspace.entry("classes3.dex").is_none());
    let lib_so = &workspace.entry("lib/arm64-v8a/libshield.so").unwrap().data;
    let slot_off = fixture_unslotted_native_lib().len();
    let slot: [u8; super::crypto::KEY_SLOT_SIZE] = lib_so
        [slot_off..slot_off + super::crypto::KEY_SLOT_SIZE]
        .try_into()
        .unwrap();
    let master =
        super::crypto::reconstruct_key_from_slot(&slot, &super::crypto::private_pepper_digest());
    let payload = &workspace.entry("assets/shield.dat").unwrap().data;
    let salt: [u8; 4] = payload[24..28].try_into().unwrap();
    let decoded = shield_core::shld::container::decode_and_decrypt_container(
        payload,
        &super::crypto::derive_payload_key_with_root(&master, &salt),
    )
    .unwrap();
    assert_eq!(decoded.sections.len(), 3);
    assert!(decoded
        .sections
        .iter()
        .all(|s| s.section_type == isa::section::DEX_ENCRYPTED));
}

#[test]
fn unseeded_protect_runs_emit_distinct_isa_permutations() {
    let cfg = Config::default();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let make_opts = || ProtectOptions {
        config: &cfg,
        r8_mapping: None,
        signing_key: &key,
        bridge_dex: None,
        native_libraries: fixture_native_libraries(),
        seed: None,
    };
    let opts1 = make_opts();
    let opts2 = make_opts();
    let (apk1, _) = protect(&fixture_apk_with_package("com.example"), &opts1).unwrap();
    let (apk2, _) = protect(&fixture_apk_with_package("com.example"), &opts2).unwrap();

    let extract_isa = |apk_bytes: &[u8]| -> Vec<u8> {
        let ws = ApkWorkspace::load(apk_bytes).unwrap();
        let lib_so = &ws.entry("lib/arm64-v8a/libshield.so").unwrap().data;
        let slot_off = fixture_unslotted_native_lib().len();
        let slot: [u8; super::crypto::KEY_SLOT_SIZE] = lib_so
            [slot_off..slot_off + super::crypto::KEY_SLOT_SIZE]
            .try_into()
            .unwrap();
        let master = super::crypto::reconstruct_key_from_slot(
            &slot,
            &super::crypto::private_pepper_digest(),
        );
        let payload = &ws.entry("assets/shield.dat").unwrap().data;
        let salt: [u8; 4] = payload[24..28].try_into().unwrap();
        let decoded = shield_core::shld::container::decode_and_decrypt_container(
            payload,
            &super::crypto::derive_payload_key_with_root(&master, &salt),
        )
        .unwrap();
        let isa_sec = decoded
            .sections
            .iter()
            .find(|s| s.section_type == isa::section::VMP_ISA)
            .unwrap();
        assert_eq!(isa_sec.plaintext.len(), 256);
        isa_sec.plaintext.clone()
    };

    let isa1 = extract_isa(&apk1);
    let isa2 = extract_isa(&apk2);
    assert_ne!(isa1, isa2);
}

#[test]
fn dex_encrypt_requires_bridge_and_native() {
    let config = dex_encrypt_config();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let base = |bridge_dex: Option<Vec<u8>>, native: Vec<(String, Vec<u8>)>| ProtectOptions {
        config: &config,
        r8_mapping: None,
        signing_key: &key,
        bridge_dex,
        native_libraries: native,
        seed: Some(1),
    };
    let apk = fixture_multi_dex_apk();
    let error = protect(&apk, &base(None, vec![])).unwrap_err();
    assert!(error.to_string().contains("--bridge-dex"), "{error}");
    // Bridge DEX without the stub classes: stale prebuilt.
    let error = protect(
        &apk,
        &base(
            Some(fixture_dex()),
            vec![("arm64-v8a".to_string(), fixture_native_lib())],
        ),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("StubAppComponentFactory"),
        "{error}"
    );
    let error = protect(&apk, &base(Some(fixture_standalone_bridge_dex()), vec![])).unwrap_err();
    assert!(error.to_string().contains("--native-lib-dir"), "{error}");
}

#[test]
fn vmp_section_compresses_repetitive_payload() {
    // Pool/bytecode-like content: repeated descriptors and
    // instruction patterns must shrink well under half.
    let mut raw = Vec::new();
    for i in 0..2000u32 {
        raw.extend_from_slice(b"Lcom/example/Feature;");
        raw.extend_from_slice(&i.to_le_bytes());
        raw.extend_from_slice(&[0x64, 0x01, 0x02, 0x03]);
    }
    let section = vmp_section(isa::section::VMP_POOLS, raw.clone());
    assert_eq!(section.flags, 1);
    assert!(
        section.plaintext.len() * 2 < raw.len(),
        "compressed {} vs raw {}",
        section.plaintext.len(),
        raw.len()
    );
    let plain = &section.plaintext;
    let read_u32 = |at: usize| u32::from_le_bytes(plain[at..at + 4].try_into().unwrap());
    assert_eq!(read_u32(0), 0);
    assert_eq!(read_u32(4) as usize, raw.len());
    assert_eq!(read_u32(8) as usize, plain.len() - 16);
    let inflated = shield_apk::deflate::inflate(&plain[16..], raw.len()).unwrap();
    assert_eq!(inflated, raw);
    assert_eq!(crc32(&inflated), read_u32(12));
}

#[test]
fn vmp_section_keeps_tiny_payload_plain() {
    let raw: Vec<u8> = (0..32u8)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    let section = vmp_section(isa::section::VMP_ISA, raw.clone());
    assert_eq!(section.flags, 0);
    assert_eq!(section.plaintext, raw);
}

#[test]
fn declared_synchronized_does_not_set_runtime_lock_flag() {
    assert_eq!(0x0002_0000u32 & ACC_SYNCHRONIZED, 0);
    assert_ne!(0x0020u32 & ACC_SYNCHRONIZED, 0);
}

fn fixture_standalone_bridge_dex() -> Vec<u8> {
    let descriptors = [
        "Lcom/shield/rt/StubAppComponentFactory;",
        "Lcom/shield/rt/StubApplication;",
    ];
    let header_size = 0x70usize;
    let string_ids_off = header_size;
    let type_ids_off = string_ids_off + descriptors.len() * 4;
    let class_defs_off = type_ids_off + descriptors.len() * 4;
    let data_off = class_defs_off + descriptors.len() * 32;
    let mut data = Vec::new();
    let mut str_offsets = Vec::new();
    for desc in &descriptors {
        str_offsets.push((data_off + data.len()) as u32);
        uleb(&mut data, desc.len() as u32);
        data.extend_from_slice(desc.as_bytes());
        data.push(0);
    }
    let file_size = data_off + data.len();
    let mut out = vec![0u8; header_size];
    out[..8].copy_from_slice(b"dex\n035\0");
    let put_u32 = |out: &mut Vec<u8>, offset: usize, value: u32| {
        out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    put_u32(&mut out, 32, file_size as u32);
    put_u32(&mut out, 36, header_size as u32);
    put_u32(&mut out, 40, 0x1234_5678);
    put_u32(&mut out, 56, descriptors.len() as u32);
    put_u32(&mut out, 60, string_ids_off as u32);
    put_u32(&mut out, 64, descriptors.len() as u32);
    put_u32(&mut out, 68, type_ids_off as u32);
    put_u32(&mut out, 96, descriptors.len() as u32);
    put_u32(&mut out, 100, class_defs_off as u32);
    put_u32(&mut out, 104, data.len() as u32);
    put_u32(&mut out, 108, data_off as u32);
    for off in &str_offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    for idx in 0..descriptors.len() as u32 {
        out.extend_from_slice(&idx.to_le_bytes());
    }
    for idx in 0..descriptors.len() as u32 {
        out.extend_from_slice(&idx.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    out.extend_from_slice(&data);
    assert_eq!(out.len(), file_size);
    let signature = shield_dex::header::sha1(&out[32..]);
    out[12..32].copy_from_slice(&signature);
    let checksum = shield_dex::header::adler32(&out[12..]);
    out[8..12].copy_from_slice(&checksum.to_le_bytes());
    out
}

#[test]
fn standalone_shell_extracts_all_dexes_and_rewrites_manifest() {
    let config = Config::parse(
        "version: 1\nabiFilter: arm64-only\ndexEncrypt:\n  enabled: true\nvmp:\n  rules:\n    include:\n      - com.example.Calc#*\n",
    )
    .unwrap();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let shell_bridge = fixture_standalone_bridge_dex();
    let options = ProtectOptions {
        config: &config,
        r8_mapping: None,
        signing_key: &key,
        bridge_dex: Some(shell_bridge.clone()),
        native_libraries: vec![("arm64-v8a".to_string(), fixture_native_lib())],
        seed: Some(77),
    };
    let apk = write_zip(&[
        WriteEntry::new(
            "AndroidManifest.xml",
            CompressionMethod::Deflated,
            fixture_manifest_with_application(),
        ),
        WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
        WriteEntry::new(
            "classes2.dex",
            CompressionMethod::Deflated,
            fixture_dex_with_descriptor("Lcom/example/Feature;"),
        ),
    ])
    .unwrap();
    let (signed, report) = protect(&apk, &options).unwrap();
    assert!(report.dex_encrypt.enabled);
    assert_eq!(
        report
            .dex_encrypt
            .extracted
            .iter()
            .map(|e| e.dex_entry.as_str())
            .collect::<Vec<_>>(),
        vec!["classes.dex", "classes2.dex"]
    );
    assert_eq!(report.dex_encrypt.total_dex_count, 2);
    assert_eq!(report.bridge_dex_entry.as_deref(), Some("classes.dex"));

    let json = report_json(&report);
    assert!(json.contains("\"total_dex_count\": 2"), "{json}");
    assert!(json.contains("\"secondary_dex_count\": 1"), "{json}");
    assert!(json.contains("\"extracted_dex_count\": 2"), "{json}");
    assert!(
        json.contains("\"encryption_rate_percent\": 100.00"),
        "{json}"
    );

    let out_ws = ApkWorkspace::load(&signed).unwrap();
    assert_eq!(out_ws.dex_entry_names(), vec!["classes.dex".to_string()]);
    assert_eq!(out_ws.entry("classes.dex").unwrap().data, shell_bridge);
    assert_eq!(
        out_ws.entry("assets/shield.dat").unwrap().method,
        CompressionMethod::Stored
    );

    let out_manifest = manifest_info(&out_ws.entry("AndroidManifest.xml").unwrap().data);
    assert_eq!(
        out_manifest.application_name.as_deref(),
        Some("com.shield.rt.StubApplication")
    );
    assert_eq!(
        out_manifest.app_component_factory.as_deref(),
        Some("com.shield.rt.StubAppComponentFactory")
    );
}

#[test]
fn standalone_shell_rejects_bridge_without_stub_classes() {
    let config =
        Config::parse("version: 1\nabiFilter: arm64-only\ndexEncrypt:\n  enabled: true\n").unwrap();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let options = ProtectOptions {
        config: &config,
        r8_mapping: None,
        signing_key: &key,
        bridge_dex: Some(fixture_bridge_dex()),
        native_libraries: vec![("arm64-v8a".to_string(), fixture_native_lib())],
        seed: Some(78),
    };
    let apk = write_zip(&[
        WriteEntry::new(
            "AndroidManifest.xml",
            CompressionMethod::Deflated,
            fixture_manifest_with_application(),
        ),
        WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
    ])
    .unwrap();
    let err = protect(&apk, &options).unwrap_err();
    assert!(err.to_string().contains("StubAppComponentFactory"));
}

#[test]
fn standalone_shell_writes_skip_processes_metadata() {
    let config = Config::parse(
        "version: 1\nabiFilter: arm64-only\ndexEncrypt:\n  enabled: true\n  skipProcesses:\n    - :push\n    - :webview\n",
    )
    .unwrap();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let options = ProtectOptions {
        config: &config,
        r8_mapping: None,
        signing_key: &key,
        bridge_dex: Some(fixture_standalone_bridge_dex()),
        native_libraries: vec![("arm64-v8a".to_string(), fixture_native_lib())],
        seed: Some(79),
    };
    let apk = write_zip(&[
        WriteEntry::new(
            "AndroidManifest.xml",
            CompressionMethod::Deflated,
            fixture_manifest_with_application(),
        ),
        WriteEntry::new("classes.dex", CompressionMethod::Deflated, fixture_dex()),
    ])
    .unwrap();
    let (signed, report) = protect(&apk, &options).unwrap();
    let json = report_json(&report);
    assert!(json.contains("\"total_dex_count\": 1"), "{json}");
    assert!(json.contains("\"secondary_dex_count\": 0"), "{json}");
    assert!(json.contains("\"extracted_dex_count\": 1"), "{json}");
    assert!(
        json.contains("\"encryption_rate_percent\": 100.00"),
        "{json}"
    );
    let out_ws = ApkWorkspace::load(&signed).unwrap();
    let manifest = out_ws.entry("AndroidManifest.xml").unwrap().data.clone();
    let manifest_text = String::from_utf8_lossy(&manifest);
    assert!(manifest_text.contains("com.shield.skip_processes"));
    assert!(manifest_text.contains(":push,:webview"));
}

#[test]
fn report_json_dex_encrypt_metrics_zero_denominator_and_partial() {
    let base_report = |dex_encrypt: DexEncryptReport| ProtectReport {
        protected: Vec::new(),
        skipped: Vec::new(),
        bridge_dex_entry: None,
        injected_native_libraries: Vec::new(),
        payload_injected: false,
        signer_certificate_sha256: String::new(),
        rules_source: "default".to_string(),
        scope: "core".to_string(),
        include_rules: Vec::new(),
        exclude_rules: Vec::new(),
        annotation_rules: Vec::new(),
        include_rule_hits: Vec::new(),
        exclude_rule_hits: Vec::new(),
        annotation_rule_hits: Vec::new(),
        warnings: Vec::new(),
        sizes: SizeBreakdown::default(),
        coverage: CoverageReport::default(),
        optimize: OptimizeReport {
            level: "off".to_string(),
            ..OptimizeReport::default()
        },
        dex_encrypt,
    };

    // Zero DEXes (zero denominator must produce 0.00, never NaN).
    let empty = base_report(DexEncryptReport {
        enabled: true,
        total_dex_count: 0,
        ..DexEncryptReport::default()
    });
    let empty_json = report_json(&empty);
    assert!(
        empty_json.contains("\"total_dex_count\": 0"),
        "{empty_json}"
    );
    assert!(
        empty_json.contains("\"secondary_dex_count\": 0"),
        "{empty_json}"
    );
    assert!(
        empty_json.contains("\"encryption_rate_percent\": 0.00"),
        "{empty_json}"
    );
    assert!(!empty_json.contains("NaN"), "{empty_json}");

    // Partial extraction: secondary_dex_count counts extracted
    // secondary DEXes only; the rate is extracted / total.
    let partial = base_report(DexEncryptReport {
        enabled: true,
        total_dex_count: 3,
        extracted: vec![
            ExtractedDex {
                dex_entry: "classes.dex".to_string(),
                method_count: 1,
                raw_bytes: 10,
                compressed_bytes: 8,
            },
            ExtractedDex {
                dex_entry: "classes2.dex".to_string(),
                method_count: 2,
                raw_bytes: 20,
                compressed_bytes: 16,
            },
        ],
    });
    let partial_json = report_json(&partial);
    assert!(
        partial_json.contains("\"total_dex_count\": 3"),
        "{partial_json}"
    );
    assert!(
        partial_json.contains("\"secondary_dex_count\": 1"),
        "{partial_json}"
    );
    assert!(
        partial_json.contains("\"encryption_rate_percent\": 66.67"),
        "{partial_json}"
    );
}

#[test]
fn r8_explicit_include_bypasses_third_party_skip_for_renamed_method() {
    let mapping = R8Mapping::parse(
        "com.google.gson.SampleAdapter -> a.b:
    int calculate(int,int) -> add
    int doubleValue(int) -> twice
",
    )
    .unwrap();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let apk = write_zip(&[
        WriteEntry::new(
            "AndroidManifest.xml",
            CompressionMethod::Deflated,
            fixture_manifest_with_application(),
        ),
        WriteEntry::new(
            "classes.dex",
            CompressionMethod::Deflated,
            fixture_dex_with_descriptor("La/b;"),
        ),
    ])
    .unwrap();

    // Without an explicit include, both methods are skipped as ThirdPartyLibrary.
    let default_cfg = Config::parse(
        "version: 1\nabiFilter: arm64-only\nvmp:\n  scope: all\n  skipTrivial: false\n",
    )
    .unwrap();
    let (_, default_report) = protect(
        &apk,
        &ProtectOptions {
            config: &default_cfg,
            r8_mapping: Some(&mapping),
            signing_key: &key,
            bridge_dex: Some(fixture_bridge_dex()),
            native_libraries: vec![("arm64-v8a".to_string(), fixture_native_lib())],
            seed: Some(90),
        },
    )
    .unwrap();
    assert!(default_report.protected.is_empty());
    assert!(default_report
        .skipped
        .iter()
        .any(|s| s.method_name == "add" && s.reason == SkipReason::ThirdPartyLibrary));
    assert!(default_report
        .skipped
        .iter()
        .any(|s| s.method_name == "twice" && s.reason == SkipReason::ThirdPartyLibrary));

    // With an explicit include using the original class and method name,
    // `add` (originally `calculate`) bypasses ThirdPartyLibrary and is protected.
    let include_cfg = Config::parse(
        "version: 1\nabiFilter: arm64-only\nvmp:\n  scope: all\n  skipTrivial: false\n  rules:\n    include:\n      - com.google.gson.SampleAdapter#calculate\n",
    )
    .unwrap();
    let (_, include_report) = protect(
        &apk,
        &ProtectOptions {
            config: &include_cfg,
            r8_mapping: Some(&mapping),
            signing_key: &key,
            bridge_dex: Some(fixture_bridge_dex()),
            native_libraries: vec![("arm64-v8a".to_string(), fixture_native_lib())],
            seed: Some(91),
        },
    )
    .unwrap();
    assert!(
        include_report
            .protected
            .iter()
            .any(|p| p.class_name == "a.b" && p.method_name == "add"),
        "expected renamed method add (orig calculate) to be protected, got protected={:?} skipped={:?}",
        include_report.protected,
        include_report.skipped
    );
    assert!(!include_report
        .skipped
        .iter()
        .any(|s| s.method_name == "add" && s.reason == SkipReason::ThirdPartyLibrary));
    // With an explicit include under scope=all, non-matching methods are
    // not selected at all, so twice is neither protected nor skipped.
    assert!(!include_report
        .protected
        .iter()
        .any(|p| p.method_name == "twice"));
    assert!(!include_report
        .skipped
        .iter()
        .any(|s| s.method_name == "twice"));
}

#[test]
fn protect_observer_reports_stages_and_cancels_between_them() {
    let config =
        Config::parse("version: 1\nvmp:\n  rules:\n    include:\n      - com.example.Calc#*\n")
            .unwrap();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let options = ProtectOptions {
        config: &config,
        r8_mapping: None,
        signing_key: &key,
        bridge_dex: None,
        native_libraries: fixture_native_libraries(),
        seed: Some(42),
    };
    let mut steps = Vec::new();
    protect_with_observer(&fixture_apk(), &options, &mut |step| {
        steps.push(step);
        Ok(())
    })
    .unwrap();
    assert_eq!(
        steps,
        [
            crate::PipelineStep::Parse,
            crate::PipelineStep::Virtualize,
            crate::PipelineStep::EncryptDex,
            crate::PipelineStep::Repackage,
            crate::PipelineStep::Sign,
        ]
    );

    let mut seen = Vec::new();
    let result = protect_with_observer(&fixture_apk(), &options, &mut |step| {
        seen.push(step);
        if step == crate::PipelineStep::Virtualize {
            Err(PipelineError::Cancelled)
        } else {
            Ok(())
        }
    });
    assert!(matches!(result, Err(PipelineError::Cancelled)));
    assert_eq!(
        seen,
        [crate::PipelineStep::Parse, crate::PipelineStep::Virtualize]
    );
}

#[test]
fn protect_fails_closed_on_missing_or_corrupt_key_slot() {
    let cfg = Config::default();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let apk = fixture_apk_with_package("com.example");

    // 1. No native libraries supplied.
    let err = protect(
        &apk,
        &ProtectOptions {
            config: &cfg,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: None,
            native_libraries: vec![],
            seed: Some(1),
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("--native-lib-dir"), "{err}");

    // 2. Old unslotted libshield.so.
    let err = protect(
        &apk,
        &ProtectOptions {
            config: &cfg,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: None,
            native_libraries: vec![("arm64-v8a".to_string(), fixture_unslotted_native_lib())],
            seed: Some(1),
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("arm64-v8a"), "{err}");
    assert!(err.to_string().contains("SHLD_KSLOT_V1"), "{err}");

    // 3. Multi-ABI where one ABI lacks a key slot.
    let err = protect(
        &apk,
        &ProtectOptions {
            config: &cfg,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: None,
            native_libraries: vec![
                ("arm64-v8a".to_string(), fixture_native_lib()),
                ("armeabi-v7a".to_string(), fixture_unslotted_native_lib()),
            ],
            seed: Some(1),
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("armeabi-v7a"), "{err}");

    // 4. Corrupt slot (sentinel present, non-zero tail).
    let mut corrupt = fixture_native_lib();
    let slot_off = fixture_unslotted_native_lib().len();
    corrupt[slot_off + 20] = 0xff;
    let err = protect(
        &apk,
        &ProtectOptions {
            config: &cfg,
            r8_mapping: None,
            signing_key: &key,
            bridge_dex: None,
            native_libraries: vec![("arm64-v8a".to_string(), corrupt)],
            seed: Some(1),
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("arm64-v8a"), "{err}");
    assert!(err.to_string().contains("corrupt"), "{err}");
}

#[test]
fn protect_twice_emits_distinct_slots_and_payloads_and_slot_swap_fails() {
    // Double-run evidence for per-APK keys: identical input and seed,
    // two protect runs. Slots and payload ciphertext must differ, and
    // run B's master key must not decrypt run A's container (AEAD).
    let cfg = Config::default();
    let key = load_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
    let apk = fixture_apk_with_package("com.example");
    let options = ProtectOptions {
        config: &cfg,
        r8_mapping: None,
        signing_key: &key,
        bridge_dex: None,
        native_libraries: fixture_native_libraries(),
        seed: Some(42),
    };
    let (signed_a, _) = protect(&apk, &options).unwrap();
    let (signed_b, _) = protect(&apk, &options).unwrap();

    let extract = |signed: &[u8]| {
        let ws = ApkWorkspace::load(signed).unwrap();
        let lib_so = ws.entry("lib/arm64-v8a/libshield.so").unwrap().data.clone();
        let payload = ws.entry("assets/shield.dat").unwrap().data.clone();
        (lib_so, payload)
    };
    let (so_a, dat_a) = extract(&signed_a);
    let (so_b, dat_b) = extract(&signed_b);
    assert_ne!(so_a, so_b, "patched key slots must differ across runs");
    assert_ne!(dat_a, dat_b, "payload ciphertext must differ across runs");

    let master_of = |so: &[u8]| {
        let slot_off = fixture_unslotted_native_lib().len();
        let slot: [u8; super::crypto::KEY_SLOT_SIZE] = so
            [slot_off..slot_off + super::crypto::KEY_SLOT_SIZE]
            .try_into()
            .unwrap();
        super::crypto::reconstruct_key_from_slot(&slot, &super::crypto::private_pepper_digest())
    };
    let master_a = master_of(&so_a);
    let master_b = master_of(&so_b);
    assert_ne!(master_a, master_b);
    let salt_a: [u8; 4] = dat_a[24..28].try_into().unwrap();
    assert!(shield_core::shld::container::decode_and_decrypt_container(
        &dat_a,
        &super::crypto::derive_payload_key_with_root(&master_a, &salt_a),
    )
    .is_ok());
    assert!(shield_core::shld::container::decode_and_decrypt_container(
        &dat_a,
        &super::crypto::derive_payload_key_with_root(&master_b, &salt_a),
    )
    .is_err());
}
