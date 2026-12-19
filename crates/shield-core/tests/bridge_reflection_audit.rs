use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const TRACKED_REFLECTION_APIS: &[&str] = &[
    "Class.forName",
    "getDeclaredField",
    "getDeclaredMethod",
    "getDeclaredConstructor",
    "getMethod",
    "getField",
    "getConstructor",
    "setAccessible",
];

// Audited baseline of reflection usage in runtime-bridge/src/main/java/com/shield/rt/.
// Every entry exists for Android hidden API access (BaseDexClassLoader.pathList,
// dexElements, nativeLibraryDirectories, ActivityThread, LoadedApk, ContextImpl,
// Application.attach), API-level constructor selection (InMemoryDexClassLoader),
// or delegating to the host's declared Application/AppComponentFactory class.
// Any new reflection call fails CI; removing calls prompts tightening this baseline.
const AUDITED_BASELINE: &[(&str, &str, usize)] = &[
    ("InMemoryDexLoaderHelper.java", "getConstructor", 3),
    ("NativeBridge.java", "Class.forName", 4),
    ("NativeBridge.java", "getDeclaredField", 8),
    ("NativeBridge.java", "getMethod", 1),
    ("NativeBridge.java", "setAccessible", 8),
    ("ShieldProvider.java", "Class.forName", 2),
    ("ShieldProvider.java", "getDeclaredField", 2),
    ("ShieldProvider.java", "setAccessible", 2),
    ("StubAppComponentFactory.java", "getDeclaredConstructor", 1),
    ("StubApplication.java", "Class.forName", 1),
    ("StubApplication.java", "getDeclaredField", 5),
    ("StubApplication.java", "getDeclaredMethod", 2),
    ("StubApplication.java", "getDeclaredConstructor", 1),
    ("StubApplication.java", "getMethod", 1),
    ("StubApplication.java", "setAccessible", 7),
];

type ReflectionCounts = BTreeMap<(String, String), usize>;

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn strip_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
            continue;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if c == quote {
                    i += 1;
                    break;
                }
                if c == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn count_identifier_token(cleaned: &str, token: &str) -> usize {
    let hay = cleaned.as_bytes();
    let needle = token.as_bytes();
    if needle.is_empty() || needle.len() > hay.len() {
        return 0;
    }
    let mut count = 0;
    let mut pos = 0;
    while pos + needle.len() <= hay.len() {
        if let Some(rel) = cleaned[pos..].find(token) {
            let idx = pos + rel;
            let prev_ok = idx == 0 || !is_ident_char(hay[idx - 1]);
            let after = idx + needle.len();
            let next_ok = after >= hay.len() || !is_ident_char(hay[after]);
            if prev_ok && next_ok {
                count += 1;
            }
            pos = after;
        } else {
            break;
        }
    }
    count
}

fn scan_java_reflection_counts(file_name: &str, src: &str) -> ReflectionCounts {
    let cleaned = strip_comments_and_strings(src);
    let mut counts = ReflectionCounts::new();
    for &api in TRACKED_REFLECTION_APIS {
        let count = count_identifier_token(&cleaned, api);
        if count > 0 {
            counts.insert((file_name.to_owned(), api.to_owned()), count);
        }
    }
    counts
}

fn compare_with_baseline(actual: &ReflectionCounts, baseline: &ReflectionCounts) -> Vec<String> {
    let mut diffs = Vec::new();
    for (key, &actual_count) in actual {
        let expected_count = baseline.get(key).copied().unwrap_or(0);
        if actual_count != expected_count {
            diffs.push(format!(
                "{} {}: actual={} vs audited baseline={}",
                key.0, key.1, actual_count, expected_count
            ));
        }
    }
    for (key, &expected_count) in baseline {
        if !actual.contains_key(key) {
            diffs.push(format!(
                "{} {}: actual=0 vs audited baseline={} (baseline can be tightened)",
                key.0, key.1, expected_count
            ));
        }
    }
    diffs
}

#[test]
fn runtime_bridge_reflection_matches_audited_baseline() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let bridge_dir = repo_root.join("runtime-bridge/src/main/java/com/shield/rt");
    let mut java_files: Vec<_> = fs::read_dir(&bridge_dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", bridge_dir.display()))
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            (path.extension().and_then(|s| s.to_str()) == Some("java")).then_some(path)
        })
        .collect();
    java_files.sort();
    assert!(
        !java_files.is_empty(),
        "no Java files found in {}",
        bridge_dir.display()
    );

    let mut actual = ReflectionCounts::new();
    for path in java_files {
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .expect("valid UTF-8 Java file name");
        let src = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        actual.extend(scan_java_reflection_counts(file_name, &src));
    }

    let baseline: ReflectionCounts = AUDITED_BASELINE
        .iter()
        .map(|&(file, api, count)| ((file.to_owned(), api.to_owned()), count))
        .collect();

    let diffs = compare_with_baseline(&actual, &baseline);
    assert!(
        diffs.is_empty(),
        "runtime-bridge reflection audit failed ({} drift(s)):\n{}\n\
         Avoid adding new reflection on bridge/hot paths; if genuinely required for \
         Android hidden API compatibility, update AUDITED_BASELINE with justification.",
        diffs.len(),
        diffs.join("\n")
    );
}

#[test]
fn reflection_scanner_ignores_comments_and_strings() {
    let src = r#"
        // Class.forName("com.example.Fake")
        /* getDeclaredField("hidden") setAccessible(true) */
        class Clean {
            String msg = "getMethod Class.forName";
            void ok() {
                myClass.getDeclaredFieldHelper();
            }
        }
    "#;
    let counts = scan_java_reflection_counts("Clean.java", src);
    assert!(counts.is_empty(), "expected no hits, got {counts:?}");
}

#[test]
fn baseline_comparison_detects_added_and_removed_reflection() {
    let baseline = ReflectionCounts::from([
        (("A.java".to_owned(), "Class.forName".to_owned()), 1),
        (("B.java".to_owned(), "getDeclaredField".to_owned()), 2),
    ]);
    let actual = ReflectionCounts::from([
        (("A.java".to_owned(), "Class.forName".to_owned()), 2),
        (("C.java".to_owned(), "setAccessible".to_owned()), 1),
    ]);
    let diffs = compare_with_baseline(&actual, &baseline);
    assert_eq!(diffs.len(), 3);
    assert!(diffs[0].contains("A.java Class.forName: actual=2 vs audited baseline=1"));
    assert!(diffs[1].contains("C.java setAccessible: actual=1 vs audited baseline=0"));
    assert!(diffs[2].contains("B.java getDeclaredField: actual=0 vs audited baseline=2"));
}
