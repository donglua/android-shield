use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

type SignatureMap = BTreeMap<(String, String), String>;

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn strip_comments_and_strings(src: &str, preserve_strings: bool) -> String {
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
            if preserve_strings {
                out.push(quote as char);
            } else {
                out.push(' ');
            }
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' && i + 1 < bytes.len() {
                    if preserve_strings {
                        out.push(c as char);
                        out.push(bytes[i + 1] as char);
                    }
                    i += 2;
                    continue;
                }
                if c == quote {
                    if preserve_strings {
                        out.push(quote as char);
                    }
                    i += 1;
                    break;
                }
                if preserve_strings {
                    out.push(c as char);
                } else if c == b'\n' {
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

fn java_type_to_jni(raw: &str) -> Result<String, String> {
    let mut ty = raw.trim().to_owned();
    let mut dims = 0usize;
    while ty.ends_with("[]") {
        dims += 1;
        ty.truncate(ty.len() - 2);
        ty = ty.trim().to_owned();
    }
    let base = match ty.as_str() {
        "void" => "V".to_owned(),
        "boolean" => "Z".to_owned(),
        "byte" => "B".to_owned(),
        "char" => "C".to_owned(),
        "short" => "S".to_owned(),
        "int" => "I".to_owned(),
        "long" => "J".to_owned(),
        "float" => "F".to_owned(),
        "double" => "D".to_owned(),
        "Object" => "Ljava/lang/Object;".to_owned(),
        "String" => "Ljava/lang/String;".to_owned(),
        "ClassLoader" => "Ljava/lang/ClassLoader;".to_owned(),
        "ByteBuffer" => "Ljava/nio/ByteBuffer;".to_owned(),
        other if other.contains('.') => format!("L{};", other.replace('.', "/")),
        other => return Err(format!("unknown Java JNI type: {other}")),
    };
    Ok(format!("{}{}", "[".repeat(dims), base))
}

fn parse_java_native_methods(class_name: &str, src: &str) -> Result<SignatureMap, String> {
    let cleaned = strip_comments_and_strings(src, false);
    let bytes = cleaned.as_bytes();
    let keyword = b"native";
    let mut methods = SignatureMap::new();
    let mut pos = 0;

    while pos + keyword.len() <= bytes.len() {
        if &bytes[pos..pos + keyword.len()] != keyword {
            pos += 1;
            continue;
        }
        let prev_ok = pos == 0 || !is_ident_char(bytes[pos - 1]);
        let after = pos + keyword.len();
        let next_ok = after < bytes.len() && bytes[after].is_ascii_whitespace();
        if !prev_ok || !next_ok {
            pos += 1;
            continue;
        }

        // Parse "<return_type> <method_name>(<params>);"
        let mut cursor = after;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        let open_paren = match cleaned[cursor..].find('(') {
            Some(offset) => cursor + offset,
            None => {
                pos = after;
                continue;
            }
        };
        let header = cleaned[cursor..open_paren].trim();
        let header_tokens: Vec<&str> = header.split_whitespace().collect();
        if header_tokens.len() < 2 {
            return Err(format!(
                "failed to parse native method header in {class_name}: '{header}'"
            ));
        }
        let method_name = header_tokens[header_tokens.len() - 1];
        let return_type = header_tokens[..header_tokens.len() - 1].join("");

        let close_paren = match cleaned[open_paren + 1..].find(')') {
            Some(offset) => open_paren + 1 + offset,
            None => {
                return Err(format!(
                    "unterminated parameter list for {class_name}.{method_name}"
                ));
            }
        };
        let params_raw = cleaned[open_paren + 1..close_paren].trim();
        let mut sig = String::from("(");
        if !params_raw.is_empty() {
            for param in params_raw.split(',') {
                let param = param.trim();
                if param.is_empty() {
                    continue;
                }
                let mut tokens: Vec<&str> = param.split_whitespace().collect();
                if tokens.len() < 2 {
                    return Err(format!(
                        "failed to parse parameter '{param}' in {class_name}.{method_name}"
                    ));
                }
                let mut param_name = tokens.pop().unwrap().to_owned();
                let mut param_type = tokens.join("");
                while param_name.ends_with("[]") {
                    param_name.truncate(param_name.len() - 2);
                    param_type.push_str("[]");
                }
                sig.push_str(&java_type_to_jni(&param_type)?);
            }
        }
        sig.push(')');
        sig.push_str(&java_type_to_jni(&return_type)?);

        let key = (class_name.to_owned(), method_name.to_owned());
        if methods.insert(key.clone(), sig).is_some() {
            return Err(format!(
                "duplicate Java native declaration: {}.{}",
                key.0, key.1
            ));
        }
        pos = close_paren + 1;
    }

    Ok(methods)
}

fn parse_c_string_literals(src: &str, mut start: usize) -> Result<(String, usize), String> {
    let bytes = src.as_bytes();
    let mut out = String::new();
    let mut found_any = false;
    loop {
        while start < bytes.len() && bytes[start].is_ascii_whitespace() {
            start += 1;
        }
        if start >= bytes.len() || bytes[start] != b'"' {
            break;
        }
        found_any = true;
        start += 1;
        while start < bytes.len() {
            let b = bytes[start];
            if b == b'\\' && start + 1 < bytes.len() {
                let next = bytes[start + 1];
                match next {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => out.push(other as char),
                }
                start += 2;
                continue;
            }
            if b == b'"' {
                start += 1;
                break;
            }
            out.push(b as char);
            start += 1;
        }
    }
    if !found_any {
        return Err("expected C++ string literal".to_owned());
    }
    Ok((out, start))
}

fn parse_find_class_bindings(cleaned: &str) -> BTreeMap<String, String> {
    let mut var_to_class = BTreeMap::new();
    let marker = "env->FindClass(";
    let mut search = 0;
    while let Some(rel) = cleaned[search..].find(marker) {
        let idx = search + rel;
        let line_start = cleaned[..idx].rfind('\n').map(|p| p + 1).unwrap_or(0);
        let prefix = cleaned[line_start..idx].trim();
        let var_name = prefix
            .strip_prefix("jclass")
            .and_then(|rest| rest.trim().strip_suffix('='))
            .map(str::trim);
        if let (Some(var), Ok((class_name, next))) = (
            var_name,
            parse_c_string_literals(cleaned, idx + marker.len()),
        ) {
            var_to_class.insert(var.to_owned(), class_name);
            search = next;
        } else {
            search = idx + marker.len();
        }
    }
    var_to_class
}

fn parse_register_natives_bindings(cleaned: &str) -> BTreeMap<String, String> {
    let mut table_to_var = BTreeMap::new();
    let marker = "env->RegisterNatives(";
    let mut search = 0;
    while let Some(rel) = cleaned[search..].find(marker) {
        let args_start = search + rel + marker.len();
        if let Some(args_end_rel) = cleaned[args_start..].find(')') {
            let args: Vec<&str> = cleaned[args_start..args_start + args_end_rel]
                .split(',')
                .map(str::trim)
                .collect();
            if args.len() >= 2 {
                table_to_var.insert(args[1].to_owned(), args[0].to_owned());
            }
            search = args_start + args_end_rel + 1;
        } else {
            break;
        }
    }
    table_to_var
}

fn parse_jni_method_table(body: &str) -> Result<Vec<(String, String)>, String> {
    let bytes = body.as_bytes();
    let mut entries = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'{' {
            i += 1;
            continue;
        }
        let (method_name, after_name) = parse_c_string_literals(body, i + 1)?;
        let mut comma = after_name;
        while comma < bytes.len() && bytes[comma].is_ascii_whitespace() {
            comma += 1;
        }
        if comma >= bytes.len() || bytes[comma] != b',' {
            return Err(format!(
                "expected ',' after method name '{method_name}' in JNINativeMethod table"
            ));
        }
        let (signature, after_sig) = parse_c_string_literals(body, comma + 1)?;
        entries.push((method_name, signature));
        match body[after_sig..].find('}') {
            Some(offset) => i = after_sig + offset + 1,
            None => return Err("unterminated JNINativeMethod entry".to_owned()),
        }
    }
    Ok(entries)
}

fn parse_cpp_native_methods(src: &str) -> Result<SignatureMap, String> {
    let cleaned = strip_comments_and_strings(src, true);
    let var_to_class = parse_find_class_bindings(&cleaned);
    let table_to_var = parse_register_natives_bindings(&cleaned);
    let marker = "JNINativeMethod";
    let mut methods = SignatureMap::new();
    let mut search = 0;

    while let Some(rel) = cleaned[search..].find(marker) {
        let after_marker = search + rel + marker.len();
        let bracket = match cleaned[after_marker..].find('[') {
            Some(offset) => after_marker + offset,
            None => break,
        };
        let table_name = cleaned[after_marker..bracket].trim();
        let eq_pos = match cleaned[bracket..].find('=') {
            Some(offset) => bracket + offset,
            None => {
                search = bracket + 1;
                continue;
            }
        };
        let open_brace = match cleaned[eq_pos..].find('{') {
            Some(offset) => eq_pos + offset,
            None => {
                return Err(format!(
                    "expected '{{' for JNINativeMethod table '{table_name}'"
                ));
            }
        };
        let mut depth = 0usize;
        let mut close_brace = None;
        for (idx, b) in cleaned.as_bytes()[open_brace..].iter().enumerate() {
            match b {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        close_brace = Some(open_brace + idx);
                        break;
                    }
                }
                _ => {}
            }
        }
        let close_brace = close_brace
            .ok_or_else(|| format!("unterminated JNINativeMethod table '{table_name}'"))?;
        let class_var = table_to_var
            .get(table_name)
            .ok_or_else(|| format!("no RegisterNatives call found for table '{table_name}'"))?;
        let class_name = var_to_class.get(class_var).ok_or_else(|| {
            format!("no FindClass binding found for jclass variable '{class_var}'")
        })?;

        for (method_name, sig) in parse_jni_method_table(&cleaned[open_brace + 1..close_brace])? {
            let key = (class_name.clone(), method_name);
            if methods.insert(key.clone(), sig).is_some() {
                return Err(format!(
                    "duplicate C++ RegisterNatives entry: {}.{}",
                    key.0, key.1
                ));
            }
        }
        search = close_brace + 1;
    }

    Ok(methods)
}

fn compare_signatures(java: &SignatureMap, cpp: &SignatureMap) -> Vec<String> {
    let mut mismatches = Vec::new();
    for (key, java_sig) in java {
        match cpp.get(key) {
            None => mismatches.push(format!(
                "missing in C++ RegisterNatives: {}.{} {java_sig}",
                key.0, key.1
            )),
            Some(cpp_sig) if cpp_sig != java_sig => mismatches.push(format!(
                "signature mismatch for {}.{}: Java={java_sig} vs C++={cpp_sig}",
                key.0, key.1
            )),
            Some(_) => {}
        }
    }
    for (key, cpp_sig) in cpp {
        if !java.contains_key(key) {
            mismatches.push(format!(
                "missing in Java native declarations: {}.{} {cpp_sig}",
                key.0, key.1
            ));
        }
    }
    mismatches
}

#[test]
fn java_native_declarations_match_cpp_register_natives() {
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

    let mut java_methods = SignatureMap::new();
    for path in java_files {
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("valid UTF-8 Java file stem");
        let class_name = format!("com/shield/rt/{stem}");
        let src = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let parsed = parse_java_native_methods(&class_name, &src)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
        java_methods.extend(parsed);
    }

    let jni_onload = repo_root.join("runtime-native/src/jni_onload.cpp");
    let cpp_src = fs::read_to_string(&jni_onload)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", jni_onload.display()));
    let cpp_methods = parse_cpp_native_methods(&cpp_src)
        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", jni_onload.display()));

    assert!(!java_methods.is_empty(), "no Java native methods parsed");
    assert!(
        !cpp_methods.is_empty(),
        "no C++ RegisterNatives entries parsed"
    );

    let mismatches = compare_signatures(&java_methods, &cpp_methods);
    assert!(
        mismatches.is_empty(),
        "JNI signature check failed ({} issue(s)):\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}

#[test]
fn java_parser_handles_multiline_comments_and_arrays() {
    let src = r#"
        // native comment must be ignored
        /* native block comment */
        public class Sample {
            public static native Object execFastL(int methodId, Object thiz,
                                                  long s0, long[] arr,
                                                  String s[]);
        }
    "#;
    let parsed = parse_java_native_methods("com/shield/rt/Sample", src).unwrap();
    assert_eq!(
        parsed.get(&("com/shield/rt/Sample".to_owned(), "execFastL".to_owned())),
        Some(&"(ILjava/lang/Object;J[J[Ljava/lang/String;)Ljava/lang/Object;".to_owned())
    );
}

#[test]
fn cpp_parser_handles_concatenated_signatures() {
    let src = r#"
        jclass bridge = env->FindClass("com/shield/rt/VmpRuntime");
        static const JNINativeMethod kMethods[] = {
            {"execFastL",
             "(ILjava/lang/Object;JJJJLjava/lang/Object;Ljava/lang/Object;)"
             "Ljava/lang/Object;",
             reinterpret_cast<void*>(&exec_fast_l)},
        };
        env->RegisterNatives(bridge, kMethods, 1);
    "#;
    let parsed = parse_cpp_native_methods(src).unwrap();
    assert_eq!(
        parsed.get(&(
            "com/shield/rt/VmpRuntime".to_owned(),
            "execFastL".to_owned()
        )),
        Some(
            &"(ILjava/lang/Object;JJJJLjava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"
                .to_owned()
        )
    );
}

#[test]
fn compare_detects_missing_and_mismatched_signatures() {
    let java = SignatureMap::from([
        (
            ("com/shield/rt/A".to_owned(), "same".to_owned()),
            "(I)V".to_owned(),
        ),
        (
            ("com/shield/rt/A".to_owned(), "drift".to_owned()),
            "(J)V".to_owned(),
        ),
        (
            ("com/shield/rt/A".to_owned(), "javaOnly".to_owned()),
            "()V".to_owned(),
        ),
    ]);
    let cpp = SignatureMap::from([
        (
            ("com/shield/rt/A".to_owned(), "same".to_owned()),
            "(I)V".to_owned(),
        ),
        (
            ("com/shield/rt/A".to_owned(), "drift".to_owned()),
            "(I)V".to_owned(),
        ),
        (
            ("com/shield/rt/A".to_owned(), "cppOnly".to_owned()),
            "()I".to_owned(),
        ),
    ]);
    let mismatches = compare_signatures(&java, &cpp);
    assert_eq!(mismatches.len(), 3);
    assert!(mismatches[0].contains("signature mismatch"));
    assert!(mismatches[1].contains("missing in C++"));
    assert!(mismatches[2].contains("missing in Java"));
}
