use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const REQUIRED_ABIS: [&str; 2] = ["arm64-v8a", "armeabi-v7a"];

fn main() {
    println!("cargo:rerun-if-env-changed=SHIELD_EMBED_RUNTIME_DIR");
    println!("cargo:rerun-if-env-changed=SHIELD_REQUIRE_EMBEDDED_RUNTIME");

    let require = env::var("SHIELD_REQUIRE_EMBEDDED_RUNTIME")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR missing"));
    let out_file = out_dir.join("embedded_runtime.rs");

    let embed_dir = env::var_os("SHIELD_EMBED_RUNTIME_DIR").map(PathBuf::from);
    let mut missing = Vec::new();
    let mut bridge_path: Option<PathBuf> = None;
    let mut native_paths: Vec<(&'static str, PathBuf)> = Vec::new();

    if let Some(root) = &embed_dir {
        println!("cargo:rerun-if-changed={}", root.display());
        let bridge = root.join("bridge").join("vmp-bridge.dex");
        println!("cargo:rerun-if-changed={}", bridge.display());
        if bridge.is_file() {
            bridge_path = Some(canonical_or_self(&bridge));
        } else {
            missing.push(bridge.display().to_string());
        }

        for abi in REQUIRED_ABIS {
            let so = root.join("native").join(abi).join("libshield.so");
            println!("cargo:rerun-if-changed={}", so.display());
            if so.is_file() {
                native_paths.push((abi, canonical_or_self(&so)));
            } else {
                missing.push(so.display().to_string());
            }
        }
    } else if require {
        missing.push("SHIELD_EMBED_RUNTIME_DIR is not set".to_string());
    }

    if require && !missing.is_empty() {
        panic!(
            "SHIELD_REQUIRE_EMBEDDED_RUNTIME=1 but embedded runtime artifacts are missing:\n  - {}",
            missing.join("\n  - ")
        );
    }

    let mut code = String::new();
    match bridge_path {
        Some(path) => {
            code.push_str(&format!(
                "pub const EMBEDDED_BRIDGE_DEX: Option<&[u8]> = Some(include_bytes!({:?}));\n",
                path.display().to_string()
            ));
        }
        None => {
            code.push_str("pub const EMBEDDED_BRIDGE_DEX: Option<&[u8]> = None;\n");
        }
    }

    code.push_str("pub const EMBEDDED_NATIVE_LIBS: &[(&str, &[u8])] = &[\n");
    for (abi, path) in native_paths {
        code.push_str(&format!(
            "    ({abi:?}, include_bytes!({:?})),\n",
            path.display().to_string()
        ));
    }
    code.push_str("];\n");

    fs::write(&out_file, code).expect("failed to write embedded_runtime.rs");
}

fn canonical_or_self(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}
