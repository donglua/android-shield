//! 编译期内嵌的默认运行时产物（仅 `shield-gui`，不影响 `shield-cli`）。

include!(concat!(env!("OUT_DIR"), "/embedded_runtime.rs"));

pub const ZERO_PEPPER_NOTE: &str = "零 pepper 预构建（未混入 SHIELD_PRIVATE_PEPPER）";

pub fn bridge_dex() -> Option<&'static [u8]> {
    EMBEDDED_BRIDGE_DEX
}

pub fn native_libs() -> &'static [(&'static str, &'static [u8])] {
    EMBEDDED_NATIVE_LIBS
}

pub fn has_bridge_dex() -> bool {
    EMBEDDED_BRIDGE_DEX.is_some()
}

pub fn has_native_libs() -> bool {
    !EMBEDDED_NATIVE_LIBS.is_empty()
}

pub fn native_abis() -> Vec<String> {
    let mut abis: Vec<String> = EMBEDDED_NATIVE_LIBS
        .iter()
        .map(|(abi, _)| (*abi).to_string())
        .collect();
    abis.sort();
    abis
}
