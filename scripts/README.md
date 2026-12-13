# Build and verification scripts

- `gen-protocol.sh`: pure-Rust generator (`scripts/gen-protocol/`) that produces Rust and C++ protocol definitions and Golden tests from `protocol/shld_spec.toml` (supports `--check`).
- `sample-matrix.sh`: runs `protect` + `verify` over every APK in a sample directory and summarizes virtualization coverage (per-sample table, aggregate skip-reason Top, Compose exclusions, `summary.json`); non-zero exit when any sample fails.
- `verify-cross-lang.sh`: runs protocol checks, Rust workspace tests, CMake/CTest native tests (including Mock JNI), and Rust-to-C++ encrypted SHLD Golden payload verification.
- `build-runtime.sh`: planned for milestone 1.2 to build `vmp-bridge.dex` and Android runtime ABIs once an NDK toolchain is configured.
