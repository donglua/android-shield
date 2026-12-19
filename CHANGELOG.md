# Changelog

All notable changes to `android-shield` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to Semantic Versioning.

## [0.1.0] - Unreleased (Preview)

Current baseline: `cf1a093be1eb96901fedb3957b90da730f08bcc2bf7cfed6a34c4bd7db2e0c7d`.

### Added
- Standalone Rust workspace (`shield-core`, `shield-dex`, `shield-apk`, `shield-optimize`, `shield-cli`) requiring no target Gradle integration.
- Single-source binary protocol (`protocol/`) and cross-language verification script (`scripts/verify-cross-lang.sh`).
- `SHLD` TLV container with ChaCha20-Poly1305 AEAD, opcode permutation, and per-APK randomized master key slot patching.
- Pure Rust DEX v35–v40 parsing, rule-based eligibility filtering, VMP IR lowering, stub generation, index remapping, and serialization.
- Pure Rust deterministic 4 B / 16 KB aligned APK repackaging with PEM/JKS/PKCS#12 keystore loading and APK Signature Scheme v2/v3 signing and verification.
- Optional DEX extraction layer (`dexEncrypt`, default `standalone-shell` mode) with LZ4-first compression and dual-entry stubs (`StubAppComponentFactory` for API 28+, `StubApplication` for API 24–27).
- C++17 native runtime (`runtime-native/`) covering Canonical ISA v1, `MappedApk` direct `base.apk` payload loading in `nativeMountDex`, per-thread resolution cache, and optional RASP anti-debug checks (`SHIELD_ANTI_DEBUG`).
- Build scripts for dual-ABI `libshield.so` (`scripts/build-native.sh`) and `vmp-bridge.dex` (`scripts/build-bridge-dex.sh`), plus batch evaluation (`scripts/sample-matrix.sh`).

### Security
- Restricted GitHub Actions `GITHUB_TOKEN` default permissions to `contents: read`.
- Wiped master, derived, ChaCha20 initial state, and Poly1305 secret key limbs from stack/object memory after use.
- Prevented signed integer overflow in `parse_tracer_pid` and kept an overlap tail across `/proc/self/maps` buffer boundaries during hook scanning.
- Fail-closed check for missing pepper fingerprint marker in `shield-cli`.

### Known Limitations (Preview Scope)
- Recommended for narrow-rule protection of low-frequency core methods; full-package default virtualization should wait for device-side equivalence testing.
- Device-side `androidTest` equivalence matrix (multiple Android versions and 16 KB page-size devices) is not yet automated in CI.
- `invoke-custom` / `invoke-polymorphic` methods are skipped and reported in `report.json`.
- Pure VMP mode `nativeInit` still uses the `ClassLoader` resource stream fallback (`standalone-shell` `nativeMountDex` uses `apk_mmap` directly).
- Desktop GUI and unified Rule IR migration are planned after the CLI preview release (see `docs/rules.md`).
