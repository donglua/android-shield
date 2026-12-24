# Changelog

All notable changes to `android-shield` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to Semantic Versioning.

## [0.2.0] - 2026-12-24

### Added
- Desktop GUI (GPUI console) with structured protect progress and cancellation, signing profiles, and Inspect & Verify views.
- Embedded default runtime in the GUI binary (`vmp-bridge.dex` plus `arm64-v8a` / `armeabi-v7a` `libshield.so`) for zero-configuration protection, with explicit runtime paths still available to override it with a privately rebuilt runtime.
- Preflight validation before protect starts, with Chinese GUI error presentation for missing or mismatched runtime components.

### Changed
- Protection scope options now state what each scope includes before what it excludes (`core` / `app` / `all`).
- Fixed console log rows being compressed into unreadable stripes; log lists now keep readable row height and scroll normally.

### Security
- Fail-closed payload encryption: a missing key slot, missing native runtime, or pepper fingerprint mismatch now aborts protection instead of falling back to a fixed root key.
- Default zero-pepper runtime use is disclosed in the GUI, with guidance to set `SHIELD_PRIVATE_PEPPER` and rebuild `libshield.so` for the stronger protection tier.

### Known Limitations
- The macOS arm64 GUI is ad-hoc signed and not notarized; clear quarantine attributes with `xattr -cr Shield.app` if macOS blocks first launch.
- The embedded default runtime uses zero pepper; use a privately rebuilt runtime via explicit paths for the stronger protection tier.
- The device-side equivalence matrix (multiple Android versions and 16 KB page-size devices) is not yet automated in CI.
- `invoke-custom` / `invoke-polymorphic` methods are skipped and reported in `report.json`.

## [0.1.0] - 2026-12-19

### Added
- Dual licensing under MIT OR Apache-2.0 (LICENSE-MIT, LICENSE-APACHE).
- Standalone Rust workspace (`shield-core`, `shield-dex`, `shield-apk`, `shield-optimize`, `shield-cli`) requiring no target Gradle integration.
- Single-source binary protocol (`protocol/`) and cross-language verification script (`scripts/verify-cross-lang.sh`).
- `SHLD` TLV container with ChaCha20-Poly1305 AEAD, opcode permutation, and per-APK randomized master key slot patching.
- Pure Rust DEX v35–v40 parsing, rule-based eligibility filtering, VMP IR lowering, stub generation, index remapping, and serialization.
- Pure Rust deterministic 4 B / 16 KB aligned APK repackaging with PEM/JKS/PKCS#12 keystore loading and APK Signature Scheme v2/v3 signing and verification.
- Optional DEX extraction layer (`dexEncrypt`) with LZ4-first compression and dual-entry stubs (`StubAppComponentFactory` for API 28+, `StubApplication` for API 24–27).
- C++17 native runtime (`runtime-native/`) covering Canonical ISA v1, `MappedApk` direct `base.apk` payload loading in `nativeMountDex`, per-thread resolution cache, and optional RASP anti-debug checks (`SHIELD_ANTI_DEBUG`).
- Build scripts for dual-ABI `libshield.so` (`scripts/build-native.sh`) and `vmp-bridge.dex` (`scripts/build-bridge-dex.sh`), plus batch evaluation (`scripts/sample-matrix.sh`).

### Security
- Restricted GitHub Actions `GITHUB_TOKEN` default permissions to `contents: read`.
- Wiped master, derived, ChaCha20 initial state, and Poly1305 secret key limbs from stack/object memory after use.
- Prevented signed integer overflow in `parse_tracer_pid` and kept an overlap tail across `/proc/self/maps` buffer boundaries during hook scanning.
- Fail-closed check for missing pepper fingerprint marker in `shield-cli`.

### Known Limitations
- Recommended for narrow-rule protection of low-frequency core methods; full-package default virtualization should wait for device-side equivalence testing.
- Device-side `androidTest` equivalence matrix (multiple Android versions and 16 KB page-size devices) is not yet automated in CI.
- `invoke-custom` / `invoke-polymorphic` methods are skipped and reported in `report.json`.
- Pure VMP mode `nativeInit` still uses the `ClassLoader` resource stream fallback (standalone-shell `nativeMountDex` uses `apk_mmap` directly).
- Desktop GUI and unified Rule IR migration are planned after the CLI release (see `docs/rules.md`).
