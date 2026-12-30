#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${ROOT}/runtime-native/build"
TEST_KEY="000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

"${ROOT}/scripts/gen-protocol.sh" --check
# shield-gui is excluded: it needs a desktop GPUI toolchain and
# is verified separately (docs/adr/ADR-0002-gui.md); default-members
# already keeps it out of plain `cargo test`.
cargo test --manifest-path "${ROOT}/Cargo.toml" --workspace --exclude shield-gui

cmake -S "${ROOT}/runtime-native" -B "${BUILD_DIR}"
cmake --build "${BUILD_DIR}"
ctest --test-dir "${BUILD_DIR}" --output-on-failure

GOLDEN_OUT="${TMP_DIR}/m1_1_golden.shld"
cargo run --manifest-path "${ROOT}/Cargo.toml" -p shield-core --example emit_golden -- "${GOLDEN_OUT}" "${TEST_KEY}"
cmp -s "${GOLDEN_OUT}" "${ROOT}/protocol/golden/m1_1_arithmetic_loop.shld"
"${BUILD_DIR}/shield_cross_lang_golden_test" "${GOLDEN_OUT}" "${TEST_KEY}"
