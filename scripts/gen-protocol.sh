#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec cargo run --quiet \
    --manifest-path "${ROOT}/scripts/gen-protocol/Cargo.toml" \
    --target-dir "${ROOT}/target" \
    -- "$@"
