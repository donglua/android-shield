#!/usr/bin/env bash
# Compile the Java bridge (runtime-bridge) into vmp-bridge.dex
# with javac and the Android SDK build-tools d8. The bridge is
# compiled against android.jar only for the class loader types it
# references; it has no other platform dependencies.
#
# Environment:
#   ANDROID_SDK_ROOT   SDK root (fallbacks: ANDROID_HOME,
#                      ANDROID_SDK); used to locate
#                      platforms/android-<api>/android.jar and the
#                      newest build-tools d8 when not overridden
#   SHIELD_ANDROID_API Target API level, default 24 (minSdk floor)
#   ANDROID_JAR        Explicit android.jar path override
#   D8_BIN             Explicit d8 executable override
#   SHIELD_OUT_DIR     Output directory, default dist/bridge
#
# Usage: scripts/build-bridge-dex.sh [--check]
#   --check  Validate the toolchain and print the commands that
#            would run, without building.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
api="${SHIELD_ANDROID_API:-24}"
out_dir="${SHIELD_OUT_DIR:-$repo_root/dist/bridge}"
src_dir="$repo_root/runtime-bridge/src/main/java"
check_only=0
if [[ "${1:-}" == "--check" ]]; then
    check_only=1
elif [[ $# -gt 0 ]]; then
    echo "usage: $0 [--check]" >&2
    exit 2
fi

sdk_root=""
sdk_source=""
for var in ANDROID_SDK_ROOT ANDROID_HOME ANDROID_SDK; do
    value="${!var:-}"
    if [[ -n "$value" ]]; then
        sdk_root="$value"
        sdk_source="$var"
        break
    fi
done
[[ -n "$sdk_root" ]] && echo "note: SDK root from $sdk_source: $sdk_root"
android_jar="${ANDROID_JAR:-}"
if [[ -z "$android_jar" && -n "$sdk_root" ]]; then
    android_jar="$sdk_root/platforms/android-$api/android.jar"
fi
if [[ -z "$android_jar" || ! -f "$android_jar" ]]; then
    echo "error: android.jar not found; searched:" >&2
    echo "       ANDROID_JAR, and platforms/android-$api/android.jar under" >&2
    echo "       ANDROID_SDK_ROOT, ANDROID_HOME, ANDROID_SDK" >&2
    exit 1
fi

d8_bin="${D8_BIN:-}"
if [[ -z "$d8_bin" && -n "$sdk_root" ]]; then
    # Newest build-tools version wins (lexicographic on x.y.z dirs).
    for candidate in "$sdk_root"/build-tools/*/d8; do
        [[ -x "$candidate" ]] && d8_bin="$candidate"
    done
fi
if [[ -z "$d8_bin" || ! -x "$d8_bin" ]]; then
    echo "error: d8 not found; searched:" >&2
    echo "       D8_BIN, and build-tools/*/d8 under" >&2
    echo "       ANDROID_SDK_ROOT, ANDROID_HOME, ANDROID_SDK" >&2
    exit 1
fi
command -v javac >/dev/null || { echo "error: javac not on PATH (JDK required)" >&2; exit 1; }

classes_dir="$repo_root/build/bridge/classes"
dex_dir="$repo_root/build/bridge/dex"
# Read find output line by line instead of mapfile (bash 4+ only;
# macOS ships bash 3.2). Paths with newlines are not supported.
sources=()
while IFS= read -r line; do
    [[ -n "$line" ]] && sources+=("$line")
done <<EOF
$(find "$src_dir" -name '*.java' | sort)
EOF
if [[ ${#sources[@]} -eq 0 ]]; then
    echo "error: no Java sources under $src_dir" >&2
    exit 1
fi

if [[ "$check_only" == 1 ]]; then
    printf 'javac -source 8 -target 8 -bootclasspath %q -d %q' "$android_jar" "$classes_dir"
    printf ' %q' "${sources[@]}"
    printf '\n%q --min-api %q --output %q' "$d8_bin" "$api" "$dex_dir"
    printf ' %q' "$classes_dir/com/shield/rt/VmpRuntime.class"
    printf '\ninstall %q %q\n' "$dex_dir/classes.dex" "$out_dir/vmp-bridge.dex"
    exit 0
fi

rm -rf "$classes_dir" "$dex_dir"
mkdir -p "$classes_dir" "$dex_dir" "$out_dir"
javac -source 8 -target 8 -bootclasspath "$android_jar" \
    -d "$classes_dir" "${sources[@]}"
class_files=()
while IFS= read -r line; do
    [[ -n "$line" ]] && class_files+=("$line")
done <<EOF
$(find "$classes_dir" -name '*.class' | sort)
EOF
"$d8_bin" --min-api "$api" --output "$dex_dir" "${class_files[@]}"
cp "$dex_dir/classes.dex" "$out_dir/vmp-bridge.dex"
echo "built $out_dir/vmp-bridge.dex"
