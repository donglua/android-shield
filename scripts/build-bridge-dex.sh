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
#   SHIELD_ANDROID_API Target API level, default 24 (minSdk floor).
#                      Used as the d8 --min-api floor. The compile
#                      android.jar is auto-selected from installed
#                      platforms (exact match preferred, otherwise
#                      the lowest installed API >= target, otherwise
#                      the highest installed). Compiling against a
#                      higher API is safe here: VmpRuntime only
#                      references java.lang/java.io basics and no
#                      android.* types, so no post-minSdk symbols
#                      can leak in; d8 still emits for --min-api.
#   ANDROID_JAR        Explicit android.jar path override (wins
#                      over auto-selection)
#   D8_BIN             Explicit d8 executable override
#   SHIELD_OUT_DIR     Output directory, default dist/bridge
#   SHIELD_DEBUG_LOGS  Set to 1 to enable ShieldLog output; default 0 (stripped)
#
# Usage: scripts/build-bridge-dex.sh [--check]
#   --check  Validate the toolchain and print the commands that
#            would run, without building.
set -euo pipefail

expand_tilde() {
    local p="$1"
    case "$p" in
        "~")
            printf '%s\n' "$HOME"
            ;;
        "~/"*)
            printf '%s\n' "$HOME/${p#\~/}"
            ;;
        "~"*)
            local rest="${p#\~}"
            local user="${rest%%/*}"
            local tail=""
            if [[ "$rest" == */* ]]; then
                tail="/${rest#*/}"
            fi
            local user_home=""
            if command -v getent >/dev/null 2>&1; then
                user_home="$(getent passwd "$user" 2>/dev/null | cut -d: -f6 || true)"
            fi
            if [[ -z "$user_home" ]] && command -v dscl >/dev/null 2>&1; then
                user_home="$(dscl . -read "/Users/$user" NFSHomeDirectory 2>/dev/null | awk '/^NFSHomeDirectory:/{sub(/^NFSHomeDirectory:[[:space:]]*/, ""); print; exit}' || true)"
            fi
            if [[ -z "$user_home" ]] && command -v python3 >/dev/null 2>&1; then
                user_home="$(python3 -c 'import os,sys; u=sys.argv[1]; e=os.path.expanduser("~"+u); print("" if e=="~"+u else e)' "$user" 2>/dev/null || true)"
            fi
            if [[ -n "$user_home" ]]; then
                printf '%s\n' "${user_home%/}$tail"
            else
                printf '%s\n' "$p"
            fi
            ;;
        *)
            printf '%s\n' "$p"
            ;;
    esac
}

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
api="${SHIELD_ANDROID_API:-24}"
out_dir="$(expand_tilde "${SHIELD_OUT_DIR:-$repo_root/dist/bridge}")"
src_dir="$repo_root/runtime-bridge/src/main/java"
debug_logs="${SHIELD_DEBUG_LOGS:-0}"
check_only=0
if [[ "${1:-}" == "--check" ]]; then
    check_only=1
elif [[ $# -gt 0 ]]; then
    echo "usage: $0 [--check]" >&2
    exit 2
fi

sdk_root=""
sdk_raw=""
sdk_source=""
for var in ANDROID_SDK_ROOT ANDROID_HOME ANDROID_SDK; do
    value="${!var:-}"
    if [[ -n "$value" ]]; then
        sdk_raw="$value"
        sdk_root="$(expand_tilde "$value")"
        sdk_source="$var"
        break
    fi
done
if [[ -n "$sdk_root" && ! -d "$sdk_root" ]]; then
    echo "error: SDK directory does not exist: $sdk_root (from $sdk_source='$sdk_raw')" >&2
    echo "       check $sdk_source and use an unquoted absolute path, e.g.:" >&2
    echo "       export ANDROID_SDK_ROOT=\$HOME/Android/Sdk" >&2
    exit 1
fi
[[ -n "$sdk_root" ]] && echo "note: SDK root from $sdk_source: $sdk_root"
android_jar_raw="${ANDROID_JAR:-}"
android_jar=""
if [[ -n "$android_jar_raw" ]]; then
    android_jar="$(expand_tilde "$android_jar_raw")"
    echo "note: android.jar from ANDROID_JAR: $android_jar"
elif [[ -n "$sdk_root" ]]; then
    # Auto-select from installed platforms: exact API preferred,
    # otherwise lowest installed API >= target, otherwise highest
    # installed. Non-numeric platform dirs (previews) are skipped.
    best_ge=""
    best_ge_api=""
    best_any=""
    best_any_api=""
    for candidate in "$sdk_root"/platforms/android-*/android.jar; do
        [[ -f "$candidate" ]] || continue
        platform_dir="${candidate%/android.jar}"
        platform_api="${platform_dir##*/android-}"
        case "$platform_api" in
            ''|*[!0-9]*) continue ;;
        esac
        if [[ "$platform_api" == "$api" ]]; then
            best_ge="$candidate"
            best_ge_api="$platform_api"
            break
        fi
        if [[ "$platform_api" -gt "$api" ]]; then
            if [[ -z "$best_ge_api" || "$platform_api" -lt "$best_ge_api" ]]; then
                best_ge="$candidate"
                best_ge_api="$platform_api"
            fi
        fi
        if [[ -z "$best_any_api" || "$platform_api" -gt "$best_any_api" ]]; then
            best_any="$candidate"
            best_any_api="$platform_api"
        fi
    done
    if [[ -n "$best_ge" ]]; then
        android_jar="$best_ge"
        echo "note: android.jar API $best_ge_api (target min-api $api): $android_jar"
    elif [[ -n "$best_any" ]]; then
        android_jar="$best_any"
        echo "note: android.jar API $best_any_api below target min-api $api; bridge uses only basic java.* APIs: $android_jar"
    fi
fi
if [[ -z "$android_jar" || ! -f "$android_jar" ]]; then
    if [[ -n "$android_jar_raw" ]]; then
        echo "error: ANDROID_JAR path does not exist: $android_jar (from ANDROID_JAR='$android_jar_raw')" >&2
    elif [[ -n "$sdk_root" ]]; then
        echo "error: SDK directory exists ($sdk_root) but is incomplete: missing platforms/android-*/android.jar" >&2
    else
        echo "error: android.jar not found; searched ANDROID_JAR and ANDROID_SDK_ROOT/ANDROID_HOME/ANDROID_SDK" >&2
    fi
    echo "       install a platform, e.g.: sdkmanager \"platforms;android-$api\"" >&2
    exit 1
fi

d8_raw="${D8_BIN:-}"
d8_bin=""
if [[ -n "$d8_raw" ]]; then
    d8_bin="$(expand_tilde "$d8_raw")"
fi
if [[ -z "$d8_bin" && -n "$sdk_root" ]]; then
    # Newest build-tools version wins (lexicographic on x.y.z dirs).
    for candidate in "$sdk_root"/build-tools/*/d8; do
        [[ -x "$candidate" ]] && d8_bin="$candidate"
    done
fi
if [[ -z "$d8_bin" || ! -x "$d8_bin" ]]; then
    if [[ -n "$d8_raw" ]]; then
        if [[ -e "$d8_bin" ]]; then
            echo "error: d8 exists ($d8_bin) but is not executable (from D8_BIN='$d8_raw')" >&2
        else
            echo "error: D8_BIN path does not exist: $d8_bin (from D8_BIN='$d8_raw')" >&2
        fi
    elif [[ -n "$sdk_root" ]]; then
        echo "error: SDK directory exists ($sdk_root) but is incomplete: missing build-tools/*/d8" >&2
    else
        echo "error: d8 not found; searched D8_BIN and ANDROID_SDK_ROOT/ANDROID_HOME/ANDROID_SDK" >&2
    fi
    echo "       install build-tools, e.g.: sdkmanager \"build-tools;34.0.0\"" >&2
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

# Java 8 source/target is intentional: the bridge must stay within
# the bytecode level d8 accepts for the minSdk 24 floor. Newer JDKs
# warn that source/target 8 is obsolete; -Xlint:-options silences
# only that options-category warning, other warnings still show.
javac_opts=(-source 8 -target 8 -Xlint:-options)
if [[ "$check_only" == 1 ]]; then
    printf 'javac -source 8 -target 8 -Xlint:-options -bootclasspath %q -d %q' "$android_jar" "$classes_dir"
    printf ' %q' "${sources[@]}"
    printf '\n%q --min-api %q --output %q' "$d8_bin" "$api" "$dex_dir"
    printf ' %q' "$classes_dir/com/shield/rt/InMemoryDexLoaderHelper.class" \
        "$classes_dir/com/shield/rt/InMemoryDexLoaderHelper\$Mode.class" \
        "$classes_dir/com/shield/rt/NativeBridge.class" \
        "$classes_dir/com/shield/rt/ProcessFilter.class" \
        "$classes_dir/com/shield/rt/ShieldLog.class" \
        "$classes_dir/com/shield/rt/StubAppComponentFactory.class" \
        "$classes_dir/com/shield/rt/StubApplication.class" \
        "$classes_dir/com/shield/rt/VmpRuntime.class"
    printf '\ninstall %q %q\n' "$dex_dir/classes.dex" "$out_dir/vmp-bridge.dex"
    exit 0
fi

gen_dir="$repo_root/build/bridge/gen"
rm -rf "$classes_dir" "$dex_dir" "$gen_dir"
mkdir -p "$classes_dir" "$dex_dir" "$out_dir"
compile_sources=("${sources[@]}")
if [[ "$debug_logs" == "1" ]]; then
    mkdir -p "$gen_dir/com/shield/rt"
    sed 's/static final boolean ENABLED = false;/static final boolean ENABLED = true;/' \
        "$src_dir/com/shield/rt/ShieldLog.java" > "$gen_dir/com/shield/rt/ShieldLog.java"
    filtered=()
    for s in "${compile_sources[@]}"; do
        if [[ "$s" != "$src_dir/com/shield/rt/ShieldLog.java" ]]; then
            filtered+=("$s")
        fi
    done
    filtered+=("$gen_dir/com/shield/rt/ShieldLog.java")
    compile_sources=("${filtered[@]}")
fi
javac "${javac_opts[@]}" -bootclasspath "$android_jar" \
    -d "$classes_dir" "${compile_sources[@]}"
class_files=()
while IFS= read -r line; do
    [[ -n "$line" ]] && class_files+=("$line")
done <<EOF
$(find "$classes_dir" -name '*.class' | sort)
EOF
d8_opts=(--min-api "$api")
if [[ "$debug_logs" != "1" ]]; then
    d8_opts+=(--release)
fi
"$d8_bin" "${d8_opts[@]}" --output "$dex_dir" "${class_files[@]}"
cp "$dex_dir/classes.dex" "$out_dir/vmp-bridge.dex"
echo "built $out_dir/vmp-bridge.dex"
