#!/usr/bin/env bash
# Build libshield.so for arm64-v8a and armeabi-v7a with the Android
# NDK CMake toolchain. 64-bit output is linked with a 16 KB maximum
# page size so LOAD segments stay loadable on 16 KB page devices;
# 32-bit output keeps the conventional 4 KB alignment.
#
# The runtime uses the C++ standard library (containers, string,
# mutex), so the build selects ANDROID_STL=c++_static: libc++ is
# linked statically and the injected .so carries no runtime
# dependency on a libc++_shared.so the host app may not bundle.
# ANDROID_STL=none/system provide no (or only minimal) STL headers
# and fail on standard includes such as <array>.
#
# Environment:
#   ANDROID_NDK_HOME   NDK root. Fallbacks, in order: ANDROID_NDK,
#                      ANDROID_NDK_ROOT, NDK_HOME, then the newest
#                      version directory under $SDK/ndk, where the
#                      SDK root comes from ANDROID_SDK_ROOT,
#                      ANDROID_HOME, or ANDROID_SDK.
#   SHIELD_ANDROID_API Target API level, default 24 (minSdk floor)
#   SHIELD_OUT_DIR     Output root, default dist/native
#   SHIELD_CLANG_BIN   Optional OLLVM-compatible Clang, forwarded
#                      to CMake as SHIELD_CLANG_BIN
#   SHIELD_OLLVM_FLAGS Optional extra flags, forwarded to CMake
#   SHIELD_DEBUG_LOGS  Set to 1 to keep debug logcat output; default 0 (stripped)
#   SHIELD_ANTI_DEBUG  Set to 0 to disable RASP anti-debug checks; default 1 (enabled)
#   SHIELD_PROFILE_HOT Set to 1 to enable VMP hot-method Top-20 profiler; default 0 (off)
#   SHIELD_PRIVATE_PEPPER Optional private release factor mixed into key shares
#
# Usage: scripts/build-native.sh [--check]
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
out_dir="$(expand_tilde "${SHIELD_OUT_DIR:-$repo_root/dist/native}")"
debug_logs="${SHIELD_DEBUG_LOGS:-0}"
anti_debug="${SHIELD_ANTI_DEBUG:-1}"
profile_hot="${SHIELD_PROFILE_HOT:-0}"
check_only=0
if [[ "${1:-}" == "--check" ]]; then
    check_only=1
elif [[ $# -gt 0 ]]; then
    echo "usage: $0 [--check]" >&2
    exit 2
fi

sdk_raw="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-${ANDROID_SDK:-}}}"
sdk_root=""
if [[ -n "$sdk_raw" ]]; then
    sdk_root="$(expand_tilde "$sdk_raw")"
fi
ndk_home=""
ndk_raw=""
ndk_source=""
for var in ANDROID_NDK_HOME ANDROID_NDK ANDROID_NDK_ROOT NDK_HOME; do
    value="${!var:-}"
    if [[ -n "$value" ]]; then
        ndk_raw="$value"
        ndk_home="$(expand_tilde "$value")"
        ndk_source="$var"
        break
    fi
done
if [[ -z "$ndk_home" && -n "$sdk_root" && -d "$sdk_root/ndk" ]]; then
    # Newest version directory wins (lexicographic on version dirs).
    for candidate in "$sdk_root"/ndk/*/; do
        [[ -d "$candidate" ]] && ndk_home="${candidate%/}"
    done
    if [[ -n "$ndk_home" ]]; then
        ndk_raw="$ndk_home"
        ndk_source="$sdk_root/ndk (newest)"
    fi
fi
if [[ -z "$ndk_home" ]]; then
    echo "error: Android NDK not found; searched:" >&2
    echo "       ANDROID_NDK_HOME, ANDROID_NDK, ANDROID_NDK_ROOT, NDK_HOME" >&2
    echo "       \$SDK/ndk/* with SDK from ANDROID_SDK_ROOT, ANDROID_HOME, ANDROID_SDK" >&2
    exit 1
fi
if [[ ! -d "$ndk_home" ]]; then
    echo "error: NDK directory does not exist: $ndk_home (from $ndk_source='$ndk_raw')" >&2
    echo "       check $ndk_source and use an unquoted absolute path, e.g.:" >&2
    echo "       export ANDROID_NDK_HOME=\$HOME/Android/Sdk/ndk/<version>" >&2
    exit 1
fi
echo "note: NDK root from $ndk_source: $ndk_home"
toolchain="$ndk_home/build/cmake/android.toolchain.cmake"
if [[ ! -f "$toolchain" ]]; then
    # Some installers nest the NDK one level deeper, e.g.
    # <ndk>/android-ndk-r29/build/cmake/android.toolchain.cmake;
    # adopt that inner directory as the NDK root.
    for candidate in \
        "$ndk_home"/android-ndk-*/build/cmake/android.toolchain.cmake; do
        if [[ -f "$candidate" ]]; then
            toolchain="$candidate"
            ndk_home="${candidate%/build/cmake/android.toolchain.cmake}"
            echo "note: using nested NDK root: $ndk_home"
            break
        fi
    done
fi
if [[ ! -f "$toolchain" ]]; then
    echo "error: NDK directory exists ($ndk_home) but is incomplete: missing build/cmake/android.toolchain.cmake" >&2
    echo "       reinstall via sdkmanager \"ndk;<version>\" or replace with a complete NDK" >&2
    exit 1
fi
command -v cmake >/dev/null || { echo "error: cmake not on PATH" >&2; exit 1; }
llvm_strip=""
llvm_readelf=""
for candidate in "$ndk_home"/toolchains/llvm/prebuilt/*/bin/llvm-strip; do
    [[ -x "$candidate" ]] && llvm_strip="$candidate"
done
for candidate in "$ndk_home"/toolchains/llvm/prebuilt/*/bin/llvm-readelf; do
    [[ -x "$candidate" ]] && llvm_readelf="$candidate"
done
# Preflight: the NDK must ship libc++ headers (c++_static). NDK r19+
# keeps them under the LLVM sysroot; older layouts used sources/.
stl_header=""
for candidate in \
    "$ndk_home"/toolchains/llvm/prebuilt/*/sysroot/usr/include/c++/v1/array \
    "$ndk_home/sources/cxx-stl/llvm-libc++/include/array"; do
    [[ -f "$candidate" ]] && stl_header="$candidate" && break
done
if [[ -z "$stl_header" ]]; then
    echo "error: libc++ headers not found under NDK: $ndk_home" >&2
    echo "       ANDROID_NDK_HOME must point at a complete NDK (r21+ recommended)" >&2
    exit 1
fi

build_abi() {
    local abi="$1" page_size="$2"
    local build_dir="$repo_root/build/native/$abi"
    local dest_dir="$out_dir/$abi"
    local -a cmake_args=(
        -S "$repo_root/runtime-native"
        -B "$build_dir"
        -DCMAKE_TOOLCHAIN_FILE="$toolchain"
        -DANDROID_ABI="$abi"
        -DANDROID_PLATFORM="android-$api"
        -DANDROID_STL=c++_static
        -DCMAKE_BUILD_TYPE=Release
        "-DCMAKE_SHARED_LINKER_FLAGS=-Wl,-z,max-page-size=$page_size"
    )
    if [[ "$debug_logs" == "1" ]]; then
        cmake_args+=("-DSHIELD_DEBUG_LOGS=ON")
    else
        cmake_args+=("-DSHIELD_DEBUG_LOGS=OFF")
    fi
    if [[ "$anti_debug" == "0" ]]; then
        cmake_args+=("-DSHIELD_ANTI_DEBUG=OFF")
    else
        cmake_args+=("-DSHIELD_ANTI_DEBUG=ON")
    fi
    if [[ "$profile_hot" == "1" ]]; then
        cmake_args+=("-DSHIELD_PROFILE_HOT=ON")
    else
        cmake_args+=("-DSHIELD_PROFILE_HOT=OFF")
    fi
    if [[ -n "${SHIELD_PRIVATE_PEPPER:-}" ]]; then
        local pepper_hex pepper_fp_bytes
        pepper_hex="$(python3 -c 'import hashlib,os; print(hashlib.sha256(b"SHLD_PEPPER_V1" + os.environ["SHIELD_PRIVATE_PEPPER"].encode()).hexdigest())')"
        pepper_fp_bytes="$(python3 -c 'import hashlib,os; d=hashlib.sha256(b"SHLD_PEPPER_V1" + os.environ["SHIELD_PRIVATE_PEPPER"].encode()).digest(); t=hashlib.sha256(b"SHLD_PFP_TAG_V1" + d).digest()[:8]; print(",".join(f"0x{b:02x}" for b in t))')"
        cmake_args+=("-DSHIELD_PRIVATE_PEPPER_HEX=$pepper_hex")
        cmake_args+=("-DSHIELD_PRIVATE_PEPPER_FP_BYTES=$pepper_fp_bytes")
    else
        cmake_args+=("-DSHIELD_PRIVATE_PEPPER_HEX=")
        cmake_args+=("-DSHIELD_PRIVATE_PEPPER_FP_BYTES=")
    fi
    if [[ -n "${SHIELD_CLANG_BIN:-}" ]]; then
        cmake_args+=("-DSHIELD_CLANG_BIN=$(expand_tilde "$SHIELD_CLANG_BIN")")
    fi
    if [[ -n "${SHIELD_OLLVM_FLAGS:-}" ]]; then
        cmake_args+=("-DSHIELD_OLLVM_FLAGS=$SHIELD_OLLVM_FLAGS")
    fi
    if [[ "$check_only" == 1 ]]; then
        printf 'cmake'
        printf ' %q' "${cmake_args[@]}"
        printf '\ncmake --build %q --target shield\n' "$build_dir"
        printf 'install %q %q\n' "$build_dir/libshield.so" "$dest_dir/libshield.so"
        return
    fi
    # A build dir configured with a different STL keeps the old
    # choice in CMakeCache.txt and ignores the new -D value;
    # drop the cache so the toolchain reconfigures cleanly.
    if [[ -f "$build_dir/CMakeCache.txt" ]] && \
       ! grep -q '^ANDROID_STL[^=]*=c++_static$' "$build_dir/CMakeCache.txt"; then
        echo "note: clearing stale CMake cache in $build_dir (STL changed)"
        rm -rf "$build_dir/CMakeCache.txt" "$build_dir/CMakeFiles"
    fi
    cmake "${cmake_args[@]}"
    cmake --build "$build_dir" --target shield
    mkdir -p "$dest_dir"
    cp "$build_dir/libshield.so" "$dest_dir/libshield.so"
    if [[ -n "$llvm_strip" ]]; then
        "$llvm_strip" --strip-all "$dest_dir/libshield.so"
    else
        echo "warning: llvm-strip not found under $ndk_home; libshield.so left unstripped" >&2
    fi
    if [[ "$page_size" == 16384 && -n "$llvm_readelf" ]]; then
        # Every PT_LOAD must carry at least 16 KB p_align, or the
        # APK fails 16 KB devices because of the injected runtime.
        if ! "$llvm_readelf" -lW "$dest_dir/libshield.so" | awk '
            function hexval(text,   value, i, digit) {
                value = 0
                sub(/^0x/, "", text)
                for (i = 1; i <= length(text); i++) {
                    digit = index("0123456789abcdef", tolower(substr(text, i, 1))) - 1
                    value = value * 16 + digit
                }
                return value
            }
            $1 == "LOAD" { found = 1; if (hexval($NF) < 16384) bad = 1 }
            END { exit !(found && !bad) }'; then
            echo "error: $dest_dir/libshield.so PT_LOAD alignment below 16 KB" >&2
            exit 1
        fi
    fi
    size_bytes=$(wc -c < "$dest_dir/libshield.so" | tr -d ' ')
    echo "built $dest_dir/libshield.so ($size_bytes bytes, stripped)"
}

build_abi arm64-v8a 16384
build_abi armeabi-v7a 4096
