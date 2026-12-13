#!/usr/bin/env bash
# Build libshield.so for arm64-v8a and armeabi-v7a with the Android
# NDK CMake toolchain. 64-bit output is linked with a 16 KB maximum
# page size so LOAD segments stay loadable on 16 KB page devices;
# 32-bit output keeps the conventional 4 KB alignment.
#
# Environment:
#   ANDROID_NDK_HOME   NDK root (or ANDROID_NDK_ROOT / NDK_HOME)
#   SHIELD_ANDROID_API Target API level, default 24 (minSdk floor)
#   SHIELD_OUT_DIR     Output root, default dist/native
#   SHIELD_CLANG_BIN   Optional OLLVM-compatible Clang, forwarded
#                      to CMake as SHIELD_CLANG_BIN
#   SHIELD_OLLVM_FLAGS Optional extra flags, forwarded to CMake
#
# Usage: scripts/build-native.sh [--check]
#   --check  Validate the toolchain and print the commands that
#            would run, without building.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
api="${SHIELD_ANDROID_API:-24}"
out_dir="${SHIELD_OUT_DIR:-$repo_root/dist/native}"
check_only=0
if [[ "${1:-}" == "--check" ]]; then
    check_only=1
elif [[ $# -gt 0 ]]; then
    echo "usage: $0 [--check]" >&2
    exit 2
fi

ndk_home="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-${NDK_HOME:-}}}"
if [[ -z "$ndk_home" ]]; then
    echo "error: set ANDROID_NDK_HOME to the Android NDK root" >&2
    exit 1
fi
toolchain="$ndk_home/build/cmake/android.toolchain.cmake"
if [[ ! -f "$toolchain" ]]; then
    echo "error: NDK CMake toolchain not found: $toolchain" >&2
    exit 1
fi
command -v cmake >/dev/null || { echo "error: cmake not on PATH" >&2; exit 1; }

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
        -DANDROID_STL=none
        -DCMAKE_BUILD_TYPE=Release
        "-DCMAKE_SHARED_LINKER_FLAGS=-Wl,-z,max-page-size=$page_size"
    )
    if [[ -n "${SHIELD_CLANG_BIN:-}" ]]; then
        cmake_args+=("-DSHIELD_CLANG_BIN=$SHIELD_CLANG_BIN")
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
    cmake "${cmake_args[@]}"
    cmake --build "$build_dir" --target shield
    mkdir -p "$dest_dir"
    cp "$build_dir/libshield.so" "$dest_dir/libshield.so"
    echo "built $dest_dir/libshield.so"
}

build_abi arm64-v8a 16384
build_abi armeabi-v7a 4096
