#!/usr/bin/env bash
# Lightweight unit checks for tilde expansion and error classification in
# scripts/build-native.sh and scripts/build-bridge-dex.sh. Never runs a real build.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fake_home="$tmp/home with spaces"
fake_ndk="$fake_home/ndk-ok"
mkdir -p "$fake_ndk/build/cmake" "$fake_ndk/sources/cxx-stl/llvm-libc++/include"
touch "$fake_ndk/build/cmake/android.toolchain.cmake"
touch "$fake_ndk/sources/cxx-stl/llvm-libc++/include/array"

# 1. ~/ expansion succeeds in --check mode (including spaces in HOME)
# Ensure a stub cmake exists on PATH if the host lacks cmake.
stub_bin="$tmp/bin"
mkdir -p "$stub_bin"
printf '#!/usr/bin/env bash\nexit 0\n' > "$stub_bin/cmake"
chmod +x "$stub_bin/cmake"
out="$(PATH="$stub_bin:$PATH" HOME="$fake_home" ANDROID_NDK_HOME="~/ndk-ok" bash "$repo_root/scripts/build-native.sh" --check 2>&1)"
grep -q "ndk-ok" <<< "$out"

# 2. ~user expansion resolves current user home without eval
cur_user="$(id -un)"
cur_home="$(python3 -c 'import os,sys; print(os.path.expanduser("~"+sys.argv[1]))' "$cur_user")"
out="$(ANDROID_NDK_HOME="~$cur_user/nonexistent-shield-ndk-check" bash "$repo_root/scripts/build-native.sh" --check 2>&1 || true)"
grep -q "does not exist: $cur_home/nonexistent-shield-ndk-check" <<< "$out"

# 3. Nonexistent path reports "does not exist" with raw + expanded path
out="$(HOME="$fake_home" ANDROID_NDK_HOME="~/missing-ndk" bash "$repo_root/scripts/build-native.sh" --check 2>&1 || true)"
grep -q "NDK directory does not exist: $fake_home/missing-ndk" <<< "$out"
grep -q "ANDROID_NDK_HOME='~/missing-ndk'" <<< "$out"

# 4. Existing incomplete NDK reports missing build/cmake/android.toolchain.cmake
empty_ndk="$tmp/incomplete-ndk"
mkdir -p "$empty_ndk"
out="$(ANDROID_NDK_HOME="$empty_ndk" bash "$repo_root/scripts/build-native.sh" --check 2>&1 || true)"
grep -q "is incomplete: missing build/cmake/android.toolchain.cmake" <<< "$out"

# 5. Bridge script distinguishes nonexistent SDK vs incomplete SDK
out="$(HOME="$fake_home" ANDROID_SDK_ROOT="~/missing-sdk" bash "$repo_root/scripts/build-bridge-dex.sh" --check 2>&1 || true)"
grep -q "SDK directory does not exist: $fake_home/missing-sdk" <<< "$out"

empty_sdk="$tmp/incomplete-sdk"
mkdir -p "$empty_sdk"
out="$(ANDROID_SDK_ROOT="$empty_sdk" ANDROID_JAR="" D8_BIN="" bash "$repo_root/scripts/build-bridge-dex.sh" --check 2>&1 || true)"
grep -q "is incomplete: missing platforms/android-\*/android.jar" <<< "$out"

echo "test-build-scripts: all 5 checks passed"
