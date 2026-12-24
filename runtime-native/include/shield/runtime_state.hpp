#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

#include <jni.h>
#include <shield/container/shld_container.hpp>
#include <shield/status.hpp>

namespace shield::runtime {

// Process-wide runtime state populated by VmpRuntime.nativeInit.
// The application ClassLoader is kept as a global reference so
// class resolution works from native threads where FindClass only
// sees the system loader.
void set_app_class_loader(JNIEnv* env, jobject loader) noexcept;
jobject app_class_loader() noexcept;

// Monotonic generation of the application ClassLoader, bumped on
// every set_app_class_loader call. The resolution cache keys
// entries by this generation so classes resolved under a previous
// loader are never served after the loader changes.
std::uint64_t app_class_loader_generation() noexcept;

// Decrypt and load a SHLD payload (assets/shield.dat contents).
// The session key is derived from the patched ELF key slot and the salt
// in the container header; fails closed (kAuthFailed) if unpatched.
Status load_payload(const std::uint8_t* data, std::size_t size) noexcept;

#if !defined(__ANDROID__)
// Host unit-test entry point using an explicit root key (never compiled for Android).
Status load_payload_with_root_for_test(
    const std::uint8_t* data, std::size_t size,
    const std::array<std::uint8_t, 32>& root_key) noexcept;
#endif

// Loaded program, or nullptr when load_payload has not succeeded.
const container::VmpProgram* loaded_program() noexcept;
Status load_status() noexcept;

// Whether a payload has been loaded successfully in this
// process. The provider installs extracted DEX files before
// Application.onCreate; VmpRuntime.nativeInit later sees this
// and does not decrypt the same payload a second time.
bool payload_loaded() noexcept;

// Move the decrypted extracted DEX files out of the runtime
// state (empty when the payload carried none, or after a
// previous take). The provider hands them to the class loader
// exactly once, so the native copies are not retained.
std::vector<container::EncryptedDex> take_loaded_dexes() noexcept;

// Retain decrypted DEX bytes for the lifetime of the process so
// NewDirectByteBuffer backing memory stays valid for InMemoryDexClassLoader.
std::pair<void*, std::size_t> retain_dex_buffer(
    std::vector<std::uint8_t>&& bytes) noexcept;

// Interned const-string for a pool entry: returns a new local
// reference to the canonical (interned) String for `mutf8`, so
// identity comparisons against literals and intern() results
// behave as in ART. Cached per pool index as a global reference;
// the cached bytes are verified so a reloaded payload with a
// different pool cannot serve a stale string. Returns nullptr
// with a JNI exception pending on failure.
jobject interned_string(JNIEnv* env, std::uint32_t pool_idx,
                        const char* mutf8) noexcept;

// Bound on cached interned strings (one global reference plus a
// byte copy each). Past the cap, strings are still canonicalized
// through String.intern() on every call -- identity semantics
// are unchanged -- they are just not cached, so a large string
// pool cannot pin an unbounded number of global references.
// Exposed for tests and tuning.
void set_interned_string_cache_capacity(std::size_t entries) noexcept;
std::size_t interned_string_cache_size() noexcept;

// Wipe loaded payload/program state on RASP tamper detection.
void poison_runtime_state() noexcept;

}  // namespace shield::runtime
