#include <shield/resolution_cache.hpp>
#include <shield/runtime_state.hpp>

#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include <shield/root_key.hpp>

#if defined(__GLIBC__)
#include <malloc.h>
#endif

namespace shield::runtime {
namespace {

std::mutex& state_mutex() {
    static std::mutex mutex;
    return mutex;
}

// Namespace-scope atomics: constant-initialized, so readers on
// the resolution hot path pay a plain load with no static guard.
std::atomic<jobject> loader_slot{nullptr};
std::atomic<std::uint64_t> loader_generation_slot{0};

std::vector<std::unique_ptr<container::VmpProgram>>& owned_programs() {
    static std::vector<std::unique_ptr<container::VmpProgram>> programs;
    return programs;
}

std::atomic<const container::VmpProgram*>& published_program_slot() {
    static std::atomic<const container::VmpProgram*> program{nullptr};
    return program;
}

std::atomic<Status>& status_slot() {
    static std::atomic<Status> status{Status::kInvalidSection};
    return status;
}

std::atomic<std::uint64_t>& payload_generation() {
    static std::atomic<std::uint64_t> gen{0};
    return gen;
}

std::vector<container::EncryptedDex>& loaded_dexes_slot() {
    static std::vector<container::EncryptedDex> dexes;
    return dexes;
}

std::vector<std::vector<std::uint8_t>>& retained_dex_buffers() {
    static std::vector<std::vector<std::uint8_t>> buffers;
    return buffers;
}

std::atomic<bool>& payload_loaded_slot() {
    static std::atomic<bool> loaded{false};
    return loaded;
}

}  // namespace

void set_app_class_loader(JNIEnv* env, jobject loader) noexcept {
    if (env == nullptr) {
        return;
    }
    jobject new_ref = loader != nullptr ? env->NewGlobalRef(loader) : nullptr;
    jobject old_ref = nullptr;
    {
        std::lock_guard<std::mutex> lock(state_mutex());
        old_ref = loader_slot.exchange(new_ref, std::memory_order_acq_rel);
        loader_generation_slot.fetch_add(1, std::memory_order_acq_rel);
    }
    if (old_ref != nullptr) {
        env->DeleteGlobalRef(old_ref);
    }
}

jobject app_class_loader() noexcept {
    return loader_slot.load(std::memory_order_acquire);
}

std::uint64_t app_class_loader_generation() noexcept {
    return loader_generation_slot.load(std::memory_order_acquire);
}

namespace {

Status load_payload_locked(const std::uint8_t* data, std::size_t size,
                           std::array<std::uint8_t, 32>& key) noexcept {
    Status status = Status::kInvalidSection;
    {
        // Decryption and parsing transiently hold the encrypted
        // sections plus a second copy of every section
        // plaintext; the scope ends those buffers before the
        // allocator trim below. Only the published program and
        // the extracted DEX files outlive it.
        container::ShldContainer parsed;
        status = container::parse_and_decrypt_shld(data, size, key, parsed);
        auto next = std::make_unique<container::VmpProgram>();
        std::vector<container::EncryptedDex> dexes;
        if (status == Status::kOk) {
            status = container::extract_encrypted_dexes(parsed, dexes);
        }
        if (status == Status::kOk) {
            status = container::load_vmp_program(parsed, *next);
        }
        status_slot().store(status, std::memory_order_release);
        if (status == Status::kOk) {
            const container::VmpProgram* raw = next.get();
            owned_programs().push_back(std::move(next));
            published_program_slot().store(raw, std::memory_order_release);
            loaded_dexes_slot() = std::move(dexes);
            payload_loaded_slot().store(true, std::memory_order_release);
            payload_generation().fetch_add(1, std::memory_order_acq_rel);
        }
    }
    {
        auto* p = static_cast<volatile std::uint8_t*>(key.data());
        for (std::size_t i = 0; i < key.size(); ++i) {
            p[i] = 0;
        }
    }
#if defined(__GLIBC__)
    // The transient buffers above are freed, but the allocator
    // would otherwise keep their pages in its arenas and
    // inflate RSS for the life of the process. The resident
    // program is untouched. malloc_trim is glibc-only: bionic
    // does not declare it, and Android's Scudo allocator
    // returns idle pages to the OS on its own decay schedule,
    // so there is no equivalent call to make there.
    malloc_trim(0);
#endif
    return status;
}

}  // namespace

Status load_payload(const std::uint8_t* data, std::size_t size) noexcept {
    std::lock_guard<std::mutex> lock(state_mutex());
    if (data == nullptr || size < shld::container::HEADER_SIZE) {
        status_slot().store(Status::kTruncatedInput, std::memory_order_release);
        return Status::kTruncatedInput;
    }
    // Salt lives at header offset 24 (docs/architecture.md §3.2).
    std::array<std::uint8_t, 4> salt{};
    std::memcpy(salt.data(), data + 24, salt.size());
    std::array<std::uint8_t, 32> key{};
    if (!derive_payload_key(salt, key)) {
        status_slot().store(Status::kAuthFailed, std::memory_order_release);
        return Status::kAuthFailed;
    }
    return load_payload_locked(data, size, key);
}

#if !defined(__ANDROID__)
Status load_payload_with_root_for_test(
    const std::uint8_t* data, std::size_t size,
    const std::array<std::uint8_t, 32>& root_key) noexcept {
    std::lock_guard<std::mutex> lock(state_mutex());
    if (data == nullptr || size < shld::container::HEADER_SIZE) {
        status_slot().store(Status::kTruncatedInput, std::memory_order_release);
        return Status::kTruncatedInput;
    }
    std::array<std::uint8_t, 4> salt{};
    std::memcpy(salt.data(), data + 24, salt.size());
    auto key = derive_payload_key_with_root(root_key, salt);
    return load_payload_locked(data, size, key);
}
#endif

const container::VmpProgram* loaded_program() noexcept {
    return published_program_slot().load(std::memory_order_acquire);
}

Status load_status() noexcept {
    return status_slot().load(std::memory_order_acquire);
}

bool payload_loaded() noexcept {
    return payload_loaded_slot().load(std::memory_order_acquire);
}

std::vector<container::EncryptedDex> take_loaded_dexes() noexcept {
    std::lock_guard<std::mutex> lock(state_mutex());
    std::vector<container::EncryptedDex> dexes;
    dexes.swap(loaded_dexes_slot());
    return dexes;
}

std::pair<void*, std::size_t> retain_dex_buffer(
    std::vector<std::uint8_t>&& bytes) noexcept {
    std::lock_guard<std::mutex> lock(state_mutex());
    if (bytes.empty()) {
        return {nullptr, 0};
    }
    retained_dex_buffers().push_back(std::move(bytes));
    std::vector<std::uint8_t>& stored = retained_dex_buffers().back();
    return {stored.data(), stored.size()};
}

namespace {

struct InternedEntry {
    std::string mutf8;
    jobject global = nullptr;
};

std::unordered_map<std::uint32_t, InternedEntry>& interned_cache() {
    static std::unordered_map<std::uint32_t, InternedEntry> cache;
    return cache;
}

std::uint64_t& cache_gen() {
    static std::uint64_t gen = 0;
    return gen;
}

std::mutex& interned_mutex() {
    static std::mutex mutex;
    return mutex;
}

std::atomic<std::size_t>& interned_capacity() {
    static std::atomic<std::size_t> capacity{4096};
    return capacity;
}

}  // namespace

jobject interned_string(JNIEnv* env, std::uint32_t pool_idx,
                        const char* mutf8) noexcept {
    if (env == nullptr || mutf8 == nullptr) {
        return nullptr;
    }
    std::vector<jobject> stale;
    std::uint64_t gen = 0;
    {
        std::lock_guard<std::mutex> lock(interned_mutex());
        gen = payload_generation().load(std::memory_order_acquire);
        auto& cache = interned_cache();
        if (cache_gen() != gen) {
            stale.reserve(cache.size());
            for (auto& kv : cache) {
                if (kv.second.global != nullptr) {
                    stale.push_back(kv.second.global);
                }
            }
            cache.clear();
            cache_gen() = gen;
        } else {
            const auto it = cache.find(pool_idx);
            if (it != cache.end() && it->second.mutf8 == mutf8 &&
                it->second.global != nullptr) {
                return env->NewLocalRef(it->second.global);
            }
        }
    }
    for (jobject ref : stale) {
        env->DeleteGlobalRef(ref);
    }

    jstring fresh = env->NewStringUTF(mutf8);
    if (fresh == nullptr) {
        return nullptr;
    }
    // Canonicalize through String.intern() so identity matches
    // literals already interned by ART and later intern() calls.
    jobject canonical = fresh;
    bool intern_allocated_ref = false;
    const ResolutionHandle intern = resolve_method_cached(
        env, false, "java/lang/String", "intern", "()Ljava/lang/String;");
    if (intern) {
        jobject result = env->CallObjectMethodA(fresh, intern.mid(), nullptr);
        if (result != nullptr) {
            canonical = result;
            intern_allocated_ref = true;
        }
    }
    if (env->ExceptionCheck() == JNI_TRUE) {
        env->DeleteLocalRef(fresh);
        if (intern_allocated_ref) {
            env->DeleteLocalRef(canonical);
        }
        return nullptr;
    }
    jobject global = env->NewGlobalRef(canonical);
    if (intern_allocated_ref) {
        env->DeleteLocalRef(fresh);
    }
    if (global == nullptr) {
        env->DeleteLocalRef(canonical);
        return nullptr;
    }

    jobject replaced = nullptr;
    jobject hit = nullptr;
    {
        std::unique_lock<std::mutex> lock(interned_mutex());
        if (payload_generation().load(std::memory_order_acquire) != gen) {
            lock.unlock();
            env->DeleteGlobalRef(global);
            return canonical;
        }
        auto& cache = interned_cache();
        const auto it = cache.find(pool_idx);
        if (it != cache.end() && it->second.mutf8 == mutf8 &&
            it->second.global != nullptr) {
            hit = env->NewLocalRef(it->second.global);
            lock.unlock();
            env->DeleteGlobalRef(global);
            env->DeleteLocalRef(canonical);
            return hit;
        }
        if (it == cache.end() &&
            cache.size() >=
                interned_capacity().load(std::memory_order_relaxed)) {
            // At capacity: hand back the canonical local
            // reference uncached rather than pinning another
            // global reference. Identity is unaffected (the
            // string went through String.intern()); only the
            // per-execution lookup shortcut is lost.
            lock.unlock();
            env->DeleteGlobalRef(global);
            return canonical;
        }
        if (it != cache.end() && it->second.global != nullptr) {
            replaced = it->second.global;
        }
        cache[pool_idx] = InternedEntry{std::string(mutf8), global};
    }
    if (replaced != nullptr) {
        env->DeleteGlobalRef(replaced);
    }
    // `canonical` itself is the local reference handed to the
    // caller; the cache holds its own global reference.
    return canonical;
}

void set_interned_string_cache_capacity(std::size_t entries) noexcept {
    interned_capacity().store(entries, std::memory_order_relaxed);
}

std::size_t interned_string_cache_size() noexcept {
    std::lock_guard<std::mutex> lock(interned_mutex());
    return interned_cache().size();
}

void poison_runtime_state() noexcept {
    std::lock_guard<std::mutex> lock(state_mutex());
    published_program_slot().store(nullptr, std::memory_order_release);
    status_slot().store(Status::kInvalidSection, std::memory_order_release);
    for (auto& buf : retained_dex_buffers()) {
        if (!buf.empty()) {
            std::memset(buf.data(), 0, buf.size());
        }
    }
    retained_dex_buffers().clear();
    loaded_dexes_slot().clear();
    owned_programs().clear();
    payload_generation().fetch_add(1, std::memory_order_acq_rel);
}

}  // namespace shield::runtime
