#include <shield/runtime_state.hpp>

#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>

#include <shield/root_key.hpp>

namespace shield::runtime {
namespace {

std::mutex& state_mutex() {
    static std::mutex mutex;
    return mutex;
}

jobject& loader_slot() {
    static jobject loader = nullptr;
    return loader;
}

container::VmpProgram& program_slot() {
    static container::VmpProgram program;
    return program;
}

bool& loaded_slot() {
    static bool loaded = false;
    return loaded;
}

Status& status_slot() {
    static Status status = Status::kInvalidSection;
    return status;
}

}  // namespace

void set_app_class_loader(JNIEnv* env, jobject loader) noexcept {
    if (env == nullptr) {
        return;
    }
    std::lock_guard<std::mutex> lock(state_mutex());
    if (loader_slot() != nullptr) {
        env->DeleteGlobalRef(loader_slot());
        loader_slot() = nullptr;
    }
    if (loader != nullptr) {
        loader_slot() = env->NewGlobalRef(loader);
    }
}

jobject app_class_loader() noexcept {
    return loader_slot();
}

Status load_payload(const std::uint8_t* data, std::size_t size) noexcept {
    std::lock_guard<std::mutex> lock(state_mutex());
    if (data == nullptr || size < shld::container::HEADER_SIZE) {
        status_slot() = Status::kTruncatedInput;
        return status_slot();
    }
    // Salt lives at header offset 24 (docs/architecture.md §3.2).
    std::array<std::uint8_t, 4> salt{};
    std::memcpy(salt.data(), data + 24, salt.size());
    const auto key = derive_payload_key(salt);
    container::VmpProgram program;
    const Status status =
        container::load_vmp_program_from_bytes(data, size, key, program);
    status_slot() = status;
    if (status == Status::kOk) {
        program_slot() = std::move(program);
        loaded_slot() = true;
    }
    return status;
}

const container::VmpProgram* loaded_program() noexcept {
    return loaded_slot() ? &program_slot() : nullptr;
}

Status load_status() noexcept {
    return status_slot();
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

std::mutex& interned_mutex() {
    static std::mutex mutex;
    return mutex;
}

}  // namespace

jobject interned_string(JNIEnv* env, std::uint32_t pool_idx,
                        const char* mutf8) noexcept {
    if (env == nullptr || mutf8 == nullptr) {
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(interned_mutex());
    auto& cache = interned_cache();
    const auto it = cache.find(pool_idx);
    if (it != cache.end() && it->second.mutf8 == mutf8 &&
        it->second.global != nullptr) {
        return env->NewLocalRef(it->second.global);
    }
    jstring fresh = env->NewStringUTF(mutf8);
    if (fresh == nullptr) {
        return nullptr;
    }
    // Canonicalize through String.intern() so identity matches
    // literals already interned by ART and later intern() calls.
    jobject canonical = fresh;
    jclass string_cls = env->FindClass("java/lang/String");
    if (string_cls != nullptr) {
        jmethodID intern = env->GetMethodID(
            string_cls, "intern", "()Ljava/lang/String;");
        if (intern != nullptr) {
            jobject result = env->CallObjectMethodA(fresh, intern, nullptr);
            if (result != nullptr) {
                canonical = result;
            }
        }
        env->DeleteLocalRef(string_cls);
    }
    if (env->ExceptionCheck() == JNI_TRUE) {
        env->DeleteLocalRef(fresh);
        if (canonical != fresh) {
            env->DeleteLocalRef(canonical);
        }
        return nullptr;
    }
    jobject global = env->NewGlobalRef(canonical);
    if (canonical != fresh) {
        env->DeleteLocalRef(fresh);
    }
    if (global == nullptr) {
        env->DeleteLocalRef(canonical);
        return nullptr;
    }
    if (it != cache.end() && it->second.global != nullptr) {
        env->DeleteGlobalRef(it->second.global);
    }
    cache[pool_idx] = InternedEntry{std::string(mutf8), global};
    // `canonical` itself is the local reference handed to the
    // caller; the cache holds its own global reference.
    return canonical;
}

}  // namespace shield::runtime
