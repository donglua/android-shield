#include <shield/runtime_state.hpp>

#include <cstring>
#include <mutex>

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

}  // namespace shield::runtime
