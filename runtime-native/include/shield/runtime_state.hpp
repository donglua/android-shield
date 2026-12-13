#pragma once

#include <cstddef>
#include <cstdint>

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

// Decrypt and load a SHLD payload (assets/shield.dat contents).
// The session key is derived from the embedded fast-mode root key
// and the salt in the container header.
Status load_payload(const std::uint8_t* data, std::size_t size) noexcept;

// Loaded program, or nullptr when load_payload has not succeeded.
const container::VmpProgram* loaded_program() noexcept;
Status load_status() noexcept;

}  // namespace shield::runtime
