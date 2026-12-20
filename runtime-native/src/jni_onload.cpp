#include <jni.h>

#include <cstdint>
#include <string>
#include <vector>

#include <shield/anti_debug.hpp>
#include <shield/apk_mmap.hpp>
#include <shield/log.hpp>
#include <shield/resolution_cache.hpp>
#include <shield/runtime_state.hpp>
#include <shield/vmp_interpreter.hpp>
#include <shld_isa.h>

namespace {

// Shared helper for both VmpRuntime.nativeInit (pure VMP mode) and
// NativeBridge.nativeMountDex (standalone-shell mode): mmap `apk_path`,
// locate STORED assets/shield.dat, and decrypt/load it.
// Distinguishes channel unavailability (safe to fall back to the
// ClassLoader resource stream) from integrity/container failures
// (fail-closed: callers MUST NOT fall back to bypass verification).
shield::container::ApkLoadOutcome try_load_payload_from_apk_mmap(
    const char* apk_path,
    shield::Status& out_status,
    const char*& out_reason) noexcept {
    out_status = shield::Status::kInvalidSection;
    out_reason = "missing_path";
    if (apk_path == nullptr || apk_path[0] == '\0') {
        return shield::container::ApkLoadOutcome::kUnavailable;
    }
    shield::container::MappedApk apk;
    if (!apk.open(apk_path)) {
        out_reason = "open_or_mmap_failed";
        return shield::container::ApkLoadOutcome::kUnavailable;
    }
    const std::uint8_t* slice = nullptr;
    std::size_t slice_size = 0;
    const bool found =
        apk.find_stored_entry(shld::bridge::PAYLOAD_PATH, slice, slice_size);
    if (!found) {
        out_reason = "entry_not_found_or_not_stored";
        apk.close();
        return shield::container::ApkLoadOutcome::kUnavailable;
    }
    out_status = shield::runtime::load_payload(slice, slice_size);
    // Deterministic munmap on scope exit.
    apk.close();
    const auto outcome =
        shield::container::classify_apk_payload_load(found, out_status);
    out_reason = outcome == shield::container::ApkLoadOutcome::kLoaded
                     ? "ok"
                     : shield::status_to_string(out_status);
    return outcome;
}

void load_payload_from_classloader_fallback(JNIEnv* env, jclass vmp_cls) {
    jmethodID fallback =
        env->GetStaticMethodID(vmp_cls, "readPayloadFallback", "()[B");
    if (fallback == nullptr) {
        env->ExceptionClear();
        SHIELD_LOGW("payload fallback: readPayloadFallback method unavailable");
        return;
    }
    auto bytes = static_cast<jbyteArray>(
        env->CallStaticObjectMethodA(vmp_cls, fallback, nullptr));
    if (env->ExceptionCheck() == JNI_TRUE) {
        env->ExceptionClear();
        if (bytes != nullptr) env->DeleteLocalRef(bytes);
        SHIELD_LOGW("payload fallback: readPayloadFallback threw");
        return;
    }
    if (bytes == nullptr) {
        SHIELD_LOGW("payload fallback: resource stream returned null");
        return;
    }
    const jsize length = env->GetArrayLength(bytes);
    if (length > 0) {
        std::vector<std::uint8_t> payload(static_cast<std::size_t>(length));
        env->GetByteArrayRegion(bytes, 0, length,
                                reinterpret_cast<jbyte*>(payload.data()));
        if (env->ExceptionCheck() != JNI_TRUE) {
            const shield::Status status =
                shield::runtime::load_payload(payload.data(), payload.size());
            if (status == shield::Status::kOk) {
                SHIELD_LOGI("payload loaded via ClassLoader fallback");
            } else {
                SHIELD_LOGE("payload fallback load failed: %s",
                            shield::status_to_string(status));
            }
        } else {
            env->ExceptionClear();
        }
    }
    env->DeleteLocalRef(bytes);
}

// VmpRuntime.nativeInit(ClassLoader): cache the application loader and
// load the payload via the direct apk_mmap primary channel (locating
// base.apk from /proc/self/maps). Falls back to the ClassLoader resource
// stream ONLY when apk_mmap is unavailable; integrity/auth failures fail
// closed and leave the program unloaded so exec* throws the recorded status.
void throw_runtime(JNIEnv* env, const std::string& message) {
    const shield::runtime::ResolutionHandle cached =
        shield::runtime::resolve_class_cached(env, "java/lang/RuntimeException");
    if (cached) {
        env->ThrowNew(cached.cls(), message.c_str());
        return;
    }
    if (env->ExceptionCheck() == JNI_TRUE) {
        env->ExceptionClear();
    }
    jclass exc = env->FindClass("java/lang/RuntimeException");
    if (exc != nullptr) {
        env->ThrowNew(exc, message.c_str());
        env->DeleteLocalRef(exc);
    }
}

jint native_protocol_version(JNIEnv*, jclass) {
    return static_cast<jint>(shld::SPEC_VERSION);
}

void native_init(JNIEnv* env, jclass clazz, jobject loader) {
    if (shield::runtime::payload_loaded() &&
        shield::runtime::app_class_loader() != nullptr) {
        // StubAppComponentFactory / StubApplication
        // already mounted the payload and published the real app
        // ClassLoader (e.g. InMemoryDexClassLoader on API 29+); do not
        // overwrite it with VmpRuntime's parent PathClassLoader.
        return;
    }
    shield::runtime::set_app_class_loader(env, loader);
    if (shield::runtime::payload_loaded()) {
        return;
    }

    std::string apk_path;
    if (shield::container::find_base_apk_from_proc_maps(apk_path)) {
        shield::Status status = shield::Status::kInvalidSection;
        const char* reason = "unknown";
        const auto outcome =
            try_load_payload_from_apk_mmap(apk_path.c_str(), status, reason);
        if (outcome == shield::container::ApkLoadOutcome::kLoaded) {
            SHIELD_LOGI("nativeInit: payload loaded via apk_mmap");
            return;
        }
        if (outcome == shield::container::ApkLoadOutcome::kIntegrityFailure) {
            SHIELD_LOGE(
                "nativeInit: apk_mmap integrity failure (%s); failing closed",
                reason);
            return;
        }
        SHIELD_LOGW(
            "nativeInit: apk_mmap unavailable (%s); using ClassLoader fallback",
            reason);
    } else {
        SHIELD_LOGW(
            "nativeInit: apk path not found in /proc/self/maps; using "
            "ClassLoader fallback");
    }

    load_payload_from_classloader_fallback(env, clazz);
}

// NativeBridge.nativeMountDex(String apkPath, ClassLoader): mmap base.apk
// to locate STORED assets/shield.dat (falling back to VmpRuntime's
// ClassLoader stream only when apk_mmap is unavailable; integrity failures
// fail closed), decrypt all extracted DEXes, and return them as
// DirectByteBuffer[] without extra Java copies.
void native_set_app_class_loader(JNIEnv* env, jclass, jobject loader) {
    if (loader != nullptr) {
        shield::runtime::set_app_class_loader(env, loader);
    }
}

jobjectArray native_mount_dex(JNIEnv* env, jclass, jstring apk_path,
                              jobject loader) {
    shield::runtime::set_app_class_loader(env, loader);
    if (!shield::runtime::payload_loaded()) {
        bool allow_fallback = true;
        if (apk_path != nullptr) {
            const char* raw_path = env->GetStringUTFChars(apk_path, nullptr);
            if (raw_path != nullptr) {
                shield::Status status = shield::Status::kInvalidSection;
                const char* reason = "unknown";
                const auto outcome =
                    try_load_payload_from_apk_mmap(raw_path, status, reason);
                env->ReleaseStringUTFChars(apk_path, raw_path);
                if (outcome == shield::container::ApkLoadOutcome::kLoaded) {
                    SHIELD_LOGI("nativeMountDex: payload loaded via apk_mmap");
                    allow_fallback = false;
                } else if (outcome ==
                           shield::container::ApkLoadOutcome::kIntegrityFailure) {
                    SHIELD_LOGE(
                        "nativeMountDex: apk_mmap integrity failure (%s); "
                        "failing closed",
                        reason);
                    allow_fallback = false;
                } else {
                    SHIELD_LOGW(
                        "nativeMountDex: apk_mmap unavailable (%s); using "
                        "ClassLoader fallback",
                        reason);
                }
            } else {
                env->ExceptionClear();
                SHIELD_LOGW(
                    "nativeMountDex: failed to read apkPath; using ClassLoader "
                    "fallback");
            }
        } else {
            SHIELD_LOGW(
                "nativeMountDex: apkPath is null; using ClassLoader fallback");
        }
        if (allow_fallback && !shield::runtime::payload_loaded()) {
            jclass vmp_cls = env->FindClass("com/shield/rt/VmpRuntime");
            if (vmp_cls != nullptr) {
                load_payload_from_classloader_fallback(env, vmp_cls);
                env->DeleteLocalRef(vmp_cls);
            } else {
                env->ExceptionClear();
            }
        }
        if (!shield::runtime::payload_loaded()) {
            throw_runtime(
                env,
                std::string("shield: failed to load payload: ") +
                    shield::status_to_string(shield::runtime::load_status()));
            return nullptr;
        }
    }
    std::vector<shield::container::EncryptedDex> dexes =
        shield::runtime::take_loaded_dexes();
    if (dexes.empty()) {
        throw_runtime(env,
                      "shield: payload contains no encrypted dex sections");
        return nullptr;
    }
    jclass bb_class = env->FindClass("java/nio/ByteBuffer");
    if (bb_class == nullptr) {
        return nullptr;
    }
    jobjectArray result = env->NewObjectArray(
        static_cast<jsize>(dexes.size()), bb_class, nullptr);
    env->DeleteLocalRef(bb_class);
    if (result == nullptr) {
        return nullptr;
    }
    for (std::size_t i = 0; i < dexes.size(); ++i) {
        auto [ptr, len] =
            shield::runtime::retain_dex_buffer(std::move(dexes[i].dex_bytes));
        if (ptr == nullptr || len == 0) {
            env->DeleteLocalRef(result);
            throw_runtime(env, "shield: empty decrypted dex buffer");
            return nullptr;
        }
        jobject direct_buf =
            env->NewDirectByteBuffer(ptr, static_cast<jlong>(len));
        if (direct_buf == nullptr) {
            env->DeleteLocalRef(result);
            return nullptr;
        }
        env->SetObjectArrayElement(result, static_cast<jsize>(i), direct_buf);
        env->DeleteLocalRef(direct_buf);
        if (env->ExceptionCheck() == JNI_TRUE) {
            env->DeleteLocalRef(result);
            return nullptr;
        }
    }
    return result;
}

// The nine exec* entry points share one dispatch: Tier 0 and
// Tier 1 go through the unboxed register entry, Tier 2 through
// the array entry. The J channel returns every scalar return
// kind as a normalized jlong bit pattern; the stub re-narrows.
const shield::container::VmpProgram* require_program(JNIEnv* env) {
    const shield::container::VmpProgram* program =
        shield::runtime::loaded_program();
    if (program == nullptr) {
        throw_runtime(env, shield::status_to_string(
                               shield::runtime::load_status()));
    }
    return program;
}

bool run_fast(JNIEnv* env,
              jint method_id,
              jobject thiz,
              const std::uint64_t* scalars,
              jobject r0,
              jobject r1,
              shield::ExecuteResult& result) {
    const shield::container::VmpProgram* program = require_program(env);
    if (program == nullptr) return false;
    shield::VmpInterpreter interpreter;
    return interpreter.execute_jni_fast(
               env, *program, static_cast<std::uint32_t>(method_id), thiz,
               scalars, r0, r1, result) == shield::Status::kOk;
}

bool run_arrays(JNIEnv* env,
                jint method_id,
                jobject thiz,
                jlongArray scalars,
                jobjectArray refs,
                shield::ExecuteResult& result) {
    const shield::container::VmpProgram* program = require_program(env);
    if (program == nullptr) return false;
    shield::VmpInterpreter interpreter;
    return interpreter.execute_jni_arrays(
               env, *program, static_cast<std::uint32_t>(method_id), thiz,
               scalars, refs, result) == shield::Status::kOk;
}

void exec_0_v(JNIEnv* env, jclass, jint method_id, jobject thiz) {
    shield::ExecuteResult result;
    run_fast(env, method_id, thiz, nullptr, nullptr, nullptr, result);
}
jlong exec_0_j(JNIEnv* env, jclass, jint method_id, jobject thiz) {
    shield::ExecuteResult result;
    return run_fast(env, method_id, thiz, nullptr, nullptr, nullptr, result)
               ? static_cast<jlong>(result.i64_value)
               : 0;
}
jobject exec_0_l(JNIEnv* env, jclass, jint method_id, jobject thiz) {
    shield::ExecuteResult result;
    // obj_value is a local reference owned by the caller frame.
    return run_fast(env, method_id, thiz, nullptr, nullptr, nullptr, result)
               ? result.obj_value
               : nullptr;
}

void exec_fast_v(JNIEnv* env, jclass, jint method_id, jobject thiz,
                 jlong s0, jlong s1, jlong s2, jlong s3,
                 jobject r0, jobject r1) {
    const std::uint64_t scalars[4] = {
        static_cast<std::uint64_t>(s0), static_cast<std::uint64_t>(s1),
        static_cast<std::uint64_t>(s2), static_cast<std::uint64_t>(s3)};
    shield::ExecuteResult result;
    run_fast(env, method_id, thiz, scalars, r0, r1, result);
}
jlong exec_fast_j(JNIEnv* env, jclass, jint method_id, jobject thiz,
                  jlong s0, jlong s1, jlong s2, jlong s3,
                  jobject r0, jobject r1) {
    const std::uint64_t scalars[4] = {
        static_cast<std::uint64_t>(s0), static_cast<std::uint64_t>(s1),
        static_cast<std::uint64_t>(s2), static_cast<std::uint64_t>(s3)};
    shield::ExecuteResult result;
    return run_fast(env, method_id, thiz, scalars, r0, r1, result)
               ? static_cast<jlong>(result.i64_value)
               : 0;
}
jobject exec_fast_l(JNIEnv* env, jclass, jint method_id, jobject thiz,
                    jlong s0, jlong s1, jlong s2, jlong s3,
                    jobject r0, jobject r1) {
    const std::uint64_t scalars[4] = {
        static_cast<std::uint64_t>(s0), static_cast<std::uint64_t>(s1),
        static_cast<std::uint64_t>(s2), static_cast<std::uint64_t>(s3)};
    shield::ExecuteResult result;
    return run_fast(env, method_id, thiz, scalars, r0, r1, result)
               ? result.obj_value
               : nullptr;
}

void exec_arr_v(JNIEnv* env, jclass, jint method_id, jobject thiz,
                jlongArray scalars, jobjectArray refs) {
    shield::ExecuteResult result;
    run_arrays(env, method_id, thiz, scalars, refs, result);
}
jlong exec_arr_j(JNIEnv* env, jclass, jint method_id, jobject thiz,
                 jlongArray scalars, jobjectArray refs) {
    shield::ExecuteResult result;
    return run_arrays(env, method_id, thiz, scalars, refs, result)
               ? static_cast<jlong>(result.i64_value)
               : 0;
}
jobject exec_arr_l(JNIEnv* env, jclass, jint method_id, jobject thiz,
                   jlongArray scalars, jobjectArray refs) {
    shield::ExecuteResult result;
    return run_arrays(env, method_id, thiz, scalars, refs, result)
               ? result.obj_value
               : nullptr;
}

}  // namespace

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    (void)reserved;
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK ||
        env == nullptr) {
        SHIELD_LOGE("JNI_OnLoad: GetEnv failed");
        return JNI_ERR;
    }
    SHIELD_LOGD("JNI_OnLoad initialized");
    shield::rasp::anti_debug_initial_check(env);
    shield::rasp::start_anti_debug_watchdog();
    // Bridge class name comes from the shared protocol definition
    // (com.shield.rt.VmpRuntime); FindClass wants the slash form.
    jclass bridge = env->FindClass("com/shield/rt/VmpRuntime");
    if (bridge == nullptr) {
        env->ExceptionClear();
        return JNI_ERR;
    }
    static const JNINativeMethod kMethods[] = {
        {"nativeProtocolVersion", "()I",
         reinterpret_cast<void*>(&native_protocol_version)},
        {"nativeInit", "(Ljava/lang/ClassLoader;)V",
         reinterpret_cast<void*>(&native_init)},
        {"exec0V", "(ILjava/lang/Object;)V",
         reinterpret_cast<void*>(&exec_0_v)},
        {"exec0J", "(ILjava/lang/Object;)J",
         reinterpret_cast<void*>(&exec_0_j)},
        {"exec0L", "(ILjava/lang/Object;)Ljava/lang/Object;",
         reinterpret_cast<void*>(&exec_0_l)},
        {"execFastV",
         "(ILjava/lang/Object;JJJJLjava/lang/Object;Ljava/lang/Object;)V",
         reinterpret_cast<void*>(&exec_fast_v)},
        {"execFastJ",
         "(ILjava/lang/Object;JJJJLjava/lang/Object;Ljava/lang/Object;)J",
         reinterpret_cast<void*>(&exec_fast_j)},
        {"execFastL",
         "(ILjava/lang/Object;JJJJLjava/lang/Object;Ljava/lang/Object;)"
         "Ljava/lang/Object;",
         reinterpret_cast<void*>(&exec_fast_l)},
        {"execArrV", "(ILjava/lang/Object;[J[Ljava/lang/Object;)V",
         reinterpret_cast<void*>(&exec_arr_v)},
        {"execArrJ", "(ILjava/lang/Object;[J[Ljava/lang/Object;)J",
         reinterpret_cast<void*>(&exec_arr_j)},
        {"execArrL",
         "(ILjava/lang/Object;[J[Ljava/lang/Object;)Ljava/lang/Object;",
         reinterpret_cast<void*>(&exec_arr_l)},
    };
    const jint registered = env->RegisterNatives(
        bridge, kMethods,
        static_cast<jint>(sizeof(kMethods) / sizeof(kMethods[0])));
    env->DeleteLocalRef(bridge);
    if (registered != JNI_OK) {
        env->ExceptionClear();
        return JNI_ERR;
    }
    jclass native_bridge = env->FindClass("com/shield/rt/NativeBridge");
    if (native_bridge == nullptr) {
        env->ExceptionClear();
        return JNI_VERSION_1_6;
    }
    static const JNINativeMethod kBridgeMethods[] = {
        {"nativeMountDex",
         "(Ljava/lang/String;Ljava/lang/ClassLoader;)[Ljava/nio/ByteBuffer;",
         reinterpret_cast<void*>(&native_mount_dex)},
        {"nativeSetAppClassLoader", "(Ljava/lang/ClassLoader;)V",
         reinterpret_cast<void*>(&native_set_app_class_loader)},
    };
    if (env->RegisterNatives(
            native_bridge, kBridgeMethods,
            static_cast<jint>(sizeof(kBridgeMethods) /
                              sizeof(kBridgeMethods[0]))) != JNI_OK) {
        env->ExceptionClear();
    }
    env->DeleteLocalRef(native_bridge);
    return JNI_VERSION_1_6;
}
