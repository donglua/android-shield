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

// VmpRuntime.nativeInit(ClassLoader): cache the application loader
// and load the payload through the bridge fallback channel
// (ClassLoader resource stream). standalone-shell uses native_mount_dex
// (MappedApk direct mmap with this fallback); when the
// fallback yields no bytes the program stays unloaded and exec*
// entry points throw with the recorded load status.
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
        // StubAppComponentFactory / StubApplication / ShieldProvider
        // already mounted the payload and published the real app
        // ClassLoader (e.g. InMemoryDexClassLoader on API 29+); do not
        // overwrite it with VmpRuntime's parent PathClassLoader.
        return;
    }
    shield::runtime::set_app_class_loader(env, loader);
    if (shield::runtime::payload_loaded()) {
        return;
    }
    jmethodID fallback =
        env->GetStaticMethodID(clazz, "readPayloadFallback", "()[B");
    if (fallback == nullptr) {
        env->ExceptionClear();
        return;
    }
    auto bytes = static_cast<jbyteArray>(
        env->CallStaticObjectMethodA(clazz, fallback, nullptr));
    if (env->ExceptionCheck() == JNI_TRUE) {
        env->ExceptionClear();
        if (bytes != nullptr) env->DeleteLocalRef(bytes);
        return;
    }
    if (bytes == nullptr) {
        return;
    }
    const jsize length = env->GetArrayLength(bytes);
    if (length > 0) {
        std::vector<std::uint8_t> payload(static_cast<std::size_t>(length));
        env->GetByteArrayRegion(bytes, 0, length,
                                reinterpret_cast<jbyte*>(payload.data()));
        if (env->ExceptionCheck() != JNI_TRUE) {
            shield::runtime::load_payload(payload.data(), payload.size());
        } else {
            env->ExceptionClear();
        }
    }
    env->DeleteLocalRef(bytes);
}

// ShieldProvider.nativeInstallDex(byte[], ClassLoader): decrypt
// the payload, publish the VMP program, and return the extracted
// DEX files as byte[][] for the Java side to merge into the
// application class loader. Every failure throws with the load
// status: starting without the extracted code would surface
// later as missing classes far from the cause.
jobjectArray native_install_dex(JNIEnv* env, jclass, jbyteArray payload,
                                jobject loader) {
    shield::runtime::set_app_class_loader(env, loader);
    if (payload == nullptr) {
        throw_runtime(env, "shield: dex extraction payload is missing");
        return nullptr;
    }
    const jsize length = env->GetArrayLength(payload);
    std::vector<std::uint8_t> bytes(
        static_cast<std::size_t>(length > 0 ? length : 0));
    if (length > 0) {
        env->GetByteArrayRegion(payload, 0, length,
                                reinterpret_cast<jbyte*>(bytes.data()));
        if (env->ExceptionCheck() == JNI_TRUE) {
            return nullptr;
        }
    }
    shield::rasp::anti_debug_initial_check(env);
    const shield::Status status =
        shield::runtime::load_payload(bytes.data(), bytes.size());
    if (status != shield::Status::kOk) {
        throw_runtime(env,
                      std::string("shield: failed to decrypt extracted dex: ") +
                          shield::status_to_string(status));
        return nullptr;
    }
    std::vector<shield::container::EncryptedDex> dexes =
        shield::runtime::take_loaded_dexes();
    if (dexes.empty()) {
        throw_runtime(env,
                      "shield: payload contains no encrypted dex sections");
        return nullptr;
    }
    jclass byte_array_class = env->FindClass("[B");
    if (byte_array_class == nullptr) {
        return nullptr;
    }
    jobjectArray result = env->NewObjectArray(
        static_cast<jsize>(dexes.size()), byte_array_class, nullptr);
    env->DeleteLocalRef(byte_array_class);
    if (result == nullptr) {
        return nullptr;
    }
    for (std::size_t i = 0; i < dexes.size(); ++i) {
        const std::vector<std::uint8_t>& dex = dexes[i].dex_bytes;
        jbyteArray entry =
            env->NewByteArray(static_cast<jsize>(dex.size()));
        if (entry == nullptr) {
            env->DeleteLocalRef(result);
            return nullptr;
        }
        env->SetByteArrayRegion(
            entry, 0, static_cast<jsize>(dex.size()),
            reinterpret_cast<const jbyte*>(dex.data()));
        env->SetObjectArrayElement(result, static_cast<jsize>(i), entry);
        env->DeleteLocalRef(entry);
        if (env->ExceptionCheck() == JNI_TRUE) {
            env->DeleteLocalRef(result);
            return nullptr;
        }
    }
    return result;
}

// NativeBridge.nativeMountDex(String apkPath, ClassLoader): mmap base.apk
// to locate STORED assets/shield.dat (falling back to VmpRuntime's
// ClassLoader stream when apkPath is unavailable), decrypt all extracted
// DEXes, and return them as DirectByteBuffer[] without extra Java copies.
void native_set_app_class_loader(JNIEnv* env, jclass, jobject loader) {
    if (loader != nullptr) {
        shield::runtime::set_app_class_loader(env, loader);
    }
}

jobjectArray native_mount_dex(JNIEnv* env, jclass, jstring apk_path,
                              jobject loader) {
    shield::runtime::set_app_class_loader(env, loader);
    if (!shield::runtime::payload_loaded()) {
        bool loaded_from_mmap = false;
        if (apk_path != nullptr) {
            const char* raw_path = env->GetStringUTFChars(apk_path, nullptr);
            if (raw_path != nullptr) {
                shield::container::MappedApk apk;
                const std::uint8_t* slice = nullptr;
                std::size_t slice_size = 0;
                if (apk.open(raw_path) &&
                    apk.find_stored_entry(shld::bridge::PAYLOAD_PATH, slice,
                                          slice_size)) {
                    loaded_from_mmap =
                        shield::runtime::load_payload(slice, slice_size) ==
                        shield::Status::kOk;
                }
                // Deterministic munmap on scope exit.
                apk.close();
                env->ReleaseStringUTFChars(apk_path, raw_path);
            } else {
                env->ExceptionClear();
            }
        }
        if (!loaded_from_mmap && !shield::runtime::payload_loaded()) {
            jclass vmp_cls = env->FindClass("com/shield/rt/VmpRuntime");
            if (vmp_cls != nullptr) {
                native_init(env, vmp_cls, loader);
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
    // ShieldProvider ships in the same bridge DEX. When an older
    // bridge DEX without it is paired with this library, DEX
    // extraction is off by construction (protect refuses that
    // combination), so a missing class is not fatal here; the
    // provider entry point would fail explicitly if ever called.
    jclass provider = env->FindClass("com/shield/rt/ShieldProvider");
    if (provider == nullptr) {
        env->ExceptionClear();
        return JNI_VERSION_1_6;
    }
    static const JNINativeMethod kProviderMethods[] = {
        {"nativeInstallDex", "([BLjava/lang/ClassLoader;)[[B",
         reinterpret_cast<void*>(&native_install_dex)},
    };
    if (env->RegisterNatives(
            provider, kProviderMethods,
            static_cast<jint>(sizeof(kProviderMethods) /
                              sizeof(kProviderMethods[0]))) != JNI_OK) {
        env->ExceptionClear();
    }
    env->DeleteLocalRef(provider);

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
