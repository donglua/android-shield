#include <jni.h>

#include <cstdint>
#include <string>
#include <vector>

#include <shield/runtime_state.hpp>
#include <shield/vmp_interpreter.hpp>
#include <shld_isa.h>

namespace {

// VmpRuntime.nativeInit(ClassLoader): cache the application loader
// and load the payload through the bridge fallback channel
// (ClassLoader resource stream). The native mmap channel that
// locates base.apk directly is not implemented yet; when the
// fallback yields no bytes the program stays unloaded and exec*
// entry points throw with the recorded load status.
void throw_runtime(JNIEnv* env, const std::string& message) {
    jclass exc = env->FindClass("java/lang/RuntimeException");
    if (exc != nullptr) {
        env->ThrowNew(exc, message.c_str());
        env->DeleteLocalRef(exc);
    }
}

void native_init(JNIEnv* env, jclass clazz, jobject loader) {
    shield::runtime::set_app_class_loader(env, loader);
    if (shield::runtime::payload_loaded()) {
        // ShieldProvider already decrypted the payload and
        // installed the extracted DEX files before
        // Application.onCreate; do not decrypt it again.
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

bool run_method(JNIEnv* env,
                jint method_id,
                jobject thiz,
                jobjectArray args,
                shield::ExecuteResult& result) {
    const shield::container::VmpProgram* program =
        shield::runtime::loaded_program();
    if (program == nullptr) {
        jclass exc = env->FindClass("java/lang/RuntimeException");
        if (exc != nullptr) {
            env->ThrowNew(exc, shield::status_to_string(
                                   shield::runtime::load_status()));
            env->DeleteLocalRef(exc);
        }
        return false;
    }
    shield::VmpInterpreter interpreter;
    const shield::Status status = interpreter.execute_jni(
        env, *program, static_cast<std::uint32_t>(method_id), thiz, args,
        result);
    return status == shield::Status::kOk;
}

void exec_void(JNIEnv* env, jclass, jint method_id, jobject thiz, jobjectArray args) {
    shield::ExecuteResult result;
    run_method(env, method_id, thiz, args, result);
}
jboolean exec_boolean(JNIEnv* env, jclass, jint method_id, jobject thiz, jobjectArray args) {
    shield::ExecuteResult result;
    return run_method(env, method_id, thiz, args, result)
               ? static_cast<jboolean>(result.i32_value & 1)
               : JNI_FALSE;
}
jbyte exec_byte(JNIEnv* env, jclass, jint method_id, jobject thiz, jobjectArray args) {
    shield::ExecuteResult result;
    return run_method(env, method_id, thiz, args, result)
               ? static_cast<jbyte>(result.i32_value)
               : 0;
}
jchar exec_char(JNIEnv* env, jclass, jint method_id, jobject thiz, jobjectArray args) {
    shield::ExecuteResult result;
    return run_method(env, method_id, thiz, args, result)
               ? static_cast<jchar>(result.i32_value)
               : 0;
}
jshort exec_short(JNIEnv* env, jclass, jint method_id, jobject thiz, jobjectArray args) {
    shield::ExecuteResult result;
    return run_method(env, method_id, thiz, args, result)
               ? static_cast<jshort>(result.i32_value)
               : 0;
}
jint exec_int(JNIEnv* env, jclass, jint method_id, jobject thiz, jobjectArray args) {
    shield::ExecuteResult result;
    return run_method(env, method_id, thiz, args, result) ? result.i32_value : 0;
}
jlong exec_long(JNIEnv* env, jclass, jint method_id, jobject thiz, jobjectArray args) {
    shield::ExecuteResult result;
    return run_method(env, method_id, thiz, args, result)
               ? static_cast<jlong>(result.i64_value)
               : 0;
}
jfloat exec_float(JNIEnv* env, jclass, jint method_id, jobject thiz, jobjectArray args) {
    shield::ExecuteResult result;
    if (!run_method(env, method_id, thiz, args, result)) return 0.0f;
    const std::uint32_t bits = static_cast<std::uint32_t>(result.i64_value);
    jfloat value;
    __builtin_memcpy(&value, &bits, sizeof(value));
    return value;
}
jdouble exec_double(JNIEnv* env, jclass, jint method_id, jobject thiz, jobjectArray args) {
    shield::ExecuteResult result;
    if (!run_method(env, method_id, thiz, args, result)) return 0.0;
    jdouble value;
    __builtin_memcpy(&value, &result.i64_value, sizeof(value));
    return value;
}
jobject exec_object(JNIEnv* env, jclass, jint method_id, jobject thiz, jobjectArray args) {
    shield::ExecuteResult result;
    // obj_value is a local reference owned by the caller frame.
    return run_method(env, method_id, thiz, args, result) ? result.obj_value
                                                          : nullptr;
}

}  // namespace

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    (void)reserved;
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK ||
        env == nullptr) {
        return JNI_ERR;
    }
    // Bridge class name comes from the shared protocol definition
    // (com.shield.rt.VmpRuntime); FindClass wants the slash form.
    jclass bridge = env->FindClass("com/shield/rt/VmpRuntime");
    if (bridge == nullptr) {
        env->ExceptionClear();
        return JNI_ERR;
    }
    static const JNINativeMethod kMethods[] = {
        {"nativeInit", "(Ljava/lang/ClassLoader;)V",
         reinterpret_cast<void*>(&native_init)},
        {"execVoid", "(ILjava/lang/Object;[Ljava/lang/Object;)V",
         reinterpret_cast<void*>(&exec_void)},
        {"execBoolean", "(ILjava/lang/Object;[Ljava/lang/Object;)Z",
         reinterpret_cast<void*>(&exec_boolean)},
        {"execByte", "(ILjava/lang/Object;[Ljava/lang/Object;)B",
         reinterpret_cast<void*>(&exec_byte)},
        {"execChar", "(ILjava/lang/Object;[Ljava/lang/Object;)C",
         reinterpret_cast<void*>(&exec_char)},
        {"execShort", "(ILjava/lang/Object;[Ljava/lang/Object;)S",
         reinterpret_cast<void*>(&exec_short)},
        {"execInt", "(ILjava/lang/Object;[Ljava/lang/Object;)I",
         reinterpret_cast<void*>(&exec_int)},
        {"execLong", "(ILjava/lang/Object;[Ljava/lang/Object;)J",
         reinterpret_cast<void*>(&exec_long)},
        {"execFloat", "(ILjava/lang/Object;[Ljava/lang/Object;)F",
         reinterpret_cast<void*>(&exec_float)},
        {"execDouble", "(ILjava/lang/Object;[Ljava/lang/Object;)D",
         reinterpret_cast<void*>(&exec_double)},
        {"execObject",
         "(ILjava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
         reinterpret_cast<void*>(&exec_object)},
    };
    const jint registered = env->RegisterNatives(
        bridge, kMethods,
        static_cast<jint>(sizeof(kMethods) / sizeof(kMethods[0])));
    env->DeleteLocalRef(bridge);
    if (registered != JNI_OK) {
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
    return JNI_VERSION_1_6;
}
