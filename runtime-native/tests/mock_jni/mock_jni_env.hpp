#pragma once

#include <jni.h>

#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace shield::testing {

struct MockIntObject : _jobject {
    jint value = 0;
    explicit MockIntObject(jint v) : value(v) {}
};

struct MockClassObject : _jclass {
    std::string name;
    explicit MockClassObject(std::string n) : name(std::move(n)) {}
};

struct MockObjectArray : _jobjectArray {
    std::vector<jobject> elements;
};

struct MockJniState {
    std::size_t live_local_refs = 0;
    std::size_t total_local_refs_created = 0;
    std::size_t total_local_refs_deleted = 0;
    bool has_exception = false;
    std::string exception_class;
    std::string exception_message;
    std::vector<std::unique_ptr<_jobject>> owned_objects;
    std::vector<std::string> registered_method_names;
};

inline MockJniState*& mock_state_slot() noexcept {
    static MockJniState* state = nullptr;
    return state;
}

inline _jmethodID* int_value_method_id() noexcept {
    static int tag = 1;
    return reinterpret_cast<_jmethodID*>(&tag);
}

inline _jthrowable* dummy_throwable() noexcept {
    static _jthrowable obj{};
    return &obj;
}

namespace detail {

inline jclass find_class(JNIEnv* /*env*/, const char* name) {
    auto* st = mock_state_slot();
    auto cls = std::make_unique<MockClassObject>(name != nullptr ? name : "");
    jclass ptr = cls.get();
    st->owned_objects.push_back(std::move(cls));
    ++st->live_local_refs;
    ++st->total_local_refs_created;
    return ptr;
}

inline jclass get_superclass(JNIEnv* /*env*/, jclass /*clazz*/) {
    return find_class(nullptr, "java/lang/Object");
}

inline jint throw_new(JNIEnv* /*env*/, jclass clazz, const char* message) {
    auto* st = mock_state_slot();
    st->has_exception = true;
    auto* mock_cls = static_cast<MockClassObject*>(clazz);
    st->exception_class = mock_cls != nullptr ? mock_cls->name : "";
    st->exception_message = message != nullptr ? message : "";
    return 0;
}

inline jthrowable exception_occurred(JNIEnv* /*env*/) {
    auto* st = mock_state_slot();
    return st->has_exception ? dummy_throwable() : nullptr;
}

inline jboolean exception_check(JNIEnv* /*env*/) {
    return mock_state_slot()->has_exception ? JNI_TRUE : JNI_FALSE;
}

inline void exception_clear(JNIEnv* /*env*/) {
    auto* st = mock_state_slot();
    st->has_exception = false;
    st->exception_class.clear();
    st->exception_message.clear();
}

inline jobject new_global_ref(JNIEnv* /*env*/, jobject obj) {
    return obj;
}

inline void delete_global_ref(JNIEnv* /*env*/, jobject /*global_ref*/) {}

inline jobject new_local_ref(JNIEnv* /*env*/, jobject ref) {
    if (ref == nullptr) {
        return nullptr;
    }
    auto* st = mock_state_slot();
    ++st->live_local_refs;
    ++st->total_local_refs_created;
    return ref;
}

inline void delete_local_ref(JNIEnv* /*env*/, jobject local_ref) {
    if (local_ref == nullptr) {
        return;
    }
    auto* st = mock_state_slot();
    if (st->live_local_refs > 0) {
        --st->live_local_refs;
    }
    ++st->total_local_refs_deleted;
}

inline jboolean is_same_object(JNIEnv* /*env*/, jobject ref1, jobject ref2) {
    return ref1 == ref2 ? JNI_TRUE : JNI_FALSE;
}

inline jmethodID get_method_id(JNIEnv* /*env*/, jclass clazz, const char* name, const char* sig) {
    auto* mock_cls = static_cast<MockClassObject*>(clazz);
    if (mock_cls != nullptr && mock_cls->name == "java/lang/Integer" &&
        name != nullptr && std::strcmp(name, "intValue") == 0 &&
        sig != nullptr && std::strcmp(sig, "()I") == 0) {
        return int_value_method_id();
    }
    return nullptr;
}

inline jint call_int_method_a(JNIEnv* /*env*/, jobject obj, jmethodID method_id, const jvalue* /*args*/) {
    if (method_id != int_value_method_id() || obj == nullptr) {
        mock_state_slot()->has_exception = true;
        return 0;
    }
    auto* int_obj = static_cast<MockIntObject*>(obj);
    return int_obj->value;
}

inline jsize get_array_length(JNIEnv* /*env*/, jarray array) {
    if (array == nullptr) {
        return 0;
    }
    auto* arr = static_cast<MockObjectArray*>(array);
    return static_cast<jsize>(arr->elements.size());
}

inline jobject get_object_array_element(JNIEnv* /*env*/, jobjectArray array, jsize index) {
    auto* st = mock_state_slot();
    if (array == nullptr || index < 0 ||
        static_cast<std::size_t>(index) >= static_cast<MockObjectArray*>(array)->elements.size()) {
        st->has_exception = true;
        st->exception_class = "java/lang/ArrayIndexOutOfBoundsException";
        return nullptr;
    }
    jobject elem = static_cast<MockObjectArray*>(array)->elements[static_cast<std::size_t>(index)];
    return new_local_ref(nullptr, elem);
}

inline jint register_natives(JNIEnv* /*env*/,
                             jclass /*clazz*/,
                             const JNINativeMethod* methods,
                             jint n_methods) {
    auto* st = mock_state_slot();
    for (jint i = 0; i < n_methods; ++i) {
        st->registered_method_names.emplace_back(methods[i].name);
    }
    return JNI_OK;
}

}  // namespace detail

class MockJniHarness final {
public:
    MockJniHarness() noexcept {
        mock_state_slot() = &state;
        jni_table = {
            detail::find_class,
            detail::get_superclass,
            detail::throw_new,
            detail::exception_occurred,
            detail::exception_check,
            detail::exception_clear,
            detail::new_global_ref,
            detail::delete_global_ref,
            detail::new_local_ref,
            detail::delete_local_ref,
            detail::is_same_object,
            detail::get_method_id,
            detail::call_int_method_a,
            detail::get_array_length,
            detail::get_object_array_element,
            detail::register_natives,
        };
        env.functions = &jni_table;

        static const JNIInvokeInterface_ vm_table{
            [](JavaVM* /*vm*/, void** penv, jint version) -> jint {
                if (version != JNI_VERSION_1_6 || penv == nullptr) {
                    return JNI_EVERSION;
                }
                *penv = active_env_ref();
                return JNI_OK;
            },
        };
        active_env_ref() = &env;
        vm.functions = &vm_table;
    }

    ~MockJniHarness() noexcept {
        mock_state_slot() = nullptr;
        active_env_ref() = nullptr;
    }

    jobject make_int(jint value) {
        auto obj = std::make_unique<MockIntObject>(value);
        jobject ptr = obj.get();
        state.owned_objects.push_back(std::move(obj));
        return ptr;
    }

    jobject make_object() {
        auto obj = std::make_unique<_jobject>();
        jobject ptr = obj.get();
        state.owned_objects.push_back(std::move(obj));
        return ptr;
    }

    jobjectArray make_object_array(std::initializer_list<jobject> elems) {
        auto arr = std::make_unique<MockObjectArray>();
        arr->elements.assign(elems.begin(), elems.end());
        jobjectArray ptr = arr.get();
        state.owned_objects.push_back(std::move(arr));
        return ptr;
    }

    MockJniState state;
    JNINativeInterface_ jni_table{};
    JNIEnv env{};
    JavaVM vm{};

private:
    static JNIEnv*& active_env_ref() noexcept {
        static JNIEnv* ptr = nullptr;
        return ptr;
    }
};

}  // namespace shield::testing
