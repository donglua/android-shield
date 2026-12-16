#pragma once

#include <jni.h>
#include <shield/resolution_cache.hpp>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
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

struct MockStringObject : _jstring {
    std::string text;
    explicit MockStringObject(std::string t) : text(std::move(t)) {}
};

struct MockDirectBuffer : _jobject {
    void* address = nullptr;
    jlong capacity = 0;
};

struct MockThrowable : _jthrowable {
    std::string class_name;
    std::string message;
    MockThrowable(std::string c, std::string m)
        : class_name(std::move(c)), message(std::move(m)) {}
};

struct MockPrimArray : _jobjectArray {
    std::vector<jobject> elements;
    std::vector<std::uint8_t> bytes;
    char elem_kind = 0;  // descriptor letter: Z B C S I J F D L
};

struct MockJniState {
    // Counters are atomic and the containers below are guarded
    // by `mutex` so resolution-cache concurrency tests can drive
    // the mock from several threads, as a real VM allows.
    std::atomic<std::size_t> live_local_refs{0};
    std::atomic<std::size_t> total_local_refs_created{0};
    std::atomic<std::size_t> total_local_refs_deleted{0};
    std::atomic<std::size_t> live_global_refs{0};
    std::atomic<std::size_t> total_global_refs_created{0};
    std::atomic<std::size_t> total_global_refs_deleted{0};
    std::mutex mutex;
    bool has_exception = false;
    std::string exception_class;
    std::string exception_message;
    // Shared ownership: a global reference must keep its object
    // alive past the harness that created it, as in a real VM.
    std::vector<std::shared_ptr<_jobject>> owned_objects;
    // One class object per name per harness, as in a real VM
    // (FindClass returns the same Class, wrapped in a new local
    // reference).
    std::unordered_map<std::string, MockClassObject*> class_by_name;
    // Resolution call counters for cache tests and benchmarks.
    std::atomic<std::size_t> find_class_calls{0};
    std::atomic<std::size_t> get_method_id_calls{0};
    std::atomic<std::size_t> get_static_method_id_calls{0};
    std::atomic<std::size_t> get_field_id_calls{0};
    std::atomic<std::size_t> get_static_field_id_calls{0};
    std::atomic<std::size_t> get_superclass_calls{0};
    std::atomic<std::size_t> get_array_length_calls{0};
    std::atomic<std::size_t> is_instance_of_calls{0};
    std::atomic<std::size_t> get_object_array_element_calls{0};
    std::atomic<std::size_t> get_long_array_region_calls{0};
    std::atomic<std::size_t> call_object_method_calls{0};
    std::atomic<std::size_t> call_int_method_calls{0};
    std::atomic<std::size_t> get_object_class_calls{0};
    std::atomic<std::size_t> is_same_object_calls{0};
    std::vector<std::string> registered_method_names;
    std::string last_get_method_owner;
    std::unordered_map<const void*, char> array_kinds;
    bool jni_type_mismatch = false;
    std::string last_nonvirtual_owner;
    std::unordered_set<std::string> interface_classes;
    std::unordered_map<std::string, std::string> superclass_by_name;
    // Typed-exception modelling: the pending throwable object and
    // the class of every throwable/string the mock created, so
    // IsInstanceOf can answer catch-type questions the way a VM
    // would instead of matching everything.
    jobject exception_object = nullptr;
    jobject last_thrown = nullptr;
    std::string last_thrown_class;
    std::string last_raised_class;
    std::string last_raised_message;
    std::unordered_map<const void*, std::string> object_class_names;
    // String.intern() canonical table, keyed by text.
    std::unordered_map<std::string, jobject> interned_strings;
    // Monitor modelling: per-object depth plus entry/exit logs.
    std::unordered_map<const void*, int> monitor_depths;
    std::vector<jobject> monitor_enter_objects;
    std::vector<jobject> monitor_exit_objects;
};

inline MockJniState*& mock_state_slot() noexcept {
    static MockJniState* state = nullptr;
    return state;
}

inline _jmethodID* int_value_method_id() noexcept {
    static int tag = 1;
    return reinterpret_cast<_jmethodID*>(&tag);
}

inline _jmethodID* is_interface_method_id() noexcept {
    static int tag = 7;
    return reinterpret_cast<_jmethodID*>(&tag);
}

inline _jmethodID* intern_method_id() noexcept {
    static int tag = 6;
    return reinterpret_cast<_jmethodID*>(&tag);
}

inline _jthrowable* dummy_throwable() noexcept {
    static _jthrowable obj{};
    return &obj;
}

namespace detail {

inline jclass find_class_counted(JNIEnv* /*env*/, const char* name,
                                 bool count_call) {
    auto* st = mock_state_slot();
    if (count_call) {
        ++st->find_class_calls;
    }
    std::lock_guard<std::mutex> lock(st->mutex);
    const std::string key = name != nullptr ? name : "";
    const auto it = st->class_by_name.find(key);
    jclass ptr = nullptr;
    if (it != st->class_by_name.end()) {
        ptr = it->second;
    } else {
        auto cls = std::make_shared<MockClassObject>(key);
        ptr = cls.get();
        st->class_by_name.emplace(key, cls.get());
        st->owned_objects.push_back(std::move(cls));
    }
    ++st->live_local_refs;
    ++st->total_local_refs_created;
    return ptr;
}

inline jclass find_class(JNIEnv* env, const char* name) {
    return find_class_counted(env, name, true);
}

inline jclass get_superclass(JNIEnv* /*env*/, jclass clazz) {
    auto* st = mock_state_slot();
    ++st->get_superclass_calls;
    auto* mock_cls = static_cast<MockClassObject*>(clazz);
    std::string super_name = "java/lang/Object";
    if (mock_cls != nullptr) {
        std::lock_guard<std::mutex> lock(st->mutex);
        auto it = st->superclass_by_name.find(mock_cls->name);
        if (it != st->superclass_by_name.end()) {
            super_name = it->second;
        }
    }
    return find_class(nullptr, super_name.c_str());
}

// Superclass of `name` in the mock hierarchy: explicit entries
// win, well-known JDK exception types chain to Throwable, and
// anything else is a direct Object subclass.
inline std::string mock_superclass_name(const std::string& name) {
    auto* st = mock_state_slot();
    const auto it = st->superclass_by_name.find(name);
    if (it != st->superclass_by_name.end()) {
        return it->second;
    }
    static const std::unordered_map<std::string, std::string> kKnown = {
        {"java/lang/Throwable", "java/lang/Object"},
        {"java/lang/Exception", "java/lang/Throwable"},
        {"java/lang/Error", "java/lang/Throwable"},
        {"java/lang/RuntimeException", "java/lang/Exception"},
        {"java/lang/ArithmeticException", "java/lang/RuntimeException"},
        {"java/lang/NullPointerException", "java/lang/RuntimeException"},
        {"java/lang/ClassCastException", "java/lang/RuntimeException"},
        {"java/lang/IllegalMonitorStateException",
         "java/lang/RuntimeException"},
        {"java/lang/IndexOutOfBoundsException",
         "java/lang/RuntimeException"},
        {"java/lang/ArrayIndexOutOfBoundsException",
         "java/lang/IndexOutOfBoundsException"},
        {"java/lang/NegativeArraySizeException",
         "java/lang/RuntimeException"},
        {"java/lang/LinkageError", "java/lang/Error"},
        {"java/lang/VirtualMachineError", "java/lang/Error"},
        {"java/lang/StackOverflowError", "java/lang/VirtualMachineError"},
        {"java/lang/NoClassDefFoundError", "java/lang/LinkageError"},
        {"java/lang/ExceptionInInitializerError", "java/lang/LinkageError"},
        {"java/lang/VerifyError", "java/lang/LinkageError"},
        {"java/lang/ReflectiveOperationException", "java/lang/Exception"},
        {"java/lang/ClassNotFoundException",
         "java/lang/ReflectiveOperationException"},
        {"java/lang/String", "java/lang/Object"},
        {"java/lang/Class", "java/lang/Object"},
    };
    const auto known = kKnown.find(name);
    if (known != kKnown.end()) {
        return known->second;
    }
    return name == "java/lang/Object" ? std::string() : "java/lang/Object";
}

inline bool mock_is_subclass(const std::string& name,
                             const std::string& target) {
    std::string current = name;
    for (int depth = 0; depth < 64 && !current.empty(); ++depth) {
        if (current == target) {
            return true;
        }
        current = mock_superclass_name(current);
    }
    return false;
}

// Create a typed throwable as the pending exception. A pending
// exception is not itself a local reference; ExceptionOccurred
// mints one for the caller, as in JNI.
inline jobject raise_typed(const std::string& class_name,
                           const std::string& message) {
    auto* st = mock_state_slot();
    auto thrown = std::make_shared<MockThrowable>(class_name, message);
    jobject ptr = thrown.get();
    {
        std::lock_guard<std::mutex> lock(st->mutex);
        st->object_class_names[ptr] = class_name;
        st->owned_objects.push_back(std::move(thrown));
    }
    st->has_exception = true;
    st->exception_object = ptr;
    st->exception_class = class_name;
    st->exception_message = message;
    st->last_raised_class = class_name;
    st->last_raised_message = message;
    return ptr;
}

inline jint throw_new(JNIEnv* /*env*/, jclass clazz, const char* message) {
    auto* mock_cls = static_cast<MockClassObject*>(clazz);
    raise_typed(mock_cls != nullptr ? mock_cls->name : "",
                message != nullptr ? message : "");
    return 0;
}

inline jthrowable exception_occurred(JNIEnv* /*env*/) {
    auto* st = mock_state_slot();
    if (!st->has_exception) {
        return nullptr;
    }
    ++st->live_local_refs;
    ++st->total_local_refs_created;
    return st->exception_object != nullptr
               ? static_cast<jthrowable>(st->exception_object)
               : dummy_throwable();
}

inline jboolean exception_check(JNIEnv* /*env*/) {
    return mock_state_slot()->has_exception ? JNI_TRUE : JNI_FALSE;
}

inline void exception_clear(JNIEnv* /*env*/) {
    auto* st = mock_state_slot();
    st->has_exception = false;
    st->exception_object = nullptr;
    st->exception_class.clear();
    st->exception_message.clear();
}

// Process-wide global-reference registry: holds shared ownership
// of the referenced object until DeleteGlobalRef, modelling the
// VM guarantee that a global reference keeps its object (and, for
// a class, its defining loader) alive.
inline std::unordered_map<jobject, std::vector<std::shared_ptr<_jobject>>>&
global_ref_registry() {
    static std::unordered_map<jobject,
                              std::vector<std::shared_ptr<_jobject>>>
        registry;
    return registry;
}

inline std::mutex& global_ref_registry_mutex() {
    static std::mutex mutex;
    return mutex;
}

inline jobject new_global_ref(JNIEnv* /*env*/, jobject obj) {
    if (obj == nullptr) {
        return nullptr;
    }
    auto* st = mock_state_slot();
    if (st != nullptr) {
        std::shared_ptr<_jobject> owned_copy;
        {
            std::lock_guard<std::mutex> lock(st->mutex);
            for (const auto& owned : st->owned_objects) {
                if (owned.get() == obj) {
                    owned_copy = owned;
                    break;
                }
            }
        }
        if (owned_copy != nullptr) {
            std::lock_guard<std::mutex> lock(global_ref_registry_mutex());
            global_ref_registry()[obj].push_back(std::move(owned_copy));
        }
        ++st->live_global_refs;
        ++st->total_global_refs_created;
    }
    return obj;
}

inline void delete_global_ref(JNIEnv* /*env*/, jobject global_ref) {
    if (global_ref == nullptr) {
        return;
    }
    if (auto* st = mock_state_slot()) {
        if (st->live_global_refs.load() > 0) {
            --st->live_global_refs;
        }
        ++st->total_global_refs_deleted;
    }
    std::lock_guard<std::mutex> lock(global_ref_registry_mutex());
    auto& registry = global_ref_registry();
    const auto it = registry.find(global_ref);
    if (it != registry.end() && !it->second.empty()) {
        it->second.pop_back();
        if (it->second.empty()) {
            registry.erase(it);
        }
    }
}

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
    std::size_t live = st->live_local_refs.load();
    while (live > 0 &&
           !st->live_local_refs.compare_exchange_weak(live, live - 1)) {
    }
    ++st->total_local_refs_deleted;
}

inline jboolean is_same_object(JNIEnv* /*env*/, jobject ref1, jobject ref2) {
    ++mock_state_slot()->is_same_object_calls;
    return ref1 == ref2 ? JNI_TRUE : JNI_FALSE;
}

inline jmethodID get_method_id(JNIEnv* /*env*/, jclass clazz, const char* name, const char* sig) {
    ++mock_state_slot()->get_method_id_calls;
    auto* mock_cls = static_cast<MockClassObject*>(clazz);
    if (mock_cls != nullptr) {
        std::lock_guard<std::mutex> lock(mock_state_slot()->mutex);
        mock_state_slot()->last_get_method_owner = mock_cls->name;
    }
    if (name != nullptr && std::strcmp(name, "isInterface") == 0 &&
        sig != nullptr && std::strcmp(sig, "()Z") == 0) {
        return is_interface_method_id();
    }
    if (name != nullptr && std::strcmp(name, "intern") == 0 &&
        sig != nullptr && std::strcmp(sig, "()Ljava/lang/String;") == 0) {
        return intern_method_id();
    }
    if (mock_cls != nullptr && mock_cls->name == "java/lang/Integer" &&
        name != nullptr && std::strcmp(name, "intValue") == 0 &&
        sig != nullptr && std::strcmp(sig, "()I") == 0) {
        return int_value_method_id();
    }
    static int dummy_tag = 2;
    (void)name;
    (void)sig;
    return reinterpret_cast<_jmethodID*>(&dummy_tag);
}

inline jint call_int_method_a(JNIEnv* /*env*/, jobject obj, jmethodID method_id, const jvalue* /*args*/) {
    ++mock_state_slot()->call_int_method_calls;
    if (obj == nullptr) {
        mock_state_slot()->has_exception = true;
        return 0;
    }
    // Integer.intValue() and ordinary virtual int methods both
    // answer with the receiver's modelled value, so tests can
    // distinguish a JNI fallback result from a direct-dispatch
    // result by the value they plant in the receiver.
    auto* int_obj = static_cast<MockIntObject*>(obj);
    (void)method_id;
    return int_obj->value;
}

inline jsize get_array_length(JNIEnv* /*env*/, jarray array) {
    ++mock_state_slot()->get_array_length_calls;
    if (array == nullptr) {
        return 0;
    }
    auto* arr = static_cast<MockObjectArray*>(array);
    return static_cast<jsize>(arr->elements.size());
}

inline jobject get_object_array_element(JNIEnv* /*env*/, jobjectArray array, jsize index) {
    ++mock_state_slot()->get_object_array_element_calls;
    if (array == nullptr || index < 0 ||
        static_cast<std::size_t>(index) >= static_cast<MockObjectArray*>(array)->elements.size()) {
        raise_typed("java/lang/ArrayIndexOutOfBoundsException", "");
        return nullptr;
    }
    jobject elem = static_cast<MockObjectArray*>(array)->elements[static_cast<std::size_t>(index)];
    return new_local_ref(nullptr, elem);
}


inline jobject make_owned_object() {
    auto* st = mock_state_slot();
    auto obj = std::make_shared<_jobject>();
    jobject ptr = obj.get();
    {
        std::lock_guard<std::mutex> lock(st->mutex);
        st->owned_objects.push_back(std::move(obj));
    }
    ++st->live_local_refs;
    ++st->total_local_refs_created;
    return ptr;
}

inline jobjectArray make_mock_array(jsize length, std::size_t elem_bytes, char elem_kind = 0) {
    auto* st = mock_state_slot();
    auto arr = std::make_shared<MockPrimArray>();
    arr->elements.assign(length > 0 ? static_cast<std::size_t>(length) : 0, nullptr);
    arr->bytes.assign(arr->elements.size() * elem_bytes, 0);
    arr->elem_kind = elem_kind;
    jobjectArray ptr = arr.get();
    {
        std::lock_guard<std::mutex> lock(st->mutex);
        if (elem_kind != 0) {
            st->array_kinds[arr.get()] = elem_kind;
        }
        st->owned_objects.push_back(std::move(arr));
    }
    ++st->live_local_refs;
    ++st->total_local_refs_created;
    return ptr;
}

// Typed region calls must match the array component type; ART
// aborts on a mismatch (e.g. int region on a float array).
inline void check_region_type(jobject array, char kind) {
    auto* st = mock_state_slot();
    auto it = st->array_kinds.find(array);
    if (it != st->array_kinds.end() && it->second != kind) {
        st->jni_type_mismatch = true;
        st->has_exception = true;
        st->exception_class = "jni-type-mismatch";
    }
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
        jni_table.FindClass = detail::find_class;
        jni_table.GetSuperclass = detail::get_superclass;
        jni_table.ThrowNew = detail::throw_new;
        jni_table.ExceptionOccurred = detail::exception_occurred;
        jni_table.ExceptionCheck = detail::exception_check;
        jni_table.ExceptionClear = detail::exception_clear;
        jni_table.NewGlobalRef = detail::new_global_ref;
        jni_table.DeleteGlobalRef = detail::delete_global_ref;
        jni_table.NewLocalRef = detail::new_local_ref;
        jni_table.DeleteLocalRef = detail::delete_local_ref;
        jni_table.IsSameObject = detail::is_same_object;
        jni_table.GetMethodID = detail::get_method_id;
        jni_table.CallIntMethodA = detail::call_int_method_a;
        jni_table.GetArrayLength = detail::get_array_length;
        jni_table.GetObjectArrayElement = detail::get_object_array_element;
        jni_table.RegisterNatives = detail::register_natives;
        jni_table.GetStringUTFChars = [](JNIEnv*, jstring str, jboolean* isCopy) -> const char* {
            if (isCopy != nullptr) *isCopy = JNI_FALSE;
            if (str == nullptr) return nullptr;
            return static_cast<const MockStringObject*>(str)->text.c_str();
        };
        jni_table.ReleaseStringUTFChars = [](JNIEnv*, jstring, const char*) {};
        jni_table.NewDirectByteBuffer = [](JNIEnv* env, void* address, jlong capacity) -> jobject {
            auto* buf = new MockDirectBuffer();
            buf->address = address;
            buf->capacity = capacity;
            return env->NewLocalRef(buf);
        };
        jni_table.GetDirectBufferAddress = [](JNIEnv*, jobject buf) -> void* {
            if (buf == nullptr) return nullptr;
            return static_cast<const MockDirectBuffer*>(buf)->address;
        };
        jni_table.GetDirectBufferCapacity = [](JNIEnv*, jobject buf) -> jlong {
            if (buf == nullptr) return -1;
            return static_cast<const MockDirectBuffer*>(buf)->capacity;
        };
        jni_table.Throw = [](JNIEnv*, jthrowable t) -> jint {
            auto* st = mock_state_slot();
            st->has_exception = true;
            st->exception_object = t;
            st->last_thrown = t;
            const auto it = st->object_class_names.find(t);
            st->last_thrown_class =
                it != st->object_class_names.end() ? it->second : "";
            st->exception_class = st->last_thrown_class;
            return 0;
        };
        jni_table.IsInstanceOf = [](JNIEnv*, jobject obj, jclass cls) -> jboolean {
            ++mock_state_slot()->is_instance_of_calls;
            if (obj == nullptr) return JNI_FALSE;
            auto* mock_cls = static_cast<MockClassObject*>(cls);
            if (mock_cls != nullptr && mock_cls->name.size() == 2 &&
                mock_cls->name[0] == '[') {
                auto* st = mock_state_slot();
                auto it = st->array_kinds.find(obj);
                if (it != st->array_kinds.end()) {
                    return it->second == mock_cls->name[1] ? JNI_TRUE : JNI_FALSE;
                }
                return JNI_FALSE;
            }
            auto* st = mock_state_slot();
            const auto known = st->object_class_names.find(obj);
            if (known != st->object_class_names.end() &&
                mock_cls != nullptr) {
                return detail::mock_is_subclass(known->second,
                                                mock_cls->name)
                           ? JNI_TRUE
                           : JNI_FALSE;
            }
            return JNI_TRUE;
        };
        jni_table.GetObjectClass = [](JNIEnv* env, jobject obj) -> jclass {
            ++mock_state_slot()->get_object_class_calls;
            auto* st = mock_state_slot();
            std::string name = "java/lang/Object";
            if (obj != nullptr) {
                std::lock_guard<std::mutex> lock(st->mutex);
                const auto it = st->object_class_names.find(obj);
                if (it != st->object_class_names.end()) {
                    name = it->second;
                }
            }
            return detail::find_class_counted(env, name.c_str(), false);
        };
        jni_table.AllocObject = [](JNIEnv*, jclass) -> jobject { return detail::make_owned_object(); };
        jni_table.NewObjectA = [](JNIEnv*, jclass clazz, jmethodID, const jvalue*) -> jobject {
            jobject obj = detail::make_owned_object();
            auto* mock_cls = static_cast<MockClassObject*>(clazz);
            if (mock_cls != nullptr) {
                auto* st = mock_state_slot();
                std::lock_guard<std::mutex> lock(st->mutex);
                st->object_class_names[obj] = mock_cls->name;
            }
            return obj;
        };
        jni_table.GetStaticMethodID = [](JNIEnv*, jclass, const char*, const char*) -> jmethodID { ++mock_state_slot()->get_static_method_id_calls; static int tag = 3; return reinterpret_cast<_jmethodID*>(&tag); };
        jni_table.GetFieldID = [](JNIEnv*, jclass, const char*, const char*) -> jfieldID { ++mock_state_slot()->get_field_id_calls; static int tag = 4; return reinterpret_cast<_jfieldID*>(&tag); };
        jni_table.GetStaticFieldID = [](JNIEnv*, jclass, const char*, const char*) -> jfieldID { ++mock_state_slot()->get_static_field_id_calls; static int tag = 5; return reinterpret_cast<_jfieldID*>(&tag); };
        jni_table.NewStringUTF = [](JNIEnv*, const char* text) -> jstring {
            auto* st = mock_state_slot();
            auto str = std::make_shared<MockStringObject>(
                text != nullptr ? text : "");
            jstring ptr = str.get();
            {
                std::lock_guard<std::mutex> lock(st->mutex);
                st->object_class_names[ptr] = "java/lang/String";
                st->owned_objects.push_back(std::move(str));
            }
            ++st->live_local_refs;
            ++st->total_local_refs_created;
            return ptr;
        };
        jni_table.NewObjectArray = [](JNIEnv*, jsize length, jclass, jobject) -> jobjectArray { return detail::make_mock_array(length, 0, 'L'); };
        jni_table.SetObjectArrayElement = [](JNIEnv*, jobjectArray array, jsize index, jobject value) {
            auto* arr = static_cast<MockObjectArray*>(array);
            if (arr != nullptr && index >= 0 &&
                static_cast<std::size_t>(index) < arr->elements.size()) {
                arr->elements[static_cast<std::size_t>(index)] = value;
            }
        };
        jni_table.GetPrimitiveArrayCritical = [](JNIEnv*, jarray array, jboolean*) -> void* {
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            return a != nullptr && !a->bytes.empty()
                       ? static_cast<void*>(a->bytes.data())
                       : nullptr;
        };
        jni_table.ReleasePrimitiveArrayCritical = [](JNIEnv*, jarray, void*, jint) {};
        jni_table.MonitorEnter = [](JNIEnv*, jobject obj) -> jint {
            auto* st = mock_state_slot();
            ++st->monitor_depths[obj];
            st->monitor_enter_objects.push_back(obj);
            return 0;
        };
        jni_table.MonitorExit = [](JNIEnv*, jobject obj) -> jint {
            auto* st = mock_state_slot();
            const auto it = st->monitor_depths.find(obj);
            if (it == st->monitor_depths.end() || it->second <= 0) {
                // Exiting a monitor the thread does not hold.
                detail::raise_typed(
                    "java/lang/IllegalMonitorStateException", "");
                return -1;
            }
            --it->second;
            st->monitor_exit_objects.push_back(obj);
            return 0;
        };
        jni_table.GetByteArrayRegion = [](JNIEnv*, jbyteArray array, jsize start, jsize len, jbyte* buf) {
            auto* arr = reinterpret_cast<MockPrimArray*>(array);
            if (arr != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) <= arr->bytes.size()) {
                std::memcpy(buf, arr->bytes.data() + start, static_cast<std::size_t>(len));
            }
        };
        jni_table.CallVoidMethodA = [](JNIEnv*, jobject, jmethodID, const jvalue*) {};
        jni_table.CallStaticVoidMethodA = [](JNIEnv*, jclass, jmethodID, const jvalue*) {};
        jni_table.CallNonvirtualVoidMethodA = [](JNIEnv*, jobject, jclass, jmethodID, const jvalue*) {};
        jni_table.CallBooleanMethodA = [](JNIEnv*, jobject obj, jmethodID method_id, const jvalue*) -> jboolean {
            if (method_id == is_interface_method_id()) {
                auto* mock_cls = static_cast<MockClassObject*>(obj);
                return mock_cls != nullptr &&
                               mock_state_slot()->interface_classes.count(mock_cls->name) != 0
                           ? JNI_TRUE
                           : JNI_FALSE;
            }
            return obj != nullptr ? static_cast<jboolean>(static_cast<MockIntObject*>(obj)->value) : jboolean{};
        };
        jni_table.CallStaticBooleanMethodA = [](JNIEnv*, jclass, jmethodID, const jvalue*) -> jboolean { return jboolean{}; };
        jni_table.CallNonvirtualBooleanMethodA = [](JNIEnv*, jobject obj, jclass, jmethodID, const jvalue*) -> jboolean { return obj != nullptr ? static_cast<jboolean>(static_cast<MockIntObject*>(obj)->value) : jboolean{}; };
        jni_table.CallByteMethodA = [](JNIEnv*, jobject obj, jmethodID, const jvalue*) -> jbyte { return obj != nullptr ? static_cast<jbyte>(static_cast<MockIntObject*>(obj)->value) : jbyte{}; };
        jni_table.CallStaticByteMethodA = [](JNIEnv*, jclass, jmethodID, const jvalue*) -> jbyte { return jbyte{}; };
        jni_table.CallNonvirtualByteMethodA = [](JNIEnv*, jobject obj, jclass, jmethodID, const jvalue*) -> jbyte { return obj != nullptr ? static_cast<jbyte>(static_cast<MockIntObject*>(obj)->value) : jbyte{}; };
        jni_table.CallCharMethodA = [](JNIEnv*, jobject obj, jmethodID, const jvalue*) -> jchar { return obj != nullptr ? static_cast<jchar>(static_cast<MockIntObject*>(obj)->value) : jchar{}; };
        jni_table.CallStaticCharMethodA = [](JNIEnv*, jclass, jmethodID, const jvalue*) -> jchar { return jchar{}; };
        jni_table.CallNonvirtualCharMethodA = [](JNIEnv*, jobject obj, jclass, jmethodID, const jvalue*) -> jchar { return obj != nullptr ? static_cast<jchar>(static_cast<MockIntObject*>(obj)->value) : jchar{}; };
        jni_table.CallShortMethodA = [](JNIEnv*, jobject obj, jmethodID, const jvalue*) -> jshort { return obj != nullptr ? static_cast<jshort>(static_cast<MockIntObject*>(obj)->value) : jshort{}; };
        jni_table.CallStaticShortMethodA = [](JNIEnv*, jclass, jmethodID, const jvalue*) -> jshort { return jshort{}; };
        jni_table.CallNonvirtualShortMethodA = [](JNIEnv*, jobject obj, jclass, jmethodID, const jvalue*) -> jshort { return obj != nullptr ? static_cast<jshort>(static_cast<MockIntObject*>(obj)->value) : jshort{}; };
        jni_table.CallStaticIntMethodA = [](JNIEnv*, jclass, jmethodID, const jvalue*) -> jint { return jint{}; };
        jni_table.CallNonvirtualIntMethodA = [](JNIEnv*, jobject obj, jclass clazz, jmethodID, const jvalue*) -> jint {
            auto* mock_cls = static_cast<MockClassObject*>(clazz);
            if (mock_cls != nullptr) mock_state_slot()->last_nonvirtual_owner = mock_cls->name;
            return obj != nullptr ? static_cast<jint>(static_cast<MockIntObject*>(obj)->value) : jint{};
        };
        jni_table.CallLongMethodA = [](JNIEnv*, jobject obj, jmethodID, const jvalue*) -> jlong { return obj != nullptr ? static_cast<jlong>(static_cast<MockIntObject*>(obj)->value) : jlong{}; };
        jni_table.CallStaticLongMethodA = [](JNIEnv*, jclass, jmethodID, const jvalue*) -> jlong { return jlong{}; };
        jni_table.CallNonvirtualLongMethodA = [](JNIEnv*, jobject obj, jclass, jmethodID, const jvalue*) -> jlong { return obj != nullptr ? static_cast<jlong>(static_cast<MockIntObject*>(obj)->value) : jlong{}; };
        jni_table.CallFloatMethodA = [](JNIEnv*, jobject obj, jmethodID, const jvalue*) -> jfloat { return obj != nullptr ? static_cast<jfloat>(static_cast<MockIntObject*>(obj)->value) : jfloat{}; };
        jni_table.CallStaticFloatMethodA = [](JNIEnv*, jclass, jmethodID, const jvalue*) -> jfloat { return jfloat{}; };
        jni_table.CallNonvirtualFloatMethodA = [](JNIEnv*, jobject obj, jclass, jmethodID, const jvalue*) -> jfloat { return obj != nullptr ? static_cast<jfloat>(static_cast<MockIntObject*>(obj)->value) : jfloat{}; };
        jni_table.CallDoubleMethodA = [](JNIEnv*, jobject obj, jmethodID, const jvalue*) -> jdouble { return obj != nullptr ? static_cast<jdouble>(static_cast<MockIntObject*>(obj)->value) : jdouble{}; };
        jni_table.CallStaticDoubleMethodA = [](JNIEnv*, jclass, jmethodID, const jvalue*) -> jdouble { return jdouble{}; };
        jni_table.CallNonvirtualDoubleMethodA = [](JNIEnv*, jobject obj, jclass, jmethodID, const jvalue*) -> jdouble { return obj != nullptr ? static_cast<jdouble>(static_cast<MockIntObject*>(obj)->value) : jdouble{}; };
        jni_table.CallObjectMethodA = [](JNIEnv*, jobject obj, jmethodID method_id, const jvalue*) -> jobject {
            ++mock_state_slot()->call_object_method_calls;
            // String.intern(): equal texts canonicalize to one
            // object, as in a real VM, so identity comparisons
            // between separately created literals hold.
            if (method_id == intern_method_id()) {
                auto* st = mock_state_slot();
                auto* str = static_cast<MockStringObject*>(obj);
                const std::string text = str != nullptr ? str->text : "";
                const auto it = st->interned_strings.find(text);
                if (it != st->interned_strings.end()) {
                    return detail::new_local_ref(nullptr, it->second);
                }
                st->interned_strings.emplace(text, obj);
                return detail::new_local_ref(nullptr, obj);
            }
            return nullptr;
        };
        jni_table.CallStaticObjectMethodA = [](JNIEnv*, jclass, jmethodID, const jvalue*) -> jobject { return nullptr; };
        jni_table.CallNonvirtualObjectMethodA = [](JNIEnv*, jobject, jclass, jmethodID, const jvalue*) -> jobject { return nullptr; };
        jni_table.GetBooleanField = [](JNIEnv*, jobject, jfieldID) -> jboolean { return jboolean{}; };
        jni_table.SetBooleanField = [](JNIEnv*, jobject, jfieldID, jboolean) {};
        jni_table.GetStaticBooleanField = [](JNIEnv*, jclass, jfieldID) -> jboolean { return jboolean{}; };
        jni_table.SetStaticBooleanField = [](JNIEnv*, jclass, jfieldID, jboolean) {};
        jni_table.GetByteField = [](JNIEnv*, jobject, jfieldID) -> jbyte { return jbyte{}; };
        jni_table.SetByteField = [](JNIEnv*, jobject, jfieldID, jbyte) {};
        jni_table.GetStaticByteField = [](JNIEnv*, jclass, jfieldID) -> jbyte { return jbyte{}; };
        jni_table.SetStaticByteField = [](JNIEnv*, jclass, jfieldID, jbyte) {};
        jni_table.GetCharField = [](JNIEnv*, jobject, jfieldID) -> jchar { return jchar{}; };
        jni_table.SetCharField = [](JNIEnv*, jobject, jfieldID, jchar) {};
        jni_table.GetStaticCharField = [](JNIEnv*, jclass, jfieldID) -> jchar { return jchar{}; };
        jni_table.SetStaticCharField = [](JNIEnv*, jclass, jfieldID, jchar) {};
        jni_table.GetShortField = [](JNIEnv*, jobject, jfieldID) -> jshort { return jshort{}; };
        jni_table.SetShortField = [](JNIEnv*, jobject, jfieldID, jshort) {};
        jni_table.GetStaticShortField = [](JNIEnv*, jclass, jfieldID) -> jshort { return jshort{}; };
        jni_table.SetStaticShortField = [](JNIEnv*, jclass, jfieldID, jshort) {};
        jni_table.GetIntField = [](JNIEnv*, jobject, jfieldID) -> jint { return jint{}; };
        jni_table.SetIntField = [](JNIEnv*, jobject, jfieldID, jint) {};
        jni_table.GetStaticIntField = [](JNIEnv*, jclass, jfieldID) -> jint { return jint{}; };
        jni_table.SetStaticIntField = [](JNIEnv*, jclass, jfieldID, jint) {};
        jni_table.GetLongField = [](JNIEnv*, jobject, jfieldID) -> jlong { return jlong{}; };
        jni_table.SetLongField = [](JNIEnv*, jobject, jfieldID, jlong) {};
        jni_table.GetStaticLongField = [](JNIEnv*, jclass, jfieldID) -> jlong { return jlong{}; };
        jni_table.SetStaticLongField = [](JNIEnv*, jclass, jfieldID, jlong) {};
        jni_table.GetFloatField = [](JNIEnv*, jobject, jfieldID) -> jfloat { return jfloat{}; };
        jni_table.SetFloatField = [](JNIEnv*, jobject, jfieldID, jfloat) {};
        jni_table.GetStaticFloatField = [](JNIEnv*, jclass, jfieldID) -> jfloat { return jfloat{}; };
        jni_table.SetStaticFloatField = [](JNIEnv*, jclass, jfieldID, jfloat) {};
        jni_table.GetDoubleField = [](JNIEnv*, jobject, jfieldID) -> jdouble { return jdouble{}; };
        jni_table.SetDoubleField = [](JNIEnv*, jobject, jfieldID, jdouble) {};
        jni_table.GetStaticDoubleField = [](JNIEnv*, jclass, jfieldID) -> jdouble { return jdouble{}; };
        jni_table.SetStaticDoubleField = [](JNIEnv*, jclass, jfieldID, jdouble) {};
        jni_table.GetObjectField = [](JNIEnv*, jobject, jfieldID) -> jobject { return nullptr; };
        jni_table.SetObjectField = [](JNIEnv*, jobject, jfieldID, jobject) {};
        jni_table.GetStaticObjectField = [](JNIEnv*, jclass, jfieldID) -> jobject { return nullptr; };
        jni_table.SetStaticObjectField = [](JNIEnv*, jclass, jfieldID, jobject) {};
        jni_table.NewBooleanArray = [](JNIEnv*, jsize length) -> jbooleanArray { return reinterpret_cast<jbooleanArray>(detail::make_mock_array(length, 1, 'Z')); };
        jni_table.GetBooleanArrayRegion = [](JNIEnv*, jbooleanArray array, jsize start, jsize len, jboolean* buf) {
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            detail::check_region_type(array, 'Z');
            if (a != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) * 1 <= a->bytes.size()) {
                std::memcpy(buf, a->bytes.data() + static_cast<std::size_t>(start) * 1,
                            static_cast<std::size_t>(len) * 1);
            }
        };
        jni_table.SetBooleanArrayRegion = [](JNIEnv*, jbooleanArray array, jsize start, jsize len, const jboolean* buf) {
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            detail::check_region_type(array, 'Z');
            if (a != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) * 1 <= a->bytes.size()) {
                std::memcpy(a->bytes.data() + static_cast<std::size_t>(start) * 1, buf,
                            static_cast<std::size_t>(len) * 1);
            }
        };
        jni_table.NewByteArray = [](JNIEnv*, jsize length) -> jbyteArray { return reinterpret_cast<jbyteArray>(detail::make_mock_array(length, 1, 'B')); };
        jni_table.GetByteArrayRegion = [](JNIEnv*, jbyteArray array, jsize start, jsize len, jbyte* buf) {
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            detail::check_region_type(array, 'B');
            if (a != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) * 1 <= a->bytes.size()) {
                std::memcpy(buf, a->bytes.data() + static_cast<std::size_t>(start) * 1,
                            static_cast<std::size_t>(len) * 1);
            }
        };
        jni_table.SetByteArrayRegion = [](JNIEnv*, jbyteArray array, jsize start, jsize len, const jbyte* buf) {
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            detail::check_region_type(array, 'B');
            if (a != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) * 1 <= a->bytes.size()) {
                std::memcpy(a->bytes.data() + static_cast<std::size_t>(start) * 1, buf,
                            static_cast<std::size_t>(len) * 1);
            }
        };
        jni_table.NewCharArray = [](JNIEnv*, jsize length) -> jcharArray { return reinterpret_cast<jcharArray>(detail::make_mock_array(length, 2, 'C')); };
        jni_table.GetCharArrayRegion = [](JNIEnv*, jcharArray array, jsize start, jsize len, jchar* buf) {
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            detail::check_region_type(array, 'C');
            if (a != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) * 2 <= a->bytes.size()) {
                std::memcpy(buf, a->bytes.data() + static_cast<std::size_t>(start) * 2,
                            static_cast<std::size_t>(len) * 2);
            }
        };
        jni_table.SetCharArrayRegion = [](JNIEnv*, jcharArray array, jsize start, jsize len, const jchar* buf) {
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            detail::check_region_type(array, 'C');
            if (a != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) * 2 <= a->bytes.size()) {
                std::memcpy(a->bytes.data() + static_cast<std::size_t>(start) * 2, buf,
                            static_cast<std::size_t>(len) * 2);
            }
        };
        jni_table.NewShortArray = [](JNIEnv*, jsize length) -> jshortArray { return reinterpret_cast<jshortArray>(detail::make_mock_array(length, 2, 'S')); };
        jni_table.GetShortArrayRegion = [](JNIEnv*, jshortArray array, jsize start, jsize len, jshort* buf) {
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            detail::check_region_type(array, 'S');
            if (a != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) * 2 <= a->bytes.size()) {
                std::memcpy(buf, a->bytes.data() + static_cast<std::size_t>(start) * 2,
                            static_cast<std::size_t>(len) * 2);
            }
        };
        jni_table.SetShortArrayRegion = [](JNIEnv*, jshortArray array, jsize start, jsize len, const jshort* buf) {
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            detail::check_region_type(array, 'S');
            if (a != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) * 2 <= a->bytes.size()) {
                std::memcpy(a->bytes.data() + static_cast<std::size_t>(start) * 2, buf,
                            static_cast<std::size_t>(len) * 2);
            }
        };
        jni_table.NewIntArray = [](JNIEnv*, jsize length) -> jintArray { return reinterpret_cast<jintArray>(detail::make_mock_array(length, 4, 'I')); };
        jni_table.GetIntArrayRegion = [](JNIEnv*, jintArray array, jsize start, jsize len, jint* buf) {
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            detail::check_region_type(array, 'I');
            if (a != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) * 4 <= a->bytes.size()) {
                std::memcpy(buf, a->bytes.data() + static_cast<std::size_t>(start) * 4,
                            static_cast<std::size_t>(len) * 4);
            }
        };
        jni_table.SetIntArrayRegion = [](JNIEnv*, jintArray array, jsize start, jsize len, const jint* buf) {
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            detail::check_region_type(array, 'I');
            if (a != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) * 4 <= a->bytes.size()) {
                std::memcpy(a->bytes.data() + static_cast<std::size_t>(start) * 4, buf,
                            static_cast<std::size_t>(len) * 4);
            }
        };
        jni_table.NewLongArray = [](JNIEnv*, jsize length) -> jlongArray { return reinterpret_cast<jlongArray>(detail::make_mock_array(length, 8, 'J')); };
        jni_table.GetLongArrayRegion = [](JNIEnv*, jlongArray array, jsize start, jsize len, jlong* buf) {
            ++mock_state_slot()->get_long_array_region_calls;
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            detail::check_region_type(array, 'J');
            if (a != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) * 8 <= a->bytes.size()) {
                std::memcpy(buf, a->bytes.data() + static_cast<std::size_t>(start) * 8,
                            static_cast<std::size_t>(len) * 8);
            }
        };
        jni_table.SetLongArrayRegion = [](JNIEnv*, jlongArray array, jsize start, jsize len, const jlong* buf) {
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            detail::check_region_type(array, 'J');
            if (a != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) * 8 <= a->bytes.size()) {
                std::memcpy(a->bytes.data() + static_cast<std::size_t>(start) * 8, buf,
                            static_cast<std::size_t>(len) * 8);
            }
        };
        jni_table.NewFloatArray = [](JNIEnv*, jsize length) -> jfloatArray { return reinterpret_cast<jfloatArray>(detail::make_mock_array(length, 4, 'F')); };
        jni_table.GetFloatArrayRegion = [](JNIEnv*, jfloatArray array, jsize start, jsize len, jfloat* buf) {
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            detail::check_region_type(array, 'F');
            if (a != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) * 4 <= a->bytes.size()) {
                std::memcpy(buf, a->bytes.data() + static_cast<std::size_t>(start) * 4,
                            static_cast<std::size_t>(len) * 4);
            }
        };
        jni_table.SetFloatArrayRegion = [](JNIEnv*, jfloatArray array, jsize start, jsize len, const jfloat* buf) {
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            detail::check_region_type(array, 'F');
            if (a != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) * 4 <= a->bytes.size()) {
                std::memcpy(a->bytes.data() + static_cast<std::size_t>(start) * 4, buf,
                            static_cast<std::size_t>(len) * 4);
            }
        };
        jni_table.NewDoubleArray = [](JNIEnv*, jsize length) -> jdoubleArray { return reinterpret_cast<jdoubleArray>(detail::make_mock_array(length, 8, 'D')); };
        jni_table.GetDoubleArrayRegion = [](JNIEnv*, jdoubleArray array, jsize start, jsize len, jdouble* buf) {
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            detail::check_region_type(array, 'D');
            if (a != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) * 8 <= a->bytes.size()) {
                std::memcpy(buf, a->bytes.data() + static_cast<std::size_t>(start) * 8,
                            static_cast<std::size_t>(len) * 8);
            }
        };
        jni_table.SetDoubleArrayRegion = [](JNIEnv*, jdoubleArray array, jsize start, jsize len, const jdouble* buf) {
            auto* a = reinterpret_cast<MockPrimArray*>(array);
            detail::check_region_type(array, 'D');
            if (a != nullptr && buf != nullptr && start >= 0 && len >= 0 &&
                static_cast<std::size_t>(start + len) * 8 <= a->bytes.size()) {
                std::memcpy(a->bytes.data() + static_cast<std::size_t>(start) * 8, buf,
                            static_cast<std::size_t>(len) * 8);
            }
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
        // The resolution cache is process-wide; clear it so each
        // harness starts cold against its own mock world (mock
        // class objects do not outlive their harness except via
        // global references).
        shield::runtime::clear_resolution_cache(&env);
    }

    ~MockJniHarness() noexcept {
        mock_state_slot() = nullptr;
        active_env_ref() = nullptr;
    }

    jobject make_int(jint value) {
        auto obj = std::make_shared<MockIntObject>(value);
        jobject ptr = obj.get();
        state.owned_objects.push_back(std::move(obj));
        return ptr;
    }

    // Object whose exact runtime class GetObjectClass reports
    // as `class_name` (FindClass name form, e.g. "x/SubVirt").
    jobject make_typed_object(const char* class_name, jint value = 0) {
        auto obj = std::make_shared<MockIntObject>(value);
        jobject ptr = obj.get();
        state.object_class_names[ptr] = class_name;
        state.owned_objects.push_back(std::move(obj));
        return ptr;
    }

    jobject make_object() {
        auto obj = std::make_shared<_jobject>();
        jobject ptr = obj.get();
        state.owned_objects.push_back(std::move(obj));
        return ptr;
    }

    jobjectArray make_object_array(std::initializer_list<jobject> elems) {
        auto arr = std::make_shared<MockObjectArray>();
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
