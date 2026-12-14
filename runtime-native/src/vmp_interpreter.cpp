#include <shield/runtime_state.hpp>
#include <shield/vmp_interpreter.hpp>

#include <cmath>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace shield {
namespace {

inline std::uint32_t read_u32_le(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

inline std::int32_t read_i32_le(const std::uint8_t* p) noexcept {
    return static_cast<std::int32_t>(read_u32_le(p));
}

inline std::uint64_t read_u64_le(const std::uint8_t* p) noexcept {
    return static_cast<std::uint64_t>(read_u32_le(p)) |
           (static_cast<std::uint64_t>(read_u32_le(p + 4)) << 32);
}

void release_slot_ref(JNIEnv* env, VReg& reg) noexcept {
    if (reg.is_ref && reg.ref_handle != nullptr && env != nullptr) {
        env->DeleteLocalRef(reg.ref_handle);
    }
    reg.is_ref = false;
    reg.ref_handle = nullptr;
    reg.alias_id = 0;
}

bool eval_branch_condition(std::uint8_t condition,
                           std::int32_t lhs,
                           std::int32_t rhs,
                           bool& taken_out) noexcept {
    switch (condition) {
        case shld::branch_condition::EQ: taken_out = (lhs == rhs); return true;
        case shld::branch_condition::NE: taken_out = (lhs != rhs); return true;
        case shld::branch_condition::LT: taken_out = (lhs < rhs); return true;
        case shld::branch_condition::GE: taken_out = (lhs >= rhs); return true;
        case shld::branch_condition::LE: taken_out = (lhs <= rhs); return true;
        case shld::branch_condition::GT: taken_out = (lhs > rhs); return true;
        default: return false;
    }
}

// Java arithmetic semantics, mirroring the host reference executor
// (crates/shield-dex/src/vmp_ref.rs). None = division by zero.
bool bin_i32(std::uint8_t sub, std::int32_t a, std::int32_t b, std::int32_t& out) noexcept {
    const std::uint32_t ua = static_cast<std::uint32_t>(a);
    const std::uint32_t ub = static_cast<std::uint32_t>(b);
    switch (sub) {
        case shld::bin_op::ADD: out = static_cast<std::int32_t>(ua + ub); return true;
        case shld::bin_op::SUB: out = static_cast<std::int32_t>(ua - ub); return true;
        case shld::bin_op::MUL: out = static_cast<std::int32_t>(ua * ub); return true;
        case shld::bin_op::DIV:
            if (b == 0) return false;
            out = (a == INT32_MIN && b == -1) ? INT32_MIN : a / b;
            return true;
        case shld::bin_op::REM:
            if (b == 0) return false;
            out = (a == INT32_MIN && b == -1) ? 0 : a % b;
            return true;
        case shld::bin_op::AND: out = static_cast<std::int32_t>(ua & ub); return true;
        case shld::bin_op::OR: out = static_cast<std::int32_t>(ua | ub); return true;
        case shld::bin_op::XOR: out = static_cast<std::int32_t>(ua ^ ub); return true;
        case shld::bin_op::SHL: out = static_cast<std::int32_t>(ua << (ub & 31u)); return true;
        case shld::bin_op::SHR: out = a >> (ub & 31u); return true;
        case shld::bin_op::USHR: out = static_cast<std::int32_t>(ua >> (ub & 31u)); return true;
        default: return false;
    }
}

bool bin_i64(std::uint8_t sub, std::int64_t a, std::int64_t b, std::int64_t& out) noexcept {
    const std::uint64_t ua = static_cast<std::uint64_t>(a);
    const std::uint64_t ub = static_cast<std::uint64_t>(b);
    switch (sub) {
        case shld::bin_op::ADD: out = static_cast<std::int64_t>(ua + ub); return true;
        case shld::bin_op::SUB: out = static_cast<std::int64_t>(ua - ub); return true;
        case shld::bin_op::MUL: out = static_cast<std::int64_t>(ua * ub); return true;
        case shld::bin_op::DIV:
            if (b == 0) return false;
            out = (a == INT64_MIN && b == -1) ? INT64_MIN : a / b;
            return true;
        case shld::bin_op::REM:
            if (b == 0) return false;
            out = (a == INT64_MIN && b == -1) ? 0 : a % b;
            return true;
        case shld::bin_op::AND: out = static_cast<std::int64_t>(ua & ub); return true;
        case shld::bin_op::OR: out = static_cast<std::int64_t>(ua | ub); return true;
        case shld::bin_op::XOR: out = static_cast<std::int64_t>(ua ^ ub); return true;
        case shld::bin_op::SHL: out = static_cast<std::int64_t>(ua << (ub & 63u)); return true;
        case shld::bin_op::SHR: out = a >> (ub & 63u); return true;
        case shld::bin_op::USHR: out = static_cast<std::int64_t>(ua >> (ub & 63u)); return true;
        default: return false;
    }
}

float f32_of(std::uint64_t raw) noexcept {
    const std::uint32_t bits = static_cast<std::uint32_t>(raw);
    float v;
    std::memcpy(&v, &bits, sizeof(v));
    return v;
}
double f64_of(std::uint64_t raw) noexcept {
    double v;
    std::memcpy(&v, &raw, sizeof(v));
    return v;
}
std::uint64_t bits_of(float v) noexcept {
    std::uint32_t bits;
    std::memcpy(&bits, &v, sizeof(bits));
    return bits;
}
std::uint64_t bits_of(double v) noexcept {
    std::uint64_t bits;
    std::memcpy(&bits, &v, sizeof(bits));
    return bits;
}

// Java saturating float->integral conversion (NaN -> 0, clamp).
std::int32_t f2i(double v) noexcept {
    if (std::isnan(v)) return 0;
    if (v >= 2147483647.0) return INT32_MAX;
    if (v <= -2147483648.0) return INT32_MIN;
    return static_cast<std::int32_t>(v);
}
std::int64_t f2l(double v) noexcept {
    if (std::isnan(v)) return 0;
    if (v >= 9223372036854775807.0) return INT64_MAX;
    if (v <= -9223372036854775808.0) return INT64_MIN;
    return static_cast<std::int64_t>(v);
}

bool bin_op_full(std::uint8_t op, std::uint64_t a, std::uint64_t b, std::uint64_t& out) noexcept {
    if (op >= shld::opcode::ADD_I32 && op <= shld::opcode::USHR_I32) {
        std::int32_t r = 0;
        if (!bin_i32(static_cast<std::uint8_t>(op - shld::opcode::ADD_I32),
                     static_cast<std::int32_t>(a), static_cast<std::int32_t>(b), r)) {
            return false;
        }
        out = static_cast<std::uint64_t>(static_cast<std::int64_t>(r));
        return true;
    }
    if (op >= shld::opcode::ADD_I64 && op <= shld::opcode::USHR_I64) {
        std::int64_t r = 0;
        if (!bin_i64(static_cast<std::uint8_t>(op - shld::opcode::ADD_I64),
                     static_cast<std::int64_t>(a), static_cast<std::int64_t>(b), r)) {
            return false;
        }
        out = static_cast<std::uint64_t>(r);
        return true;
    }
    if (op >= shld::opcode::ADD_F32 && op <= shld::opcode::REM_F32) {
        const float x = f32_of(a);
        const float y = f32_of(b);
        float r = 0;
        switch (op) {
            case shld::opcode::ADD_F32: r = x + y; break;
            case shld::opcode::SUB_F32: r = x - y; break;
            case shld::opcode::MUL_F32: r = x * y; break;
            case shld::opcode::DIV_F32: r = x / y; break;
            default: r = std::fmod(x, y); break;
        }
        out = bits_of(r);
        return true;
    }
    const double x = f64_of(a);
    const double y = f64_of(b);
    double r = 0;
    switch (op) {
        case shld::opcode::ADD_F64: r = x + y; break;
        case shld::opcode::SUB_F64: r = x - y; break;
        case shld::opcode::MUL_F64: r = x * y; break;
        case shld::opcode::DIV_F64: r = x / y; break;
        default: r = std::fmod(x, y); break;
    }
    out = bits_of(r);
    return true;
}

std::int32_t cmp_wide(std::uint8_t kind, std::uint64_t a, std::uint64_t b) noexcept {
    switch (kind) {
        case shld::cmp_kind::FLOAT_LT:
        case shld::cmp_kind::FLOAT_GT: {
            const float x = f32_of(a);
            const float y = f32_of(b);
            if (std::isnan(x) || std::isnan(y)) {
                return kind == shld::cmp_kind::FLOAT_LT ? -1 : 1;
            }
            return x < y ? -1 : (x > y ? 1 : 0);
        }
        case shld::cmp_kind::DOUBLE_LT:
        case shld::cmp_kind::DOUBLE_GT: {
            const double x = f64_of(a);
            const double y = f64_of(b);
            if (std::isnan(x) || std::isnan(y)) {
                return kind == shld::cmp_kind::DOUBLE_LT ? -1 : 1;
            }
            return x < y ? -1 : (x > y ? 1 : 0);
        }
        default: {
            const std::int64_t x = static_cast<std::int64_t>(a);
            const std::int64_t y = static_cast<std::int64_t>(b);
            return x < y ? -1 : (x > y ? 1 : 0);
        }
    }
}

std::uint64_t unary_op_full(bool is_cast, std::uint8_t sub, std::uint64_t a) noexcept {
    if (!is_cast) {
        switch (sub) {
            case shld::unary_op::NEG_INT:
                return static_cast<std::uint64_t>(static_cast<std::int64_t>(
                    static_cast<std::int32_t>(0u - static_cast<std::uint32_t>(a))));
            case shld::unary_op::NOT_INT:
                return static_cast<std::uint64_t>(
                    static_cast<std::int64_t>(~static_cast<std::int32_t>(a)));
            case shld::unary_op::NEG_LONG: return 0ull - a;
            case shld::unary_op::NOT_LONG: return ~a;
            case shld::unary_op::NEG_FLOAT: return bits_of(-f32_of(a));
            default: return bits_of(-f64_of(a));
        }
    }
    switch (sub) {
        case shld::cast_op::INT_TO_LONG:
            return static_cast<std::uint64_t>(
                static_cast<std::int64_t>(static_cast<std::int32_t>(a)));
        case shld::cast_op::INT_TO_FLOAT:
            return bits_of(static_cast<float>(static_cast<std::int32_t>(a)));
        case shld::cast_op::INT_TO_DOUBLE:
            return bits_of(static_cast<double>(static_cast<std::int32_t>(a)));
        case shld::cast_op::LONG_TO_INT:
            return static_cast<std::uint64_t>(
                static_cast<std::int64_t>(static_cast<std::int32_t>(a)));
        case shld::cast_op::LONG_TO_FLOAT:
            return bits_of(static_cast<float>(static_cast<std::int64_t>(a)));
        case shld::cast_op::LONG_TO_DOUBLE:
            return bits_of(static_cast<double>(static_cast<std::int64_t>(a)));
        case shld::cast_op::FLOAT_TO_INT:
            return static_cast<std::uint64_t>(static_cast<std::int64_t>(f2i(f32_of(a))));
        case shld::cast_op::FLOAT_TO_LONG:
            return static_cast<std::uint64_t>(f2l(f32_of(a)));
        case shld::cast_op::FLOAT_TO_DOUBLE:
            return bits_of(static_cast<double>(f32_of(a)));
        case shld::cast_op::DOUBLE_TO_INT:
            return static_cast<std::uint64_t>(static_cast<std::int64_t>(f2i(f64_of(a))));
        case shld::cast_op::DOUBLE_TO_LONG:
            return static_cast<std::uint64_t>(f2l(f64_of(a)));
        case shld::cast_op::DOUBLE_TO_FLOAT:
            return bits_of(static_cast<float>(f64_of(a)));
        case shld::cast_op::INT_TO_BYTE:
            return static_cast<std::uint64_t>(
                static_cast<std::int64_t>(static_cast<std::int8_t>(a)));
        case shld::cast_op::INT_TO_CHAR:
            return static_cast<std::uint64_t>(static_cast<std::uint16_t>(a));
        default:  // INT_TO_SHORT
            return static_cast<std::uint64_t>(
                static_cast<std::int64_t>(static_cast<std::int16_t>(a)));
    }
}

enum class Flow { kContinue, kReturn, kFail };

struct Frame {
    std::vector<VReg> regs;
    // Pending invoke / filled-new-array result for MOVE_RESULT_*.
    std::uint64_t pending_raw = 0;
    std::uint8_t pending_kind = shld::value_kind::VOID;
    jobject pending_ref = nullptr;
    bool has_pending = false;
    jobject exc_ref = nullptr;
    std::vector<jobject> monitors;
    std::unordered_set<std::uint32_t> uninit_strings;
    std::uint32_t next_alias = 1;
};

class Runner final {
public:
    Runner(const container::VmpProgram& program,
           const container::MethodMeta& meta,
           Frame& frame,
           JNIEnv* env,
           std::size_t max_steps,
           ExecuteResult& result) noexcept
        : program_(program), meta_(meta), frame_(frame), env_(env),
          max_steps_(max_steps), result_(result) {
        code_ = program.methods.code_blob.data() + meta.code_off;
        code_len_ = meta.code_len;
    }

    ~Runner() {
        if (env_ != nullptr) {
            for (auto& kv : class_cache_) {
                env_->DeleteLocalRef(kv.second);
            }
            for (jobject held : frame_.monitors) {
                env_->MonitorExit(held);
                env_->DeleteLocalRef(held);
            }
            if (frame_.pending_ref != nullptr) {
                env_->DeleteLocalRef(frame_.pending_ref);
            }
            if (frame_.exc_ref != nullptr) {
                env_->DeleteLocalRef(frame_.exc_ref);
            }
            for (auto& reg : frame_.regs) {
                release_slot_ref(env_, reg);
            }
        }
    }

    Status run() noexcept {
        result_.ret_kind = shld::value_kind::VOID;
        result_.i32_value = 0;
        result_.i64_value = 0;
        result_.obj_value = nullptr;
        result_.steps_executed = 0;
        result_.fault_opcode = -1;
        result_.fault_pc = 0;
        result_.fault_register = -1;
        result_.fault_frame_size = frame_.regs.size();
        if (code_len_ == 0) {
            return fail(Status::kMissingReturn);
        }
        pc_ = 0;
        while (pc_ < code_len_) {
            if (result_.steps_executed >= max_steps_) {
                start_pc_ = pc_;
                current_op_ = program_.isa.decode(code_[pc_]);
                fail_flow(Status::kStepLimitExceeded);
                return result_.status;
            }
            ++result_.steps_executed;
            start_pc_ = pc_;
            const std::uint8_t op = program_.isa.decode(code_[pc_]);
            current_op_ = op;
            const Flow flow = step(op);
            if (flow == Flow::kReturn) {
                return result_.status;
            }
            if (flow == Flow::kFail) {
                return result_.status;
            }
        }
        return fail(Status::kMissingReturn);
    }

private:
    Status fail(Status status) noexcept {
        result_.status = status;
        return status;
    }
    Flow fail_flow(Status status) noexcept {
        result_.status = status;
        if (status == Status::kInvalidOpcode ||
            status == Status::kRegisterOutOfBounds ||
            status == Status::kPcOutOfBounds ||
            status == Status::kStepLimitExceeded) {
            result_.fault_opcode = current_op_;
            result_.fault_pc = start_pc_;
        }
        return Flow::kFail;
    }

    bool need(std::size_t len) const noexcept { return code_len_ - pc_ >= len; }
    bool reg_ok(std::uint8_t r) const noexcept {
        if (r < frame_.regs.size()) return true;
        result_.fault_register = r;
        result_.fault_frame_size = frame_.regs.size();
        return false;
    }

    Flow jump(std::int32_t rel) noexcept {
        const std::int64_t target =
            static_cast<std::int64_t>(start_pc_) + static_cast<std::int64_t>(rel);
        if (target < 0 || target >= static_cast<std::int64_t>(code_len_)) {
            return fail_flow(Status::kPcOutOfBounds);
        }
        pc_ = static_cast<std::size_t>(target);
        return Flow::kContinue;
    }

    // Route a throwable through the try table in declaration order.
    // Takes ownership of `throwable` (may be nullptr on the host
    // scalar path). Returns kContinue with pc_ at the handler, or
    // kFail with the throwable rethrown / fault status recorded.
    Flow route_exception(jobject throwable, Status fault_status) noexcept {
        for (std::uint16_t i = 0; i < meta_.try_count; ++i) {
            const container::TryEntry& t =
                program_.methods.tries[meta_.try_start_idx + i];
            if (!(t.start_pc <= start_pc_ && start_pc_ < t.end_pc)) {
                continue;
            }
            bool match = (t.catch_type_idx == 0xffffffffu);
            if (!match && env_ != nullptr && throwable != nullptr) {
                jclass catch_cls = resolve_class(t.catch_type_idx);
                if (catch_cls != nullptr) {
                    match = env_->IsInstanceOf(throwable, catch_cls) == JNI_TRUE;
                }
                if (env_->ExceptionCheck() == JNI_TRUE) {
                    env_->ExceptionClear();
                }
            }
            if (match) {
                if (frame_.exc_ref != nullptr && env_ != nullptr) {
                    env_->DeleteLocalRef(frame_.exc_ref);
                }
                frame_.exc_ref = throwable;
                if (t.handler_pc >= code_len_) {
                    return fail_flow(Status::kPcOutOfBounds);
                }
                pc_ = t.handler_pc;
                return Flow::kContinue;
            }
        }
        if (env_ != nullptr && throwable != nullptr) {
            env_->Throw(static_cast<jthrowable>(throwable));
            env_->DeleteLocalRef(throwable);
            return fail_flow(Status::kJniException);
        }
        return fail_flow(fault_status);
    }

    // Synthetic Java exception (div-by-zero, NPE, ...).
    Flow raise(const char* class_name, Status fault_status,
               const char* message = nullptr) noexcept {
        if (env_ == nullptr) {
            return route_exception(nullptr, fault_status);
        }
        jclass cls = env_->FindClass(class_name);
        if (cls == nullptr) {
            env_->ExceptionClear();
            return fail_flow(Status::kJniException);
        }
        env_->ThrowNew(cls, message);
        env_->DeleteLocalRef(cls);
        return capture_jni_exception(fault_status);
    }

    Flow capture_jni_exception(Status fault_status = Status::kJniException) noexcept {
        jthrowable thrown = env_->ExceptionOccurred();
        env_->ExceptionClear();
        return route_exception(thrown, fault_status);
    }

    // After a JNI call: true when an exception is pending and has
    // been routed (flow holds the outcome).
    bool jni_failed(Flow& flow) noexcept {
        if (env_ != nullptr && env_->ExceptionCheck() == JNI_TRUE) {
            flow = capture_jni_exception();
            return true;
        }
        return false;
    }

    jclass find_class_by_name(const char* findclass_name) noexcept {
        if (findclass_name == nullptr || env_ == nullptr) {
            return nullptr;
        }
        jclass cls = env_->FindClass(findclass_name);
        if (cls == nullptr) {
            jobject loader = runtime::app_class_loader();
            if (loader == nullptr) {
                return nullptr;  // keep FindClass exception pending for caller
            }
            // FindClass only sees the system loader on native
            // threads; fall back to the cached application loader.
            env_->ExceptionClear();
            cls = load_via_app_loader(findclass_name, loader);
            if (cls == nullptr) {
                return nullptr;  // exception left pending for caller
            }
        }
        return cls;
    }

    jclass resolve_class(std::uint32_t type_idx) noexcept {
        auto it = class_cache_.find(type_idx);
        if (it != class_cache_.end()) {
            return it->second;
        }
        const container::PoolTypeEntry* type = program_.pools.type_at(type_idx);
        if (type == nullptr || env_ == nullptr) {
            return nullptr;
        }
        const char* name = program_.pools.string_at(type->findclass_str_idx);
        jclass cls = find_class_by_name(name);
        if (cls == nullptr) {
            return nullptr;
        }
        class_cache_[type_idx] = cls;
        return cls;
    }

    // True when `cls` is an interface (Interface.super.m() target).
    // Reflection failures degrade to false; the caller then takes
    // the superclass path and falls back to the owner on failure.
    bool class_is_interface(jclass cls) noexcept {
        if (env_ == nullptr || cls == nullptr) {
            return false;
        }
        jclass class_cls = env_->GetObjectClass(cls);
        if (class_cls == nullptr) {
            env_->ExceptionClear();
            return false;
        }
        jmethodID mid = env_->GetMethodID(class_cls, "isInterface", "()Z");
        env_->DeleteLocalRef(class_cls);
        if (mid == nullptr) {
            env_->ExceptionClear();
            return false;
        }
        const jboolean v = env_->CallBooleanMethodA(cls, mid, nullptr);
        if (env_->ExceptionCheck() == JNI_TRUE) {
            env_->ExceptionClear();
            return false;
        }
        return v == JNI_TRUE;
    }

    jclass load_via_app_loader(const char* findclass_name, jobject loader) noexcept {
        if (loader == nullptr || findclass_name == nullptr) {
            return nullptr;
        }
        jclass class_cls = env_->FindClass("java/lang/Class");
        if (class_cls == nullptr) {
            return nullptr;
        }
        jmethodID for_name = env_->GetStaticMethodID(
            class_cls, "forName",
            "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;");
        if (for_name == nullptr) {
            env_->DeleteLocalRef(class_cls);
            return nullptr;
        }
        std::string dotted(findclass_name);
        for (char& ch : dotted) {
            if (ch == '/') ch = '.';
        }
        jstring name_str = env_->NewStringUTF(dotted.c_str());
        if (name_str == nullptr) {
            env_->DeleteLocalRef(class_cls);
            return nullptr;
        }
        jvalue args[3]{};
        args[0].l = name_str;
        args[1].z = JNI_FALSE;
        args[2].l = loader;
        jobject cls = env_->CallStaticObjectMethodA(class_cls, for_name, args);
        env_->DeleteLocalRef(name_str);
        env_->DeleteLocalRef(class_cls);
        return static_cast<jclass>(cls);
    }

    const char* type_descriptor(std::uint32_t type_idx) noexcept {
        const container::PoolTypeEntry* type = program_.pools.type_at(type_idx);
        return type != nullptr ? program_.pools.string_at(type->desc_str_idx) : nullptr;
    }

    void set_pending_scalar(std::uint64_t raw, std::uint8_t kind) noexcept {
        if (frame_.pending_ref != nullptr && env_ != nullptr) {
            env_->DeleteLocalRef(frame_.pending_ref);
        }
        frame_.pending_ref = nullptr;
        frame_.pending_raw = raw;
        frame_.pending_kind = kind;
        frame_.has_pending = true;
    }
    void set_pending_ref(jobject ref) noexcept {
        if (frame_.pending_ref != nullptr && env_ != nullptr) {
            env_->DeleteLocalRef(frame_.pending_ref);
        }
        frame_.pending_ref = ref;
        frame_.pending_raw = 0;
        frame_.pending_kind = shld::value_kind::OBJ;
        frame_.has_pending = true;
    }

    void store_scalar(std::uint8_t dst, std::uint64_t raw, std::uint8_t kind) noexcept {
        release_slot_ref(env_, frame_.regs[dst]);
        frame_.regs[dst].set_raw(raw, kind);
    }
    void store_ref(std::uint8_t dst, jobject ref, std::uint32_t alias = 0) noexcept {
        release_slot_ref(env_, frame_.regs[dst]);
        frame_.regs[dst].set_ref(ref, alias);
    }

    // Build jvalue arguments from argv register slots. `first` is
    // the argv index of the first business argument (1 when argv[0]
    // is the receiver). Wide kinds consume two slots.
    bool build_args(const std::uint8_t* argv,
                    std::size_t argc,
                    std::size_t first,
                    const std::uint8_t* param_kinds,
                    std::uint8_t param_count,
                    std::vector<jvalue>& out) noexcept {
        result_.fault_register = -1;
        std::size_t slot = first;
        out.clear();
        for (std::uint8_t i = 0; i < param_count; ++i) {
            if (slot >= argc) {
                return false;
            }
            if (!reg_ok(argv[slot])) {
                return false;
            }
            const VReg& reg = frame_.regs[argv[slot]];
            jvalue v{};
            switch (param_kinds[i]) {
                case shld::value_kind::BOOL: v.z = static_cast<jboolean>(reg.raw & 1u); break;
                case shld::value_kind::BYTE: v.b = static_cast<jbyte>(reg.raw); break;
                case shld::value_kind::CHAR: v.c = static_cast<jchar>(reg.raw); break;
                case shld::value_kind::SHORT: v.s = static_cast<jshort>(reg.raw); break;
                case shld::value_kind::INT: v.i = reg.as_i32(); break;
                case shld::value_kind::LONG: v.j = reg.as_i64(); break;
                case shld::value_kind::FLOAT: v.f = f32_of(reg.raw); break;
                case shld::value_kind::DOUBLE: v.d = f64_of(reg.raw); break;
                case shld::value_kind::OBJ: v.l = reg.ref_handle; break;
                default: return false;
            }
            out.push_back(v);
            slot += (param_kinds[i] == shld::value_kind::LONG ||
                     param_kinds[i] == shld::value_kind::DOUBLE)
                        ? 2
                        : 1;
        }
        return slot == argc;
    }

    Flow step(std::uint8_t op) noexcept;

    Flow do_invoke(std::uint8_t op) noexcept;
    Flow do_field(std::uint8_t op) noexcept;
    Flow do_array(std::uint8_t op) noexcept;
    Flow do_object(std::uint8_t op) noexcept;

    const container::VmpProgram& program_;
    const container::MethodMeta& meta_;
    Frame& frame_;
    JNIEnv* env_;
    std::size_t max_steps_;
    ExecuteResult& result_;
    const std::uint8_t* code_ = nullptr;
    std::size_t code_len_ = 0;
    std::size_t pc_ = 0;
    std::size_t start_pc_ = 0;
    std::uint8_t current_op_ = 0;
    std::unordered_map<std::uint32_t, jclass> class_cache_;
};

Flow Runner::step(std::uint8_t op) noexcept {
    using namespace shld::opcode;
    const std::uint8_t* c = code_ + pc_;
    switch (op) {
        case NOP:
            pc_ += 1;
            return Flow::kContinue;
        case MOVE_32:
        case MOVE_64:
        case MOVE_OBJ: {
            if (!need(3)) return fail_flow(Status::kPcOutOfBounds);
            const std::uint8_t dst = c[1];
            const std::uint8_t src = c[2];
            if (!reg_ok(dst) || !reg_ok(src)) return fail_flow(Status::kRegisterOutOfBounds);
            if (op == MOVE_OBJ) {
                jobject ref = frame_.regs[src].ref_handle;
                const std::uint32_t alias = frame_.regs[src].alias_id;
                jobject copy = (ref != nullptr && env_ != nullptr) ? env_->NewLocalRef(ref)
                                                                    : ref;
                store_ref(dst, copy, alias);
            } else {
                store_scalar(dst, frame_.regs[src].raw,
                             op == MOVE_64 ? shld::value_kind::LONG : shld::value_kind::INT);
            }
            pc_ += 3;
            return Flow::kContinue;
        }
        case CONST_32: {
            if (!need(6)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::int32_t v = read_i32_le(c + 2);
            store_scalar(c[1], static_cast<std::uint64_t>(static_cast<std::int64_t>(v)),
                         shld::value_kind::INT);
            pc_ += 6;
            return Flow::kContinue;
        }
        case CONST_64: {
            if (!need(10)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            store_scalar(c[1], read_u64_le(c + 2), shld::value_kind::LONG);
            pc_ += 10;
            return Flow::kContinue;
        }
        case CONST_NULL: {
            if (!need(2)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            store_ref(c[1], nullptr);
            pc_ += 2;
            return Flow::kContinue;
        }
        case RETURN_VOID:
            result_.status = Status::kOk;
            result_.ret_kind = shld::value_kind::VOID;
            return Flow::kReturn;
        case RETURN_32:
        case RETURN_64:
        case RETURN_OBJ: {
            if (!need(2)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const VReg& reg = frame_.regs[c[1]];
            result_.status = Status::kOk;
            if (op == RETURN_32) {
                result_.ret_kind = shld::value_kind::INT;
                result_.i32_value = reg.as_i32();
                result_.i64_value =
                    static_cast<std::uint64_t>(static_cast<std::int64_t>(reg.as_i32()));
            } else if (op == RETURN_64) {
                result_.ret_kind = shld::value_kind::LONG;
                result_.i64_value = reg.raw;
                result_.i32_value = reg.as_i32();
            } else {
                result_.ret_kind = shld::value_kind::OBJ;
                result_.obj_value =
                    (reg.ref_handle != nullptr && env_ != nullptr)
                        ? env_->NewLocalRef(reg.ref_handle)
                        : reg.ref_handle;
            }
            return Flow::kReturn;
        }
        case GOTO: {
            if (!need(5)) return fail_flow(Status::kPcOutOfBounds);
            return jump(read_i32_le(c + 1));
        }
        case IF_I32:
        case IF_OBJ: {
            if (!need(8)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1]) || !reg_ok(c[2])) return fail_flow(Status::kRegisterOutOfBounds);
            bool taken = false;
            if (op == IF_I32) {
                if (!eval_branch_condition(c[3], frame_.regs[c[1]].as_i32(),
                                           frame_.regs[c[2]].as_i32(), taken)) {
                    return fail_flow(Status::kInvalidOpcode);
                }
            } else {
                jobject a = frame_.regs[c[1]].ref_handle;
                jobject b = frame_.regs[c[2]].ref_handle;
                const bool equal = env_ != nullptr
                                       ? env_->IsSameObject(a, b) == JNI_TRUE
                                       : a == b;
                if (!eval_branch_condition(c[3], equal ? 0 : 1, 0, taken)) {
                    return fail_flow(Status::kInvalidOpcode);
                }
            }
            if (taken) return jump(read_i32_le(c + 4));
            pc_ += 8;
            return Flow::kContinue;
        }
        case IF_I32Z:
        case IF_OBJZ: {
            if (!need(7)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::int32_t lhs = op == IF_I32Z
                                         ? frame_.regs[c[1]].as_i32()
                                         : (frame_.regs[c[1]].ref_handle != nullptr ? 1 : 0);
            bool taken = false;
            if (!eval_branch_condition(c[2], lhs, 0, taken)) {
                return fail_flow(Status::kInvalidOpcode);
            }
            if (taken) return jump(read_i32_le(c + 3));
            pc_ += 7;
            return Flow::kContinue;
        }
        case SWITCH: {
            if (!need(6)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::uint32_t count = read_u32_le(c + 2);
            const std::size_t avail = code_len_ - pc_;
            if (avail < 10 || static_cast<std::size_t>(count) > (avail - 10) / 8) {
                return fail_flow(Status::kPcOutOfBounds);
            }
            const std::int32_t value = frame_.regs[c[1]].as_i32();
            std::int32_t rel = read_i32_le(c + 6 + static_cast<std::size_t>(count) * 8);
            for (std::uint32_t i = 0; i < count; ++i) {
                const std::uint8_t* entry = c + 6 + static_cast<std::size_t>(i) * 8;
                if (read_i32_le(entry) == value) {
                    rel = read_i32_le(entry + 4);
                    break;
                }
            }
            return jump(rel);
        }
        case THROW: {
            if (!need(2)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            jobject ref = frame_.regs[c[1]].ref_handle;
            if (ref == nullptr) {
                return raise("java/lang/NullPointerException", Status::kJniException);
            }
            jobject copy = env_ != nullptr ? env_->NewLocalRef(ref) : ref;
            return route_exception(copy, Status::kJniException);
        }
        case MOVE_EXC: {
            if (!need(2)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            jobject exc = frame_.exc_ref;
            frame_.exc_ref = nullptr;
            store_ref(c[1], exc);
            pc_ += 2;
            return Flow::kContinue;
        }
        case CMP_WIDE: {
            if (!need(5)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1]) || !reg_ok(c[2]) || !reg_ok(c[3])) {
                return fail_flow(Status::kRegisterOutOfBounds);
            }
            const std::int32_t v =
                cmp_wide(c[4], frame_.regs[c[2]].raw, frame_.regs[c[3]].raw);
            store_scalar(c[1], static_cast<std::uint64_t>(static_cast<std::int64_t>(v)),
                         shld::value_kind::INT);
            pc_ += 5;
            return Flow::kContinue;
        }
        case UNARY_OP:
        case CAST_NUM: {
            if (!need(4)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1]) || !reg_ok(c[2])) return fail_flow(Status::kRegisterOutOfBounds);
            store_scalar(c[1], unary_op_full(op == CAST_NUM, c[3], frame_.regs[c[2]].raw),
                         shld::value_kind::LONG);
            pc_ += 4;
            return Flow::kContinue;
        }
        case BIN_I32_IMM: {
            if (!need(9)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1]) || !reg_ok(c[2])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::int32_t imm = read_i32_le(c + 3);
            const std::int32_t a = frame_.regs[c[2]].as_i32();
            const std::int32_t lhs = c[8] == 1 ? imm : a;
            const std::int32_t rhs = c[8] == 1 ? a : imm;
            std::int32_t r = 0;
            if (!bin_i32(c[7], lhs, rhs, r)) {
                if (c[7] > shld::bin_op::USHR) return fail_flow(Status::kInvalidOpcode);
                return raise("java/lang/ArithmeticException", Status::kArithmeticFault, "/ by zero");
            }
            store_scalar(c[1], static_cast<std::uint64_t>(static_cast<std::int64_t>(r)),
                         shld::value_kind::INT);
            pc_ += 9;
            return Flow::kContinue;
        }
        case MOVE_RESULT_32:
        case MOVE_RESULT_64:
        case MOVE_RESULT_OBJ: {
            if (!need(2)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            if (!frame_.has_pending) return fail_flow(Status::kInvalidOpcode);
            if (op == MOVE_RESULT_OBJ) {
                jobject ref = frame_.pending_ref;
                frame_.pending_ref = nullptr;
                store_ref(c[1], ref);
            } else {
                store_scalar(c[1], frame_.pending_raw, frame_.pending_kind);
            }
            frame_.has_pending = false;
            pc_ += 2;
            return Flow::kContinue;
        }
        case MONITOR_ENTER:
        case MONITOR_EXIT: {
            if (!need(2)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            jobject ref = frame_.regs[c[1]].ref_handle;
            if (ref == nullptr) {
                return raise("java/lang/NullPointerException", Status::kJniException);
            }
            if (env_ == nullptr) return fail_flow(Status::kUnsupported);
            if (op == MONITOR_ENTER) {
                if (env_->MonitorEnter(ref) != 0) {
                    Flow flow;
                    if (jni_failed(flow)) return flow;
                    return fail_flow(Status::kJniException);
                }
                frame_.monitors.push_back(env_->NewLocalRef(ref));
            } else {
                if (env_->MonitorExit(ref) != 0) {
                    Flow flow;
                    if (jni_failed(flow)) return flow;
                    return fail_flow(Status::kJniException);
                }
                for (std::size_t i = frame_.monitors.size(); i-- > 0;) {
                    if (env_->IsSameObject(frame_.monitors[i], ref) == JNI_TRUE) {
                        env_->DeleteLocalRef(frame_.monitors[i]);
                        frame_.monitors.erase(frame_.monitors.begin() +
                                               static_cast<std::ptrdiff_t>(i));
                        break;
                    }
                }
            }
            pc_ += 2;
            return Flow::kContinue;
        }
        default:
            break;
    }
    if (op >= ADD_I32 && op <= REM_F64) {
        if (!need(4)) return fail_flow(Status::kPcOutOfBounds);
        if (!reg_ok(c[1]) || !reg_ok(c[2]) || !reg_ok(c[3])) {
            return fail_flow(Status::kRegisterOutOfBounds);
        }
        std::uint64_t r = 0;
        if (!bin_op_full(op, frame_.regs[c[2]].raw, frame_.regs[c[3]].raw, r)) {
            return raise("java/lang/ArithmeticException", Status::kArithmeticFault, "/ by zero");
        }
        store_scalar(c[1], r, shld::value_kind::LONG);
        pc_ += 4;
        return Flow::kContinue;
    }
    if (op == CONST_STR || op == CONST_CLASS || op == NEW_INSTANCE || op == NEW_OBJECT ||
        op == CHECK_CAST || op == INSTANCE_OF) {
        return do_object(op);
    }
    if (op == NEW_ARRAY || op == ARRAY_LEN || op == AGET || op == APUT ||
        op == FILL_ARRAY || op == FILLED_NEW_ARRAY) {
        return do_array(op);
    }
    if (op == IGET || op == IPUT || op == SGET || op == SPUT) {
        return do_field(op);
    }
    if (op >= INVOKE_VIRTUAL && op <= INVOKE_SUPER) {
        return do_invoke(op);
    }
    return fail_flow(Status::kInvalidOpcode);
}

Flow Runner::do_object(std::uint8_t op) noexcept {
    using namespace shld::opcode;
    const std::uint8_t* c = code_ + pc_;
    if (env_ == nullptr) return fail_flow(Status::kUnsupported);
    Flow flow;
    switch (op) {
        case CONST_STR: {
            if (!need(6)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::uint32_t pool_idx = read_u32_le(c + 2);
            const char* text = program_.pools.string_at(pool_idx);
            if (text == nullptr) return fail_flow(Status::kInvalidOpcode);
            // Interned + cached: identity must match ART literals.
            jobject str = runtime::interned_string(env_, pool_idx, text);
            if (jni_failed(flow)) return flow;
            store_ref(c[1], str);
            pc_ += 6;
            return Flow::kContinue;
        }
        case CONST_CLASS: {
            if (!need(6)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::uint32_t type_idx = read_u32_le(c + 2);
            const char* desc = type_descriptor(type_idx);
            // Primitive class literals (int.class etc.): FindClass
            // has no name for them; read the wrapper TYPE field.
            const char* wrapper = nullptr;
            if (desc != nullptr && desc[0] != '\0' && desc[1] == '\0') {
                switch (desc[0]) {
                    case 'Z': wrapper = "java/lang/Boolean"; break;
                    case 'B': wrapper = "java/lang/Byte"; break;
                    case 'C': wrapper = "java/lang/Character"; break;
                    case 'S': wrapper = "java/lang/Short"; break;
                    case 'I': wrapper = "java/lang/Integer"; break;
                    case 'J': wrapper = "java/lang/Long"; break;
                    case 'F': wrapper = "java/lang/Float"; break;
                    case 'D': wrapper = "java/lang/Double"; break;
                    case 'V': wrapper = "java/lang/Void"; break;
                    default: break;
                }
            }
            if (wrapper != nullptr) {
                jclass wrapper_cls = env_->FindClass(wrapper);
                jfieldID type_field = wrapper_cls != nullptr
                    ? env_->GetStaticFieldID(wrapper_cls, "TYPE", "Ljava/lang/Class;")
                    : nullptr;
                jobject type_obj = type_field != nullptr
                    ? env_->GetStaticObjectField(wrapper_cls, type_field)
                    : nullptr;
                if (wrapper_cls != nullptr) env_->DeleteLocalRef(wrapper_cls);
                if (type_obj == nullptr) {
                    if (jni_failed(flow)) return flow;
                    return fail_flow(Status::kInvalidOpcode);
                }
                store_ref(c[1], type_obj);
                pc_ += 6;
                return Flow::kContinue;
            }
            jclass cls = resolve_class(type_idx);
            if (cls == nullptr) {
                if (jni_failed(flow)) return flow;
                return fail_flow(Status::kInvalidOpcode);
            }
            store_ref(c[1], env_->NewLocalRef(cls));
            pc_ += 6;
            return Flow::kContinue;
        }
        case NEW_INSTANCE: {
            if (!need(6)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::uint32_t type_idx = read_u32_le(c + 2);
            const char* desc = type_descriptor(type_idx);
            if (desc != nullptr && std::strcmp(desc, "Ljava/lang/String;") == 0) {
                // Delayed construction: AllocObject on String is
                // illegal on ART; the paired <init> invoke creates
                // the instance and backfills alias slots (§4).
                const std::uint32_t alias = frame_.next_alias++;
                frame_.uninit_strings.insert(alias);
                store_ref(c[1], nullptr, alias);
                pc_ += 6;
                return Flow::kContinue;
            }
            jclass cls = resolve_class(type_idx);
            if (cls == nullptr) {
                if (jni_failed(flow)) return flow;
                return fail_flow(Status::kInvalidOpcode);
            }
            jobject obj = env_->AllocObject(cls);
            if (jni_failed(flow)) return flow;
            store_ref(c[1], obj);
            pc_ += 6;
            return Flow::kContinue;
        }
        case NEW_OBJECT: {
            // dst type_idx method_idx argc argv[argc]; argv[0] is
            // the receiver slot (the destination register).
            if (!need(10)) return fail_flow(Status::kPcOutOfBounds);
            const std::uint8_t dst = c[1];
            const std::uint32_t type_idx = read_u32_le(c + 2);
            const std::uint32_t method_idx = read_u32_le(c + 6);
            if (!need(11)) return fail_flow(Status::kPcOutOfBounds);
            const std::size_t argc = c[10];
            if (!need(11 + argc)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(dst)) return fail_flow(Status::kRegisterOutOfBounds);
            const container::PoolMethodEntry* method = program_.pools.method_at(method_idx);
            if (method == nullptr) return fail_flow(Status::kInvalidOpcode);
            const std::uint8_t* kinds = program_.pools.method_param_kinds(*method);
            if (kinds == nullptr) return fail_flow(Status::kInvalidOpcode);
            std::vector<jvalue> args;
            if (!build_args(c + 11, argc, 1, kinds, method->param_count, args)) {
                return fail_flow(result_.fault_register >= 0
                                     ? Status::kRegisterOutOfBounds
                                     : Status::kInvalidOpcode);
            }
            jclass cls = resolve_class(type_idx);
            if (cls == nullptr) {
                if (jni_failed(flow)) return flow;
                return fail_flow(Status::kInvalidOpcode);
            }
            const char* name = program_.pools.string_at(method->name_str_idx);
            const char* desc = program_.pools.string_at(method->desc_str_idx);
            jmethodID ctor = env_->GetMethodID(cls, name, desc);
            if (ctor == nullptr) {
                if (jni_failed(flow)) return flow;
                return fail_flow(Status::kInvalidOpcode);
            }
            jobject obj = env_->NewObjectA(cls, ctor, args.empty() ? nullptr : args.data());
            if (jni_failed(flow)) return flow;
            store_ref(dst, obj);
            pc_ += 11 + argc;
            return Flow::kContinue;
        }
        case CHECK_CAST: {
            if (!need(6)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            jobject ref = frame_.regs[c[1]].ref_handle;
            if (ref != nullptr) {
                jclass cls = resolve_class(read_u32_le(c + 2));
                if (cls == nullptr) {
                    if (jni_failed(flow)) return flow;
                    return fail_flow(Status::kInvalidOpcode);
                }
                if (env_->IsInstanceOf(ref, cls) != JNI_TRUE) {
                    return raise("java/lang/ClassCastException", Status::kJniException);
                }
            }
            pc_ += 6;
            return Flow::kContinue;
        }
        case INSTANCE_OF: {
            if (!need(7)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1]) || !reg_ok(c[2])) return fail_flow(Status::kRegisterOutOfBounds);
            jobject ref = frame_.regs[c[2]].ref_handle;
            std::int32_t result = 0;
            if (ref != nullptr) {
                jclass cls = resolve_class(read_u32_le(c + 3));
                if (cls == nullptr) {
                    if (jni_failed(flow)) return flow;
                    return fail_flow(Status::kInvalidOpcode);
                }
                result = env_->IsInstanceOf(ref, cls) == JNI_TRUE ? 1 : 0;
            }
            store_scalar(c[1], static_cast<std::uint64_t>(result), shld::value_kind::BOOL);
            pc_ += 7;
            return Flow::kContinue;
        }
        default:
            return fail_flow(Status::kInvalidOpcode);
    }
}

Flow Runner::do_array(std::uint8_t op) noexcept {
    using namespace shld::opcode;
    const std::uint8_t* c = code_ + pc_;
    if (env_ == nullptr) return fail_flow(Status::kUnsupported);
    Flow flow;

    auto new_array_of = [&](const char* desc, jsize length, jobject& out) -> bool {
        // desc is the array descriptor, e.g. "[I" or "[Ljava/lang/String;".
        if (desc == nullptr || desc[0] != '[' || desc[1] == '\0') return false;
        switch (desc[1]) {
            case 'Z': out = env_->NewBooleanArray(length); return true;
            case 'B': out = env_->NewByteArray(length); return true;
            case 'C': out = env_->NewCharArray(length); return true;
            case 'S': out = env_->NewShortArray(length); return true;
            case 'I': out = env_->NewIntArray(length); return true;
            case 'J': out = env_->NewLongArray(length); return true;
            case 'F': out = env_->NewFloatArray(length); return true;
            case 'D': out = env_->NewDoubleArray(length); return true;
            default: break;
        }
        // Object / nested array component.
        std::string component;
        if (desc[1] == 'L') {
            const std::size_t len = std::strlen(desc);
            if (len < 4 || desc[len - 1] != ';') return false;
            component.assign(desc + 2, len - 3);
        } else {
            component = desc + 1;
        }
        jclass elem_cls = find_class_by_name(component.c_str());
        if (elem_cls == nullptr) return false;
        out = env_->NewObjectArray(length, elem_cls, nullptr);
        env_->DeleteLocalRef(elem_cls);
        return true;
    };

    switch (op) {
        case NEW_ARRAY: {
            if (!need(7)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1]) || !reg_ok(c[2])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::int32_t length = frame_.regs[c[2]].as_i32();
            if (length < 0) {
                char message[32];
                std::snprintf(message, sizeof(message), "%d", length);
                return raise("java/lang/NegativeArraySizeException",
                             Status::kJniException, message);
            }
            jobject array = nullptr;
            if (!new_array_of(type_descriptor(read_u32_le(c + 3)), length, array)) {
                if (jni_failed(flow)) return flow;
                return fail_flow(Status::kInvalidOpcode);
            }
            if (jni_failed(flow)) return flow;
            store_ref(c[1], array);
            pc_ += 7;
            return Flow::kContinue;
        }
        case ARRAY_LEN: {
            if (!need(3)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1]) || !reg_ok(c[2])) return fail_flow(Status::kRegisterOutOfBounds);
            jobject array = frame_.regs[c[2]].ref_handle;
            if (array == nullptr) {
                return raise("java/lang/NullPointerException", Status::kJniException);
            }
            const jsize length = env_->GetArrayLength(static_cast<jarray>(array));
            store_scalar(c[1], static_cast<std::uint64_t>(length), shld::value_kind::INT);
            pc_ += 3;
            return Flow::kContinue;
        }
        case AGET:
        case APUT: {
            if (!need(5)) return fail_flow(Status::kPcOutOfBounds);
            const std::uint8_t kind = c[1];
            const std::uint8_t value_reg = c[2];
            const std::uint8_t array_reg = c[3];
            const std::uint8_t index_reg = c[4];
            if (!reg_ok(value_reg) || !reg_ok(array_reg) || !reg_ok(index_reg)) {
                return fail_flow(Status::kRegisterOutOfBounds);
            }
            jobject array = frame_.regs[array_reg].ref_handle;
            if (array == nullptr) {
                return raise("java/lang/NullPointerException", Status::kJniException);
            }
            const std::int32_t index = frame_.regs[index_reg].as_i32();
            const jsize length = env_->GetArrayLength(static_cast<jarray>(array));
            if (index < 0 || index >= length) {
                char message[96];
                std::snprintf(message, sizeof(message),
                              "length=%d; index=%d", length, index);
                return raise("java/lang/ArrayIndexOutOfBoundsException",
                             Status::kJniException, message);
            }
            const bool is_get = op == AGET;
            // DEX aget/aput is generic over int and float, and
            // aget-wide/aput-wide over long and double; the emitted
            // kind therefore only records the width class (INT or
            // LONG). Dispatch the typed JNI region call by the
            // array's actual component type: an int region call on
            // a float array is a JNI type mismatch and ART aborts.
            std::uint8_t elem_kind = kind;
            if (kind == shld::value_kind::INT ||
                kind == shld::value_kind::LONG) {
                const bool wide = kind == shld::value_kind::LONG;
                jclass array_cls = env_->FindClass(wide ? "[D" : "[F");
                if (array_cls == nullptr) {
                    env_->ExceptionClear();
                    return fail_flow(Status::kJniException);
                }
                const bool floating =
                    env_->IsInstanceOf(array, array_cls) == JNI_TRUE;
                env_->DeleteLocalRef(array_cls);
                if (floating) {
                    elem_kind = wide ? shld::value_kind::DOUBLE
                                     : shld::value_kind::FLOAT;
                }
            }
            // Register slots hold float/double as bit patterns; a put
    // must reinterpret the bits (f32_of/f64_of), never convert
    // the integer numerically -- static_cast<jfloat>(bits) turns
    // e.g. 48.0f into ~1.1e9 and any loop bounded by that field
    // runs to the interpreter step limit.
    std::uint64_t raw = frame_.regs[value_reg].raw;
            jobject ref = frame_.regs[value_reg].ref_handle;
            switch (elem_kind) {
                case shld::value_kind::BOOL: {
                    jboolean v = static_cast<jboolean>(raw & 1u);
                    if (is_get) env_->GetBooleanArrayRegion(static_cast<jbooleanArray>(array), index, 1, &v);
                    else env_->SetBooleanArrayRegion(static_cast<jbooleanArray>(array), index, 1, &v);
                    raw = v & 1u;
                    break;
                }
                case shld::value_kind::BYTE: {
                    jbyte v = static_cast<jbyte>(raw);
                    if (is_get) env_->GetByteArrayRegion(static_cast<jbyteArray>(array), index, 1, &v);
                    else env_->SetByteArrayRegion(static_cast<jbyteArray>(array), index, 1, &v);
                    raw = static_cast<std::uint64_t>(static_cast<std::int64_t>(v));
                    break;
                }
                case shld::value_kind::CHAR: {
                    jchar v = static_cast<jchar>(raw);
                    if (is_get) env_->GetCharArrayRegion(static_cast<jcharArray>(array), index, 1, &v);
                    else env_->SetCharArrayRegion(static_cast<jcharArray>(array), index, 1, &v);
                    raw = v;
                    break;
                }
                case shld::value_kind::SHORT: {
                    jshort v = static_cast<jshort>(raw);
                    if (is_get) env_->GetShortArrayRegion(static_cast<jshortArray>(array), index, 1, &v);
                    else env_->SetShortArrayRegion(static_cast<jshortArray>(array), index, 1, &v);
                    raw = static_cast<std::uint64_t>(static_cast<std::int64_t>(v));
                    break;
                }
                case shld::value_kind::INT: {
                    jint v = static_cast<jint>(raw);
                    if (is_get) env_->GetIntArrayRegion(static_cast<jintArray>(array), index, 1, &v);
                    else env_->SetIntArrayRegion(static_cast<jintArray>(array), index, 1, &v);
                    raw = static_cast<std::uint64_t>(
                        static_cast<std::int64_t>(v));
                    break;
                }
                case shld::value_kind::FLOAT: {
                    // Typed region: int region on a float array is
                    // a JNI type mismatch (CheckJNI aborts).
                    jfloat v = f32_of(raw);
                    if (is_get) env_->GetFloatArrayRegion(static_cast<jfloatArray>(array), index, 1, &v);
                    else env_->SetFloatArrayRegion(static_cast<jfloatArray>(array), index, 1, &v);
                    raw = bits_of(v);
                    break;
                }
                case shld::value_kind::LONG: {
                    jlong v = static_cast<jlong>(raw);
                    if (is_get) env_->GetLongArrayRegion(static_cast<jlongArray>(array), index, 1, &v);
                    else env_->SetLongArrayRegion(static_cast<jlongArray>(array), index, 1, &v);
                    raw = static_cast<std::uint64_t>(v);
                    break;
                }
                case shld::value_kind::DOUBLE: {
                    jdouble v = f64_of(raw);
                    if (is_get) env_->GetDoubleArrayRegion(static_cast<jdoubleArray>(array), index, 1, &v);
                    else env_->SetDoubleArrayRegion(static_cast<jdoubleArray>(array), index, 1, &v);
                    raw = bits_of(v);
                    break;
                }
                case shld::value_kind::OBJ: {
                    if (is_get) {
                        ref = env_->GetObjectArrayElement(static_cast<jobjectArray>(array), index);
                    } else {
                        env_->SetObjectArrayElement(static_cast<jobjectArray>(array), index, ref);
                    }
                    break;
                }
                default:
                    return fail_flow(Status::kInvalidOpcode);
            }
            if (jni_failed(flow)) return flow;
            if (is_get) {
                if (kind == shld::value_kind::OBJ) {
                    store_ref(value_reg, ref);
                } else {
                    store_scalar(value_reg, raw, elem_kind);
                }
            }
            pc_ += 5;
            return Flow::kContinue;
        }
        case FILL_ARRAY: {
            if (!need(8)) return fail_flow(Status::kPcOutOfBounds);
            if (!reg_ok(c[1])) return fail_flow(Status::kRegisterOutOfBounds);
            const std::uint16_t width = static_cast<std::uint16_t>(c[2] | (c[3] << 8));
            const std::uint32_t byte_len = read_u32_le(c + 4);
            const std::size_t avail = code_len_ - pc_;
            if (static_cast<std::size_t>(byte_len) > avail - 8) {
                return fail_flow(Status::kPcOutOfBounds);
            }
            jobject array = frame_.regs[c[1]].ref_handle;
            if (array == nullptr) {
                return raise("java/lang/NullPointerException", Status::kJniException);
            }
            if (width != 1 && width != 2 && width != 4 && width != 8) {
                return fail_flow(Status::kInvalidOpcode);
            }
            if (byte_len % width != 0 ||
                byte_len / width > static_cast<std::uint32_t>(INT32_MAX)) {
                return fail_flow(Status::kInvalidOpcode);
            }
            const jsize count = static_cast<jsize>(byte_len / width);
            const std::uint8_t* data = c + 8;
            // Width alone does not identify the element type
            // (boolean/byte, char/short, int/float, long/double),
            // so a typed region call can mismatch the array type.
            // A primitive-array critical section copies the raw
            // payload for any primitive component type.
            const jsize length = env_->GetArrayLength(static_cast<jarray>(array));
            if (count > length) {
                char message[96];
                std::snprintf(message, sizeof(message),
                              "length=%d; index=%d", length, count - 1);
                return raise("java/lang/ArrayIndexOutOfBoundsException",
                             Status::kJniException, message);
            }
            if (byte_len == 0) {
                pc_ += 8;
                return Flow::kContinue;
            }
            void* critical = env_->GetPrimitiveArrayCritical(
                static_cast<jarray>(array), nullptr);
            if (critical == nullptr) {
                if (jni_failed(flow)) return flow;
                return fail_flow(Status::kJniException);
            }
            std::memcpy(critical, data, byte_len);
            env_->ReleasePrimitiveArrayCritical(
                static_cast<jarray>(array), critical, 0);
            if (jni_failed(flow)) return flow;
            pc_ += 8 + byte_len;
            return Flow::kContinue;
        }
        case FILLED_NEW_ARRAY: {
            if (!need(6)) return fail_flow(Status::kPcOutOfBounds);
            const std::uint32_t type_idx = read_u32_le(c + 1);
            const std::size_t argc = c[5];
            if (!need(6 + argc)) return fail_flow(Status::kPcOutOfBounds);
            const char* desc = type_descriptor(type_idx);
            jobject array = nullptr;
            if (!new_array_of(desc, static_cast<jsize>(argc), array)) {
                if (jni_failed(flow)) return flow;
                return fail_flow(Status::kInvalidOpcode);
            }
            if (jni_failed(flow)) return flow;
            const char component = desc[1];
            for (std::size_t i = 0; i < argc; ++i) {
                const std::uint8_t r = c[6 + i];
                if (!reg_ok(r)) {
                    env_->DeleteLocalRef(array);
                    return fail_flow(Status::kRegisterOutOfBounds);
                }
                const VReg& reg = frame_.regs[r];
                const jsize index = static_cast<jsize>(i);
                switch (component) {
                    case 'Z': { jboolean v = static_cast<jboolean>(reg.raw & 1u); env_->SetBooleanArrayRegion(static_cast<jbooleanArray>(array), index, 1, &v); break; }
                    case 'B': { jbyte v = static_cast<jbyte>(reg.raw); env_->SetByteArrayRegion(static_cast<jbyteArray>(array), index, 1, &v); break; }
                    case 'C': { jchar v = static_cast<jchar>(reg.raw); env_->SetCharArrayRegion(static_cast<jcharArray>(array), index, 1, &v); break; }
                    case 'S': { jshort v = static_cast<jshort>(reg.raw); env_->SetShortArrayRegion(static_cast<jshortArray>(array), index, 1, &v); break; }
                    case 'I': { jint v = static_cast<jint>(reg.raw); env_->SetIntArrayRegion(static_cast<jintArray>(array), index, 1, &v); break; }
                    case 'F': { jfloat v = f32_of(reg.raw); env_->SetFloatArrayRegion(static_cast<jfloatArray>(array), index, 1, &v); break; }
                    case 'J': { jlong v = static_cast<jlong>(reg.raw); env_->SetLongArrayRegion(static_cast<jlongArray>(array), index, 1, &v); break; }
                    case 'D': { jdouble v = f64_of(reg.raw); env_->SetDoubleArrayRegion(static_cast<jdoubleArray>(array), index, 1, &v); break; }
                    default:
                        env_->SetObjectArrayElement(static_cast<jobjectArray>(array), index,
                                                    reg.ref_handle);
                        break;
                }
            }
            if (jni_failed(flow)) {
                env_->DeleteLocalRef(array);
                return flow;
            }
            set_pending_ref(array);
            pc_ += 6 + argc;
            return Flow::kContinue;
        }
        default:
            return fail_flow(Status::kInvalidOpcode);
    }
}

Flow Runner::do_field(std::uint8_t op) noexcept {
    using namespace shld::opcode;
    const std::uint8_t* c = code_ + pc_;
    if (env_ == nullptr) return fail_flow(Status::kUnsupported);
    Flow flow;
    const bool is_static = op == SGET || op == SPUT;
    const bool is_get = op == IGET || op == SGET;
    // IGET dst obj field kind / IPUT value obj field kind (8 bytes)
    // SGET dst field kind / SPUT value field kind (7 bytes)
    if (!need(is_static ? 7 : 8)) return fail_flow(Status::kPcOutOfBounds);
    const std::uint8_t value_reg = c[1];
    const std::uint8_t obj_reg = is_static ? 0 : c[2];
    const std::uint32_t field_idx = read_u32_le(c + (is_static ? 2 : 3));
    const std::uint8_t kind = c[is_static ? 6 : 7];
    if (!reg_ok(value_reg) || (!is_static && !reg_ok(obj_reg))) {
        return fail_flow(Status::kRegisterOutOfBounds);
    }
    const container::PoolFieldEntry* field = program_.pools.field_at(field_idx);
    if (field == nullptr) return fail_flow(Status::kInvalidOpcode);
    jobject obj = is_static ? nullptr : frame_.regs[obj_reg].ref_handle;
    if (!is_static && obj == nullptr) {
        return raise("java/lang/NullPointerException", Status::kJniException);
    }
    jclass cls = resolve_class(field->owner_type_idx);
    if (cls == nullptr) {
        if (jni_failed(flow)) return flow;
        return fail_flow(Status::kInvalidOpcode);
    }
    const char* name = program_.pools.string_at(field->name_str_idx);
    const char* desc = program_.pools.string_at(field->desc_str_idx);
    jfieldID fid = is_static ? env_->GetStaticFieldID(cls, name, desc)
                             : env_->GetFieldID(cls, name, desc);
    if (fid == nullptr) {
        if (jni_failed(flow)) return flow;
        return fail_flow(Status::kInvalidOpcode);
    }
    // Register slots hold float/double as bit patterns; a put
    // must reinterpret the bits (f32_of/f64_of), never convert
    // the integer numerically -- static_cast<jfloat>(bits) turns
    // e.g. 48.0f into ~1.1e9 and any loop bounded by that field
    // runs to the interpreter step limit.
    std::uint64_t raw = frame_.regs[value_reg].raw;
    jobject ref = frame_.regs[value_reg].ref_handle;
#define FIELD_CASE(KIND, TYPE, GETTER, SETTER, SGETTER, SSETTER, CONVERT, INIT)           \
    case KIND: {                                                                          \
        TYPE v = INIT;                                                                    \
        if (is_get) {                                                                     \
            v = is_static ? env_->SGETTER(cls, fid) : env_->GETTER(obj, fid);             \
            raw = CONVERT;                                                                \
        } else if (is_static) {                                                           \
            env_->SSETTER(cls, fid, v);                                                   \
        } else {                                                                          \
            env_->SETTER(obj, fid, v);                                                    \
        }                                                                                 \
        break;                                                                            \
    }
    switch (kind) {
        FIELD_CASE(shld::value_kind::BOOL, jboolean, GetBooleanField, SetBooleanField,
                   GetStaticBooleanField, SetStaticBooleanField, v & 1u, static_cast<jboolean>(raw & 1u))
        FIELD_CASE(shld::value_kind::BYTE, jbyte, GetByteField, SetByteField,
                   GetStaticByteField, SetStaticByteField,
                   static_cast<std::uint64_t>(static_cast<std::int64_t>(v)),
                   static_cast<jbyte>(raw))
        FIELD_CASE(shld::value_kind::CHAR, jchar, GetCharField, SetCharField,
                   GetStaticCharField, SetStaticCharField, v, static_cast<jchar>(raw))
        FIELD_CASE(shld::value_kind::SHORT, jshort, GetShortField, SetShortField,
                   GetStaticShortField, SetStaticShortField,
                   static_cast<std::uint64_t>(static_cast<std::int64_t>(v)),
                   static_cast<jshort>(raw))
        FIELD_CASE(shld::value_kind::INT, jint, GetIntField, SetIntField,
                   GetStaticIntField, SetStaticIntField,
                   static_cast<std::uint64_t>(static_cast<std::int64_t>(v)),
                   static_cast<jint>(raw))
        FIELD_CASE(shld::value_kind::LONG, jlong, GetLongField, SetLongField,
                   GetStaticLongField, SetStaticLongField, static_cast<std::uint64_t>(v),
                   static_cast<jlong>(raw))
        FIELD_CASE(shld::value_kind::FLOAT, jfloat, GetFloatField, SetFloatField,
                   GetStaticFloatField, SetStaticFloatField, bits_of(v), f32_of(raw))
        FIELD_CASE(shld::value_kind::DOUBLE, jdouble, GetDoubleField, SetDoubleField,
                   GetStaticDoubleField, SetStaticDoubleField, bits_of(v), f64_of(raw))
        case shld::value_kind::OBJ: {
            if (is_get) {
                ref = is_static ? env_->GetStaticObjectField(cls, fid)
                                : env_->GetObjectField(obj, fid);
            } else if (is_static) {
                env_->SetStaticObjectField(cls, fid, ref);
            } else {
                env_->SetObjectField(obj, fid, ref);
            }
            break;
        }
        default:
            return fail_flow(Status::kInvalidOpcode);
    }
#undef FIELD_CASE
    if (jni_failed(flow)) return flow;
    if (is_get) {
        if (kind == shld::value_kind::OBJ) {
            store_ref(value_reg, ref);
        } else {
            store_scalar(value_reg, raw, kind);
        }
    }
    pc_ += is_static ? 7 : 8;
    return Flow::kContinue;
}

Flow Runner::do_invoke(std::uint8_t op) noexcept {
    using namespace shld::opcode;
    const std::uint8_t* c = code_ + pc_;
    if (env_ == nullptr) return fail_flow(Status::kUnsupported);
    Flow flow;
    if (!need(6)) return fail_flow(Status::kPcOutOfBounds);
    const std::uint32_t method_idx = read_u32_le(c + 1);
    const std::size_t argc = c[5];
    if (!need(6 + argc)) return fail_flow(Status::kPcOutOfBounds);
    const std::uint8_t* argv = c + 6;
    const container::PoolMethodEntry* method = program_.pools.method_at(method_idx);
    if (method == nullptr) return fail_flow(Status::kInvalidOpcode);
    const std::uint8_t* kinds = program_.pools.method_param_kinds(*method);
    if (kinds == nullptr) return fail_flow(Status::kInvalidOpcode);
    const bool is_static = op == INVOKE_STATIC;
    jobject receiver = nullptr;
    std::uint32_t receiver_alias = 0;
    if (!is_static) {
        if (argc == 0) return fail_flow(Status::kInvalidOpcode);
        if (!reg_ok(argv[0])) return fail_flow(Status::kRegisterOutOfBounds);
        receiver = frame_.regs[argv[0]].ref_handle;
        receiver_alias = frame_.regs[argv[0]].alias_id;
        if (receiver == nullptr &&
            frame_.uninit_strings.count(receiver_alias) == 0) {
            return raise("java/lang/NullPointerException", Status::kJniException);
        }
    }
    std::vector<jvalue> args;
    if (!build_args(argv, argc, is_static ? 0 : 1, kinds, method->param_count, args)) {
        return fail_flow(result_.fault_register >= 0 ? Status::kRegisterOutOfBounds
                                                      : Status::kInvalidOpcode);
    }
    const char* name = program_.pools.string_at(method->name_str_idx);
    const char* desc = program_.pools.string_at(method->desc_str_idx);

    // Delayed String construction (§4): <init> on an uninitialized
    // String slot creates the instance and backfills alias slots.
    if (op == INVOKE_DIRECT && receiver == nullptr && receiver_alias != 0 &&
        frame_.uninit_strings.count(receiver_alias) != 0) {
        jclass cls = resolve_class(method->owner_type_idx);
        if (cls == nullptr) {
            if (jni_failed(flow)) return flow;
            return fail_flow(Status::kInvalidOpcode);
        }
        jmethodID ctor = env_->GetMethodID(cls, name, desc);
        if (ctor == nullptr) {
            if (jni_failed(flow)) return flow;
            return fail_flow(Status::kInvalidOpcode);
        }
        jobject obj = env_->NewObjectA(cls, ctor, args.empty() ? nullptr : args.data());
        if (jni_failed(flow)) return flow;
        frame_.uninit_strings.erase(receiver_alias);
        for (auto& reg : frame_.regs) {
            if (reg.is_ref && reg.alias_id == receiver_alias) {
                release_slot_ref(env_, reg);
                reg.set_ref(env_->NewLocalRef(obj), receiver_alias);
            }
        }
        env_->DeleteLocalRef(obj);
        set_pending_scalar(0, shld::value_kind::VOID);
        pc_ += 6 + argc;
        return Flow::kContinue;
    }

    // Resolve on the method reference's owner class, except for
    // invoke-super: DEX super dispatch starts at the superclass
    // of the declaring class of the executing method, not at the
    // reference owner. The owner may name an abstract ancestor
    // above the concrete implementation (reference rebinding),
    // and GetMethodID on it returns the abstract declaration, so
    // CallNonvirtual on the owner throws AbstractMethodError even
    // though a concrete override sits between the declaring class
    // and that ancestor. Anchoring at the declaring class's
    // superclass finds the nearest implementation, matching ART.
    // Interface default calls (Interface.super.m()) keep the
    // owner, which is the interface itself.
    jclass cls = resolve_class(method->owner_type_idx);
    if (cls == nullptr) {
        if (jni_failed(flow)) return flow;
        return fail_flow(Status::kInvalidOpcode);
    }
    jclass dispatch_cls = cls;
    jclass super_cls = nullptr;
    if (op == INVOKE_SUPER && !class_is_interface(cls)) {
        jclass declaring = resolve_class(meta_.declaring_class_idx);
        if (declaring != nullptr) {
            super_cls = env_->GetSuperclass(declaring);
        } else if (env_->ExceptionCheck() == JNI_TRUE) {
            env_->ExceptionClear();  // fall back to the owner below
        }
        if (super_cls != nullptr) {
            dispatch_cls = super_cls;
        }
    }
    jmethodID mid = is_static ? env_->GetStaticMethodID(cls, name, desc)
                              : env_->GetMethodID(dispatch_cls, name, desc);
    if (mid == nullptr && dispatch_cls != cls) {
        // Superclass anchoring found nothing (stale declaring
        // class metadata); retry on the reference owner.
        env_->ExceptionClear();
        dispatch_cls = cls;
        mid = env_->GetMethodID(cls, name, desc);
    }
    if (mid == nullptr) {
        if (super_cls != nullptr) env_->DeleteLocalRef(super_cls);
        if (jni_failed(flow)) return flow;
        return fail_flow(Status::kInvalidOpcode);
    }
    const jvalue* argv_j = args.empty() ? nullptr : args.data();
    const std::uint8_t ret = method->ret_kind;
    std::uint64_t raw = 0;
    jobject ref = nullptr;
#define CALL_CASE(KIND, TYPE, VIRTUAL, STATIC, NONVIRTUAL, CONVERT)                       \
    case KIND: {                                                                          \
        TYPE v{};                                                                         \
        if (is_static) v = env_->STATIC(cls, mid, argv_j);                                \
        else if (op == INVOKE_DIRECT || op == INVOKE_SUPER)                               \
            v = env_->NONVIRTUAL(receiver, dispatch_cls, mid, argv_j);                             \
        else v = env_->VIRTUAL(receiver, mid, argv_j);                                   \
        raw = CONVERT;                                                                    \
        break;                                                                            \
    }
    switch (ret) {
        case shld::value_kind::VOID: {
            if (is_static) env_->CallStaticVoidMethodA(cls, mid, argv_j);
            else if (op == INVOKE_DIRECT || op == INVOKE_SUPER)
                env_->CallNonvirtualVoidMethodA(receiver, dispatch_cls, mid, argv_j);
            else env_->CallVoidMethodA(receiver, mid, argv_j);
            break;
        }
        CALL_CASE(shld::value_kind::BOOL, jboolean, CallBooleanMethodA,
                  CallStaticBooleanMethodA, CallNonvirtualBooleanMethodA, v & 1u)
        CALL_CASE(shld::value_kind::BYTE, jbyte, CallByteMethodA, CallStaticByteMethodA,
                  CallNonvirtualByteMethodA,
                  static_cast<std::uint64_t>(static_cast<std::int64_t>(v)))
        CALL_CASE(shld::value_kind::CHAR, jchar, CallCharMethodA, CallStaticCharMethodA,
                  CallNonvirtualCharMethodA, v)
        CALL_CASE(shld::value_kind::SHORT, jshort, CallShortMethodA,
                  CallStaticShortMethodA, CallNonvirtualShortMethodA,
                  static_cast<std::uint64_t>(static_cast<std::int64_t>(v)))
        CALL_CASE(shld::value_kind::INT, jint, CallIntMethodA, CallStaticIntMethodA,
                  CallNonvirtualIntMethodA,
                  static_cast<std::uint64_t>(static_cast<std::int64_t>(v)))
        CALL_CASE(shld::value_kind::LONG, jlong, CallLongMethodA, CallStaticLongMethodA,
                  CallNonvirtualLongMethodA, static_cast<std::uint64_t>(v))
        CALL_CASE(shld::value_kind::FLOAT, jfloat, CallFloatMethodA,
                  CallStaticFloatMethodA, CallNonvirtualFloatMethodA, bits_of(v))
        CALL_CASE(shld::value_kind::DOUBLE, jdouble, CallDoubleMethodA,
                  CallStaticDoubleMethodA, CallNonvirtualDoubleMethodA, bits_of(v))
        case shld::value_kind::OBJ: {
            if (is_static) ref = env_->CallStaticObjectMethodA(cls, mid, argv_j);
            else if (op == INVOKE_DIRECT || op == INVOKE_SUPER)
                ref = env_->CallNonvirtualObjectMethodA(receiver, dispatch_cls, mid, argv_j);
            else ref = env_->CallObjectMethodA(receiver, mid, argv_j);
            break;
        }
        default:
            return fail_flow(Status::kInvalidOpcode);
    }
#undef CALL_CASE
    if (super_cls != nullptr) env_->DeleteLocalRef(super_cls);
    if (jni_failed(flow)) {
        if (ref != nullptr) env_->DeleteLocalRef(ref);
        return flow;
    }
    if (ret == shld::value_kind::OBJ) {
        set_pending_ref(ref);
    } else {
        set_pending_scalar(raw, ret);
    }
    pc_ += 6 + argc;
    return Flow::kContinue;
}

void throw_runtime_exception(JNIEnv* env, const char* message) noexcept {
    if (env == nullptr || env->ExceptionCheck() == JNI_TRUE) {
        return;
    }
    jclass exc_cls = env->FindClass("java/lang/RuntimeException");
    if (exc_cls != nullptr) {
        env->ThrowNew(exc_cls, message);
        env->DeleteLocalRef(exc_cls);
    }
}

}  // namespace

Status VmpInterpreter::execute(const container::VmpProgram& program,
                               std::uint32_t method_id,
                               const std::int32_t* args,
                               std::size_t arg_count,
                               ExecuteResult& result,
                               JNIEnv* env,
                               std::size_t max_steps) const noexcept {
    const container::MethodMeta* meta = program.methods.find_method(method_id);
    if (meta == nullptr) {
        result.status = Status::kInvalidMethod;
        return result.status;
    }
    if (meta->registers_size > container::kMaxVmpRegisters ||
        meta->ins_size > meta->registers_size) {
        result.status = Status::kInvalidMethod;
        return result.status;
    }
    if (arg_count > 0 && args == nullptr) {
        result.status = Status::kInvalidArgument;
        return result.status;
    }
    const std::size_t start_reg = meta->registers_size - meta->ins_size;
    if (arg_count > meta->ins_size || start_reg + arg_count > meta->registers_size) {
        result.status = Status::kRegisterOutOfBounds;
        return result.status;
    }
    Frame frame;
    frame.regs.resize(meta->registers_size);
    for (std::size_t i = 0; i < arg_count; ++i) {
        frame.regs[start_reg + i].set_i32(args[i]);
    }
    Runner runner(program, *meta, frame, env, max_steps, result);
    return runner.run();
}

Status VmpInterpreter::execute_jni(JNIEnv* env,
                                   const container::VmpProgram& program,
                                   std::uint32_t method_id,
                                   jobject thiz,
                                   jobjectArray args,
                                   ExecuteResult& result,
                                   std::size_t max_steps) const noexcept {
    if (env == nullptr) {
        result.status = Status::kInvalidArgument;
        return result.status;
    }
    const container::MethodMeta* meta = program.methods.find_method(method_id);
    if (meta == nullptr || meta->registers_size > container::kMaxVmpRegisters ||
        meta->ins_size > meta->registers_size) {
        result.status = Status::kInvalidMethod;
        throw_runtime_exception(env, status_to_string(result.status));
        return result.status;
    }
    // Parameter slots (this + params, wide = 2) must fit the
    // declared input area; the host validator enforces the same
    // invariant before emission.
    {
        std::size_t required = meta->is_static() ? 0 : 1;
        bool kinds_ok = meta->param_kinds_rel_off + meta->param_count <=
                        program.methods.param_kinds.size();
        if (kinds_ok) {
            for (std::uint8_t i = 0; i < meta->param_count; ++i) {
                const std::uint8_t kind =
                    program.methods.param_kinds[meta->param_kinds_rel_off + i];
                required += (kind == shld::value_kind::LONG ||
                             kind == shld::value_kind::DOUBLE)
                                ? 2
                                : 1;
            }
        }
        if (!kinds_ok || required > meta->ins_size) {
            result.status = Status::kInvalidMethod;
            throw_runtime_exception(env, status_to_string(result.status));
            return result.status;
        }
    }
    Frame frame;
    frame.regs.resize(meta->registers_size);
    std::size_t reg_idx = meta->registers_size - meta->ins_size;
    auto fail = [&](Status status, const char* message) {
        result.status = status;
        throw_runtime_exception(env, message);
        // Release refs already placed in the frame.
        Runner cleanup(program, *meta, frame, env, 0, result);
        return status;
    };
    if (!meta->is_static()) {
        if (reg_idx >= frame.regs.size()) {
            result.fault_register = static_cast<std::int32_t>(reg_idx);
            result.fault_frame_size = frame.regs.size();
            return fail(Status::kRegisterOutOfBounds, "receiver slot out of bounds");
        }
        jobject local_thiz = thiz != nullptr ? env->NewLocalRef(thiz) : nullptr;
        frame.regs[reg_idx].set_ref(local_thiz);
        ++reg_idx;
    }
    if (meta->param_count > 0) {
        if (args == nullptr ||
            env->GetArrayLength(args) < static_cast<jsize>(meta->param_count) ||
            meta->param_kinds_rel_off + meta->param_count >
                program.methods.param_kinds.size()) {
            return fail(Status::kInvalidArgument, "argument array too short");
        }
        struct Unbox {
            const char* wrapper;
            const char* method;
            const char* sig;
        };
        static const Unbox kUnbox[] = {
            {nullptr, nullptr, nullptr},                       // OBJ
            {"java/lang/Boolean", "booleanValue", "()Z"},      // BOOL
            {"java/lang/Byte", "byteValue", "()B"},            // BYTE
            {"java/lang/Character", "charValue", "()C"},       // CHAR
            {"java/lang/Short", "shortValue", "()S"},          // SHORT
            {"java/lang/Integer", "intValue", "()I"},          // INT
            {"java/lang/Long", "longValue", "()J"},            // LONG
            {"java/lang/Float", "floatValue", "()F"},          // FLOAT
            {"java/lang/Double", "doubleValue", "()D"},        // DOUBLE
            {nullptr, nullptr, nullptr},                       // VOID
        };
        for (std::uint8_t i = 0; i < meta->param_count; ++i) {
            const std::uint8_t kind =
                program.methods.param_kinds[meta->param_kinds_rel_off + i];
            const bool wide = kind == shld::value_kind::LONG ||
                              kind == shld::value_kind::DOUBLE;
            if (reg_idx + (wide ? 2 : 1) > frame.regs.size() || kind > shld::value_kind::DOUBLE) {
                result.fault_register = static_cast<std::int32_t>(reg_idx);
                result.fault_frame_size = frame.regs.size();
                return fail(Status::kRegisterOutOfBounds, "parameter slot out of bounds");
            }
            jobject boxed = env->GetObjectArrayElement(args, static_cast<jsize>(i));
            if (env->ExceptionCheck() == JNI_TRUE) {
                if (boxed != nullptr) env->DeleteLocalRef(boxed);
                result.status = Status::kJniException;
                Runner cleanup(program, *meta, frame, env, 0, result);
                return result.status;
            }
            if (kind == shld::value_kind::OBJ) {
                frame.regs[reg_idx].set_ref(boxed);
                ++reg_idx;
                continue;
            }
            if (boxed == nullptr) {
                return fail(Status::kInvalidArgument, "null boxed primitive argument");
            }
            const Unbox& unbox = kUnbox[kind];
            jclass wrapper = env->FindClass(unbox.wrapper);
            jmethodID mid = wrapper != nullptr
                                ? env->GetMethodID(wrapper, unbox.method, unbox.sig)
                                : nullptr;
            if (wrapper != nullptr) env->DeleteLocalRef(wrapper);
            if (mid == nullptr || env->ExceptionCheck() == JNI_TRUE) {
                env->DeleteLocalRef(boxed);
                result.status = Status::kJniException;
                Runner cleanup(program, *meta, frame, env, 0, result);
                return result.status;
            }
            std::uint64_t raw = 0;
            switch (kind) {
                case shld::value_kind::BOOL:
                    raw = env->CallBooleanMethodA(boxed, mid, nullptr) & 1u;
                    break;
                case shld::value_kind::BYTE:
                    raw = static_cast<std::uint64_t>(static_cast<std::int64_t>(
                        env->CallByteMethodA(boxed, mid, nullptr)));
                    break;
                case shld::value_kind::CHAR:
                    raw = env->CallCharMethodA(boxed, mid, nullptr);
                    break;
                case shld::value_kind::SHORT:
                    raw = static_cast<std::uint64_t>(static_cast<std::int64_t>(
                        env->CallShortMethodA(boxed, mid, nullptr)));
                    break;
                case shld::value_kind::INT:
                    raw = static_cast<std::uint64_t>(static_cast<std::int64_t>(
                        env->CallIntMethodA(boxed, mid, nullptr)));
                    break;
                case shld::value_kind::LONG:
                    raw = static_cast<std::uint64_t>(env->CallLongMethodA(boxed, mid, nullptr));
                    break;
                case shld::value_kind::FLOAT:
                    raw = bits_of(env->CallFloatMethodA(boxed, mid, nullptr));
                    break;
                default:  // DOUBLE
                    raw = bits_of(env->CallDoubleMethodA(boxed, mid, nullptr));
                    break;
            }
            env->DeleteLocalRef(boxed);
            if (env->ExceptionCheck() == JNI_TRUE) {
                result.status = Status::kJniException;
                Runner cleanup(program, *meta, frame, env, 0, result);
                return result.status;
            }
            frame.regs[reg_idx].set_raw(raw, kind);
            reg_idx += wide ? 2 : 1;
        }
    }
    result.fault_method_id = method_id;
    Runner runner(program, *meta, frame, env, max_steps, result);
    const Status exec_status = runner.run();
    if (exec_status != Status::kOk && env->ExceptionCheck() != JNI_TRUE) {
        char message[224];
        if (result.fault_opcode >= 0) {
            std::snprintf(message, sizeof(message),
                          "%s (method=%u pc=%zu opcode=0x%02x reg=%d regs=%zu native=%s)",
                          status_to_string(exec_status), method_id,
                          result.fault_pc,
                          static_cast<unsigned>(result.fault_opcode),
                          result.fault_register, result.fault_frame_size,
                          kNativeAbiMarker);
        } else {
            std::snprintf(message, sizeof(message), "%s (method=%u native=%s)",
                          status_to_string(exec_status), method_id,
                          kNativeAbiMarker);
        }
        throw_runtime_exception(env, message);
    }
    return exec_status;
}

}  // namespace shield
