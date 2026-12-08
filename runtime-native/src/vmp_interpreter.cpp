#include <shield/vmp_interpreter.hpp>

#include <vector>

namespace shield {
namespace {

inline std::int32_t read_i32_le(const std::uint8_t* p) noexcept {
    const std::uint32_t u = static_cast<std::uint32_t>(p[0]) |
                            (static_cast<std::uint32_t>(p[1]) << 8) |
                            (static_cast<std::uint32_t>(p[2]) << 16) |
                            (static_cast<std::uint32_t>(p[3]) << 24);
    return static_cast<std::int32_t>(u);
}

void release_slot_ref(JNIEnv* env, VReg& reg) noexcept {
    if (reg.is_ref && reg.ref_handle != nullptr && env != nullptr) {
        env->DeleteLocalRef(reg.ref_handle);
    }
    reg.is_ref = false;
    reg.ref_handle = nullptr;
    reg.alias_id = 0;
}

class FrameGuard final {
public:
    FrameGuard(JNIEnv* env, std::vector<VReg>& regs) noexcept : env_(env), regs_(regs) {}
    ~FrameGuard() noexcept {
        if (env_ == nullptr) {
            return;
        }
        for (auto& reg : regs_) {
            release_slot_ref(env_, reg);
        }
    }

    FrameGuard(const FrameGuard&) = delete;
    FrameGuard& operator=(const FrameGuard&) = delete;

private:
    JNIEnv* env_;
    std::vector<VReg>& regs_;
};

bool eval_branch_condition(std::uint8_t condition,
                           std::int32_t lhs,
                           std::int32_t rhs,
                           bool& taken_out) noexcept {
    switch (condition) {
        case shld::branch_condition::EQ:
            taken_out = (lhs == rhs);
            return true;
        case shld::branch_condition::NE:
            taken_out = (lhs != rhs);
            return true;
        case shld::branch_condition::LT:
            taken_out = (lhs < rhs);
            return true;
        case shld::branch_condition::GE:
            taken_out = (lhs >= rhs);
            return true;
        case shld::branch_condition::LE:
            taken_out = (lhs <= rhs);
            return true;
        case shld::branch_condition::GT:
            taken_out = (lhs > rhs);
            return true;
        default:
            return false;
    }
}

Status compute_jump_target(std::size_t current_pc,
                           std::int32_t rel_offset,
                           std::size_t code_len,
                           std::size_t& target_out) noexcept {
    const std::int64_t target =
        static_cast<std::int64_t>(current_pc) + static_cast<std::int64_t>(rel_offset);
    if (target < 0 || target >= static_cast<std::int64_t>(code_len)) {
        return Status::kPcOutOfBounds;
    }
    target_out = static_cast<std::size_t>(target);
    return Status::kOk;
}

Status run_bytecode(const container::VmpProgram& program,
                    const container::MethodMeta& meta,
                    std::vector<VReg>& regs,
                    JNIEnv* env,
                    std::size_t max_steps,
                    ExecuteResult& result) noexcept {
    result.ret_kind = shld::value_kind::VOID;
    result.i32_value = 0;
    result.steps_executed = 0;

    if (meta.code_len == 0) {
        result.status = Status::kMissingReturn;
        return result.status;
    }

    const std::uint8_t* code = program.methods.code_blob.data() + meta.code_off;
    const std::size_t code_len = meta.code_len;
    const std::size_t reg_count = regs.size();

    std::size_t pc = 0;
    while (pc < code_len) {
        if (result.steps_executed >= max_steps) {
            result.status = Status::kStepLimitExceeded;
            return result.status;
        }
        ++result.steps_executed;

        const std::uint8_t canonical_op = program.isa.decode(code[pc]);
        switch (canonical_op) {
            case shld::opcode::NOP: {
                pc += 1;
                break;
            }
            case shld::opcode::MOVE_32: {
                if (code_len - pc < 3) {
                    result.status = Status::kPcOutOfBounds;
                    return result.status;
                }
                const std::uint8_t dst = code[pc + 1];
                const std::uint8_t src = code[pc + 2];
                if (dst >= reg_count || src >= reg_count) {
                    result.status = Status::kRegisterOutOfBounds;
                    return result.status;
                }
                const std::uint32_t value = regs[src].as_u32();
                release_slot_ref(env, regs[dst]);
                regs[dst].set_u32(value);
                pc += 3;
                break;
            }
            case shld::opcode::CONST_32: {
                if (code_len - pc < 6) {
                    result.status = Status::kPcOutOfBounds;
                    return result.status;
                }
                const std::uint8_t dst = code[pc + 1];
                if (dst >= reg_count) {
                    result.status = Status::kRegisterOutOfBounds;
                    return result.status;
                }
                const std::int32_t value = read_i32_le(code + pc + 2);
                release_slot_ref(env, regs[dst]);
                regs[dst].set_i32(value);
                pc += 6;
                break;
            }
            case shld::opcode::RETURN_VOID: {
                result.status = Status::kOk;
                result.ret_kind = shld::value_kind::VOID;
                result.i32_value = 0;
                return Status::kOk;
            }
            case shld::opcode::RETURN_32: {
                if (code_len - pc < 2) {
                    result.status = Status::kPcOutOfBounds;
                    return result.status;
                }
                const std::uint8_t src = code[pc + 1];
                if (src >= reg_count) {
                    result.status = Status::kRegisterOutOfBounds;
                    return result.status;
                }
                result.status = Status::kOk;
                result.ret_kind = shld::value_kind::INT;
                result.i32_value = regs[src].as_i32();
                return Status::kOk;
            }
            case shld::opcode::GOTO: {
                if (code_len - pc < 5) {
                    result.status = Status::kPcOutOfBounds;
                    return result.status;
                }
                const std::int32_t offset = read_i32_le(code + pc + 1);
                std::size_t target = 0;
                const Status jump_status = compute_jump_target(pc, offset, code_len, target);
                if (jump_status != Status::kOk) {
                    result.status = jump_status;
                    return result.status;
                }
                pc = target;
                break;
            }
            case shld::opcode::IF_I32: {
                if (code_len - pc < 8) {
                    result.status = Status::kPcOutOfBounds;
                    return result.status;
                }
                const std::uint8_t lhs = code[pc + 1];
                const std::uint8_t rhs = code[pc + 2];
                const std::uint8_t condition = code[pc + 3];
                const std::int32_t offset = read_i32_le(code + pc + 4);
                if (lhs >= reg_count || rhs >= reg_count) {
                    result.status = Status::kRegisterOutOfBounds;
                    return result.status;
                }
                bool taken = false;
                if (!eval_branch_condition(condition, regs[lhs].as_i32(), regs[rhs].as_i32(), taken)) {
                    result.status = Status::kInvalidOpcode;
                    return result.status;
                }
                if (taken) {
                    std::size_t target = 0;
                    const Status jump_status = compute_jump_target(pc, offset, code_len, target);
                    if (jump_status != Status::kOk) {
                        result.status = jump_status;
                        return result.status;
                    }
                    pc = target;
                } else {
                    pc += 8;
                }
                break;
            }
            case shld::opcode::IF_I32Z: {
                if (code_len - pc < 7) {
                    result.status = Status::kPcOutOfBounds;
                    return result.status;
                }
                const std::uint8_t src = code[pc + 1];
                const std::uint8_t condition = code[pc + 2];
                const std::int32_t offset = read_i32_le(code + pc + 3);
                if (src >= reg_count) {
                    result.status = Status::kRegisterOutOfBounds;
                    return result.status;
                }
                bool taken = false;
                if (!eval_branch_condition(condition, regs[src].as_i32(), 0, taken)) {
                    result.status = Status::kInvalidOpcode;
                    return result.status;
                }
                if (taken) {
                    std::size_t target = 0;
                    const Status jump_status = compute_jump_target(pc, offset, code_len, target);
                    if (jump_status != Status::kOk) {
                        result.status = jump_status;
                        return result.status;
                    }
                    pc = target;
                } else {
                    pc += 7;
                }
                break;
            }
            case shld::opcode::ADD_I32:
            case shld::opcode::SUB_I32:
            case shld::opcode::MUL_I32: {
                if (code_len - pc < 4) {
                    result.status = Status::kPcOutOfBounds;
                    return result.status;
                }
                const std::uint8_t dst = code[pc + 1];
                const std::uint8_t lhs = code[pc + 2];
                const std::uint8_t rhs = code[pc + 3];
                if (dst >= reg_count || lhs >= reg_count || rhs >= reg_count) {
                    result.status = Status::kRegisterOutOfBounds;
                    return result.status;
                }
                const std::uint32_t a = regs[lhs].as_u32();
                const std::uint32_t b = regs[rhs].as_u32();
                std::uint32_t res = 0;
                if (canonical_op == shld::opcode::ADD_I32) {
                    res = a + b;
                } else if (canonical_op == shld::opcode::SUB_I32) {
                    res = a - b;
                } else {
                    res = a * b;
                }
                release_slot_ref(env, regs[dst]);
                regs[dst].set_u32(res);
                pc += 4;
                break;
            }
            default:
                result.status = Status::kInvalidOpcode;
                return result.status;
        }
    }

    result.status = Status::kMissingReturn;
    return result.status;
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

    std::vector<VReg> regs(meta->registers_size);
    FrameGuard guard(env, regs);
    for (std::size_t i = 0; i < arg_count; ++i) {
        regs[start_reg + i].set_i32(args[i]);
    }

    return run_bytecode(program, *meta, regs, env, max_steps, result);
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
    if (meta == nullptr) {
        result.status = Status::kInvalidMethod;
        throw_runtime_exception(env, status_to_string(result.status));
        return result.status;
    }
    if (meta->registers_size > container::kMaxVmpRegisters ||
        meta->ins_size > meta->registers_size) {
        result.status = Status::kInvalidMethod;
        throw_runtime_exception(env, status_to_string(result.status));
        return result.status;
    }

    std::vector<VReg> regs(meta->registers_size);
    FrameGuard guard(env, regs);

    std::size_t reg_idx = meta->registers_size - meta->ins_size;
    if (!meta->is_static()) {
        if (reg_idx >= regs.size()) {
            result.status = Status::kRegisterOutOfBounds;
            throw_runtime_exception(env, status_to_string(result.status));
            return result.status;
        }
        jobject local_thiz = (thiz != nullptr) ? env->NewLocalRef(thiz) : nullptr;
        regs[reg_idx].set_ref(local_thiz);
        ++reg_idx;
    }

    if (meta->param_count > 0) {
        if (args == nullptr ||
            env->GetArrayLength(args) < static_cast<jsize>(meta->param_count)) {
            result.status = Status::kInvalidArgument;
            throw_runtime_exception(env, status_to_string(result.status));
            return result.status;
        }

        jclass int_cls = env->FindClass("java/lang/Integer");
        jmethodID int_val_mid =
            (int_cls != nullptr) ? env->GetMethodID(int_cls, "intValue", "()I") : nullptr;
        if (int_cls != nullptr) {
            env->DeleteLocalRef(int_cls);
        }
        if (env->ExceptionCheck() == JNI_TRUE || int_val_mid == nullptr) {
            result.status = Status::kJniException;
            return result.status;
        }

        for (std::uint8_t i = 0; i < meta->param_count; ++i) {
            if (reg_idx >= regs.size()) {
                result.status = Status::kRegisterOutOfBounds;
                throw_runtime_exception(env, status_to_string(result.status));
                return result.status;
            }
            const std::uint8_t kind =
                program.methods.param_kinds[meta->param_kinds_rel_off + i];
            jobject boxed = env->GetObjectArrayElement(args, static_cast<jsize>(i));
            if (env->ExceptionCheck() == JNI_TRUE) {
                if (boxed != nullptr) {
                    env->DeleteLocalRef(boxed);
                }
                result.status = Status::kJniException;
                return result.status;
            }
            if (kind == shld::value_kind::INT || kind == shld::value_kind::BOOL ||
                kind == shld::value_kind::BYTE || kind == shld::value_kind::CHAR ||
                kind == shld::value_kind::SHORT) {
                if (boxed == nullptr) {
                    result.status = Status::kInvalidArgument;
                    throw_runtime_exception(env, "null boxed primitive argument");
                    return result.status;
                }
                const jint val = env->CallIntMethodA(boxed, int_val_mid, nullptr);
                env->DeleteLocalRef(boxed);
                if (env->ExceptionCheck() == JNI_TRUE) {
                    result.status = Status::kJniException;
                    return result.status;
                }
                regs[reg_idx].set_i32(val);
                ++reg_idx;
            } else if (kind == shld::value_kind::OBJ) {
                regs[reg_idx].set_ref(boxed);
                ++reg_idx;
            } else {
                if (boxed != nullptr) {
                    env->DeleteLocalRef(boxed);
                }
                result.status = Status::kInvalidArgument;
                throw_runtime_exception(env, "unsupported M1.1 parameter kind");
                return result.status;
            }
        }
    }

    const Status exec_status = run_bytecode(program, *meta, regs, env, max_steps, result);
    if (exec_status != Status::kOk) {
        throw_runtime_exception(env, status_to_string(exec_status));
    }
    return exec_status;
}

}  // namespace shield
