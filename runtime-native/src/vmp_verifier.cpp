#include <shield/vmp_verifier.hpp>

#include <cstdint>
#include <vector>

namespace shield::container {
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

bool kind_ok(std::uint8_t kind) noexcept {
    return kind <= shld::value_kind::DOUBLE;
}

bool is_unconditional_terminator(std::uint8_t op) noexcept {
    switch (op) {
        case shld::opcode::RETURN_VOID:
        case shld::opcode::RETURN_32:
        case shld::opcode::RETURN_64:
        case shld::opcode::RETURN_OBJ:
        case shld::opcode::GOTO:
        case shld::opcode::SWITCH:
        case shld::opcode::THROW:
            return true;
        default:
            return false;
    }
}

std::size_t decoded_insn_len(std::uint8_t op, const std::uint8_t* c) noexcept {
    using namespace shld::opcode;
    if (op >= ADD_I32 && op <= REM_F64) {
        return 4;
    }
    if (op >= INVOKE_VIRTUAL && op <= INVOKE_SUPER) {
        return 6 + static_cast<std::size_t>(c[5]);
    }
    switch (op) {
        case NOP:
        case RETURN_VOID:
            return 1;
        case CONST_NULL:
        case RETURN_32:
        case RETURN_64:
        case RETURN_OBJ:
        case THROW:
        case MOVE_EXC:
        case MOVE_RESULT_32:
        case MOVE_RESULT_64:
        case MOVE_RESULT_OBJ:
        case MONITOR_ENTER:
        case MONITOR_EXIT:
            return 2;
        case MOVE_32:
        case MOVE_64:
        case MOVE_OBJ:
        case ARRAY_LEN:
            return 3;
        case UNARY_OP:
        case CAST_NUM:
            return 4;
        case GOTO:
        case CMP_WIDE:
        case AGET:
        case APUT:
            return 5;
        case CONST_32:
        case CONST_STR:
        case CONST_CLASS:
        case NEW_INSTANCE:
        case CHECK_CAST:
            return 6;
        case IF_I32Z:
        case IF_OBJZ:
        case INSTANCE_OF:
        case NEW_ARRAY:
        case SGET:
        case SPUT:
            return 7;
        case IF_I32:
        case IF_OBJ:
        case IGET:
        case IPUT:
            return 8;
        case BIN_I32_IMM:
            return 9;
        case CONST_64:
            return 10;
        case SWITCH:
            return 10 + static_cast<std::size_t>(read_u32_le(c + 2)) * 8;
        case NEW_OBJECT:
            return 11 + static_cast<std::size_t>(c[10]);
        case FILL_ARRAY:
            return 8 + static_cast<std::size_t>(read_u32_le(c + 4));
        case FILLED_NEW_ARRAY:
            return 6 + static_cast<std::size_t>(c[5]);
        default:
            return 1;
    }
}

// Argument register slots a pool method consumes, excluding the
// receiver: wide kinds take two slots.
bool method_arg_slots(const VmpPools& pools, const PoolMethodEntry& method,
                      std::size_t& slots_out) noexcept {
    const std::uint8_t* kinds = pools.method_param_kinds(method);
    if (kinds == nullptr || method.ret_kind > shld::value_kind::VOID) {
        return false;
    }
    std::size_t slots = 0;
    for (std::uint8_t i = 0; i < method.param_count; ++i) {
        if (!kind_ok(kinds[i])) return false;
        slots += (kinds[i] == shld::value_kind::LONG ||
                  kinds[i] == shld::value_kind::DOUBLE)
                     ? 2
                     : 1;
    }
    slots_out = slots;
    return true;
}

}  // namespace

Status verify_vmp_method(const VmpIsaTable& isa, const VmpPools& pools,
                         const VmpMethodsTable& table,
                         MethodMeta& meta) noexcept {
    meta.verified = false;
    const std::size_t code_len = meta.code_len;
    if (code_len == 0 ||
        meta.registers_size > kMaxVmpRegisters ||
        meta.ins_size > meta.registers_size ||
        meta.ret_kind > shld::value_kind::VOID ||
        static_cast<std::size_t>(meta.code_off) + code_len >
            table.code_blob.size() ||
        static_cast<std::size_t>(meta.param_kinds_rel_off) +
                meta.param_count >
            table.param_kinds.size() ||
        static_cast<std::size_t>(meta.try_start_idx) + meta.try_count >
            table.tries.size()) {
        return Status::kInvalidSection;
    }
    for (std::uint8_t i = 0; i < meta.param_count; ++i) {
        if (!kind_ok(table.param_kinds[meta.param_kinds_rel_off + i])) {
            return Status::kInvalidSection;
        }
    }
    const std::uint8_t* code = table.code_blob.data() + meta.code_off;
    const std::uint32_t regs = meta.registers_size;

    std::vector<std::uint8_t> insn_starts(code_len, 0);
    std::vector<std::int64_t> branch_targets;

    auto reg_ok = [&](std::uint8_t r) noexcept { return r < regs; };
    auto branch = [&](std::size_t pc, std::int32_t rel) {
        branch_targets.push_back(static_cast<std::int64_t>(pc) + rel);
    };

    // Pass 1: decode and validate operands.
    std::size_t pc = 0;
    std::uint8_t last_op = 0;
    while (pc < code_len) {
        insn_starts[pc] = 1;
        const std::uint8_t* c = code + pc;
        const std::size_t avail = code_len - pc;
        const std::uint8_t op = isa.decode(c[0]);
        last_op = op;
        using namespace shld::opcode;
        auto need = [&](std::size_t len) noexcept { return avail >= len; };

        if (op >= ADD_I32 && op <= REM_F64) {
            if (!need(4) || !reg_ok(c[1]) || !reg_ok(c[2]) ||
                !reg_ok(c[3])) {
                return Status::kInvalidSection;
            }
            pc += 4;
            continue;
        }
        if (op >= INVOKE_VIRTUAL && op <= INVOKE_SUPER) {
            if (!need(6)) return Status::kInvalidSection;
            const PoolMethodEntry* method =
                pools.method_at(read_u32_le(c + 1));
            const std::size_t argc = c[5];
            if (method == nullptr || !need(6 + argc)) {
                return Status::kInvalidSection;
            }
            std::size_t slots = 0;
            if (!method_arg_slots(pools, *method, slots)) {
                return Status::kInvalidSection;
            }
            const std::size_t expected =
                slots + (op == INVOKE_STATIC ? 0 : 1);
            if (argc != expected) return Status::kInvalidSection;
            for (std::size_t i = 0; i < argc; ++i) {
                if (!reg_ok(c[6 + i])) return Status::kInvalidSection;
            }
            pc += 6 + argc;
            continue;
        }
        switch (op) {
            case NOP:
            case RETURN_VOID:
                pc += 1;
                break;
            case MOVE_32:
            case MOVE_64:
            case MOVE_OBJ:
            case ARRAY_LEN:
                if (!need(3) || !reg_ok(c[1]) || !reg_ok(c[2])) {
                    return Status::kInvalidSection;
                }
                pc += 3;
                break;
            case CONST_32:
                if (!need(6) || !reg_ok(c[1])) {
                    return Status::kInvalidSection;
                }
                pc += 6;
                break;
            case CONST_64:
                if (!need(10) || !reg_ok(c[1])) {
                    return Status::kInvalidSection;
                }
                pc += 10;
                break;
            case CONST_NULL:
            case RETURN_32:
            case RETURN_64:
            case RETURN_OBJ:
            case THROW:
            case MOVE_EXC:
            case MOVE_RESULT_32:
            case MOVE_RESULT_64:
            case MOVE_RESULT_OBJ:
            case MONITOR_ENTER:
            case MONITOR_EXIT:
                if (!need(2) || !reg_ok(c[1])) {
                    return Status::kInvalidSection;
                }
                pc += 2;
                break;
            case CONST_STR:
                if (!need(6) || !reg_ok(c[1]) ||
                    pools.string_at(read_u32_le(c + 2)) == nullptr) {
                    return Status::kInvalidSection;
                }
                pc += 6;
                break;
            case CONST_CLASS:
            case NEW_INSTANCE:
            case CHECK_CAST:
                if (!need(6) || !reg_ok(c[1]) ||
                    pools.type_at(read_u32_le(c + 2)) == nullptr) {
                    return Status::kInvalidSection;
                }
                pc += 6;
                break;
            case GOTO:
                if (!need(5)) return Status::kInvalidSection;
                branch(pc, read_i32_le(c + 1));
                pc += 5;
                break;
            case IF_I32:
            case IF_OBJ:
                if (!need(8) || !reg_ok(c[1]) || !reg_ok(c[2]) ||
                    c[3] > shld::branch_condition::GT) {
                    return Status::kInvalidSection;
                }
                branch(pc, read_i32_le(c + 4));
                pc += 8;
                break;
            case IF_I32Z:
            case IF_OBJZ:
                if (!need(7) || !reg_ok(c[1]) ||
                    c[2] > shld::branch_condition::GT) {
                    return Status::kInvalidSection;
                }
                branch(pc, read_i32_le(c + 3));
                pc += 7;
                break;
            case SWITCH: {
                if (!need(6) || !reg_ok(c[1])) {
                    return Status::kInvalidSection;
                }
                const std::uint32_t count = read_u32_le(c + 2);
                if (avail < 10 ||
                    static_cast<std::size_t>(count) > (avail - 10) / 8) {
                    return Status::kInvalidSection;
                }
                std::int32_t prev_key = 0;
                for (std::uint32_t i = 0; i < count; ++i) {
                    const std::uint8_t* entry =
                        c + 6 + static_cast<std::size_t>(i) * 8;
                    const std::int32_t key = read_i32_le(entry);
                    if (i > 0 && key <= prev_key) {
                        // Binary search requires strictly
                        // ascending keys.
                        return Status::kInvalidSection;
                    }
                    prev_key = key;
                    branch(pc, read_i32_le(entry + 4));
                }
                branch(pc, read_i32_le(c + 6 +
                                       static_cast<std::size_t>(count) * 8));
                pc += 10 + static_cast<std::size_t>(count) * 8;
                break;
            }
            case CMP_WIDE:
                if (!need(5) || !reg_ok(c[1]) || !reg_ok(c[2]) ||
                    !reg_ok(c[3]) || c[4] > shld::cmp_kind::LONG) {
                    return Status::kInvalidSection;
                }
                pc += 5;
                break;
            case UNARY_OP:
                if (!need(4) || !reg_ok(c[1]) || !reg_ok(c[2]) ||
                    c[3] > shld::unary_op::NEG_DOUBLE) {
                    return Status::kInvalidSection;
                }
                pc += 4;
                break;
            case CAST_NUM:
                if (!need(4) || !reg_ok(c[1]) || !reg_ok(c[2]) ||
                    c[3] > shld::cast_op::INT_TO_SHORT) {
                    return Status::kInvalidSection;
                }
                pc += 4;
                break;
            case BIN_I32_IMM:
                if (!need(9) || !reg_ok(c[1]) || !reg_ok(c[2]) ||
                    c[7] > shld::bin_op::USHR || c[8] > 1) {
                    return Status::kInvalidSection;
                }
                pc += 9;
                break;
            case NEW_OBJECT: {
                if (!need(11)) return Status::kInvalidSection;
                const std::size_t argc = c[10];
                if (!need(11 + argc) || !reg_ok(c[1]) ||
                    pools.type_at(read_u32_le(c + 2)) == nullptr) {
                    return Status::kInvalidSection;
                }
                const PoolMethodEntry* method =
                    pools.method_at(read_u32_le(c + 6));
                if (method == nullptr) return Status::kInvalidSection;
                std::size_t slots = 0;
                if (!method_arg_slots(pools, *method, slots) ||
                    argc != slots + 1) {
                    return Status::kInvalidSection;
                }
                for (std::size_t i = 0; i < argc; ++i) {
                    if (!reg_ok(c[11 + i])) {
                        return Status::kInvalidSection;
                    }
                }
                pc += 11 + argc;
                break;
            }
            case INSTANCE_OF:
                if (!need(7) || !reg_ok(c[1]) || !reg_ok(c[2]) ||
                    pools.type_at(read_u32_le(c + 3)) == nullptr) {
                    return Status::kInvalidSection;
                }
                pc += 7;
                break;
            case NEW_ARRAY:
                if (!need(7) || !reg_ok(c[1]) || !reg_ok(c[2]) ||
                    pools.type_at(read_u32_le(c + 3)) == nullptr) {
                    return Status::kInvalidSection;
                }
                pc += 7;
                break;
            case AGET:
            case APUT:
                if (!need(5) || !kind_ok(c[1]) || !reg_ok(c[2]) ||
                    !reg_ok(c[3]) || !reg_ok(c[4])) {
                    return Status::kInvalidSection;
                }
                pc += 5;
                break;
            case FILL_ARRAY: {
                if (!need(8) || !reg_ok(c[1])) {
                    return Status::kInvalidSection;
                }
                const std::uint16_t width =
                    static_cast<std::uint16_t>(c[2] | (c[3] << 8));
                const std::uint32_t byte_len = read_u32_le(c + 4);
                if ((width != 1 && width != 2 && width != 4 &&
                     width != 8) ||
                    byte_len % width != 0 ||
                    byte_len / width >
                        static_cast<std::uint32_t>(INT32_MAX) ||
                    static_cast<std::size_t>(byte_len) > avail - 8) {
                    return Status::kInvalidSection;
                }
                pc += 8 + byte_len;
                break;
            }
            case FILLED_NEW_ARRAY: {
                if (!need(6)) return Status::kInvalidSection;
                const std::size_t argc = c[5];
                if (!need(6 + argc) ||
                    pools.type_at(read_u32_le(c + 1)) == nullptr) {
                    return Status::kInvalidSection;
                }
                for (std::size_t i = 0; i < argc; ++i) {
                    if (!reg_ok(c[6 + i])) {
                        return Status::kInvalidSection;
                    }
                }
                pc += 6 + argc;
                break;
            }
            case IGET:
            case IPUT: {
                if (!need(8) || !reg_ok(c[1]) || !reg_ok(c[2]) ||
                    !kind_ok(c[7])) {
                    return Status::kInvalidSection;
                }
                const PoolFieldEntry* field =
                    pools.field_at(read_u32_le(c + 3));
                if (field == nullptr || !kind_ok(field->value_kind)) {
                    return Status::kInvalidSection;
                }
                pc += 8;
                break;
            }
            case SGET:
            case SPUT: {
                if (!need(7) || !reg_ok(c[1]) || !kind_ok(c[6])) {
                    return Status::kInvalidSection;
                }
                const PoolFieldEntry* field =
                    pools.field_at(read_u32_le(c + 2));
                if (field == nullptr || !kind_ok(field->value_kind)) {
                    return Status::kInvalidSection;
                }
                pc += 7;
                break;
            }
            default:
                return Status::kInvalidSection;
        }
    }
    if (pc != code_len) {
        return Status::kInvalidSection;
    }

    // Pass 2: control-flow targets and try table.
    for (const std::int64_t target : branch_targets) {
        if (target < 0 ||
            target >= static_cast<std::int64_t>(code_len) ||
            insn_starts[static_cast<std::size_t>(target)] == 0) {
            return Status::kInvalidSection;
        }
    }
    for (std::uint16_t i = 0; i < meta.try_count; ++i) {
        const TryEntry& t = table.tries[meta.try_start_idx + i];
        if (t.start_pc >= code_len || t.end_pc > code_len ||
            t.start_pc >= t.end_pc || t.handler_pc >= code_len ||
            insn_starts[t.start_pc] == 0 ||
            insn_starts[t.handler_pc] == 0 ||
            (t.end_pc != code_len && insn_starts[t.end_pc] == 0) ||
            (t.catch_type_idx != 0xffffffffu &&
             t.catch_type_idx >= pools.types.size())) {
            return Status::kInvalidSection;
        }
    }

    // Pass 3: fall-through safety for the unchecked dispatch loop.
    // run_verified() does not re-check pc_ < code_len on fall-through,
    // so no reachable instruction may fall off the end of code_len.
    // Unreachable trailing NOPs (such as alignment padding stripped
    // of its payload) are harmless if nothing can reach the end.
    if (!is_unconditional_terminator(last_op)) {
        std::vector<std::uint8_t> visited(code_len, 0);
        std::vector<std::size_t> work;
        auto enqueue = [&](std::size_t target) {
            if (!visited[target]) {
                visited[target] = 1;
                work.push_back(target);
            }
        };
        enqueue(0);
        while (!work.empty()) {
            const std::size_t cur = work.back();
            work.pop_back();
            const std::uint8_t* c = code + cur;
            const std::uint8_t op = isa.decode(c[0]);
            const std::size_t len = decoded_insn_len(op, c);
            const std::size_t next = cur + len;
            if (!is_unconditional_terminator(op)) {
                if (next == code_len) {
                    return Status::kInvalidSection;
                }
                enqueue(next);
            }
            switch (op) {
                case shld::opcode::GOTO:
                    enqueue(static_cast<std::size_t>(
                        static_cast<std::int64_t>(cur) + read_i32_le(c + 1)));
                    break;
                case shld::opcode::IF_I32:
                case shld::opcode::IF_OBJ:
                    enqueue(static_cast<std::size_t>(
                        static_cast<std::int64_t>(cur) + read_i32_le(c + 4)));
                    break;
                case shld::opcode::IF_I32Z:
                case shld::opcode::IF_OBJZ:
                    enqueue(static_cast<std::size_t>(
                        static_cast<std::int64_t>(cur) + read_i32_le(c + 3)));
                    break;
                case shld::opcode::SWITCH: {
                    const std::uint32_t count = read_u32_le(c + 2);
                    for (std::uint32_t i = 0; i < count; ++i) {
                        const std::uint8_t* entry =
                            c + 6 + static_cast<std::size_t>(i) * 8;
                        enqueue(static_cast<std::size_t>(
                            static_cast<std::int64_t>(cur) +
                            read_i32_le(entry + 4)));
                    }
                    enqueue(static_cast<std::size_t>(
                        static_cast<std::int64_t>(cur) +
                        read_i32_le(c + 6 +
                                    static_cast<std::size_t>(count) * 8)));
                    break;
                }
                default:
                    break;
            }
            for (std::uint16_t i = 0; i < meta.try_count; ++i) {
                const TryEntry& t = table.tries[meta.try_start_idx + i];
                if (!visited[t.handler_pc] && t.start_pc <= cur &&
                    cur < t.end_pc) {
                    enqueue(t.handler_pc);
                }
            }
        }
    }

    meta.verified = true;
    return Status::kOk;
}

}  // namespace shield::container
