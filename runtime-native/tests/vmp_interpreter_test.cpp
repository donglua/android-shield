#include <shield/vmp_interpreter.hpp>

#include <cstdint>
#include <iostream>
#include <limits>
#include <vector>

namespace {

#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            std::cerr << "Check failed at line " << __LINE__ << ": " << #cond << '\n'; \
            return 1;                                                                  \
        }                                                                              \
    } while (0)

void push_i32_le(std::vector<std::uint8_t>& out, std::int32_t v) {
    const std::uint32_t u = static_cast<std::uint32_t>(v);
    out.push_back(static_cast<std::uint8_t>(u & 0xffu));
    out.push_back(static_cast<std::uint8_t>((u >> 8) & 0xffu));
    out.push_back(static_cast<std::uint8_t>((u >> 16) & 0xffu));
    out.push_back(static_cast<std::uint8_t>((u >> 24) & 0xffu));
}

shield::container::VmpProgram make_single_method_program(std::uint16_t regs,
                                                         std::uint16_t ins,
                                                         std::vector<std::uint8_t> code,
                                                         bool permute = true) {
    shield::container::VmpProgram prog;
    for (std::size_t i = 0; i < 256; ++i) {
        const std::uint8_t wire = permute ? static_cast<std::uint8_t>((i + 37u) & 0xffu)
                                          : static_cast<std::uint8_t>(i);
        prog.isa.decode_table[wire] = static_cast<std::uint8_t>(i);
    }

    if (permute) {
        // Re-encode opcodes for test cases built directly with canonical opcodes.
        std::size_t pc = 0;
        while (pc < code.size()) {
            const std::uint8_t op = code[pc];
            code[pc] = static_cast<std::uint8_t>((op + 37u) & 0xffu);
            if (op == shld::opcode::NOP || op == shld::opcode::RETURN_VOID) {
                pc += 1;
            } else if (op == shld::opcode::RETURN_32) {
                pc += 2;
            } else if (op == shld::opcode::MOVE_32) {
                pc += 3;
            } else if (op == shld::opcode::ADD_I32 || op == shld::opcode::SUB_I32 ||
                       op == shld::opcode::MUL_I32) {
                pc += 4;
            } else if (op == shld::opcode::GOTO) {
                pc += 5;
            } else if (op == shld::opcode::CONST_32) {
                pc += 6;
            } else if (op == shld::opcode::IF_I32Z) {
                pc += 7;
            } else if (op == shld::opcode::IF_I32) {
                pc += 8;
            } else {
                break;
            }
        }
    }

    shield::container::MethodMeta meta;
    meta.code_off = 0;
    meta.code_len = static_cast<std::uint32_t>(code.size());
    meta.registers_size = regs;
    meta.ins_size = ins;
    meta.flags = 0x0001;
    meta.ret_kind = shld::value_kind::INT;

    prog.methods.method_count = 1;
    prog.methods.code_blob_len = meta.code_len;
    prog.methods.methods.push_back(meta);
    prog.methods.code_blob = std::move(code);
    return prog;
}

int test_wrapping_arithmetic_and_conditions() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;

    // INT32_MAX + 1 == INT32_MIN (no signed overflow UB)
    std::vector<std::uint8_t> code;
    code.push_back(shld::opcode::CONST_32);
    code.push_back(0);
    push_i32_le(code, std::numeric_limits<std::int32_t>::max());
    code.push_back(shld::opcode::CONST_32);
    code.push_back(1);
    push_i32_le(code, 1);
    code.push_back(shld::opcode::ADD_I32);
    code.push_back(2);
    code.push_back(0);
    code.push_back(1);
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(2);

    auto prog = make_single_method_program(3, 0, code);
    CHECK(interp.execute(prog, 0, nullptr, 0, res) == shield::Status::kOk);
    CHECK(res.i32_value == std::numeric_limits<std::int32_t>::min());

    // All 6 IF_I32 conditions with args (a, b)
    for (std::uint8_t cond : {shld::branch_condition::EQ,
                              shld::branch_condition::NE,
                              shld::branch_condition::LT,
                              shld::branch_condition::GE,
                              shld::branch_condition::LE,
                              shld::branch_condition::GT}) {
        std::vector<std::uint8_t> cmp_code;
        // 0: IF_I32 v0, v1, cond, +14 (to RETURN 1)
        cmp_code.push_back(shld::opcode::IF_I32);
        cmp_code.push_back(0);
        cmp_code.push_back(1);
        cmp_code.push_back(cond);
        push_i32_le(cmp_code, 16);  // 8 (if) + 6 (const 0) + 2 (ret 0) = 16
        cmp_code.push_back(shld::opcode::CONST_32);
        cmp_code.push_back(2);
        push_i32_le(cmp_code, 0);
        cmp_code.push_back(shld::opcode::RETURN_32);
        cmp_code.push_back(2);
        cmp_code.push_back(shld::opcode::CONST_32);
        cmp_code.push_back(2);
        push_i32_le(cmp_code, 1);
        cmp_code.push_back(shld::opcode::RETURN_32);
        cmp_code.push_back(2);

        auto cmp_prog = make_single_method_program(3, 2, cmp_code);
        const std::int32_t args_lt[2] = {3, 7};
        CHECK(interp.execute(cmp_prog, 0, args_lt, 2, res) == shield::Status::kOk);
        const bool expected_lt =
            (cond == shld::branch_condition::NE || cond == shld::branch_condition::LT ||
             cond == shld::branch_condition::LE);
        CHECK(res.i32_value == (expected_lt ? 1 : 0));
    }

    return 0;
}

int test_bounds_and_step_limit() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;

    // Step limit exceeded on self-GOTO loop
    std::vector<std::uint8_t> inf_code;
    inf_code.push_back(shld::opcode::GOTO);
    push_i32_le(inf_code, 0);
    auto inf_prog = make_single_method_program(1, 0, inf_code);
    CHECK(interp.execute(inf_prog, 0, nullptr, 0, res, nullptr, 50) ==
          shield::Status::kStepLimitExceeded);
    CHECK(res.steps_executed == 50);

    // Out-of-bounds register
    std::vector<std::uint8_t> bad_reg{shld::opcode::RETURN_32, 9};
    auto bad_reg_prog = make_single_method_program(2, 0, bad_reg);
    CHECK(interp.execute(bad_reg_prog, 0, nullptr, 0, res) == shield::Status::kRegisterOutOfBounds);

    // Jump outside bytecode
    std::vector<std::uint8_t> bad_jump;
    bad_jump.push_back(shld::opcode::GOTO);
    push_i32_le(bad_jump, 100);
    auto bad_jump_prog = make_single_method_program(1, 0, bad_jump);
    CHECK(interp.execute(bad_jump_prog, 0, nullptr, 0, res) == shield::Status::kPcOutOfBounds);

    // Unknown opcode
    std::vector<std::uint8_t> bad_op{0xFE};
    auto bad_op_prog = make_single_method_program(1, 0, bad_op, false);
    CHECK(interp.execute(bad_op_prog, 0, nullptr, 0, res) == shield::Status::kInvalidOpcode);

    // Missing return
    std::vector<std::uint8_t> no_ret{shld::opcode::NOP};
    auto no_ret_prog = make_single_method_program(1, 0, no_ret);
    CHECK(interp.execute(no_ret_prog, 0, nullptr, 0, res) == shield::Status::kMissingReturn);

    return 0;
}

}  // namespace

int main() {
    if (test_wrapping_arithmetic_and_conditions() != 0) {
        return 1;
    }
    if (test_bounds_and_step_limit() != 0) {
        return 1;
    }
    std::cout << "vmp_interpreter_test passed\n";
    return 0;
}
