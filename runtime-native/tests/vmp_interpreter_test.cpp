#include <shield/frame_arena.hpp>
#include <shield/runtime_state.hpp>
#include <shield/vmp_verifier.hpp>
#include <shield/hot_profiler.hpp>
#include <shield/vmp_interpreter.hpp>

#include <cstring>
#include <mock_jni_env.hpp>

#include <cstdint>
#include <iostream>
#include <limits>
#include <memory>
#include <string>
#include <thread>
#include <utility>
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
    CHECK(res.fault_opcode == 0xFE);
    CHECK(res.fault_pc == 0);

    // Missing return
    std::vector<std::uint8_t> no_ret{shld::opcode::NOP};
    auto no_ret_prog = make_single_method_program(1, 0, no_ret);
    CHECK(interp.execute(no_ret_prog, 0, nullptr, 0, res) == shield::Status::kMissingReturn);

    return 0;
}

void push_u32_le(std::vector<std::uint8_t>& out, std::uint32_t v) {
    push_i32_le(out, static_cast<std::int32_t>(v));
}
void push_const32(std::vector<std::uint8_t>& code, std::uint8_t dst, std::int32_t v) {
    code.push_back(shld::opcode::CONST_32);
    code.push_back(dst);
    push_i32_le(code, v);
}

// Same vectors as the Rust reference executor equivalence tests
// (crates/shield-dex/src/vmp_ref.rs): loop sum, switch, wide and
// float arithmetic, division by zero routed to a catch-all handler.
int test_reference_equivalence_vectors() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;

    // sum(n): v0 acc, v1 i, v2 n (param)
    {
        std::vector<std::uint8_t> code;
        push_const32(code, 0, 0);                    // 0
        push_const32(code, 1, 1);                    // 6
        const std::size_t loop_pc = code.size();     // 12
        code.push_back(shld::opcode::IF_I32);
        code.insert(code.end(), {1, 2, shld::branch_condition::GT});
        const std::size_t rel_pos = code.size();
        push_i32_le(code, 0);                        // patched below
        code.push_back(shld::opcode::ADD_I32);
        code.insert(code.end(), {0, 0, 1});
        code.push_back(shld::opcode::BIN_I32_IMM);
        code.insert(code.end(), {1, 1});
        push_i32_le(code, 1);
        code.insert(code.end(), {shld::bin_op::ADD, 0});
        code.push_back(shld::opcode::GOTO);
        push_i32_le(code, static_cast<std::int32_t>(loop_pc) -
                              static_cast<std::int32_t>(code.size() - 1));
        const std::size_t ret_pc = code.size();
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::int32_t rel = static_cast<std::int32_t>(ret_pc) -
                                 static_cast<std::int32_t>(loop_pc);
        for (int i = 0; i < 4; ++i) {
            code[rel_pos + i] = static_cast<std::uint8_t>((rel >> (8 * i)) & 0xff);
        }
        auto prog = make_single_method_program(3, 1, code, false);
        const std::int32_t arg10[1] = {10};
        const std::int32_t arg0[1] = {0};
        CHECK(interp.execute(prog, 0, arg10, 1, res) == shield::Status::kOk);
        CHECK(res.i32_value == 55);
        CHECK(interp.execute(prog, 0, arg0, 1, res) == shield::Status::kOk);
        CHECK(res.i32_value == 0);
    }

    // switch (v0): 1 -> 10, 2 -> 20, default -> -1
    {
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::SWITCH);
        code.push_back(0);
        push_u32_le(code, 2);
        push_i32_le(code, 1);
        push_i32_le(code, 0);  // rel to case 1, patched
        push_i32_le(code, 2);
        push_i32_le(code, 0);  // rel to case 2, patched
        push_i32_le(code, 0);  // default rel, patched
        const std::size_t default_pc = code.size();
        push_const32(code, 0, -1);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::size_t case1_pc = code.size();
        push_const32(code, 0, 10);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::size_t case2_pc = code.size();
        push_const32(code, 0, 20);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto patch = [&](std::size_t pos, std::size_t target) {
            const std::int32_t rel = static_cast<std::int32_t>(target);
            for (int i = 0; i < 4; ++i) {
                code[pos + i] = static_cast<std::uint8_t>((rel >> (8 * i)) & 0xff);
            }
        };
        patch(10, case1_pc);
        patch(18, case2_pc);
        patch(22, default_pc);
        auto prog = make_single_method_program(1, 1, code, false);
        const std::int32_t a1[1] = {1};
        const std::int32_t a2[1] = {2};
        const std::int32_t a9[1] = {9};
        CHECK(interp.execute(prog, 0, a1, 1, res) == shield::Status::kOk);
        CHECK(res.i32_value == 10);
        CHECK(interp.execute(prog, 0, a2, 1, res) == shield::Status::kOk);
        CHECK(res.i32_value == 20);
        CHECK(interp.execute(prog, 0, a9, 1, res) == shield::Status::kOk);
        CHECK(res.i32_value == -1);
    }

    // add-long / add-float / saturating cast / NaN compare
    {
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::CONST_64);
        code.push_back(0);
        push_i32_le(code, 40);
        push_i32_le(code, 0);
        code.push_back(shld::opcode::CONST_64);
        code.push_back(1);
        push_i32_le(code, 2);
        push_i32_le(code, 0);
        code.push_back(shld::opcode::ADD_I64);
        code.insert(code.end(), {0, 0, 1});
        code.push_back(shld::opcode::RETURN_64);
        code.push_back(0);
        auto prog = make_single_method_program(2, 0, code, false);
        CHECK(interp.execute(prog, 0, nullptr, 0, res) == shield::Status::kOk);
        CHECK(res.i64_value == 42);
    }
    {
        std::vector<std::uint8_t> code;
        const float one_half = 1.5f;
        std::int32_t bits = 0;
        std::memcpy(&bits, &one_half, sizeof(bits));
        push_const32(code, 0, bits);
        push_const32(code, 1, bits);
        code.push_back(shld::opcode::ADD_F32);
        code.insert(code.end(), {0, 0, 1});
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto prog = make_single_method_program(2, 0, code, false);
        CHECK(interp.execute(prog, 0, nullptr, 0, res) == shield::Status::kOk);
        const float three = 3.0f;
        std::int32_t three_bits = 0;
        std::memcpy(&three_bits, &three, sizeof(three_bits));
        CHECK(res.i32_value == three_bits);
    }
    {
        // (int) NaN == 0; cmpg-float NaN == 1
        std::vector<std::uint8_t> code;
        push_const32(code, 0, 0x7fc00000);
        code.push_back(shld::opcode::CAST_NUM);
        code.insert(code.end(), {1, 0, shld::cast_op::FLOAT_TO_INT});
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(1);
        auto prog = make_single_method_program(2, 0, code, false);
        CHECK(interp.execute(prog, 0, nullptr, 0, res) == shield::Status::kOk);
        CHECK(res.i32_value == 0);
    }

    // Division by zero caught by catch-all handler -> -1
    {
        std::vector<std::uint8_t> code;
        push_const32(code, 0, 1);                    // 0
        push_const32(code, 1, 0);                    // 6
        const std::size_t div_pc = code.size();      // 12
        code.push_back(shld::opcode::DIV_I32);
        code.insert(code.end(), {0, 0, 1});
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::size_t handler_pc = code.size();
        code.push_back(shld::opcode::MOVE_EXC);
        code.push_back(0);
        push_const32(code, 0, -1);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto prog = make_single_method_program(2, 0, code, false);
        shield::container::TryEntry entry;
        entry.start_pc = static_cast<std::uint32_t>(div_pc);
        entry.end_pc = static_cast<std::uint32_t>(handler_pc);
        entry.handler_pc = static_cast<std::uint32_t>(handler_pc);
        entry.catch_type_idx = 0xffffffffu;
        prog.methods.tries.push_back(entry);
        prog.methods.try_entry_count = 1;
        prog.methods.methods[0].try_start_idx = 0;
        prog.methods.methods[0].try_count = 1;
        CHECK(interp.execute(prog, 0, nullptr, 0, res) == shield::Status::kOk);
        CHECK(res.i32_value == -1);
    }
    return 0;
}

// Object path through mock JNI: INVOKE_STATIC pool method returning
// arg + 1, MOVE_RESULT_32, RETURN_32.
int test_invoke_static_via_mock_jni() {
    shield::testing::MockJniHarness jni;
    jni.jni_table.CallStaticIntMethodA =
        [](JNIEnv*, jclass, jmethodID, const jvalue* args) -> jint {
        return args[0].i + 1;
    };

    std::vector<std::uint8_t> code;
    code.push_back(shld::opcode::INVOKE_STATIC);
    push_u32_le(code, 0);  // pool method 0
    code.push_back(1);     // argc
    code.push_back(1);     // argv v1 (param slot)
    code.push_back(shld::opcode::MOVE_RESULT_32);
    code.push_back(0);
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(0);
    auto prog = make_single_method_program(2, 1, code, false);

    // Pools: strings Lx/A; x/A id (I)I ; type 0 ; method 0 static (I)I
    const char* strings[] = {"Lx/A;", "x/A", "id", "(I)I"};
    std::vector<std::uint8_t> blob;
    for (const char* text : strings) {
        shield::container::PoolStringEntry entry;
        entry.blob_off = static_cast<std::uint32_t>(blob.size());
        entry.byte_len = static_cast<std::uint32_t>(std::strlen(text));
        prog.pools.strings.push_back(entry);
        blob.insert(blob.end(), text, text + entry.byte_len + 1);
    }
    prog.pools.header.str_blob_off = 48;
    prog.pools.plaintext.assign(48, 0);
    prog.pools.plaintext.insert(prog.pools.plaintext.end(), blob.begin(), blob.end());
    prog.pools.header.param_kinds_off =
        static_cast<std::uint32_t>(prog.pools.plaintext.size());
    prog.pools.plaintext.push_back(shld::value_kind::INT);
    shield::container::PoolTypeEntry type;
    type.desc_str_idx = 0;
    type.findclass_str_idx = 1;
    prog.pools.types.push_back(type);
    shield::container::PoolMethodEntry method;
    method.owner_type_idx = 0;
    method.name_str_idx = 2;
    method.desc_str_idx = 3;
    method.param_kinds_rel_off = 0;
    method.flags = 0x0001;  // static
    method.ret_kind = shld::value_kind::INT;
    method.param_count = 1;
    prog.pools.methods.push_back(method);

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    const std::int32_t arg[1] = {41};
    CHECK(interp.execute(prog, 0, arg, 1, res, &jni.env) == shield::Status::kOk);
    CHECK(res.i32_value == 42);
    return 0;
}



// Field ops use the host emitter layout (crates/shield-dex
// shld_emit.rs): SGET/SPUT are `op reg field_idx:u32 kind`
// (7 bytes), IGET/IPUT insert the object register (8 bytes).
// A one-byte-shorter read misaligns pc and surfaces as
// kInvalidOpcode on the following instruction.
int test_field_ops_encoding() {
    shield::testing::MockJniHarness jni;
    jni.jni_table.GetStaticIntField = [](JNIEnv*, jclass, jfieldID) -> jint { return 7; };
    jni.jni_table.GetIntField = [](JNIEnv*, jobject, jfieldID) -> jint { return 9; };

    std::vector<std::uint8_t> code;
    code.push_back(shld::opcode::SGET);
    code.push_back(0);            // dst v0
    push_u32_le(code, 0);         // field 0 (static)
    code.push_back(shld::value_kind::INT);
    code.push_back(shld::opcode::SPUT);
    code.push_back(0);            // value v0
    push_u32_le(code, 0);
    code.push_back(shld::value_kind::INT);
    code.push_back(shld::opcode::NEW_INSTANCE);
    code.push_back(1);            // dst v1
    push_u32_le(code, 0);         // type 0
    code.push_back(shld::opcode::IPUT);
    code.push_back(0);            // value v0
    code.push_back(1);            // obj v1
    push_u32_le(code, 1);         // field 1 (instance)
    code.push_back(shld::value_kind::INT);
    code.push_back(shld::opcode::IGET);
    code.push_back(2);            // dst v2
    code.push_back(1);            // obj v1
    push_u32_le(code, 1);
    code.push_back(shld::value_kind::INT);
    code.push_back(shld::opcode::ADD_I32);
    code.insert(code.end(), {2, 2, 0});  // v2 = 9 + 7
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(2);
    auto prog = make_single_method_program(3, 0, code, false);

    // Pools: strings Lx/A; x/A count I ; type 0 ; fields 0/1
    const char* strings[] = {"Lx/A;", "x/A", "count", "I"};
    std::vector<std::uint8_t> blob;
    for (const char* text : strings) {
        shield::container::PoolStringEntry entry;
        entry.blob_off = static_cast<std::uint32_t>(blob.size());
        entry.byte_len = static_cast<std::uint32_t>(std::strlen(text));
        prog.pools.strings.push_back(entry);
        blob.insert(blob.end(), text, text + entry.byte_len + 1);
    }
    prog.pools.header.str_blob_off = 48;
    prog.pools.plaintext.assign(48, 0);
    prog.pools.plaintext.insert(prog.pools.plaintext.end(), blob.begin(), blob.end());
    shield::container::PoolTypeEntry type;
    type.desc_str_idx = 0;
    type.findclass_str_idx = 1;
    prog.pools.types.push_back(type);
    for (int i = 0; i < 2; ++i) {
        shield::container::PoolFieldEntry field;
        field.owner_type_idx = 0;
        field.name_str_idx = 2;
        field.desc_str_idx = 3;
        field.flags = i == 0 ? 0x0001 : 0x0000;  // static, then instance
        field.value_kind = shld::value_kind::INT;
        prog.pools.fields.push_back(field);
    }

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) == shield::Status::kOk);
    CHECK(res.i32_value == 16);
    return 0;
}

// Register faults carry the offending register and frame size,
// and primitive const-class resolves via the wrapper TYPE field.
int test_register_fault_diagnostics_and_const_class() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    std::vector<std::uint8_t> code{shld::opcode::MOVE_32, 5, 0,
                                   shld::opcode::RETURN_32, 0};
    auto prog = make_single_method_program(2, 0, code);
    CHECK(interp.execute(prog, 0, nullptr, 0, res) ==
          shield::Status::kRegisterOutOfBounds);
    CHECK(res.fault_register == 5);
    CHECK(res.fault_frame_size == 2);
    CHECK(res.fault_opcode == shld::opcode::MOVE_32);
    CHECK(res.fault_pc == 0);

    shield::testing::MockJniHarness jni;
    jni.jni_table.GetStaticObjectField = [](JNIEnv* env, jclass, jfieldID) -> jobject {
        return shield::testing::detail::find_class(env, "java/lang/Class");
    };
    std::vector<std::uint8_t> cc;
    cc.push_back(shld::opcode::CONST_CLASS);
    cc.push_back(0);
    cc.insert(cc.end(), {0, 0, 0, 0});  // type 0
    cc.push_back(shld::opcode::RETURN_OBJ);
    cc.push_back(0);
    auto prog2 = make_single_method_program(1, 0, cc, false);
    const char* strings[] = {"I", "I"};
    std::vector<std::uint8_t> blob;
    for (const char* text : strings) {
        shield::container::PoolStringEntry entry;
        entry.blob_off = static_cast<std::uint32_t>(blob.size());
        entry.byte_len = static_cast<std::uint32_t>(std::strlen(text));
        prog2.pools.strings.push_back(entry);
        blob.insert(blob.end(), text, text + entry.byte_len + 1);
    }
    prog2.pools.header.str_blob_off = 48;
    prog2.pools.plaintext.assign(48, 0);
    prog2.pools.plaintext.insert(prog2.pools.plaintext.end(), blob.begin(), blob.end());
    shield::container::PoolTypeEntry type;
    type.desc_str_idx = 0;
    type.findclass_str_idx = 1;
    prog2.pools.types.push_back(type);
    CHECK(interp.execute(prog2, 0, nullptr, 0, res, &jni.env) == shield::Status::kOk);
    CHECK(res.obj_value != nullptr);
    jni.env.DeleteLocalRef(res.obj_value);
    return 0;
}

// invoke-super to an interface default method: the method
// reference owner is the interface, while the declaring class's
// superclass is java/lang/Object. Resolution must use the owner
// for both GetMethodID and CallNonvirtual, never GetSuperclass
// of the declaring class.
int test_invoke_super_interface_default_owner() {
    shield::testing::MockJniHarness jni;
    jni.state.interface_classes.insert("x/Factory");
    jni.jni_table.CallNonvirtualIntMethodA =
        [](JNIEnv*, jobject, jclass clazz, jmethodID, const jvalue*) -> jint {
        auto* mock_cls = static_cast<shield::testing::MockClassObject*>(clazz);
        if (mock_cls != nullptr) {
            shield::testing::mock_state_slot()->last_nonvirtual_owner = mock_cls->name;
        }
        return 7;
    };

    std::vector<std::uint8_t> code;
    code.push_back(shld::opcode::NEW_INSTANCE);
    code.push_back(1);            // dst v1
    push_u32_le(code, 0);         // type 0 (impl)
    code.push_back(shld::opcode::INVOKE_SUPER);
    push_u32_le(code, 0);         // pool method 0 (owner = interface)
    code.push_back(1);            // argc (receiver only)
    code.push_back(1);            // argv v1
    code.push_back(shld::opcode::MOVE_RESULT_32);
    code.push_back(0);
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(0);
    auto prog = make_single_method_program(2, 0, code, false);

    const char* strings[] = {"Lx/Impl;", "x/Impl", "Lx/Factory;", "x/Factory",
                             "create", "()I"};
    std::vector<std::uint8_t> blob;
    for (const char* text : strings) {
        shield::container::PoolStringEntry entry;
        entry.blob_off = static_cast<std::uint32_t>(blob.size());
        entry.byte_len = static_cast<std::uint32_t>(std::strlen(text));
        prog.pools.strings.push_back(entry);
        blob.insert(blob.end(), text, text + entry.byte_len + 1);
    }
    prog.pools.header.str_blob_off = 48;
    prog.pools.plaintext.assign(48, 0);
    prog.pools.plaintext.insert(prog.pools.plaintext.end(), blob.begin(), blob.end());
    prog.pools.header.param_kinds_off =
        static_cast<std::uint32_t>(prog.pools.plaintext.size());
    shield::container::PoolTypeEntry impl;
    impl.desc_str_idx = 0;
    impl.findclass_str_idx = 1;
    prog.pools.types.push_back(impl);
    shield::container::PoolTypeEntry factory;
    factory.desc_str_idx = 2;
    factory.findclass_str_idx = 3;
    prog.pools.types.push_back(factory);
    shield::container::PoolMethodEntry method;
    method.owner_type_idx = 1;  // interface, not Object
    method.name_str_idx = 4;
    method.desc_str_idx = 5;
    method.param_kinds_rel_off = 0;
    method.flags = 0x0004;  // interface
    method.ret_kind = shld::value_kind::INT;
    method.param_count = 0;
    prog.pools.methods.push_back(method);

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) == shield::Status::kOk);
    CHECK(res.i32_value == 7);
    CHECK(jni.state.last_get_method_owner == "x/Factory");
    CHECK(jni.state.last_nonvirtual_owner == "x/Factory");
    return 0;
}

// invoke-super whose reference owner names an abstract ancestor
// above the concrete implementation: resolution must anchor at
// the superclass of the executing method's declaring class, not
// at the owner. GetMethodID on the abstract owner returns the
// abstract declaration and CallNonvirtual on it throws
// AbstractMethodError on ART.
int test_invoke_super_abstract_owner_anchors_at_superclass() {
    shield::testing::MockJniHarness jni;
    jni.state.superclass_by_name["x/Sub"] = "x/Mid";
    jni.jni_table.CallNonvirtualIntMethodA =
        [](JNIEnv*, jobject, jclass clazz, jmethodID, const jvalue*) -> jint {
        auto* mock_cls = static_cast<shield::testing::MockClassObject*>(clazz);
        if (mock_cls != nullptr) {
            shield::testing::mock_state_slot()->last_nonvirtual_owner = mock_cls->name;
        }
        return 9;
    };

    std::vector<std::uint8_t> code;
    code.push_back(shld::opcode::NEW_INSTANCE);
    code.push_back(1);            // dst v1
    push_u32_le(code, 0);         // type 0 (x/Sub, declaring class)
    code.push_back(shld::opcode::INVOKE_SUPER);
    push_u32_le(code, 0);         // pool method 0 (owner = abstract ancestor)
    code.push_back(1);            // argc (receiver only)
    code.push_back(1);            // argv v1
    code.push_back(shld::opcode::MOVE_RESULT_32);
    code.push_back(0);
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(0);
    auto prog = make_single_method_program(2, 0, code, false);
    prog.methods.methods[0].declaring_class_idx = 0;  // x/Sub

    const char* strings[] = {"Lx/Sub;", "x/Sub", "Lx/AbstractBase;",
                             "x/AbstractBase", "value", "()I"};
    std::vector<std::uint8_t> blob;
    for (const char* text : strings) {
        shield::container::PoolStringEntry entry;
        entry.blob_off = static_cast<std::uint32_t>(blob.size());
        entry.byte_len = static_cast<std::uint32_t>(std::strlen(text));
        prog.pools.strings.push_back(entry);
        blob.insert(blob.end(), text, text + entry.byte_len + 1);
    }
    prog.pools.header.str_blob_off = 48;
    prog.pools.plaintext.assign(48, 0);
    prog.pools.plaintext.insert(prog.pools.plaintext.end(), blob.begin(), blob.end());
    prog.pools.header.param_kinds_off =
        static_cast<std::uint32_t>(prog.pools.plaintext.size());
    shield::container::PoolTypeEntry sub;
    sub.desc_str_idx = 0;
    sub.findclass_str_idx = 1;
    prog.pools.types.push_back(sub);
    shield::container::PoolTypeEntry base;
    base.desc_str_idx = 2;
    base.findclass_str_idx = 3;
    prog.pools.types.push_back(base);
    shield::container::PoolMethodEntry method;
    method.owner_type_idx = 1;  // abstract ancestor, not x/Mid
    method.name_str_idx = 4;
    method.desc_str_idx = 5;
    method.param_kinds_rel_off = 0;
    method.ret_kind = shld::value_kind::INT;
    method.param_count = 0;
    prog.pools.methods.push_back(method);

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) == shield::Status::kOk);
    CHECK(res.i32_value == 9);
    CHECK(jni.state.last_get_method_owner == "x/Mid");
    CHECK(jni.state.last_nonvirtual_owner == "x/Mid");
    return 0;
}

// Float/double field puts must reinterpret register bit
// patterns, not convert them numerically: static_cast<jfloat>
// of the bits of 48.0f is ~1.1e9, which sends any loop bounded
// by that field to the step limit.
int test_float_double_field_put_bits() {
    shield::testing::MockJniHarness jni;
    static float captured_f = 0.0f;
    static double captured_d = 0.0;
    jni.jni_table.SetStaticFloatField = [](JNIEnv*, jclass, jfieldID, jfloat v) {
        captured_f = v;
    };
    jni.jni_table.SetFloatField = [](JNIEnv*, jobject, jfieldID, jfloat v) {
        captured_f = v;
    };
    jni.jni_table.SetStaticDoubleField = [](JNIEnv*, jclass, jfieldID, jdouble v) {
        captured_d = v;
    };

    std::vector<std::uint8_t> code;
    // CONST_32 v0, bits(48.0f); SPUT v0, field0, FLOAT
    code.push_back(shld::opcode::CONST_32);
    code.push_back(0);
    std::uint32_t fbits = 0;
    const float fv = 48.0f;
    std::memcpy(&fbits, &fv, sizeof(fbits));
    push_u32_le(code, fbits);
    code.push_back(shld::opcode::SPUT);
    code.push_back(0);
    push_u32_le(code, 0);
    code.push_back(shld::value_kind::FLOAT);
    // CONST_64 v1, bits(2.5); SPUT v1, field1, DOUBLE
    code.push_back(shld::opcode::CONST_64);
    code.push_back(1);
    std::uint64_t dbits = 0;
    const double dv = 2.5;
    std::memcpy(&dbits, &dv, sizeof(dbits));
    push_u32_le(code, static_cast<std::uint32_t>(dbits & 0xffffffffu));
    push_u32_le(code, static_cast<std::uint32_t>(dbits >> 32));
    code.push_back(shld::opcode::SPUT);
    code.push_back(1);
    push_u32_le(code, 1);
    code.push_back(shld::value_kind::DOUBLE);
    code.push_back(shld::opcode::CONST_32);
    code.push_back(2);
    push_i32_le(code, 1);
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(2);
    auto prog = make_single_method_program(3, 0, code, false);

    const char* strings[] = {"Lx/A;", "x/A", "f", "F", "d", "D"};
    std::vector<std::uint8_t> blob;
    for (const char* text : strings) {
        shield::container::PoolStringEntry entry;
        entry.blob_off = static_cast<std::uint32_t>(blob.size());
        entry.byte_len = static_cast<std::uint32_t>(std::strlen(text));
        prog.pools.strings.push_back(entry);
        blob.insert(blob.end(), text, text + entry.byte_len + 1);
    }
    prog.pools.header.str_blob_off = 48;
    prog.pools.plaintext.assign(48, 0);
    prog.pools.plaintext.insert(prog.pools.plaintext.end(), blob.begin(), blob.end());
    shield::container::PoolTypeEntry type;
    type.desc_str_idx = 0;
    type.findclass_str_idx = 1;
    prog.pools.types.push_back(type);
    shield::container::PoolFieldEntry ff;
    ff.owner_type_idx = 0;
    ff.name_str_idx = 2;
    ff.desc_str_idx = 3;
    ff.flags = 0x0001;
    ff.value_kind = shld::value_kind::FLOAT;
    prog.pools.fields.push_back(ff);
    shield::container::PoolFieldEntry fd;
    fd.owner_type_idx = 0;
    fd.name_str_idx = 4;
    fd.desc_str_idx = 5;
    fd.flags = 0x0001;
    fd.value_kind = shld::value_kind::DOUBLE;
    prog.pools.fields.push_back(fd);

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) == shield::Status::kOk);
    CHECK(captured_f == 48.0f);
    CHECK(captured_d == 2.5);
    return 0;
}

int test_app_loader_fallback_and_array_classes() {
    struct MockString : _jstring {
        std::string text;
        explicit MockString(std::string s) : text(std::move(s)) {}
    };
    static std::string last_for_name_arg;
    static jobject expected_loader = nullptr;
    static bool saw_expected_loader = false;

    auto populate_pools = [](shield::container::VmpProgram& prog) {
        const char* strings[] = {"[Lcom/app/Item;", "[Lcom/app/Item;"};
        std::vector<std::uint8_t> blob;
        for (const char* text : strings) {
            shield::container::PoolStringEntry entry;
            entry.blob_off = static_cast<std::uint32_t>(blob.size());
            entry.byte_len = static_cast<std::uint32_t>(std::strlen(text));
            prog.pools.strings.push_back(entry);
            blob.insert(blob.end(), text, text + entry.byte_len + 1);
        }
        prog.pools.header.str_blob_off = 48;
        prog.pools.plaintext.assign(48, 0);
        prog.pools.plaintext.insert(prog.pools.plaintext.end(), blob.begin(), blob.end());
        shield::container::PoolTypeEntry type;
        type.desc_str_idx = 0;
        type.findclass_str_idx = 1;
        prog.pools.types.push_back(type);
    };

    // Case A: app ClassLoader set -> CONST_CLASS and NEW_ARRAY fall back
    // to Class.forName(dotted, false, loader).
    {
        shield::testing::MockJniHarness jni;
        last_for_name_arg.clear();
        saw_expected_loader = false;
        jobject loader = jni.make_object();
        expected_loader = loader;
        shield::runtime::set_app_class_loader(&jni.env, loader);

        jni.jni_table.FindClass = [](JNIEnv* env, const char* name) -> jclass {
            if (name != nullptr &&
                (std::strcmp(name, "[Lcom/app/Item;") == 0 ||
                 std::strcmp(name, "com/app/Item") == 0)) {
                auto* st = shield::testing::mock_state_slot();
                st->has_exception = true;
                st->exception_class = "java/lang/NoClassDefFoundError";
                st->exception_message = name;
                return nullptr;
            }
            return shield::testing::detail::find_class(env, name);
        };
        jni.jni_table.NewStringUTF = [](JNIEnv*, const char* s) -> jstring {
            auto* st = shield::testing::mock_state_slot();
            auto str = std::make_unique<MockString>(s != nullptr ? s : "");
            jstring ptr = str.get();
            st->owned_objects.push_back(std::move(str));
            ++st->live_local_refs;
            ++st->total_local_refs_created;
            return ptr;
        };
        jni.jni_table.CallStaticObjectMethodA = [](JNIEnv* env, jclass clazz, jmethodID,
                                                   const jvalue* args) -> jobject {
            auto* mock_cls = static_cast<shield::testing::MockClassObject*>(clazz);
            if (mock_cls != nullptr && mock_cls->name == "java/lang/Class" && args != nullptr) {
                auto* name_str = static_cast<MockString*>(args[0].l);
                last_for_name_arg = name_str != nullptr ? name_str->text : "";
                saw_expected_loader = (args[2].l == expected_loader && args[1].z == JNI_FALSE);
                return shield::testing::detail::find_class(env, last_for_name_arg.c_str());
            }
            return nullptr;
        };

        // 1) CONST_CLASS on "[Lcom/app/Item;"
        {
            std::vector<std::uint8_t> code;
            code.push_back(shld::opcode::CONST_CLASS);
            code.push_back(0);
            push_u32_le(code, 0);
            code.push_back(shld::opcode::RETURN_OBJ);
            code.push_back(0);
            auto prog = make_single_method_program(1, 0, code, false);
            populate_pools(prog);

            shield::VmpInterpreter interp;
            shield::ExecuteResult res;
            const shield::Status st = interp.execute(prog, 0, nullptr, 0, res, &jni.env);
            if (res.obj_value != nullptr) {
                jni.env.DeleteLocalRef(res.obj_value);
            }
            if (st != shield::Status::kOk ||
                last_for_name_arg != "[Lcom.app.Item;" ||
                !saw_expected_loader ||
                jni.state.live_local_refs != 0) {
                shield::runtime::set_app_class_loader(&jni.env, nullptr);
                CHECK(false);
            }
        }

        // 2) NEW_ARRAY on "[Lcom/app/Item;" (resolves component "com/app/Item")
        {
            last_for_name_arg.clear();
            saw_expected_loader = false;
            std::vector<std::uint8_t> code;
            push_const32(code, 1, 2);
            code.push_back(shld::opcode::NEW_ARRAY);
            code.push_back(0);
            code.push_back(1);
            push_u32_le(code, 0);
            code.push_back(shld::opcode::RETURN_OBJ);
            code.push_back(0);
            auto prog = make_single_method_program(2, 0, code, false);
            populate_pools(prog);

            shield::VmpInterpreter interp;
            shield::ExecuteResult res;
            const shield::Status st = interp.execute(prog, 0, nullptr, 0, res, &jni.env);
            if (res.obj_value != nullptr) {
                jni.env.DeleteLocalRef(res.obj_value);
            }
            if (st != shield::Status::kOk ||
                last_for_name_arg != "com.app.Item" ||
                !saw_expected_loader ||
                jni.state.live_local_refs != 0) {
                shield::runtime::set_app_class_loader(&jni.env, nullptr);
                CHECK(false);
            }
        }

        shield::runtime::set_app_class_loader(&jni.env, nullptr);
    }

    // Case B: no app ClassLoader -> FindClass failure keeps pending JNI exception.
    {
        shield::testing::MockJniHarness jni;
        shield::runtime::set_app_class_loader(&jni.env, nullptr);
        static bool rethrown = false;
        rethrown = false;
        jni.jni_table.FindClass = [](JNIEnv*, const char* name) -> jclass {
            auto* st = shield::testing::mock_state_slot();
            st->has_exception = true;
            st->exception_class = "java/lang/NoClassDefFoundError";
            st->exception_message = name != nullptr ? name : "";
            return nullptr;
        };
        jni.jni_table.Throw = [](JNIEnv*, jthrowable t) -> jint {
            rethrown = (t != nullptr);
            shield::testing::mock_state_slot()->has_exception = true;
            return 0;
        };

        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::CONST_CLASS);
        code.push_back(0);
        push_u32_le(code, 0);
        code.push_back(shld::opcode::RETURN_VOID);
        auto prog = make_single_method_program(1, 0, code, false);
        populate_pools(prog);

        shield::VmpInterpreter interp;
        shield::ExecuteResult res;
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kJniException);
        CHECK(rethrown);
        CHECK(jni.env.ExceptionCheck() == JNI_TRUE);
        jni.env.ExceptionClear();
        CHECK(jni.state.live_local_refs == 0);
    }

    // Case C & D: app ClassLoader set, class missing everywhere (like
    // WindowExtensionsProvider in ExtensionsUtil.getSafeVendorApiLevel) ->
    // ClassNotFoundException from either FindClass (ART) or Class.forName maps
    // to NoClassDefFoundError so the VMP try/catch handler catches it.
    for (const char* find_exc_class :
         {"java/lang/NoClassDefFoundError",
          "java/lang/ClassNotFoundException"}) {
        shield::testing::MockJniHarness jni;
        jobject loader = jni.make_object();
        shield::runtime::set_app_class_loader(&jni.env, loader);
        static const char* active_find_exc = nullptr;
        active_find_exc = find_exc_class;

        jni.jni_table.FindClass = [](JNIEnv* env, const char* name) -> jclass {
            if (name != nullptr &&
                std::strcmp(name,
                            "androidx/window/extensions/WindowExtensionsProvider") == 0) {
                shield::testing::detail::raise_typed(active_find_exc, name);
                return nullptr;
            }
            return shield::testing::detail::find_class(env, name);
        };
        jni.jni_table.CallStaticObjectMethodA = [](JNIEnv*, jclass clazz,
                                                   jmethodID,
                                                   const jvalue*) -> jobject {
            auto* mock_cls = static_cast<shield::testing::MockClassObject*>(clazz);
            if (mock_cls != nullptr && mock_cls->name == "java/lang/Class") {
                shield::testing::detail::raise_typed(
                    "java/lang/ClassNotFoundException",
                    "androidx.window.extensions.WindowExtensionsProvider");
            }
            return nullptr;
        };

        std::vector<std::uint8_t> code;
        const std::size_t try_start = code.size();
        code.push_back(shld::opcode::INVOKE_STATIC);
        push_u32_le(code, 0);
        code.push_back(0);  // argc = 0
        code.push_back(shld::opcode::MOVE_RESULT_OBJ);
        code.push_back(0);
        push_const32(code, 0, 1);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::size_t handler_pc = code.size();
        code.push_back(shld::opcode::MOVE_EXC);
        code.push_back(0);
        push_const32(code, 0, 0);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);

        auto prog = make_single_method_program(1, 0, code, false);
        const char* strings[] = {
            "Landroidx/window/extensions/WindowExtensionsProvider;",
            "androidx/window/extensions/WindowExtensionsProvider",
            "getWindowExtensions",
            "()Landroidx/window/extensions/WindowExtensions;",
            "Ljava/lang/NoClassDefFoundError;",
            "java/lang/NoClassDefFoundError",
        };
        std::vector<std::uint8_t> blob;
        for (const char* text : strings) {
            shield::container::PoolStringEntry entry;
            entry.blob_off = static_cast<std::uint32_t>(blob.size());
            entry.byte_len = static_cast<std::uint32_t>(std::strlen(text));
            prog.pools.strings.push_back(entry);
            blob.insert(blob.end(), text, text + entry.byte_len + 1);
        }
        prog.pools.header.str_blob_off = 48;
        prog.pools.plaintext.assign(48, 0);
        prog.pools.plaintext.insert(prog.pools.plaintext.end(), blob.begin(),
                                    blob.end());
        prog.pools.types.push_back({0, 1});
        prog.pools.types.push_back({4, 5});

        shield::container::PoolMethodEntry method;
        method.owner_type_idx = 0;
        method.name_str_idx = 2;
        method.desc_str_idx = 3;
        method.param_kinds_rel_off = 0;
        method.flags = 0x0008;
        method.ret_kind = shld::value_kind::OBJ;
        method.param_count = 0;
        prog.pools.methods.push_back(method);

        shield::container::TryEntry entry;
        entry.start_pc = static_cast<std::uint32_t>(try_start);
        entry.end_pc = static_cast<std::uint32_t>(handler_pc);
        entry.handler_pc = static_cast<std::uint32_t>(handler_pc);
        entry.catch_type_idx = 1;  // Ljava/lang/NoClassDefFoundError;
        prog.methods.tries.push_back(entry);
        prog.methods.try_entry_count = 1;
        prog.methods.methods[0].try_start_idx = 0;
        prog.methods.methods[0].try_count = 1;

        shield::VmpInterpreter interp;
        shield::ExecuteResult res;
        const shield::Status st =
            interp.execute(prog, 0, nullptr, 0, res, &jni.env);
        shield::runtime::set_app_class_loader(&jni.env, nullptr);
        active_find_exc = nullptr;
        CHECK(st == shield::Status::kOk);
        CHECK(res.i32_value == 0);
        CHECK(jni.env.ExceptionCheck() == JNI_FALSE);
        CHECK(jni.state.live_local_refs == 0);
    }

    return 0;
}

int test_switch_fill_array_bounds_and_bool_normalization() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;

    // 1) SWITCH with huge count that overflows 32-bit `count * 8` -> kPcOutOfBounds.
    {
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::SWITCH);
        code.push_back(0);
        push_u32_le(code, 0x20000001u);
        push_i32_le(code, 0);
        auto prog = make_single_method_program(1, 0, code, false);
        CHECK(interp.execute(prog, 0, nullptr, 0, res) == shield::Status::kPcOutOfBounds);
    }

    // 2) FILL_ARRAY with huge byte_len that overflows 32-bit `8 + byte_len` -> kPcOutOfBounds.
    {
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::FILL_ARRAY);
        code.push_back(0);
        code.push_back(4);
        code.push_back(0);
        push_u32_le(code, 0xfffffffcu);
        auto prog = make_single_method_program(1, 0, code, false);
        shield::testing::MockJniHarness jni;
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kPcOutOfBounds);
    }

    // 3) FILL_ARRAY with byte_len not divisible by width -> kInvalidOpcode (no heap overwrite).
    {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        push_const32(code, 0, 1);
        code.push_back(shld::opcode::NEW_ARRAY);
        code.push_back(0);
        code.push_back(0);
        push_u32_le(code, 0);  // "[I"
        code.push_back(shld::opcode::FILL_ARRAY);
        code.push_back(0);
        code.push_back(4);
        code.push_back(0);
        push_u32_le(code, 6);  // not a multiple of 4
        code.insert(code.end(), {1, 2, 3, 4, 5, 6});
        code.push_back(shld::opcode::RETURN_VOID);
        auto prog = make_single_method_program(1, 0, code, false);
        const char* strings[] = {"[I", "[I"};
        std::vector<std::uint8_t> blob;
        for (const char* text : strings) {
            shield::container::PoolStringEntry entry;
            entry.blob_off = static_cast<std::uint32_t>(blob.size());
            entry.byte_len = static_cast<std::uint32_t>(std::strlen(text));
            prog.pools.strings.push_back(entry);
            blob.insert(blob.end(), text, text + entry.byte_len + 1);
        }
        prog.pools.header.str_blob_off = 48;
        prog.pools.plaintext.assign(48, 0);
        prog.pools.plaintext.insert(prog.pools.plaintext.end(), blob.begin(), blob.end());
        shield::container::PoolTypeEntry type;
        type.desc_str_idx = 0;
        type.findclass_str_idx = 1;
        prog.pools.types.push_back(type);
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kInvalidOpcode);
        CHECK(jni.state.live_local_refs == 0);
    }

    // 4) FILL_ARRAY with byte_len == 0 on 0-length array -> kOk.
    {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        push_const32(code, 0, 0);
        code.push_back(shld::opcode::NEW_ARRAY);
        code.push_back(0);
        code.push_back(0);
        push_u32_le(code, 0);  // "[I"
        code.push_back(shld::opcode::FILL_ARRAY);
        code.push_back(0);
        code.push_back(4);
        code.push_back(0);
        push_u32_le(code, 0);
        code.push_back(shld::opcode::RETURN_VOID);
        auto prog = make_single_method_program(1, 0, code, false);
        const char* strings[] = {"[I", "[I"};
        std::vector<std::uint8_t> blob;
        for (const char* text : strings) {
            shield::container::PoolStringEntry entry;
            entry.blob_off = static_cast<std::uint32_t>(blob.size());
            entry.byte_len = static_cast<std::uint32_t>(std::strlen(text));
            prog.pools.strings.push_back(entry);
            blob.insert(blob.end(), text, text + entry.byte_len + 1);
        }
        prog.pools.header.str_blob_off = 48;
        prog.pools.plaintext.assign(48, 0);
        prog.pools.plaintext.insert(prog.pools.plaintext.end(), blob.begin(), blob.end());
        shield::container::PoolTypeEntry type;
        type.desc_str_idx = 0;
        type.findclass_str_idx = 1;
        prog.pools.types.push_back(type);
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) == shield::Status::kOk);
        CHECK(jni.state.live_local_refs == 0);
    }

    // 5) Non-canonical jboolean (2 and 3) from CallStaticBooleanMethodA -> & 1u.
    {
        shield::testing::MockJniHarness jni;
        static jboolean ret_bool = 2;
        jni.jni_table.CallStaticBooleanMethodA =
            [](JNIEnv*, jclass, jmethodID, const jvalue*) -> jboolean { return ret_bool; };
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::INVOKE_STATIC);
        push_u32_le(code, 0);
        code.push_back(0);
        code.push_back(shld::opcode::MOVE_RESULT_32);
        code.push_back(0);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto prog = make_single_method_program(1, 0, code, false);
        const char* strings[] = {"Lx/B;", "x/B", "flag", "()Z"};
        std::vector<std::uint8_t> blob;
        for (const char* text : strings) {
            shield::container::PoolStringEntry entry;
            entry.blob_off = static_cast<std::uint32_t>(blob.size());
            entry.byte_len = static_cast<std::uint32_t>(std::strlen(text));
            prog.pools.strings.push_back(entry);
            blob.insert(blob.end(), text, text + entry.byte_len + 1);
        }
        prog.pools.header.str_blob_off = 48;
        prog.pools.plaintext.assign(48, 0);
        prog.pools.plaintext.insert(prog.pools.plaintext.end(), blob.begin(), blob.end());
        shield::container::PoolTypeEntry type;
        type.desc_str_idx = 0;
        type.findclass_str_idx = 1;
        prog.pools.types.push_back(type);
        shield::container::PoolMethodEntry method;
        method.owner_type_idx = 0;
        method.name_str_idx = 2;
        method.desc_str_idx = 3;
        method.param_kinds_rel_off = 0;
        method.flags = 0x0001;
        method.ret_kind = shld::value_kind::BOOL;
        method.param_count = 0;
        prog.pools.methods.push_back(method);

        ret_bool = 2;
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) == shield::Status::kOk);
        CHECK(res.i32_value == 0);

        ret_bool = 3;
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) == shield::Status::kOk);
        CHECK(res.i32_value == 1);
        CHECK(jni.state.live_local_refs == 0);
    }

    return 0;
}

}  // namespace

// Generic aget/aput (kind INT) must dispatch by the array's actual
// component type: float arrays take the float region call, double
// arrays (kind LONG) the double one. An int region call on a float
// array aborts in ART. Covers every primitive component type.
int test_array_access_dispatches_by_component_type() {
    struct Case { const char* desc; std::uint8_t kind; bool wide;
                  std::uint64_t bits; std::int64_t expected; };
    const float f = 48.0f; std::uint32_t fbits = 0;
    std::memcpy(&fbits, &f, sizeof(fbits));
    const double d = 48.0; std::uint64_t dbits = 0;
    std::memcpy(&dbits, &d, sizeof(dbits));
    const Case cases[] = {
        {"[Z", shld::value_kind::BOOL, false, 1, 1},
        {"[B", shld::value_kind::BYTE, false, 0xfb, -5},
        {"[C", shld::value_kind::CHAR, false, 0x4e2d, 0x4e2d},
        {"[S", shld::value_kind::SHORT, false, 0xf830, -2000},
        {"[I", shld::value_kind::INT, false, 0xffffffd6u, -42},
        {"[F", shld::value_kind::INT, false, fbits,
         static_cast<std::int32_t>(fbits)},
        {"[J", shld::value_kind::LONG, true, 0xffffffffffffffd6ull, -42},
        {"[D", shld::value_kind::LONG, true, dbits,
         static_cast<std::int64_t>(dbits)},
    };
    for (const Case& c : cases) {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        push_const32(code, 1, 1);                 // length
        code.push_back(shld::opcode::NEW_ARRAY);
        code.push_back(0); code.push_back(1);
        push_u32_le(code, 0);                     // type 0
        if (c.wide) {
            code.push_back(shld::opcode::CONST_64);
            code.push_back(2);
            push_u32_le(code, static_cast<std::uint32_t>(c.bits));
            push_u32_le(code, static_cast<std::uint32_t>(c.bits >> 32));
        } else {
            push_const32(code, 2, static_cast<std::int32_t>(c.bits));
        }
        push_const32(code, 3, 0);                 // index
        code.push_back(shld::opcode::APUT);
        code.insert(code.end(), {c.kind, 2, 0, 3});
        push_const32(code, 2, 0);
        code.push_back(shld::opcode::AGET);
        code.insert(code.end(), {c.kind, 2, 0, 3});
        code.push_back(c.wide ? shld::opcode::RETURN_64
                              : shld::opcode::RETURN_32);
        code.push_back(2);
        auto prog = make_single_method_program(4, 0, code, false);
        std::vector<std::uint8_t> blob;
        for (int i = 0; i < 2; ++i) {
            shield::container::PoolStringEntry entry;
            entry.blob_off = static_cast<std::uint32_t>(blob.size());
            entry.byte_len = static_cast<std::uint32_t>(std::strlen(c.desc));
            prog.pools.strings.push_back(entry);
            blob.insert(blob.end(), c.desc, c.desc + entry.byte_len + 1);
        }
        prog.pools.header.str_blob_off = 48;
        prog.pools.plaintext.assign(48, 0);
        prog.pools.plaintext.insert(prog.pools.plaintext.end(),
                                    blob.begin(), blob.end());
        shield::container::PoolTypeEntry type;
        type.desc_str_idx = 0;
        type.findclass_str_idx = 1;
        prog.pools.types.push_back(type);
        shield::VmpInterpreter interp;
        shield::ExecuteResult res;
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(!jni.state.jni_type_mismatch);
        CHECK(static_cast<std::int64_t>(c.wide ? res.i64_value : res.i32_value) == c.expected);
        CHECK(jni.state.live_local_refs == 0);
    }
    return 0;
}

namespace {

// Compact pool construction for the equivalence families below:
// strings, types, methods and fields appended in declaration
// order, plaintext laid out as in the hand-built pools above.
struct PoolBuilder {
    shield::container::VmpProgram& prog;
    std::vector<std::uint8_t> blob;
    std::vector<std::uint8_t> kinds;

    explicit PoolBuilder(shield::container::VmpProgram& p) : prog(p) {}

    std::uint32_t string(const char* text) {
        shield::container::PoolStringEntry entry;
        entry.blob_off = static_cast<std::uint32_t>(blob.size());
        entry.byte_len = static_cast<std::uint32_t>(std::strlen(text));
        prog.pools.strings.push_back(entry);
        blob.insert(blob.end(), text, text + entry.byte_len + 1);
        return static_cast<std::uint32_t>(prog.pools.strings.size() - 1);
    }
    std::uint32_t type(const char* desc, const char* find_name) {
        shield::container::PoolTypeEntry entry;
        entry.desc_str_idx = string(desc);
        entry.findclass_str_idx = string(find_name);
        prog.pools.types.push_back(entry);
        return static_cast<std::uint32_t>(prog.pools.types.size() - 1);
    }
    std::uint32_t method(std::uint32_t owner, const char* name,
                         const char* desc, std::uint16_t flags,
                         std::uint8_t ret,
                         std::vector<std::uint8_t> params) {
        shield::container::PoolMethodEntry entry;
        entry.owner_type_idx = owner;
        entry.name_str_idx = string(name);
        entry.desc_str_idx = string(desc);
        entry.param_kinds_rel_off =
            static_cast<std::uint32_t>(kinds.size());
        kinds.insert(kinds.end(), params.begin(), params.end());
        entry.flags = flags;
        entry.ret_kind = ret;
        entry.param_count = static_cast<std::uint8_t>(params.size());
        prog.pools.methods.push_back(entry);
        return static_cast<std::uint32_t>(prog.pools.methods.size() - 1);
    }
    std::uint32_t field(std::uint32_t owner, const char* name,
                        const char* desc, std::uint16_t flags,
                        std::uint8_t kind) {
        shield::container::PoolFieldEntry entry;
        entry.owner_type_idx = owner;
        entry.name_str_idx = string(name);
        entry.desc_str_idx = string(desc);
        entry.flags = flags;
        entry.value_kind = kind;
        prog.pools.fields.push_back(entry);
        return static_cast<std::uint32_t>(prog.pools.fields.size() - 1);
    }
    void finish() {
        prog.pools.header.str_blob_off = 48;
        prog.pools.header.str_blob_len =
            static_cast<std::uint32_t>(blob.size());
        prog.pools.plaintext.assign(48, 0);
        prog.pools.plaintext.insert(prog.pools.plaintext.end(),
                                    blob.begin(), blob.end());
        prog.pools.header.param_kinds_off =
            static_cast<std::uint32_t>(prog.pools.plaintext.size());
        prog.pools.header.param_kinds_len =
            static_cast<std::uint32_t>(kinds.size());
        prog.pools.plaintext.insert(prog.pools.plaintext.end(),
                                    kinds.begin(), kinds.end());
    }
};

void push_const64(std::vector<std::uint8_t>& code, std::uint8_t dst,
                  std::uint64_t v) {
    code.push_back(shld::opcode::CONST_64);
    code.push_back(dst);
    push_u32_le(code, static_cast<std::uint32_t>(v));
    push_u32_le(code, static_cast<std::uint32_t>(v >> 32));
}

void push_invoke(std::vector<std::uint8_t>& code, std::uint8_t op,
                 std::uint32_t method_idx,
                 std::initializer_list<int> argv) {
    code.push_back(op);
    push_u32_le(code, method_idx);
    code.push_back(static_cast<std::uint8_t>(argv.size()));
    for (int reg : argv) {
        code.push_back(static_cast<std::uint8_t>(reg));
    }
}

void add_try(shield::container::VmpProgram& prog, std::size_t start,
             std::size_t end, std::size_t handler,
             std::uint32_t catch_type_idx) {
    shield::container::TryEntry entry;
    entry.start_pc = static_cast<std::uint32_t>(start);
    entry.end_pc = static_cast<std::uint32_t>(end);
    entry.handler_pc = static_cast<std::uint32_t>(handler);
    entry.catch_type_idx = catch_type_idx;
    if (prog.methods.methods[0].try_count == 0) {
        prog.methods.methods[0].try_start_idx =
            static_cast<std::uint32_t>(prog.methods.tries.size());
    }
    prog.methods.tries.push_back(entry);
    prog.methods.try_entry_count =
        static_cast<std::uint32_t>(prog.methods.tries.size());
    ++prog.methods.methods[0].try_count;
}

constexpr std::uint32_t kCatchAll = 0xffffffffu;

}  // namespace

// Object arrays: default null elements, identity through
// aput/aget, null store, length, and the bounds/null/negative
// size exceptions routed to a handler (DEX aget/aput/array-length
// and new-array semantics). Primitive component dispatch is
// covered by test_array_access_dispatches_by_component_type.
int test_object_array_and_bounds_exceptions() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;

    // new Item[3]; aput-obj [0]=item; aget-obj identity; [1] null;
    // aput-obj [2]=null; array-length == 3. Returns a bitmask.
    {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        push_const32(code, 4, 0);                       // mask v4
        push_const32(code, 1, 3);
        code.push_back(shld::opcode::NEW_ARRAY);
        code.insert(code.end(), {0, 1});
        push_u32_le(code, 0);                           // [Lx/Item;
        code.push_back(shld::opcode::NEW_INSTANCE);
        code.push_back(2);
        push_u32_le(code, 1);                           // Lx/Item;
        push_const32(code, 3, 0);
        code.push_back(shld::opcode::APUT);
        code.insert(code.end(), {shld::value_kind::OBJ, 2, 0, 3});
        code.push_back(shld::opcode::AGET);
        code.insert(code.end(), {shld::value_kind::OBJ, 5, 0, 3});
        // if v5 == v2 mask |= 1
        const std::size_t if_pc = code.size();
        code.push_back(shld::opcode::IF_OBJ);
        code.insert(code.end(), {5, 2, shld::branch_condition::NE});
        push_i32_le(code, 0);                           // patched
        push_const32(code, 6, 1);
        code.push_back(shld::opcode::OR_I32);
        code.insert(code.end(), {4, 4, 6});
        const std::size_t after_if = code.size();
        const std::int32_t rel = static_cast<std::int32_t>(after_if) -
                                 static_cast<std::int32_t>(if_pc);
        for (int i = 0; i < 4; ++i) {
            code[if_pc + 4 + i] =
                static_cast<std::uint8_t>((rel >> (8 * i)) & 0xff);
        }
        // default element [1] is null -> mask |= 2
        push_const32(code, 3, 1);
        code.push_back(shld::opcode::AGET);
        code.insert(code.end(), {shld::value_kind::OBJ, 5, 0, 3});
        const std::size_t ifz_pc = code.size();
        code.push_back(shld::opcode::IF_OBJZ);
        code.insert(code.end(), {5, shld::branch_condition::NE});
        push_i32_le(code, 0);
        push_const32(code, 6, 2);
        code.push_back(shld::opcode::OR_I32);
        code.insert(code.end(), {4, 4, 6});
        const std::size_t after_ifz = code.size();
        const std::int32_t relz = static_cast<std::int32_t>(after_ifz) -
                                  static_cast<std::int32_t>(ifz_pc);
        for (int i = 0; i < 4; ++i) {
            code[ifz_pc + 3 + i] =
                static_cast<std::uint8_t>((relz >> (8 * i)) & 0xff);
        }
        // aput null at [2], aget back null -> mask |= 4
        code.push_back(shld::opcode::CONST_NULL);
        code.push_back(5);
        push_const32(code, 3, 2);
        code.push_back(shld::opcode::APUT);
        code.insert(code.end(), {shld::value_kind::OBJ, 5, 0, 3});
        code.push_back(shld::opcode::AGET);
        code.insert(code.end(), {shld::value_kind::OBJ, 5, 0, 3});
        const std::size_t ifz2_pc = code.size();
        code.push_back(shld::opcode::IF_OBJZ);
        code.insert(code.end(), {5, shld::branch_condition::NE});
        push_i32_le(code, 0);
        push_const32(code, 6, 4);
        code.push_back(shld::opcode::OR_I32);
        code.insert(code.end(), {4, 4, 6});
        const std::size_t after_ifz2 = code.size();
        const std::int32_t relz2 = static_cast<std::int32_t>(after_ifz2) -
                                   static_cast<std::int32_t>(ifz2_pc);
        for (int i = 0; i < 4; ++i) {
            code[ifz2_pc + 3 + i] =
                static_cast<std::uint8_t>((relz2 >> (8 * i)) & 0xff);
        }
        code.push_back(shld::opcode::ARRAY_LEN);
        code.insert(code.end(), {6, 0});
        code.push_back(shld::opcode::ADD_I32);
        code.insert(code.end(), {4, 4, 6});             // mask + length
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(4);
        auto prog = make_single_method_program(7, 0, code, false);
        PoolBuilder pool(prog);
        pool.type("[Lx/Item;", "[Lx/Item;");
        pool.type("Lx/Item;", "x/Item");
        pool.finish();
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == (1 | 2 | 4) + 3);
        CHECK(jni.state.live_local_refs == 0);
    }

    // Bounds and null faults, each caught by a typed handler:
    // aget/aput at -1 and at length (int, long and object kinds),
    // aget on a null array, array-length on null, negative
    // new-array size. The handler verifies the exception type
    // with instance-of and returns a per-case sentinel.
    struct FaultCase {
        const char* array_desc;
        std::uint8_t kind;
        bool is_put;
        std::int32_t index;
        bool null_array;
        bool negative_size;
        bool length_op;
        const char* catch_desc;
        const char* catch_name;
        const char* raised_class;
    };
    const FaultCase cases[] = {
        {"[I", shld::value_kind::INT, false, -1, false, false, false,
         "Ljava/lang/ArrayIndexOutOfBoundsException;",
         "java/lang/ArrayIndexOutOfBoundsException",
         "java/lang/ArrayIndexOutOfBoundsException"},
        {"[I", shld::value_kind::INT, true, 2, false, false, false,
         "Ljava/lang/ArrayIndexOutOfBoundsException;",
         "java/lang/ArrayIndexOutOfBoundsException",
         "java/lang/ArrayIndexOutOfBoundsException"},
        {"[J", shld::value_kind::LONG, false, 2, false, false, false,
         "Ljava/lang/ArrayIndexOutOfBoundsException;",
         "java/lang/ArrayIndexOutOfBoundsException",
         "java/lang/ArrayIndexOutOfBoundsException"},
        {"[Lx/Item;", shld::value_kind::OBJ, true, -1, false, false,
         false, "Ljava/lang/ArrayIndexOutOfBoundsException;",
         "java/lang/ArrayIndexOutOfBoundsException",
         "java/lang/ArrayIndexOutOfBoundsException"},
        {"[I", shld::value_kind::INT, false, 0, true, false, false,
         "Ljava/lang/NullPointerException;",
         "java/lang/NullPointerException",
         "java/lang/NullPointerException"},
        {"[I", shld::value_kind::INT, false, 0, true, false, true,
         "Ljava/lang/NullPointerException;",
         "java/lang/NullPointerException",
         "java/lang/NullPointerException"},
        {"[I", shld::value_kind::INT, false, 0, false, true, false,
         "Ljava/lang/NegativeArraySizeException;",
         "java/lang/NegativeArraySizeException",
         "java/lang/NegativeArraySizeException"},
    };
    for (const FaultCase& c : cases) {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        if (c.null_array) {
            code.push_back(shld::opcode::CONST_NULL);
            code.push_back(0);
        } else {
            push_const32(code, 1, c.negative_size ? -3 : 2);
            code.push_back(shld::opcode::NEW_ARRAY);
            code.insert(code.end(), {0, 1});
            push_u32_le(code, 0);                       // array type
        }
        push_const32(code, 2, 7);
        push_const32(code, 3, c.index);
        const std::size_t fault_pc = code.size();
        if (c.length_op) {
            code.push_back(shld::opcode::ARRAY_LEN);
            code.insert(code.end(), {2, 0});
        } else if (c.negative_size) {
            // The new-array above already faulted; unreachable.
            code.push_back(shld::opcode::NOP);
        } else {
            code.push_back(c.is_put ? shld::opcode::APUT
                                    : shld::opcode::AGET);
            code.insert(code.end(), {c.kind, 2, 0, 3});
        }
        push_const32(code, 2, -1);                      // not caught
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(2);
        const std::size_t handler_pc = code.size();
        code.push_back(shld::opcode::MOVE_EXC);
        code.push_back(5);
        code.push_back(shld::opcode::INSTANCE_OF);
        code.insert(code.end(), {2, 5});
        push_u32_le(code, 1);                           // catch type
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(2);
        auto prog = make_single_method_program(6, 0, code, false);
        PoolBuilder pool(prog);
        pool.type(c.array_desc, c.array_desc);
        pool.type(c.catch_desc, c.catch_name);
        pool.finish();
        // Negative size faults at the new-array, before fault_pc.
        add_try(prog, c.negative_size ? 6 : fault_pc, handler_pc,
                handler_pc, 1);
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 1);  // caught, and of the right type
        CHECK(jni.state.last_raised_class == c.raised_class);
        CHECK(jni.env.ExceptionCheck() == JNI_FALSE);
        CHECK(jni.state.live_local_refs == 0);
    }

    // Last valid index is in bounds; primitive defaults are zero.
    {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        push_const32(code, 1, 2);
        code.push_back(shld::opcode::NEW_ARRAY);
        code.insert(code.end(), {0, 1});
        push_u32_le(code, 0);                           // [I
        push_const32(code, 3, 1);
        code.push_back(shld::opcode::AGET);
        code.insert(code.end(),
                    {shld::value_kind::INT, 2, 0, 3});  // default 0
        push_const32(code, 4, 41);
        code.push_back(shld::opcode::APUT);
        code.insert(code.end(), {shld::value_kind::INT, 4, 0, 3});
        code.push_back(shld::opcode::AGET);
        code.insert(code.end(), {shld::value_kind::INT, 4, 0, 3});
        code.push_back(shld::opcode::ADD_I32);
        code.insert(code.end(), {2, 2, 4});
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(2);
        auto prog = make_single_method_program(5, 0, code, false);
        PoolBuilder pool(prog);
        pool.type("[I", "[I");
        pool.finish();
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 41);
        CHECK(jni.state.live_local_refs == 0);
    }
    return 0;
}

// filled-new-array: boolean elements normalize like aput-boolean,
// object elements keep identity, float elements keep bit patterns.
int test_filled_new_array_equivalence() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    shield::testing::MockJniHarness jni;

    // boolean[] {2, 3, 1} -> {false, true, true}: sum of aget == 2
    {
        std::vector<std::uint8_t> code;
        push_const32(code, 1, 2);
        push_const32(code, 2, 3);
        push_const32(code, 3, 1);
        code.push_back(shld::opcode::FILLED_NEW_ARRAY);
        push_u32_le(code, 0);                           // [Z
        code.push_back(3);
        code.insert(code.end(), {1, 2, 3});
        code.push_back(shld::opcode::MOVE_RESULT_OBJ);
        code.push_back(0);
        push_const32(code, 4, 0);
        for (int i = 0; i < 3; ++i) {
            push_const32(code, 5, i);
            code.push_back(shld::opcode::AGET);
            code.insert(code.end(), {shld::value_kind::BOOL, 6, 0, 5});
            code.push_back(shld::opcode::ADD_I32);
            code.insert(code.end(), {4, 4, 6});
        }
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(4);
        auto prog = make_single_method_program(7, 0, code, false);
        PoolBuilder pool(prog);
        pool.type("[Z", "[Z");
        pool.finish();
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 2);
    }

    // String[] {"a", "a"}: elements are the identical interned
    // object; float[] {NaN payload} keeps its bits.
    {
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::CONST_STR);
        code.push_back(1);
        push_u32_le(code, 0);                           // "filled"
        code.push_back(shld::opcode::CONST_STR);
        code.push_back(2);
        push_u32_le(code, 0);
        code.push_back(shld::opcode::FILLED_NEW_ARRAY);
        push_u32_le(code, 0);                           // type 0
        code.push_back(2);
        code.insert(code.end(), {1, 2});
        code.push_back(shld::opcode::MOVE_RESULT_OBJ);
        code.push_back(0);
        push_const32(code, 3, 0);
        code.push_back(shld::opcode::AGET);
        code.insert(code.end(), {shld::value_kind::OBJ, 4, 0, 3});
        push_const32(code, 3, 1);
        code.push_back(shld::opcode::AGET);
        code.insert(code.end(), {shld::value_kind::OBJ, 5, 0, 3});
        const std::size_t if_pc = code.size();
        code.push_back(shld::opcode::IF_OBJ);
        code.insert(code.end(), {4, 5, shld::branch_condition::EQ});
        push_i32_le(code, 0);
        push_const32(code, 6, 0);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(6);
        const std::size_t eq_pc = code.size();
        push_const32(code, 6, 1);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(6);
        const std::int32_t rel = static_cast<std::int32_t>(eq_pc) -
                                 static_cast<std::int32_t>(if_pc);
        for (int i = 0; i < 4; ++i) {
            code[if_pc + 4 + i] =
                static_cast<std::uint8_t>((rel >> (8 * i)) & 0xff);
        }
        auto prog = make_single_method_program(7, 0, code, false);
        PoolBuilder pool(prog);
        // String pool index 0 must be the literal, so build the
        // type entries after it and reference them by position.
        pool.string("filled");
        pool.type("[Ljava/lang/String;", "[Ljava/lang/String;");
        pool.finish();
        // The array descriptor is the only type entry (index 0),
        // matching the FILLED_NEW_ARRAY operand above.
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 1);
    }
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}


// invoke-virtual / invoke-direct / invoke-interface dispatch:
// virtual and interface go through the virtual JNI call with the
// receiver, direct through the nonvirtual call anchored at the
// reference owner. Argument marshalling covers wide slots,
// boolean normalization and float bit patterns; a null receiver
// raises NullPointerException for every instance form, and a
// throwing callee routes through the try table.
int test_invoke_virtual_direct_interface_dispatch() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;

    struct Shape {
        std::uint8_t op;
        std::uint16_t method_flags;
        bool nonvirtual;
        const char* owner_desc;
        const char* owner_name;
    };
    const Shape shapes[] = {
        {shld::opcode::INVOKE_VIRTUAL, 0x0000, false, "Lx/Impl;",
         "x/Impl"},
        {shld::opcode::INVOKE_DIRECT, 0x0000, true, "Lx/Impl;",
         "x/Impl"},
        {shld::opcode::INVOKE_INTERFACE, 0x0004, false, "Lx/Api;",
         "x/Api"},
    };
    for (const Shape& shape : shapes) {
        shield::testing::MockJniHarness jni;
        static jobject seen_receiver = nullptr;
        static jvalue seen_args[4];
        static std::string seen_nonvirtual_owner;
        seen_receiver = nullptr;
        seen_nonvirtual_owner.clear();
        std::memset(seen_args, 0, sizeof(seen_args));
        jni.jni_table.CallIntMethodA =
            [](JNIEnv*, jobject obj, jmethodID,
               const jvalue* args) -> jint {
            seen_receiver = obj;
            std::memcpy(seen_args, args, sizeof(seen_args));
            return args[0].i + static_cast<jint>(args[1].j);
        };
        jni.jni_table.CallNonvirtualIntMethodA =
            [](JNIEnv*, jobject obj, jclass clazz, jmethodID,
               const jvalue* args) -> jint {
            seen_receiver = obj;
            auto* mock_cls =
                static_cast<shield::testing::MockClassObject*>(clazz);
            seen_nonvirtual_owner =
                mock_cls != nullptr ? mock_cls->name : "";
            std::memcpy(seen_args, args, sizeof(seen_args));
            return args[0].i + static_cast<jint>(args[1].j);
        };

        // v1 receiver; v2 int 40; v3/v4 long 2 (wide pair);
        // v5 boolean raw 3; v6 float bits of 1.5f.
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::NEW_INSTANCE);
        code.push_back(1);
        push_u32_le(code, 0);                           // Lx/Impl;
        push_const32(code, 2, 40);
        push_const64(code, 3, 2);
        push_const32(code, 5, 3);
        std::uint32_t fbits = 0;
        const float fv = 1.5f;
        std::memcpy(&fbits, &fv, sizeof(fbits));
        push_const32(code, 6, static_cast<std::int32_t>(fbits));
        push_invoke(code, shape.op, 0, {1, 2, 3, 4, 5, 6});
        code.push_back(shld::opcode::MOVE_RESULT_32);
        code.push_back(0);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto prog = make_single_method_program(7, 0, code, false);
        PoolBuilder pool(prog);
        pool.type("Lx/Impl;", "x/Impl");                // type 0
        const std::uint32_t owner =
            pool.type(shape.owner_desc, shape.owner_name);
        pool.method(owner, "combine", "(IJZF)I", shape.method_flags,
                    shld::value_kind::INT,
                    {shld::value_kind::INT, shld::value_kind::LONG,
                     shld::value_kind::BOOL, shld::value_kind::FLOAT});
        pool.finish();
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 42);
        CHECK(seen_receiver != nullptr);
        CHECK(seen_args[0].i == 40);
        CHECK(seen_args[1].j == 2);
        CHECK(seen_args[2].z == JNI_TRUE);   // raw 3 normalized
        CHECK(seen_args[3].f == 1.5f);       // bits reinterpreted
        CHECK(jni.state.last_get_method_owner == shape.owner_name);
        if (shape.nonvirtual) {
            CHECK(seen_nonvirtual_owner == shape.owner_name);
        } else {
            CHECK(seen_nonvirtual_owner.empty());
        }
        CHECK(jni.state.live_local_refs == 0);
    }

    // Null receiver: NullPointerException, catchable, for each
    // instance invoke form.
    for (const Shape& shape : shapes) {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::CONST_NULL);
        code.push_back(1);
        const std::size_t invoke_pc = code.size();
        push_invoke(code, shape.op, 0, {1});
        code.push_back(shld::opcode::MOVE_RESULT_32);
        code.push_back(0);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::size_t handler_pc = code.size();
        code.push_back(shld::opcode::MOVE_EXC);
        code.push_back(2);
        push_const32(code, 0, -7);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto prog = make_single_method_program(3, 0, code, false);
        PoolBuilder pool(prog);
        const std::uint32_t owner =
            pool.type(shape.owner_desc, shape.owner_name);
        const std::uint32_t npe = pool.type(
            "Ljava/lang/NullPointerException;",
            "java/lang/NullPointerException");
        pool.method(owner, "value", "()I", shape.method_flags,
                    shld::value_kind::INT, {});
        pool.finish();
        add_try(prog, invoke_pc, handler_pc, handler_pc, npe);
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == -7);
        CHECK(jni.state.last_raised_class ==
              "java/lang/NullPointerException");
        CHECK(jni.state.live_local_refs == 0);
    }

    // Throwing callee: the pending exception is routed to a
    // typed handler; uncaught, it propagates as kJniException
    // with the same throwable pending.
    for (bool caught : {true, false}) {
        shield::testing::MockJniHarness jni;
        jni.jni_table.CallIntMethodA =
            [](JNIEnv* env, jobject, jmethodID,
               const jvalue*) -> jint {
            jclass cls = env->FindClass("x/Boom");
            env->ThrowNew(cls, "boom");
            env->DeleteLocalRef(cls);
            return 0;
        };
        jni.state.superclass_by_name["x/Boom"] =
            "java/lang/RuntimeException";
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::NEW_INSTANCE);
        code.push_back(1);
        push_u32_le(code, 0);
        const std::size_t invoke_pc = code.size();
        push_invoke(code, shld::opcode::INVOKE_VIRTUAL, 0, {1});
        code.push_back(shld::opcode::MOVE_RESULT_32);
        code.push_back(0);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::size_t handler_pc = code.size();
        code.push_back(shld::opcode::MOVE_EXC);
        code.push_back(2);
        push_const32(code, 0, 99);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto prog = make_single_method_program(3, 0, code, false);
        PoolBuilder pool(prog);
        const std::uint32_t owner = pool.type("Lx/Impl;", "x/Impl");
        const std::uint32_t boom = pool.type("Lx/Boom;", "x/Boom");
        pool.method(owner, "value", "()I", 0, shld::value_kind::INT,
                    {});
        pool.finish();
        if (caught) {
            add_try(prog, invoke_pc, handler_pc, handler_pc, boom);
            CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
                  shield::Status::kOk);
            CHECK(res.i32_value == 99);
            CHECK(jni.env.ExceptionCheck() == JNI_FALSE);
        } else {
            CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
                  shield::Status::kJniException);
            CHECK(jni.env.ExceptionCheck() == JNI_TRUE);
            CHECK(jni.state.last_thrown_class == "x/Boom");
            CHECK(jni.state.last_thrown != nullptr);
            jni.env.ExceptionClear();
        }
        CHECK(jni.state.live_local_refs == 0);
    }
    return 0;
}

// The ISA has no separate range opcode: an invoke carries its
// register list explicitly, and the DEX invoke-*/range form maps
// to a consecutive list. Wide parameters consume two consecutive
// slots in that list and must not shift the arguments after them,
// including past the stack argument buffer (>16 parameters take
// the heap path).
int test_invoke_consecutive_wide_args_range_style() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    shield::testing::MockJniHarness jni;
    static jvalue seen[24];
    static jobject seen_receiver = nullptr;
    std::memset(seen, 0, sizeof(seen));
    seen_receiver = nullptr;
    jni.jni_table.CallLongMethodA =
        [](JNIEnv*, jobject obj, jmethodID,
           const jvalue* args) -> jlong {
        seen_receiver = obj;
        std::memcpy(seen, args, sizeof(seen));
        return args[1].j + args[2].i;
    };

    // 20 parameters: I J I D Z B C S F OBJ then ten ints.
    // Register layout from v1 (receiver): each wide parameter
    // takes its register plus the following slot.
    std::vector<std::uint8_t> code;
    code.push_back(shld::opcode::NEW_INSTANCE);
    code.push_back(1);
    push_u32_le(code, 0);
    push_const32(code, 2, 10);                          // I
    push_const64(code, 3, 1000);                        // J (v3,v4)
    push_const32(code, 5, 20);                          // I
    std::uint64_t dbits = 0;
    const double dv = 2.5;
    std::memcpy(&dbits, &dv, sizeof(dbits));
    push_const64(code, 6, dbits);                       // D (v6,v7)
    push_const32(code, 8, 1);                           // Z
    push_const32(code, 9, -5);                          // B
    push_const32(code, 10, 0x4e2d);                     // C
    push_const32(code, 11, -2000);                      // S
    std::uint32_t fbits = 0;
    const float fv = -0.5f;
    std::memcpy(&fbits, &fv, sizeof(fbits));
    push_const32(code, 12, static_cast<std::int32_t>(fbits));  // F
    code.push_back(shld::opcode::CONST_NULL);           // OBJ v13
    code.push_back(13);
    for (int i = 0; i < 10; ++i) {
        push_const32(code, static_cast<std::uint8_t>(14 + i), i);
    }
    push_invoke(code, shld::opcode::INVOKE_VIRTUAL, 0,
                {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                 16, 17, 18, 19, 20, 21, 22, 23});
    code.push_back(shld::opcode::MOVE_RESULT_64);
    code.push_back(0);
    code.push_back(shld::opcode::RETURN_64);
    code.push_back(0);
    auto prog = make_single_method_program(24, 0, code, false);
    PoolBuilder pool(prog);
    const std::uint32_t owner = pool.type("Lx/Impl;", "x/Impl");
    std::vector<std::uint8_t> params = {
        shld::value_kind::INT,   shld::value_kind::LONG,
        shld::value_kind::INT,   shld::value_kind::DOUBLE,
        shld::value_kind::BOOL,  shld::value_kind::BYTE,
        shld::value_kind::CHAR,  shld::value_kind::SHORT,
        shld::value_kind::FLOAT, shld::value_kind::OBJ};
    for (int i = 0; i < 10; ++i) {
        params.push_back(shld::value_kind::INT);
    }
    pool.method(owner, "wide", "(IJIDZBCSFLjava/lang/Object;"
                               "IIIIIIIIII)J",
                0, shld::value_kind::LONG, params);
    pool.finish();
    CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
          shield::Status::kOk);
    CHECK(res.i64_value == 1020);
    CHECK(seen_receiver != nullptr);
    CHECK(seen[0].i == 10);
    CHECK(seen[1].j == 1000);
    CHECK(seen[2].i == 20);
    CHECK(seen[3].d == 2.5);
    CHECK(seen[4].z == JNI_TRUE);
    CHECK(seen[5].b == -5);
    CHECK(seen[6].c == 0x4e2d);
    CHECK(seen[7].s == -2000);
    CHECK(seen[8].f == -0.5f);
    CHECK(seen[9].l == nullptr);
    for (int i = 0; i < 10; ++i) {
        CHECK(seen[10 + i].i == i);
    }
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}


// Typed catch selection is first-match in declaration order over
// the class hierarchy; a fault at end_pc is outside the try
// range; throw of null is a NullPointerException; throw of an
// object preserves identity through move-exception, and a
// rethrow reaches an outer handler as the same object (or
// propagates uncaught with that object pending).
int test_exception_typed_catch_rethrow_and_throw_null() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;

    // div by zero with two typed handlers; order decides.
    for (bool runtime_first : {false, true}) {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        push_const32(code, 0, 1);
        push_const32(code, 1, 0);
        const std::size_t div_pc = code.size();
        code.push_back(shld::opcode::DIV_I32);
        code.insert(code.end(), {0, 0, 1});
        push_const32(code, 0, -1);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::size_t handler1_pc = code.size();
        code.push_back(shld::opcode::MOVE_EXC);
        code.push_back(2);
        push_const32(code, 0, 11);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::size_t handler2_pc = code.size();
        code.push_back(shld::opcode::MOVE_EXC);
        code.push_back(2);
        push_const32(code, 0, 22);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto prog = make_single_method_program(3, 0, code, false);
        PoolBuilder pool(prog);
        const std::uint32_t npe = pool.type(
            "Ljava/lang/NullPointerException;",
            "java/lang/NullPointerException");
        const std::uint32_t arith = pool.type(
            "Ljava/lang/ArithmeticException;",
            "java/lang/ArithmeticException");
        const std::uint32_t runtime = pool.type(
            "Ljava/lang/RuntimeException;", "java/lang/RuntimeException");
        pool.finish();
        if (runtime_first) {
            // Supertype first wins even though a subtype handler
            // follows (first match, as in DEX catch lists).
            add_try(prog, div_pc, handler1_pc, handler1_pc, runtime);
            add_try(prog, div_pc, handler1_pc, handler2_pc, arith);
        } else {
            // Non-matching type is skipped, subtype matches.
            add_try(prog, div_pc, handler1_pc, handler1_pc, npe);
            add_try(prog, div_pc, handler1_pc, handler2_pc, arith);
        }
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == (runtime_first ? 11 : 22));
        CHECK(jni.state.last_raised_class ==
              "java/lang/ArithmeticException");
        CHECK(jni.state.live_local_refs == 0);
    }

    // Try range is [start_pc, end_pc): a fault exactly at
    // end_pc is not caught by that entry.
    {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        push_const32(code, 0, 1);
        push_const32(code, 1, 0);
        const std::size_t div_pc = code.size();
        code.push_back(shld::opcode::DIV_I32);
        code.insert(code.end(), {0, 0, 1});
        push_const32(code, 0, -1);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::size_t handler_pc = code.size();
        code.push_back(shld::opcode::MOVE_EXC);
        code.push_back(2);
        push_const32(code, 0, 33);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto prog = make_single_method_program(3, 0, code, false);
        add_try(prog, 0, div_pc, handler_pc, kCatchAll);
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kJniException);
        CHECK(jni.env.ExceptionCheck() == JNI_TRUE);
        CHECK(jni.state.last_thrown_class ==
              "java/lang/ArithmeticException");
        jni.env.ExceptionClear();
        CHECK(jni.state.live_local_refs == 0);
    }

    // throw null -> NullPointerException; throw object ->
    // move-exception yields the identical object.
    {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::CONST_NULL);
        code.push_back(1);
        const std::size_t throw_pc = code.size();
        code.push_back(shld::opcode::THROW);
        code.push_back(1);
        push_const32(code, 0, -1);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::size_t handler_pc = code.size();
        code.push_back(shld::opcode::MOVE_EXC);
        code.push_back(2);
        push_const32(code, 0, 44);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto prog = make_single_method_program(3, 0, code, false);
        PoolBuilder pool(prog);
        const std::uint32_t npe = pool.type(
            "Ljava/lang/NullPointerException;",
            "java/lang/NullPointerException");
        pool.finish();
        add_try(prog, throw_pc, handler_pc, handler_pc, npe);
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 44);
        CHECK(jni.state.last_raised_class ==
              "java/lang/NullPointerException");
        CHECK(jni.state.live_local_refs == 0);
    }
    {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::NEW_INSTANCE);
        code.push_back(1);
        push_u32_le(code, 0);
        const std::size_t throw_pc = code.size();
        code.push_back(shld::opcode::THROW);
        code.push_back(1);
        push_const32(code, 0, 0);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::size_t handler_pc = code.size();
        code.push_back(shld::opcode::MOVE_EXC);
        code.push_back(2);
        const std::size_t if_pc = code.size();
        code.push_back(shld::opcode::IF_OBJ);
        code.insert(code.end(), {1, 2, shld::branch_condition::EQ});
        push_i32_le(code, 0);
        push_const32(code, 0, 0);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::size_t eq_pc = code.size();
        push_const32(code, 0, 1);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::int32_t rel = static_cast<std::int32_t>(eq_pc) -
                                 static_cast<std::int32_t>(if_pc);
        for (int i = 0; i < 4; ++i) {
            code[if_pc + 4 + i] =
                static_cast<std::uint8_t>((rel >> (8 * i)) & 0xff);
        }
        auto prog = make_single_method_program(3, 0, code, false);
        PoolBuilder pool(prog);
        pool.type("Lx/Boom;", "x/Boom");
        pool.finish();
        add_try(prog, throw_pc, handler_pc, handler_pc, kCatchAll);
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 1);
        CHECK(jni.state.live_local_refs == 0);
    }

    // Catch, rethrow, outer catch: same object both times.
    // Without the outer entry the rethrow propagates uncaught.
    for (bool outer : {true, false}) {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        push_const32(code, 0, 1);
        push_const32(code, 1, 0);
        const std::size_t div_pc = code.size();
        code.push_back(shld::opcode::DIV_I32);
        code.insert(code.end(), {0, 0, 1});
        push_const32(code, 0, -1);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::size_t inner_pc = code.size();
        code.push_back(shld::opcode::MOVE_EXC);
        code.push_back(2);
        const std::size_t rethrow_pc = code.size();
        code.push_back(shld::opcode::THROW);
        code.push_back(2);
        push_const32(code, 0, -2);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::size_t outer_pc = code.size();
        code.push_back(shld::opcode::MOVE_EXC);
        code.push_back(3);
        const std::size_t if_pc = code.size();
        code.push_back(shld::opcode::IF_OBJ);
        code.insert(code.end(), {2, 3, shld::branch_condition::EQ});
        push_i32_le(code, 0);
        push_const32(code, 0, 0);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::size_t eq_pc = code.size();
        push_const32(code, 0, 55);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::int32_t rel = static_cast<std::int32_t>(eq_pc) -
                                 static_cast<std::int32_t>(if_pc);
        for (int i = 0; i < 4; ++i) {
            code[if_pc + 4 + i] =
                static_cast<std::uint8_t>((rel >> (8 * i)) & 0xff);
        }
        auto prog = make_single_method_program(4, 0, code, false);
        add_try(prog, div_pc, inner_pc, inner_pc, kCatchAll);
        if (outer) {
            add_try(prog, rethrow_pc, outer_pc, outer_pc, kCatchAll);
            CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
                  shield::Status::kOk);
            CHECK(res.i32_value == 55);
            CHECK(jni.env.ExceptionCheck() == JNI_FALSE);
        } else {
            CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
                  shield::Status::kJniException);
            CHECK(jni.env.ExceptionCheck() == JNI_TRUE);
            CHECK(jni.state.last_thrown_class ==
                  "java/lang/ArithmeticException");
            CHECK(jni.state.last_thrown != nullptr);
            jni.env.ExceptionClear();
        }
        CHECK(jni.state.live_local_refs == 0);
    }
    return 0;
}

// Monitor semantics: reentrant enter/exit nesting, distinct
// objects tracked separately, null monitor is a
// NullPointerException, exiting a monitor not held is an
// IllegalMonitorStateException, an exception inside the block
// still allows the handler to exit, and returning while holding
// releases the monitor instead of leaking it.
int test_monitor_enter_exit_semantics() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;

    // enter a, enter a, enter b, exit b, exit a, exit a
    {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::NEW_INSTANCE);
        code.push_back(1);
        push_u32_le(code, 0);
        code.push_back(shld::opcode::NEW_INSTANCE);
        code.push_back(2);
        push_u32_le(code, 0);
        for (int reg : {1, 1, 2}) {
            code.push_back(shld::opcode::MONITOR_ENTER);
            code.push_back(static_cast<std::uint8_t>(reg));
        }
        for (int reg : {2, 1, 1}) {
            code.push_back(shld::opcode::MONITOR_EXIT);
            code.push_back(static_cast<std::uint8_t>(reg));
        }
        push_const32(code, 0, 1);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto prog = make_single_method_program(3, 0, code, false);
        PoolBuilder pool(prog);
        pool.type("Lx/Lock;", "x/Lock");
        pool.finish();
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(jni.state.monitor_enter_objects.size() == 3);
        CHECK(jni.state.monitor_exit_objects.size() == 3);
        CHECK(jni.state.monitor_enter_objects[0] ==
              jni.state.monitor_enter_objects[1]);
        CHECK(jni.state.monitor_enter_objects[2] !=
              jni.state.monitor_enter_objects[0]);
        CHECK(jni.state.monitor_exit_objects[0] ==
              jni.state.monitor_enter_objects[2]);
        for (const auto& kv : jni.state.monitor_depths) {
            CHECK(kv.second == 0);
        }
        CHECK(jni.state.live_local_refs == 0);
    }

    // Null monitor and unbalanced exit, both typed and caught.
    struct Case {
        bool null_monitor;
        const char* catch_name;
        const char* raised_class;
    };
    const Case cases[] = {
        {true, "java/lang/NullPointerException",
         "java/lang/NullPointerException"},
        {false, "java/lang/IllegalMonitorStateException",
         "java/lang/IllegalMonitorStateException"},
    };
    for (const Case& c : cases) {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        if (c.null_monitor) {
            code.push_back(shld::opcode::CONST_NULL);
            code.push_back(1);
        } else {
            code.push_back(shld::opcode::NEW_INSTANCE);
            code.push_back(1);
            push_u32_le(code, 0);
        }
        const std::size_t fault_pc = code.size();
        code.push_back(c.null_monitor ? shld::opcode::MONITOR_ENTER
                                      : shld::opcode::MONITOR_EXIT);
        code.push_back(1);
        push_const32(code, 0, -1);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::size_t handler_pc = code.size();
        code.push_back(shld::opcode::MOVE_EXC);
        code.push_back(2);
        push_const32(code, 0, 66);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto prog = make_single_method_program(3, 0, code, false);
        PoolBuilder pool(prog);
        pool.type("Lx/Lock;", "x/Lock");
        const std::string catch_desc =
            std::string("L") + c.catch_name + ";";
        const std::uint32_t catch_type =
            pool.type(catch_desc.c_str(), c.catch_name);
        pool.finish();
        add_try(prog, fault_pc, handler_pc, handler_pc, catch_type);
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 66);
        CHECK(jni.state.last_raised_class == c.raised_class);
        CHECK(jni.state.live_local_refs == 0);
    }

    // Exception inside the monitor: handler exits, depth ends 0.
    // Return while holding: cleanup exits exactly once.
    for (bool fault_inside : {true, false}) {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::NEW_INSTANCE);
        code.push_back(1);
        push_u32_le(code, 0);
        code.push_back(shld::opcode::MONITOR_ENTER);
        code.push_back(1);
        const std::size_t fault_pc = code.size();
        if (fault_inside) {
            push_const32(code, 2, 1);
            push_const32(code, 3, 0);
            code.push_back(shld::opcode::DIV_I32);
            code.insert(code.end(), {2, 2, 3});
            code.push_back(shld::opcode::MONITOR_EXIT);
            code.push_back(1);
            push_const32(code, 0, -1);
            code.push_back(shld::opcode::RETURN_32);
            code.push_back(0);
            const std::size_t handler_pc = code.size();
            code.push_back(shld::opcode::MOVE_EXC);
            code.push_back(4);
            code.push_back(shld::opcode::MONITOR_EXIT);
            code.push_back(1);
            push_const32(code, 0, 77);
            code.push_back(shld::opcode::RETURN_32);
            code.push_back(0);
            auto prog = make_single_method_program(5, 0, code, false);
            PoolBuilder pool(prog);
            pool.type("Lx/Lock;", "x/Lock");
            pool.finish();
            add_try(prog, fault_pc, handler_pc, handler_pc, kCatchAll);
            CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
                  shield::Status::kOk);
            CHECK(res.i32_value == 77);
        } else {
            push_const32(code, 0, 88);
            code.push_back(shld::opcode::RETURN_32);
            code.push_back(0);
            auto prog = make_single_method_program(2, 0, code, false);
            PoolBuilder pool(prog);
            pool.type("Lx/Lock;", "x/Lock");
            pool.finish();
            CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
                  shield::Status::kOk);
            CHECK(res.i32_value == 88);
        }
        CHECK(jni.state.monitor_enter_objects.size() == 1);
        CHECK(jni.state.monitor_exit_objects.size() == 1);
        CHECK(jni.state.monitor_exit_objects[0] ==
              jni.state.monitor_enter_objects[0]);
        for (const auto& kv : jni.state.monitor_depths) {
            CHECK(kv.second == 0);
        }
        CHECK(jni.state.live_local_refs == 0);
    }
    return 0;
}

// const-string identity: the same pool entry, two pool entries
// with equal text, and repeated execution all yield the
// identical interned object; different text yields a different
// object (JLS string literal interning).
int test_const_string_identity() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    shield::testing::MockJniHarness jni;

    // v1 = "alpha" (entry 0), v2 = "alpha" (entry 1),
    // v3 = "beta" (entry 2): mask bit0 v1==v2, bit1 v1!=v3.
    {
        std::vector<std::uint8_t> code;
        push_const32(code, 4, 0);
        for (int i = 0; i < 3; ++i) {
            code.push_back(shld::opcode::CONST_STR);
            code.push_back(static_cast<std::uint8_t>(1 + i));
            push_u32_le(code, static_cast<std::uint32_t>(i));
        }
        auto emit_if_or = [&](std::uint8_t a, std::uint8_t b,
                              std::uint8_t cond, std::int32_t bit) {
            const std::size_t if_pc = code.size();
            code.push_back(shld::opcode::IF_OBJ);
            code.insert(code.end(), {a, b, cond});
            push_i32_le(code, 0);
            push_const32(code, 5, bit);
            code.push_back(shld::opcode::OR_I32);
            code.insert(code.end(), {4, 4, 5});
            const std::size_t after = code.size();
            const std::int32_t rel = static_cast<std::int32_t>(after) -
                                     static_cast<std::int32_t>(if_pc);
            for (int i = 0; i < 4; ++i) {
                code[if_pc + 4 + i] =
                    static_cast<std::uint8_t>((rel >> (8 * i)) & 0xff);
            }
        };
        // Skip the OR when not identical / when identical.
        emit_if_or(1, 2, shld::branch_condition::NE, 1);
        emit_if_or(1, 3, shld::branch_condition::EQ, 2);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(4);
        auto prog = make_single_method_program(6, 0, code, false);
        PoolBuilder pool(prog);
        pool.string("alpha");
        pool.string("alpha");
        pool.string("beta");
        pool.finish();
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 3);
        CHECK(jni.state.live_local_refs == 0);
    }

    // Identity is stable across executions of the same literal.
    {
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::CONST_STR);
        code.push_back(0);
        push_u32_le(code, 0);
        code.push_back(shld::opcode::RETURN_OBJ);
        code.push_back(0);
        auto prog = make_single_method_program(1, 0, code, false);
        PoolBuilder pool(prog);
        pool.string("alpha");
        pool.finish();
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        jobject first = res.obj_value;
        CHECK(first != nullptr);
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.obj_value == first);
        jni.env.DeleteLocalRef(first);
        jni.env.DeleteLocalRef(res.obj_value);
        CHECK(jni.state.live_local_refs == 0);
    }
    return 0;
}

// Boolean normalization on every path that crosses the JNI
// boundary: array get/put, field get/put (static and instance),
// invoke argument and invoke return for the instance forms
// (invoke-static return is covered earlier). A non-canonical
// jboolean keeps only its low bit.
int test_boolean_normalization_all_paths() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;

    // aput-boolean raw 2 -> aget 0; raw 3 -> aget 1; and a
    // non-canonical byte already in the array reads back masked.
    {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        push_const32(code, 1, 2);
        code.push_back(shld::opcode::NEW_ARRAY);
        code.insert(code.end(), {0, 1});
        push_u32_le(code, 0);                           // [Z
        push_const32(code, 2, 2);
        push_const32(code, 3, 0);
        code.push_back(shld::opcode::APUT);
        code.insert(code.end(), {shld::value_kind::BOOL, 2, 0, 3});
        push_const32(code, 2, 3);
        push_const32(code, 3, 1);
        code.push_back(shld::opcode::APUT);
        code.insert(code.end(), {shld::value_kind::BOOL, 2, 0, 3});
        push_const32(code, 3, 0);
        code.push_back(shld::opcode::AGET);
        code.insert(code.end(), {shld::value_kind::BOOL, 4, 0, 3});
        push_const32(code, 3, 1);
        code.push_back(shld::opcode::AGET);
        code.insert(code.end(), {shld::value_kind::BOOL, 5, 0, 3});
        code.push_back(shld::opcode::ADD_I32);
        code.insert(code.end(), {4, 4, 5});
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(4);
        auto prog = make_single_method_program(6, 0, code, false);
        PoolBuilder pool(prog);
        pool.type("[Z", "[Z");
        pool.finish();
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 1);  // 0 + 1
        CHECK(jni.state.live_local_refs == 0);
    }

    // Field get returns 2/3 -> 0/1; field put of raw 2/3 hands
    // JNI 0/1. Static and instance forms.
    for (bool is_static : {true, false}) {
        shield::testing::MockJniHarness jni;
        static jboolean field_value = 2;
        static jboolean captured_put = 0xff;
        field_value = 2;
        captured_put = 0xff;
        jni.jni_table.GetStaticBooleanField =
            [](JNIEnv*, jclass, jfieldID) -> jboolean {
            return field_value;
        };
        jni.jni_table.GetBooleanField =
            [](JNIEnv*, jobject, jfieldID) -> jboolean {
            return field_value;
        };
        jni.jni_table.SetStaticBooleanField =
            [](JNIEnv*, jclass, jfieldID, jboolean v) {
            captured_put = v;
        };
        jni.jni_table.SetBooleanField =
            [](JNIEnv*, jobject, jfieldID, jboolean v) {
            captured_put = v;
        };
        std::vector<std::uint8_t> code;
        if (!is_static) {
            code.push_back(shld::opcode::NEW_INSTANCE);
            code.push_back(1);
            push_u32_le(code, 0);
        }
        // get -> v0; put raw 3; return v0
        code.push_back(is_static ? shld::opcode::SGET
                                 : shld::opcode::IGET);
        code.push_back(0);
        if (!is_static) code.push_back(1);
        push_u32_le(code, 0);
        code.push_back(shld::value_kind::BOOL);
        push_const32(code, 2, 3);
        code.push_back(is_static ? shld::opcode::SPUT
                                 : shld::opcode::IPUT);
        code.push_back(2);
        if (!is_static) code.push_back(1);
        push_u32_le(code, 0);
        code.push_back(shld::value_kind::BOOL);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto prog = make_single_method_program(3, 0, code, false);
        PoolBuilder pool(prog);
        const std::uint32_t owner = pool.type("Lx/Flags;", "x/Flags");
        pool.field(owner, "on", "Z", is_static ? 0x0001 : 0x0000,
                   shld::value_kind::BOOL);
        pool.finish();
        field_value = 2;
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 0);
        CHECK(captured_put == JNI_TRUE);
        field_value = 3;
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 1);
        CHECK(jni.state.live_local_refs == 0);
    }

    // Invoke return (virtual/direct/interface) 2/3 -> 0/1 and
    // invoke argument raw 2 -> JNI_FALSE.
    const std::uint8_t ops[] = {shld::opcode::INVOKE_VIRTUAL,
                                shld::opcode::INVOKE_DIRECT,
                                shld::opcode::INVOKE_INTERFACE};
    for (std::uint8_t op : ops) {
        shield::testing::MockJniHarness jni;
        static jboolean ret_bool = 2;
        static jboolean seen_arg = 0xff;
        ret_bool = 2;
        seen_arg = 0xff;
        jni.jni_table.CallBooleanMethodA =
            [](JNIEnv*, jobject, jmethodID,
               const jvalue* args) -> jboolean {
            seen_arg = args[0].z;
            return ret_bool;
        };
        jni.jni_table.CallNonvirtualBooleanMethodA =
            [](JNIEnv*, jobject, jclass, jmethodID,
               const jvalue* args) -> jboolean {
            seen_arg = args[0].z;
            return ret_bool;
        };
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::NEW_INSTANCE);
        code.push_back(1);
        push_u32_le(code, 0);
        push_const32(code, 2, 2);                       // raw boolean
        push_invoke(code, op, 0, {1, 2});
        code.push_back(shld::opcode::MOVE_RESULT_32);
        code.push_back(0);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto prog = make_single_method_program(3, 0, code, false);
        PoolBuilder pool(prog);
        const std::uint32_t owner = pool.type("Lx/Flags;", "x/Flags");
        pool.method(owner, "flip", "(Z)Z",
                    op == shld::opcode::INVOKE_INTERFACE ? 0x0004 : 0,
                    shld::value_kind::BOOL, {shld::value_kind::BOOL});
        pool.finish();
        ret_bool = 2;
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 0);
        CHECK(seen_arg == JNI_FALSE);
        ret_bool = 3;
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 1);
        CHECK(jni.state.live_local_refs == 0);
    }
    return 0;
}

// Float/double bit patterns: signed zeros, infinities, NaN
// production and comparison bias (cmpl/cmpg), saturating
// float-to-integral casts, rounding on narrowing, and exact
// payload preservation through array storage. NaN sign and
// payload of arithmetic results are unspecified in JVMS, so
// those are checked by class, not by exact bits.
int test_float_double_bit_patterns() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    auto is_nan32 = [](std::uint32_t bits) {
        return (bits & 0x7f800000u) == 0x7f800000u &&
               (bits & 0x007fffffu) != 0;
    };
    auto is_nan64 = [](std::uint64_t bits) {
        return (bits & 0x7ff0000000000000ull) ==
                   0x7ff0000000000000ull &&
               (bits & 0x000fffffffffffffull) != 0;
    };

    // Binary float ops on exact bit patterns.
    struct BinCase {
        std::uint8_t op;
        std::uint32_t a;
        std::uint32_t b;
        std::uint32_t expected;  // ignored when expect_nan
        bool expect_nan;
    };
    const std::uint32_t kPosZero = 0x00000000u;
    const std::uint32_t kNegZero = 0x80000000u;
    const std::uint32_t kPosInf = 0x7f800000u;
    const std::uint32_t kNegInf = 0xff800000u;
    const std::uint32_t kOne = 0x3f800000u;
    const std::uint32_t kNegOne = 0xbf800000u;
    const BinCase bin_cases[] = {
        {shld::opcode::ADD_F32, kNegZero, kNegZero, kNegZero, false},
        {shld::opcode::ADD_F32, kNegZero, kPosZero, kPosZero, false},
        {shld::opcode::SUB_F32, kPosZero, kPosZero, kPosZero, false},
        {shld::opcode::MUL_F32, kNegZero, kOne, kNegZero, false},
        {shld::opcode::DIV_F32, kOne, kPosZero, kPosInf, false},
        {shld::opcode::DIV_F32, kNegOne, kPosZero, kNegInf, false},
        {shld::opcode::DIV_F32, kOne, kNegZero, kNegInf, false},
        {shld::opcode::ADD_F32, kPosInf, kNegInf, 0, true},
        {shld::opcode::DIV_F32, kPosZero, kPosZero, 0, true},
        {shld::opcode::MUL_F32, kPosInf, kPosZero, 0, true},
        // -5.5f rem 2.0f == -1.5f (truncating remainder)
        {shld::opcode::REM_F32, 0xc0b00000u, 0x40000000u, 0xbfc00000u,
         false},
        {shld::opcode::REM_F32, 0x40b00000u, 0xc0000000u, 0x3fc00000u,
         false},
    };
    for (const BinCase& c : bin_cases) {
        std::vector<std::uint8_t> code;
        push_const32(code, 0, static_cast<std::int32_t>(c.a));
        push_const32(code, 1, static_cast<std::int32_t>(c.b));
        code.push_back(c.op);
        code.insert(code.end(), {2, 0, 1});
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(2);
        auto prog = make_single_method_program(3, 0, code, false);
        CHECK(interp.execute(prog, 0, nullptr, 0, res) ==
              shield::Status::kOk);
        const std::uint32_t bits =
            static_cast<std::uint32_t>(res.i32_value);
        if (c.expect_nan) {
            CHECK(is_nan32(bits));
        } else {
            CHECK(bits == c.expected);
        }
    }

    // Double division by signed zero and NaN production.
    {
        std::vector<std::uint8_t> code;
        push_const64(code, 0, 0x3ff0000000000000ull);   // 1.0
        push_const64(code, 1, 0x8000000000000000ull);   // -0.0
        code.push_back(shld::opcode::DIV_F64);
        code.insert(code.end(), {2, 0, 1});
        code.push_back(shld::opcode::RETURN_64);
        code.push_back(2);
        auto prog = make_single_method_program(3, 0, code, false);
        CHECK(interp.execute(prog, 0, nullptr, 0, res) ==
              shield::Status::kOk);
        CHECK(static_cast<std::uint64_t>(res.i64_value) ==
              0xfff0000000000000ull);                   // -inf
    }
    {
        std::vector<std::uint8_t> code;
        push_const64(code, 0, 0x7ff0000000000000ull);   // +inf
        push_const64(code, 1, 0x7ff0000000000000ull);
        code.push_back(shld::opcode::SUB_F64);
        code.insert(code.end(), {2, 0, 1});
        code.push_back(shld::opcode::RETURN_64);
        code.push_back(2);
        auto prog = make_single_method_program(3, 0, code, false);
        CHECK(interp.execute(prog, 0, nullptr, 0, res) ==
              shield::Status::kOk);
        CHECK(is_nan64(static_cast<std::uint64_t>(res.i64_value)));
    }

    // cmp-float/double bias with NaN on either side, signed
    // zeros equal, infinity above the largest finite value.
    struct CmpCase {
        std::uint8_t kind;
        std::uint64_t a;
        std::uint64_t b;
        bool wide;
        std::int32_t expected;
    };
    const CmpCase cmp_cases[] = {
        {shld::cmp_kind::FLOAT_GT, 0x7fc00000u, kOne, false, 1},
        {shld::cmp_kind::FLOAT_LT, 0x7fc00000u, kOne, false, -1},
        {shld::cmp_kind::FLOAT_GT, kOne, 0xffc00000u, false, 1},
        {shld::cmp_kind::FLOAT_LT, kOne, 0xffc00000u, false, -1},
        {shld::cmp_kind::FLOAT_GT, kNegZero, kPosZero, false, 0},
        {shld::cmp_kind::FLOAT_LT, kNegZero, kPosZero, false, 0},
        {shld::cmp_kind::FLOAT_GT, kPosInf, 0x7f7fffffu, false, 1},
        {shld::cmp_kind::DOUBLE_GT, 0x7ff8000000000000ull,
         0x3ff0000000000000ull, true, 1},
        {shld::cmp_kind::DOUBLE_LT, 0x7ff8000000000000ull,
         0x3ff0000000000000ull, true, -1},
        {shld::cmp_kind::DOUBLE_GT, 0x8000000000000000ull, 0, true,
         0},
        {shld::cmp_kind::LONG, 0xffffffffffffffffull, 0, true, -1},
        {shld::cmp_kind::LONG, 0x7fffffffffffffffull,
         0x8000000000000000ull, true, 1},
    };
    for (const CmpCase& c : cmp_cases) {
        std::vector<std::uint8_t> code;
        if (c.wide) {
            push_const64(code, 0, c.a);
            push_const64(code, 1, c.b);
        } else {
            push_const32(code, 0, static_cast<std::int32_t>(c.a));
            push_const32(code, 1, static_cast<std::int32_t>(c.b));
        }
        code.push_back(shld::opcode::CMP_WIDE);
        code.insert(code.end(), {2, 0, 1, c.kind});
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(2);
        auto prog = make_single_method_program(3, 0, code, false);
        CHECK(interp.execute(prog, 0, nullptr, 0, res) ==
              shield::Status::kOk);
        CHECK(res.i32_value == c.expected);
    }

    // Saturating and rounding casts.
    struct CastCase {
        std::uint8_t sub;
        std::uint64_t in;
        bool wide_in;
        std::uint64_t expected;
        bool wide_out;
        bool expect_nan32;
    };
    const CastCase cast_cases[] = {
        {shld::cast_op::FLOAT_TO_INT, kPosInf, false, 0x7fffffffu,
         false, false},
        {shld::cast_op::FLOAT_TO_INT, kNegInf, false, 0x80000000u,
         false, false},
        {shld::cast_op::DOUBLE_TO_LONG, 0x7ff0000000000000ull, true,
         0x7fffffffffffffffull, true, false},
        {shld::cast_op::DOUBLE_TO_LONG, 0xfff0000000000000ull, true,
         0x8000000000000000ull, true, false},
        {shld::cast_op::DOUBLE_TO_LONG, 0x7ff8000000000000ull, true,
         0, true, false},
        // 1e300 narrows to +inf; -1e300 to -inf.
        {shld::cast_op::DOUBLE_TO_FLOAT, 0x7e37e43c8800759cull, true,
         kPosInf, false, false},
        {shld::cast_op::DOUBLE_TO_FLOAT, 0xfe37e43c8800759cull, true,
         kNegInf, false, false},
        // NaN stays NaN through narrowing and widening.
        {shld::cast_op::DOUBLE_TO_FLOAT, 0x7ff8000000000001ull, true,
         0, false, true},
        // 16777217 rounds to 16777216f (ties-to-even spacing 2).
        {shld::cast_op::INT_TO_FLOAT, 16777217u, false, 0x4b800000u,
         false, false},
        // -0.0f widens to -0.0; checked via wide_out bits below.
        {shld::cast_op::FLOAT_TO_DOUBLE, kNegZero, false,
         0x8000000000000000ull, true, false},
        // Truncation toward zero: -1.5f -> -1.
        {shld::cast_op::FLOAT_TO_INT, 0xbfc00000u, false, 0xffffffffu,
         false, false},
    };
    for (const CastCase& c : cast_cases) {
        std::vector<std::uint8_t> code;
        if (c.wide_in) {
            push_const64(code, 0, c.in);
        } else {
            push_const32(code, 0, static_cast<std::int32_t>(c.in));
        }
        code.push_back(shld::opcode::CAST_NUM);
        code.insert(code.end(), {1, 0, c.sub});
        code.push_back(c.wide_out ? shld::opcode::RETURN_64
                                  : shld::opcode::RETURN_32);
        code.push_back(1);
        auto prog = make_single_method_program(2, 0, code, false);
        CHECK(interp.execute(prog, 0, nullptr, 0, res) ==
              shield::Status::kOk);
        if (c.expect_nan32) {
            CHECK(is_nan32(static_cast<std::uint32_t>(res.i32_value)));
        } else if (c.wide_out) {
            CHECK(static_cast<std::uint64_t>(res.i64_value) ==
                  c.expected);
        } else {
            CHECK(static_cast<std::uint32_t>(res.i32_value) ==
                  static_cast<std::uint32_t>(c.expected));
        }
    }

    // Negation flips only the sign bit for zero and infinity.
    for (std::uint32_t in : {kPosZero, kNegZero, kPosInf, kNegInf}) {
        std::vector<std::uint8_t> code;
        push_const32(code, 0, static_cast<std::int32_t>(in));
        code.push_back(shld::opcode::UNARY_OP);
        code.insert(code.end(), {1, 0, shld::unary_op::NEG_FLOAT});
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(1);
        auto prog = make_single_method_program(2, 0, code, false);
        CHECK(interp.execute(prog, 0, nullptr, 0, res) ==
              shield::Status::kOk);
        CHECK(static_cast<std::uint32_t>(res.i32_value) ==
              (in ^ 0x80000000u));
    }

    // NaN payloads survive array storage exactly (region copy),
    // for both float and double components.
    {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        push_const32(code, 1, 1);
        code.push_back(shld::opcode::NEW_ARRAY);
        code.insert(code.end(), {0, 1});
        push_u32_le(code, 0);                           // [F
        push_const32(code, 2, 0x7fc00001);
        push_const32(code, 3, 0);
        code.push_back(shld::opcode::APUT);
        code.insert(code.end(), {shld::value_kind::INT, 2, 0, 3});
        push_const32(code, 2, 0);
        code.push_back(shld::opcode::AGET);
        code.insert(code.end(), {shld::value_kind::INT, 2, 0, 3});
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(2);
        auto prog = make_single_method_program(4, 0, code, false);
        PoolBuilder pool(prog);
        pool.type("[F", "[F");
        pool.finish();
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(static_cast<std::uint32_t>(res.i32_value) ==
              0x7fc00001u);
        CHECK(jni.state.live_local_refs == 0);
    }
    {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        push_const32(code, 1, 1);
        code.push_back(shld::opcode::NEW_ARRAY);
        code.insert(code.end(), {0, 1});
        push_u32_le(code, 0);                           // [D
        push_const64(code, 2, 0x7ff8000000000001ull);
        push_const32(code, 3, 0);
        code.push_back(shld::opcode::APUT);
        code.insert(code.end(), {shld::value_kind::LONG, 2, 0, 3});
        push_const64(code, 2, 0);
        code.push_back(shld::opcode::AGET);
        code.insert(code.end(), {shld::value_kind::LONG, 2, 0, 3});
        code.push_back(shld::opcode::RETURN_64);
        code.push_back(2);
        auto prog = make_single_method_program(4, 0, code, false);
        PoolBuilder pool(prog);
        pool.type("[D", "[D");
        pool.finish();
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(static_cast<std::uint64_t>(res.i64_value) ==
              0x7ff8000000000001ull);
        CHECK(jni.state.live_local_refs == 0);
    }
    return 0;
}



// Recursion re-entry state for the depth-guard test: the mock
// CallStaticIntMethodA is a plain function pointer, so the
// interpreter/program travel through these globals.
shield::VmpInterpreter* g_recurse_interp = nullptr;
shield::container::VmpProgram* g_recurse_prog = nullptr;
int g_recurse_calls = 0;

int test_ref_slot_array_cache_and_depth_guard() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;

    // int[64] created in-method, then 100 iterations of
    // MOVE_OBJ + ARRAY_LEN + AGET + APUT through the moved
    // register. The RefSlot cache must make the whole loop
    // free of NewLocalRef / GetArrayLength / IsInstanceOf.
    {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        // v0 array, v1 moved, v2 len, v3 index, v4 value,
        // v5 counter, v6 const 64
        push_const32(code, 6, 64);
        code.push_back(shld::opcode::NEW_ARRAY);
        code.push_back(0); code.push_back(6);
        push_u32_le(code, 0);  // type 0: [I
        push_const32(code, 3, 0);
        push_const32(code, 5, 100);
        const std::size_t loop_pc = code.size();
        code.push_back(shld::opcode::MOVE_OBJ);
        code.insert(code.end(), {1, 0});
        code.push_back(shld::opcode::ARRAY_LEN);
        code.insert(code.end(), {2, 1});
        code.push_back(shld::opcode::AGET);
        code.insert(code.end(), {shld::value_kind::INT, 4, 1, 3});
        code.push_back(shld::opcode::BIN_I32_IMM);
        code.insert(code.end(), {4, 4});
        push_i32_le(code, 1);
        code.insert(code.end(), {shld::bin_op::ADD, 0});
        code.push_back(shld::opcode::APUT);
        code.insert(code.end(), {shld::value_kind::INT, 4, 1, 3});
        code.push_back(shld::opcode::BIN_I32_IMM);
        code.insert(code.end(), {3, 3});
        push_i32_le(code, 1);
        code.insert(code.end(), {shld::bin_op::ADD, 0});
        code.push_back(shld::opcode::BIN_I32_IMM);
        code.insert(code.end(), {3, 3});
        push_i32_le(code, 63);
        code.insert(code.end(), {shld::bin_op::AND, 0});
        code.push_back(shld::opcode::BIN_I32_IMM);
        code.insert(code.end(), {5, 5});
        push_i32_le(code, 1);
        code.insert(code.end(), {shld::bin_op::SUB, 0});
        code.push_back(shld::opcode::IF_I32Z);
        code.push_back(5);
        code.push_back(shld::branch_condition::EQ);
        const std::size_t if_rel_pos = code.size();
        push_i32_le(code, 0);  // patched to RETURN_OBJ below
        code.push_back(shld::opcode::GOTO);
        push_i32_le(code, static_cast<std::int32_t>(loop_pc) -
                              static_cast<std::int32_t>(code.size() - 1));
        const std::size_t ret_pc = code.size();
        // Drop the moved alias so the array slot is exclusively
        // owned and RETURN_OBJ transfers it with no JNI call.
        code.push_back(shld::opcode::CONST_NULL);
        code.push_back(1);
        code.push_back(shld::opcode::RETURN_OBJ);
        code.push_back(0);
        const std::int32_t if_rel =
            static_cast<std::int32_t>(ret_pc) -
            static_cast<std::int32_t>(if_rel_pos - 3);
        for (int i = 0; i < 4; ++i) {
            code[if_rel_pos + i] =
                static_cast<std::uint8_t>((if_rel >> (8 * i)) & 0xff);
        }
        auto prog = make_single_method_program(7, 0, code, false);
        prog.methods.methods[0].ret_kind = shld::value_kind::OBJ;
        PoolBuilder pool(prog);
        pool.type("[I", "[I");
        pool.finish();

        const std::size_t created0 = jni.state.total_local_refs_created;
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.obj_value != nullptr);
        // Only NEW_ARRAY minted a local reference; MOVE_OBJ and
        // RETURN_OBJ transferred/shared the slot for free.
        CHECK(jni.state.total_local_refs_created - created0 == 1);
        CHECK(jni.state.get_array_length_calls == 0);
        CHECK(jni.state.is_instance_of_calls == 0);
        jni.env.DeleteLocalRef(res.obj_value);
        CHECK(jni.state.live_local_refs == 0);
    }

    // Externally supplied int[] parameter: length and component
    // kind are probed exactly once, then cached in the slot
    // shared by MOVE_OBJ.
    {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        // v0 moved, v1 len, v2 index, v3 value, v4 counter,
        // v5 array parameter (ins_size 1, static)
        code.push_back(shld::opcode::MOVE_OBJ);
        code.insert(code.end(), {0, 5});
        push_const32(code, 2, 0);
        push_const32(code, 4, 100);
        const std::size_t loop_pc = code.size();
        code.push_back(shld::opcode::ARRAY_LEN);
        code.insert(code.end(), {1, 0});
        code.push_back(shld::opcode::AGET);
        code.insert(code.end(), {shld::value_kind::INT, 3, 0, 2});
        code.push_back(shld::opcode::BIN_I32_IMM);
        code.insert(code.end(), {3, 3});
        push_i32_le(code, 1);
        code.insert(code.end(), {shld::bin_op::ADD, 0});
        code.push_back(shld::opcode::APUT);
        code.insert(code.end(), {shld::value_kind::INT, 3, 0, 2});
        code.push_back(shld::opcode::BIN_I32_IMM);
        code.insert(code.end(), {2, 2});
        push_i32_le(code, 1);
        code.insert(code.end(), {shld::bin_op::ADD, 0});
        code.push_back(shld::opcode::BIN_I32_IMM);
        code.insert(code.end(), {2, 2});
        push_i32_le(code, 63);
        code.insert(code.end(), {shld::bin_op::AND, 0});
        code.push_back(shld::opcode::BIN_I32_IMM);
        code.insert(code.end(), {4, 4});
        push_i32_le(code, 1);
        code.insert(code.end(), {shld::bin_op::SUB, 0});
        code.push_back(shld::opcode::IF_I32Z);
        code.push_back(4);
        code.push_back(shld::branch_condition::EQ);
        const std::size_t if_rel_pos = code.size();
        push_i32_le(code, 0);
        code.push_back(shld::opcode::GOTO);
        push_i32_le(code, static_cast<std::int32_t>(loop_pc) -
                              static_cast<std::int32_t>(code.size() - 1));
        const std::size_t ret_pc = code.size();
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(1);
        const std::int32_t if_rel =
            static_cast<std::int32_t>(ret_pc) -
            static_cast<std::int32_t>(if_rel_pos - 3);
        for (int i = 0; i < 4; ++i) {
            code[if_rel_pos + i] =
                static_cast<std::uint8_t>((if_rel >> (8 * i)) & 0xff);
        }
        auto prog = make_single_method_program(6, 1, code, false);
        prog.methods.methods[0].param_count = 1;
        prog.methods.param_kinds = {shld::value_kind::OBJ};
        PoolBuilder pool(prog);
        pool.type("[I", "[I");
        pool.finish();

        jobject array = jni.jni_table.NewIntArray(&jni.env, 64);
        jobjectArray args = jni.make_object_array({array});
        // Warm the process-wide [F class resolution cache so the
        // measured run counts only per-frame probing.
        CHECK(interp.execute_jni(&jni.env, prog, 0, nullptr, args, res) ==
              shield::Status::kOk);
        const std::size_t created0 = jni.state.total_local_refs_created;
        const std::size_t len0 = jni.state.get_array_length_calls;
        const std::size_t inst0 = jni.state.is_instance_of_calls;
        CHECK(interp.execute_jni(&jni.env, prog, 0, nullptr, args, res) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 64);
        // One probe of the parameter array (plus the entry
        // path's argument-array length check), then cached.
        CHECK(jni.state.get_array_length_calls - len0 == 2);
        CHECK(jni.state.is_instance_of_calls - inst0 == 1);
        // Only the argument element reference was minted.
        CHECK(jni.state.total_local_refs_created - created0 == 1);
        jni.env.DeleteLocalRef(array);
        CHECK(jni.state.live_local_refs == 0);
    }

    // VMP -> Java -> VMP recursion: the 129th frame raises
    // StackOverflowError; 128 frames run normally.
    {
        shield::testing::MockJniHarness jni;
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::INVOKE_STATIC);
        push_u32_le(code, 0);  // pool method 0
        code.push_back(0);     // argc
        code.push_back(shld::opcode::MOVE_RESULT_32);
        code.push_back(0);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto prog = make_single_method_program(1, 0, code, false);
        PoolBuilder pool(prog);
        const std::uint32_t owner = pool.type("Lx/A;", "x/A");
        pool.method(owner, "recurse", "()I", 0x0001,
                    shld::value_kind::INT, {});
        pool.finish();

        g_recurse_interp = &interp;
        g_recurse_prog = &prog;
        g_recurse_calls = 0;
        jni.jni_table.CallStaticIntMethodA =
            [](JNIEnv* env, jclass, jmethodID, const jvalue*) -> jint {
            ++g_recurse_calls;
            shield::ExecuteResult inner;
            const shield::Status st = g_recurse_interp->execute_jni(
                env, *g_recurse_prog, 0, nullptr, nullptr, inner);
            return st == shield::Status::kOk ? inner.i32_value : 0;
        };
        const std::size_t live0 = jni.state.live_local_refs;
        CHECK(interp.execute_jni(&jni.env, prog, 0, nullptr, nullptr,
                                 res) == shield::Status::kJniException);
        CHECK(g_recurse_calls ==
              static_cast<int>(shield::kMaxVmpCallDepth));
        CHECK(jni.state.last_thrown_class ==
              "java/lang/StackOverflowError");
        jni.env.ExceptionClear();
        CHECK(jni.state.live_local_refs == live0);
        g_recurse_interp = nullptr;
        g_recurse_prog = nullptr;
    }
    return 0;
}


int test_verified_switch_binary_search_and_computed_goto() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    // switch (v2) over 32 ascending keys i*3 -> return 1000+i;
    // default -> return -1. v2 is the parameter, v1 scratch.
    std::vector<std::uint8_t> code;
    std::vector<std::size_t> opcode_positions;
    opcode_positions.push_back(code.size());
    code.push_back(shld::opcode::SWITCH);
    code.push_back(2);
    push_u32_le(code, 32);
    const std::size_t switch_size = 10 + 32 * 8;
    for (int i = 0; i < 32; ++i) {
        push_i32_le(code, i * 3);
        push_i32_le(code, static_cast<std::int32_t>(switch_size + i * 8));
    }
    push_i32_le(code, static_cast<std::int32_t>(switch_size + 32 * 8));
    for (int i = 0; i < 32; ++i) {
        opcode_positions.push_back(code.size());
        push_const32(code, 1, 1000 + i);
        opcode_positions.push_back(code.size());
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(1);
    }
    opcode_positions.push_back(code.size());
    push_const32(code, 1, -1);
    opcode_positions.push_back(code.size());
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(1);

    const struct { std::int32_t key; std::int32_t expected; } cases[] = {
        {0, 1000}, {45, 1015}, {93, 1031}, {46, -1}, {-5, -1}, {94, -1},
    };
    // Identity ISA, verified: binary search + computed goto.
    {
        auto prog = make_single_method_program(3, 1, code, false);
        CHECK(shield::container::verify_vmp_method(
                  prog.isa, prog.pools, prog.methods,
                  prog.methods.methods[0]) == shield::Status::kOk);
        CHECK(prog.methods.methods[0].verified);
        for (const auto& c : cases) {
            CHECK(interp.execute(prog, 0, &c.key, 1, res) ==
                  shield::Status::kOk);
            CHECK(res.i32_value == c.expected);
        }
        // Checked path (linear search) agrees on every case.
        prog.methods.methods[0].verified = false;
        for (const auto& c : cases) {
            CHECK(interp.execute(prog, 0, &c.key, 1, res) ==
                  shield::Status::kOk);
            CHECK(res.i32_value == c.expected);
        }
    }
    // Permuted wire opcodes, verified: the dispatch table maps
    // wire bytes straight to handlers.
    {
        auto prog = make_single_method_program(3, 1, code, false);
        for (std::size_t i = 0; i < 256; ++i) {
            prog.isa.decode_table[(i + 37u) & 0xffu] =
                static_cast<std::uint8_t>(i);
        }
        for (const std::size_t pos : opcode_positions) {
            prog.methods.code_blob[pos] = static_cast<std::uint8_t>(
                (prog.methods.code_blob[pos] + 37u) & 0xffu);
        }
        CHECK(shield::container::verify_vmp_method(
                  prog.isa, prog.pools, prog.methods,
                  prog.methods.methods[0]) == shield::Status::kOk);
        for (const auto& c : cases) {
            CHECK(interp.execute(prog, 0, &c.key, 1, res) ==
                  shield::Status::kOk);
            CHECK(res.i32_value == c.expected);
        }
    }
    return 0;
}

int test_frame_arena_stability_and_ref_slots() {
    auto& arena = shield::runtime::VmpFrameArena::thread_local_instance();
    arena.restore(shield::runtime::VmpFrameArena::Checkpoint{});
    const auto cp0 = arena.checkpoint();
    shield::VReg* parent_regs = arena.alloc_regs(16);
    CHECK(parent_regs != nullptr);
    parent_regs[3].set_i32(0x12345678);
    CHECK(parent_regs[3].ref_slot == 0xFFFFu);

    // Force allocation past one 4096-slot chunk; the parent
    // slice must not move (chunks are never reallocated).
    std::vector<shield::VReg*> nested;
    for (int i = 0; i < 300; ++i) {
        shield::VReg* slice = arena.alloc_regs(32);
        CHECK(slice != nullptr);
        slice[0].set_i32(i);
        nested.push_back(slice);
    }
    CHECK(parent_regs[3].as_i32() == 0x12345678);
    CHECK(nested[299][0].as_i32() == 299);

    shield::runtime::RefSlot* refs = arena.alloc_refs(8);
    CHECK(refs != nullptr);
    CHECK(refs[0].local_ref == nullptr);
    CHECK(refs[0].pin_count == 0);
    CHECK(refs[0].array_len == -1);
    CHECK(refs[0].array_elem_kind == 0xFFu);
    refs[0].pin_count = 2;
    refs[0].array_len = 42;
    CHECK(refs[0].array_len == 42);

    // An oversize request gets a dedicated chunk and still
    // leaves earlier slices untouched.
    shield::VReg* big = arena.alloc_regs(8192);
    CHECK(big != nullptr);
    big[8191].set_i32(7);
    CHECK(parent_regs[3].as_i32() == 0x12345678);

    arena.restore(cp0);
    // Outermost exit trims the high-water chunks back to the
    // retained prefix instead of pinning them per thread.
    CHECK(arena.retained_reg_chunks() <=
          shield::runtime::VmpFrameArena::kRetainedRegChunks);
    CHECK(arena.retained_ref_chunks() <=
          shield::runtime::VmpFrameArena::kRetainedRefChunks);
    shield::VReg* reused = arena.alloc_regs(16);
    CHECK(reused == parent_regs);
    CHECK(reused[3].as_i32() == 0);  // slices are zero-initialized
    arena.restore(cp0);
    // Allocation past the retained prefix still works after a
    // trim (chunks regrow on demand).
    shield::VReg* regrown = arena.alloc_regs(20000);
    CHECK(regrown != nullptr);
    regrown[19999].set_i32(9);
    CHECK(regrown[19999].as_i32() == 9);
    arena.restore(cp0);
    CHECK(arena.retained_reg_chunks() <=
          shield::runtime::VmpFrameArena::kRetainedRegChunks);
    return 0;
}


// ---- VMP -> VMP direct dispatch fixtures ----
// Hand-built programs with identity ISA, a small pool, and a
// dispatch table, mirroring what the host emitter produces.
struct DispatchFixture {
    shield::container::VmpProgram prog;
    std::vector<std::uint8_t> blob;
    std::vector<std::uint8_t> pool_param_kinds;

    DispatchFixture() {
        for (std::size_t i = 0; i < 256; ++i) {
            prog.isa.decode_table[i] = static_cast<std::uint8_t>(i);
        }
    }

    std::uint32_t add_string(const char* text) {
        shield::container::PoolStringEntry entry;
        entry.blob_off = static_cast<std::uint32_t>(blob.size());
        entry.byte_len = static_cast<std::uint32_t>(std::strlen(text));
        prog.pools.strings.push_back(entry);
        blob.insert(blob.end(), text, text + entry.byte_len + 1);
        return static_cast<std::uint32_t>(prog.pools.strings.size() - 1);
    }

    std::uint32_t add_type(const char* descriptor) {
        std::string findclass = descriptor;
        if (findclass.size() > 2 && findclass.front() == 'L' &&
            findclass.back() == ';') {
            findclass = findclass.substr(1, findclass.size() - 2);
        }
        shield::container::PoolTypeEntry entry;
        entry.desc_str_idx = add_string(descriptor);
        entry.findclass_str_idx = add_string(findclass.c_str());
        prog.pools.types.push_back(entry);
        return static_cast<std::uint32_t>(prog.pools.types.size() - 1);
    }

    std::uint32_t add_pool_method(std::uint32_t owner, const char* name,
                                  const char* desc, std::uint16_t flags,
                                  std::uint32_t dispatch_idx_plus_1) {
        shield::container::PoolMethodEntry method;
        method.owner_type_idx = owner;
        method.name_str_idx = add_string(name);
        method.desc_str_idx = add_string(desc);
        method.param_kinds_rel_off =
            static_cast<std::uint32_t>(pool_param_kinds.size());
        method.flags = flags;
        method.ret_kind = shld::value_kind::INT;
        method.param_count = 0;
        method.dispatch_idx_plus_1 = dispatch_idx_plus_1;
        prog.pools.methods.push_back(method);
        return static_cast<std::uint32_t>(prog.pools.methods.size() - 1);
    }

    std::uint32_t add_method(std::uint16_t regs, std::uint16_t ins,
                             std::uint16_t flags,
                             std::uint32_t declaring_class_idx,
                             const std::vector<std::uint8_t>& code,
                             const std::vector<shield::container::TryEntry>&
                                 tries = {}) {
        shield::container::MethodMeta meta;
        meta.declaring_class_idx = declaring_class_idx;
        meta.code_off =
            static_cast<std::uint32_t>(prog.methods.code_blob.size());
        meta.code_len = static_cast<std::uint32_t>(code.size());
        meta.try_start_idx =
            static_cast<std::uint32_t>(prog.methods.tries.size());
        meta.try_count = static_cast<std::uint16_t>(tries.size());
        meta.registers_size = regs;
        meta.ins_size = ins;
        meta.flags = flags;
        meta.ret_kind = shld::value_kind::INT;
        meta.param_count = 0;
        prog.methods.tries.insert(prog.methods.tries.end(), tries.begin(),
                                  tries.end());
        prog.methods.code_blob.insert(prog.methods.code_blob.end(),
                                      code.begin(), code.end());
        prog.methods.methods.push_back(meta);
        prog.methods.method_count =
            static_cast<std::uint32_t>(prog.methods.methods.size());
        return prog.methods.method_count - 1;
    }

    void add_slice(std::uint32_t exact, bool monomorphic_final,
                   const std::vector<std::pair<std::uint32_t, std::uint32_t>>&
                       entries) {
        shield::container::DispatchSlice slice;
        slice.exact_owner_vmp_id = exact;
        slice.entries_start =
            static_cast<std::uint32_t>(prog.dispatch.entries.size());
        slice.entry_len = static_cast<std::uint16_t>(entries.size());
        slice.flags = monomorphic_final
                          ? shield::container::DispatchSlice::
                                kDispatchMonomorphicFinal
                          : 0;
        for (const auto& entry : entries) {
            prog.dispatch.entries.push_back({entry.first, entry.second});
        }
        prog.dispatch.slices.push_back(slice);
    }

    void finish() {
        prog.pools.header.str_blob_off = 48;
        prog.pools.plaintext.assign(48, 0);
        prog.pools.plaintext.insert(prog.pools.plaintext.end(), blob.begin(),
                                    blob.end());
        prog.pools.header.param_kinds_off =
            static_cast<std::uint32_t>(prog.pools.plaintext.size());
        prog.pools.plaintext.insert(prog.pools.plaintext.end(),
                                    pool_param_kinds.begin(),
                                    pool_param_kinds.end());
        prog.clinit_done_size = prog.pools.types.size();
        prog.clinit_done =
            std::make_unique<std::atomic<std::uint8_t>[]>(prog.clinit_done_size);
        for (std::size_t i = 0; i < prog.clinit_done_size; ++i) {
            prog.clinit_done[i].store(0);
        }
    }
};

std::vector<std::uint8_t> code_const_return(std::int32_t value) {
    std::vector<std::uint8_t> code;
    push_const32(code, 0, value);
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(0);
    return code;
}

std::vector<std::uint8_t> code_invoke_return(std::uint8_t op,
                                             std::uint32_t pool_idx,
                                             std::uint8_t receiver_reg,
                                             bool has_receiver) {
    std::vector<std::uint8_t> code;
    code.push_back(op);
    push_u32_le(code, pool_idx);
    code.push_back(has_receiver ? 1 : 0);
    if (has_receiver) {
        code.push_back(receiver_reg);
    }
    code.push_back(shld::opcode::MOVE_RESULT_32);
    code.push_back(0);
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(0);
    return code;
}

int test_vmp_dispatch_static_clinit_once() {
    shield::testing::MockJniHarness jni;
    DispatchFixture fx;
    const std::uint32_t cls = fx.add_type("Lx/Clinit;");
    fx.add_slice(1, false, {});
    fx.add_pool_method(cls, "boot", "()I", 0x0001, 1);
    fx.add_method(2, 0, 0x0001, cls,
                  code_invoke_return(shld::opcode::INVOKE_STATIC, 0, 0,
                                     false));
    fx.add_method(1, 0, 0x0001, cls, code_const_return(42));
    fx.finish();

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    CHECK(interp.execute(fx.prog, 0, nullptr, 0, res, &jni.env) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 42);
    CHECK(jni.state.get_static_method_id_calls == 1);
    const std::size_t find_after_first = jni.state.find_class_calls;
    CHECK(interp.execute(fx.prog, 0, nullptr, 0, res, &jni.env) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 42);
    // Second call: clinit bitmap set, zero JNI resolution.
    CHECK(jni.state.get_static_method_id_calls == 1);
    CHECK(jni.state.find_class_calls == find_after_first);
    CHECK(jni.state.call_int_method_calls == 0);
    return 0;
}

int test_vmp_dispatch_super_and_virtual_share_pool_entry() {
    shield::testing::MockJniHarness jni;
    jni.state.superclass_by_name["x/SubVirt"] = "x/Base";
    DispatchFixture fx;
    const std::uint32_t base = fx.add_type("Lx/Base;");
    const std::uint32_t sub = fx.add_type("Lx/SubVirt;");
    // exact = Base.m (0); SubVirt receivers dispatch to 1.
    fx.add_slice(0, false, {{base, 0}, {sub, 1}});
    // Pool flags deliberately claim static+ctor+interface: the
    // interpreter must dispatch by opcode, never by these bits.
    fx.add_pool_method(base, "m", "()I", 0x0007, 1);
    fx.add_method(2, 1, 0, base, code_const_return(10));  // Base.m
    std::vector<std::uint8_t> sub_code;
    sub_code.push_back(shld::opcode::INVOKE_SUPER);
    push_u32_le(sub_code, 0);
    sub_code.push_back(1);
    sub_code.push_back(2);  // receiver v2 (regs 3, ins 1)
    sub_code.push_back(shld::opcode::MOVE_RESULT_32);
    sub_code.push_back(0);
    push_const32(sub_code, 1, 1);
    sub_code.push_back(shld::opcode::ADD_I32);
    sub_code.insert(sub_code.end(), {0, 0, 1});
    sub_code.push_back(shld::opcode::RETURN_32);
    sub_code.push_back(0);
    fx.add_method(3, 1, 0, sub, sub_code);  // SubVirt.m = super + 1
    fx.add_method(2, 1, 0, sub,
                  code_invoke_return(shld::opcode::INVOKE_VIRTUAL, 0, 1,
                                     true));  // caller virtual
    fx.add_method(2, 1, 0, sub,
                  code_invoke_return(shld::opcode::INVOKE_SUPER, 0, 1,
                                     true));  // caller super
    fx.add_method(2, 1, 0, sub,
                  code_invoke_return(shld::opcode::INVOKE_DIRECT, 0, 1,
                                     true));  // caller direct
    fx.finish();

    jobject receiver = jni.make_typed_object("x/SubVirt", 99);
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    const std::uint64_t no_scalars[4] = {0, 0, 0, 0};
    CHECK(interp.execute_jni_fast(&jni.env, fx.prog, 2, receiver, no_scalars,
                                  nullptr, nullptr, res) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 11);  // virtual -> SubVirt.m -> super + 1
    CHECK(interp.execute_jni_fast(&jni.env, fx.prog, 3, receiver, no_scalars,
                                  nullptr, nullptr, res) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 10);  // super -> Base.m, same pool entry
    CHECK(interp.execute_jni_fast(&jni.env, fx.prog, 4, receiver, no_scalars,
                                  nullptr, nullptr, res) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 10);  // direct -> exact owner
    CHECK(jni.state.call_int_method_calls == 0);
    return 0;
}

int test_vmp_dispatch_plain_and_dynamic_receivers_fall_back() {
    shield::testing::MockJniHarness jni;
    DispatchFixture fx;
    const std::uint32_t base = fx.add_type("Lx/Base;");
    const std::uint32_t sub_virt = fx.add_type("Lx/SubVirt;");
    fx.add_type("Lx/SubPlain;");
    fx.add_type("Lx/SubDynamic;");
    // SubPlain (non-virtualized override) is absent on purpose.
    fx.add_slice(0, false, {{base, 0}, {sub_virt, 1}});
    fx.add_pool_method(base, "m", "()I", 0, 1);
    fx.add_method(2, 1, 0, base, code_const_return(10));
    fx.add_method(2, 1, 0, sub_virt, code_const_return(11));
    fx.add_method(2, 1, 0, base,
                  code_invoke_return(shld::opcode::INVOKE_VIRTUAL, 0, 1,
                                     true));
    fx.finish();

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    const std::uint64_t no_scalars[4] = {0, 0, 0, 0};
    auto call = [&](jobject receiver) {
        return interp.execute_jni_fast(&jni.env, fx.prog, 2, receiver,
                                       no_scalars, nullptr, nullptr, res);
    };
    CHECK(call(jni.make_typed_object("x/SubVirt", 99)) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 11);
    CHECK(jni.state.call_int_method_calls == 0);

    jobject plain = jni.make_typed_object("x/SubPlain", 77);
    CHECK(call(plain) == shield::Status::kOk);
    CHECK(res.i32_value == 77);  // JNI fallback result
    CHECK(jni.state.call_int_method_calls == 1);
    const std::size_t find_after_plain = jni.state.find_class_calls;
    const std::size_t get_after_plain = jni.state.get_method_id_calls;
    CHECK(call(plain) == shield::Status::kOk);
    CHECK(res.i32_value == 77);
    CHECK(jni.state.call_int_method_calls == 2);
    // PIC caches the fallback: no re-resolution on the repeat.
    CHECK(jni.state.find_class_calls == find_after_plain);
    CHECK(jni.state.get_method_id_calls == get_after_plain);

    CHECK(call(jni.make_typed_object("x/SubDynamic", 88)) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 88);
    CHECK(jni.state.call_int_method_calls == 3);
    return 0;
}

int test_vmp_dispatch_interface_and_synchronized() {
    shield::testing::MockJniHarness jni;
    DispatchFixture fx;
    const std::uint32_t iface = fx.add_type("Lx/I;");
    const std::uint32_t impl = fx.add_type("Lx/ImplA;");
    const std::uint32_t base = fx.add_type("Lx/Base;");
    // Slice 0: interface owner, no exact target.
    fx.add_slice(shield::container::DispatchSlice::kNoVmpMethod, false,
                 {{impl, 0}});
    // Slice 1: synchronized instance method, monomorphic.
    fx.add_slice(2, true, {});
    // Slice 2: synchronized static method.
    fx.add_slice(3, false, {});
    fx.add_pool_method(iface, "work", "()I", 0x0004, 1);
    fx.add_pool_method(base, "sync", "()I", 0, 2);
    fx.add_pool_method(base, "syncStatic", "()I", 0x0001, 3);
    fx.add_method(2, 1, 0, impl, code_const_return(33));       // ImplA.work
    fx.add_method(2, 1, 0, iface,
                  code_invoke_return(shld::opcode::INVOKE_INTERFACE, 0, 1,
                                     true));                   // caller
    fx.add_method(2, 1, 0x0004, base, code_const_return(5));   // sync
    fx.add_method(1, 0, 0x0001 | 0x0004, base,
                  code_const_return(6));                       // syncStatic
    fx.add_method(2, 1, 0, base,
                  code_invoke_return(shld::opcode::INVOKE_VIRTUAL, 1, 1,
                                     true));                   // sync caller
    fx.add_method(2, 0, 0x0001, base,
                  code_invoke_return(shld::opcode::INVOKE_STATIC, 2, 0,
                                     false));                  // static caller
    fx.finish();

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    const std::uint64_t no_scalars[4] = {0, 0, 0, 0};
    CHECK(interp.execute_jni_fast(&jni.env, fx.prog, 1,
                                  jni.make_typed_object("x/ImplA", 44),
                                  no_scalars, nullptr, nullptr, res) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 33);
    CHECK(jni.state.call_int_method_calls == 0);
    CHECK(interp.execute_jni_fast(&jni.env, fx.prog, 1,
                                  jni.make_typed_object("x/ImplB", 44),
                                  no_scalars, nullptr, nullptr, res) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 44);  // unknown implementation: JNI
    CHECK(jni.state.call_int_method_calls == 1);

    jobject receiver = jni.make_typed_object("x/Base", 0);
    CHECK(interp.execute_jni_fast(&jni.env, fx.prog, 4, receiver, no_scalars,
                                  nullptr, nullptr, res) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 5);
    CHECK(jni.state.monitor_enter_objects.size() == 1);
    CHECK(jni.state.monitor_enter_objects[0] == receiver);
    CHECK(jni.state.monitor_exit_objects.size() == 1);
    CHECK(jni.state.monitor_depths[receiver] == 0);

    CHECK(interp.execute(fx.prog, 5, nullptr, 0, res, &jni.env) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 6);
    CHECK(jni.state.monitor_enter_objects.size() == 2);
    CHECK(jni.state.monitor_exit_objects.size() == 2);
    for (const auto& depth : jni.state.monitor_depths) {
        CHECK(depth.second == 0);
    }
    return 0;
}

int test_vmp_dispatch_synchronized_throwing_balances_monitor() {
    shield::testing::MockJniHarness jni;
    DispatchFixture fx;
    const std::uint32_t base = fx.add_type("Lx/Base;");
    fx.add_slice(0, true, {});
    fx.add_pool_method(base, "sync", "()I", 0, 1);
    std::vector<std::uint8_t> throwing = {shld::opcode::CONST_NULL, 0,
                                          shld::opcode::THROW, 0};
    fx.add_method(2, 1, 0x0004, base, throwing);
    fx.add_method(2, 1, 0, base,
                  code_invoke_return(shld::opcode::INVOKE_VIRTUAL, 0, 1,
                                     true));
    fx.finish();

    jobject receiver = jni.make_typed_object("x/Base", 0);
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    const std::uint64_t no_scalars[4] = {0, 0, 0, 0};
    CHECK(interp.execute_jni_fast(&jni.env, fx.prog, 1, receiver, no_scalars,
                                  nullptr, nullptr, res) ==
          shield::Status::kJniException);
    CHECK(jni.state.last_thrown_class ==
          "java/lang/NullPointerException");
    CHECK(jni.state.monitor_enter_objects.size() == 1);
    CHECK(jni.state.monitor_exit_objects.size() == 1);
    CHECK(jni.state.monitor_depths[receiver] == 0);
    return 0;
}

int test_vmp_dispatch_cross_frame_exception() {
    shield::testing::MockJniHarness jni;
    DispatchFixture fx;
    const std::uint32_t base = fx.add_type("Lx/Base;");
    const std::uint32_t npe =
        fx.add_type("Ljava/lang/NullPointerException;");
    fx.add_slice(1, false, {});
    fx.add_pool_method(base, "boom", "()I", 0x0001, 1);
    // Caller with a typed try around the direct call.
    std::vector<std::uint8_t> caller;
    caller.push_back(shld::opcode::INVOKE_STATIC);
    push_u32_le(caller, 0);
    caller.push_back(0);  // argc; invoke spans pc 0..6
    caller.push_back(shld::opcode::MOVE_RESULT_32);
    caller.push_back(0);
    push_const32(caller, 0, 1);
    caller.push_back(shld::opcode::RETURN_32);
    caller.push_back(0);
    const std::uint32_t handler_pc =
        static_cast<std::uint32_t>(caller.size());
    caller.push_back(shld::opcode::MOVE_EXC);
    caller.push_back(1);
    push_const32(caller, 0, 7);
    caller.push_back(shld::opcode::RETURN_32);
    caller.push_back(0);
    shield::container::TryEntry try_entry;
    try_entry.start_pc = 0;
    try_entry.end_pc = 6;
    try_entry.handler_pc = handler_pc;
    try_entry.catch_type_idx = npe;
    fx.add_method(2, 0, 0x0001, base, caller, {try_entry});
    std::vector<std::uint8_t> throwing = {shld::opcode::CONST_NULL, 0,
                                          shld::opcode::THROW, 0};
    fx.add_method(1, 0, 0x0001, base, throwing);
    fx.add_method(2, 0, 0x0001, base,
                  code_invoke_return(shld::opcode::INVOKE_STATIC, 0, 0,
                                     false));
    fx.finish();

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    CHECK(interp.execute(fx.prog, 0, nullptr, 0, res, &jni.env) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 7);
    // Caught in the parent frame: nothing reached env->Throw().
    CHECK(jni.state.last_thrown == nullptr);
    CHECK(!jni.state.has_exception);

    // Uncaught: the outermost frame throws to Java exactly once.
    CHECK(interp.execute(fx.prog, 2, nullptr, 0, res, &jni.env) ==
          shield::Status::kJniException);
    CHECK(jni.state.last_thrown_class ==
          "java/lang/NullPointerException");
    return 0;
}

int test_vmp_dispatch_super_ancestor_override_routes_to_parent() {
    shield::testing::MockJniHarness jni;
    jni.state.superclass_by_name["x/Child"] = "x/Parent";
    jni.state.superclass_by_name["x/Parent"] = "x/GrandParent";
    jni.state.superclass_by_name["x/ChildPlain"] = "x/ParentPlain";
    jni.state.superclass_by_name["x/ParentPlain"] = "x/GrandParent";
    jni.jni_table.CallNonvirtualIntMethodA =
        [](JNIEnv*, jobject, jclass clazz, jmethodID, const jvalue*) -> jint {
        auto* mock_cls = static_cast<shield::testing::MockClassObject*>(clazz);
        if (mock_cls != nullptr) {
            shield::testing::mock_state_slot()->last_nonvirtual_owner =
                mock_cls->name;
        }
        return 77;
    };

    DispatchFixture fx;
    const std::uint32_t grand = fx.add_type("Lx/GrandParent;");
    const std::uint32_t parent = fx.add_type("Lx/Parent;");
    const std::uint32_t child = fx.add_type("Lx/Child;");
    const std::uint32_t child_plain = fx.add_type("Lx/ChildPlain;");
    // ParentPlain is unvirtualized, so it is omitted from entries.
    fx.add_slice(0, false, {{grand, 0}, {parent, 1}, {child, 2}});
    fx.add_pool_method(grand, "m", "()I", 0, 1);
    fx.add_method(2, 1, 0, grand, code_const_return(10));        // 0: GrandParent.m
    fx.add_method(2, 1, 0, parent, code_const_return(20));       // 1: Parent.m
    fx.add_method(2, 1, 0, child,
                  code_invoke_return(shld::opcode::INVOKE_SUPER, 0, 1,
                                     true));                     // 2: Child calls super(GrandParent.m)
    fx.add_method(2, 1, 0, child_plain,
                  code_invoke_return(shld::opcode::INVOKE_SUPER, 0, 1,
                                     true));                     // 3: ChildPlain calls super(GrandParent.m)
    fx.finish();

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    const std::uint64_t no_scalars[4] = {0, 0, 0, 0};

    // Child -> Parent.m() (20), not GrandParent.m() (10), zero JNI calls after warm-up.
    jobject c = jni.make_typed_object("x/Child", 1);
    CHECK(interp.execute_jni_fast(&jni.env, fx.prog, 2, c, no_scalars, nullptr,
                                  nullptr, res) == shield::Status::kOk);
    CHECK(res.i32_value == 20);
    const std::size_t super_after_first = jni.state.get_superclass_calls;
    CHECK(interp.execute_jni_fast(&jni.env, fx.prog, 2, c, no_scalars, nullptr,
                                  nullptr, res) == shield::Status::kOk);
    CHECK(res.i32_value == 20);
    CHECK(jni.state.get_superclass_calls == super_after_first);

    // ChildPlain -> ParentPlain.m() is not virtualized: must fall back to JNI.
    jobject cp = jni.make_typed_object("x/ChildPlain", 2);
    CHECK(interp.execute_jni_fast(&jni.env, fx.prog, 3, cp, no_scalars, nullptr,
                                  nullptr, res) == shield::Status::kOk);
    CHECK(res.i32_value == 77);
    CHECK(jni.state.last_nonvirtual_owner == "x/ParentPlain");
    return 0;
}

int test_pic_multi_site_no_thrash_and_worker_thread_retire() {
    shield::testing::MockJniHarness jni;
    DispatchFixture fx;
    const std::uint32_t base = fx.add_type("Lx/PicBase;");
    const std::uint32_t impl = fx.add_type("Lx/PicImpl;");
    // Four distinct polymorphic dispatch slices (0..3) in one loop.
    for (int i = 0; i < 4; ++i) {
        fx.add_slice(0, false, {{base, 0}, {impl, 1}});
        fx.add_pool_method(base, "m", "()I", 0, static_cast<std::uint32_t>(i + 1));
    }
    fx.add_method(2, 1, 0, base, code_const_return(1));
    fx.add_method(2, 1, 0, impl, code_const_return(2));
    // Method 2: calls all 4 distinct call sites in sequence on v2 (this).
    std::vector<std::uint8_t> caller;
    push_const32(caller, 0, 0);
    for (std::uint32_t pool_idx = 0; pool_idx < 4; ++pool_idx) {
        caller.push_back(shld::opcode::INVOKE_VIRTUAL);
        push_u32_le(caller, pool_idx);
        caller.push_back(1);
        caller.push_back(2);
        caller.push_back(shld::opcode::MOVE_RESULT_32);
        caller.push_back(1);
        caller.push_back(shld::opcode::ADD_I32);
        caller.insert(caller.end(), {0, 0, 1});
    }
    caller.push_back(shld::opcode::RETURN_32);
    caller.push_back(0);
    fx.add_method(3, 1, 0, base, caller);
    fx.finish();

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    const std::uint64_t no_scalars[4] = {0, 0, 0, 0};
    jobject receiver = jni.make_typed_object("x/PicImpl", 5);

    // Warm-up populates 4 distinct sets in the 32x2 thread-local PIC.
    CHECK(interp.execute_jni_fast(&jni.env, fx.prog, 2, receiver, no_scalars,
                                  nullptr, nullptr, res) == shield::Status::kOk);
    CHECK(res.i32_value == 8);
    const std::size_t g_before = jni.state.total_global_refs_created;
    const std::size_t find_before = jni.state.find_class_calls;
    for (int iter = 0; iter < 10; ++iter) {
        CHECK(interp.execute_jni_fast(&jni.env, fx.prog, 2, receiver,
                                      no_scalars, nullptr, nullptr, res) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 8);
    }
    CHECK(jni.state.total_global_refs_created == g_before);
    CHECK(jni.state.find_class_calls == find_before);

    // Worker thread caches PIC entries and exits -> ~ThreadPicTable
    // retires its global refs, drained by the next main-thread miss.
    std::thread worker([&]() {
        shield::ExecuteResult wres;
        interp.execute_jni_fast(&jni.env, fx.prog, 2, receiver, no_scalars,
                                nullptr, nullptr, wres);
    });
    worker.join();
    const std::size_t deleted_before_drain = jni.state.total_global_refs_deleted;
    // Trigger a PIC miss on a fresh receiver class so drain_retired_global_refs runs.
    jobject dyn = jni.make_typed_object("x/PicDynamic", 3);
    CHECK(interp.execute_jni_fast(&jni.env, fx.prog, 2, dyn, no_scalars,
                                  nullptr, nullptr, res) == shield::Status::kOk);
    CHECK(jni.state.total_global_refs_deleted > deleted_before_drain);
    return 0;
}

int test_deep_nested_monitors_do_not_exhaust_ref_slots() {
    shield::testing::MockJniHarness jni;
    std::vector<std::uint8_t> code;
    // registers_size = 2 (ref_cap = 10); enter 12 nested monitors
    // overwriting v0 on each iteration so free_slots would run out
    // if monitors relied exclusively on RefSlots.
    for (int i = 0; i < 12; ++i) {
        code.push_back(shld::opcode::NEW_INSTANCE);
        code.push_back(0);
        push_u32_le(code, 0);
        code.push_back(shld::opcode::MONITOR_ENTER);
        code.push_back(0);
    }
    push_const32(code, 1, 77);
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(1);
    auto prog = make_single_method_program(2, 0, code, false);
    const char* strings[] = {"Lx/Lock;", "x/Lock"};
    std::vector<std::uint8_t> blob;
    for (const char* text : strings) {
        shield::container::PoolStringEntry entry;
        entry.blob_off = static_cast<std::uint32_t>(blob.size());
        entry.byte_len = static_cast<std::uint32_t>(std::strlen(text));
        prog.pools.strings.push_back(entry);
        blob.insert(blob.end(), text, text + entry.byte_len + 1);
    }
    prog.pools.header.str_blob_off = 48;
    prog.pools.plaintext.assign(48, 0);
    prog.pools.plaintext.insert(prog.pools.plaintext.end(), blob.begin(), blob.end());
    prog.pools.types.push_back({0, 1});

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 77);
    CHECK(jni.state.monitor_enter_objects.size() == 12);
    CHECK(jni.state.monitor_exit_objects.size() == 12);
    for (const auto& kv : jni.state.monitor_depths) {
        CHECK(kv.second == 0);
    }
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}

int test_vmp_dispatch_recursion_depth_guard() {
    shield::testing::MockJniHarness jni;
    DispatchFixture fx;
    const std::uint32_t base = fx.add_type("Lx/Base;");
    const std::uint32_t soe = fx.add_type("Ljava/lang/StackOverflowError;");
    fx.add_slice(0, false, {});
    fx.add_pool_method(base, "recurse", "()I", 0x0001, 1);
    std::vector<std::uint8_t> code;
    code.push_back(shld::opcode::INVOKE_STATIC);
    push_u32_le(code, 0);
    code.push_back(0);  // invoke spans pc 0..6
    code.push_back(shld::opcode::MOVE_RESULT_32);
    code.push_back(0);
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(0);
    const std::uint32_t handler_pc = static_cast<std::uint32_t>(code.size());
    code.push_back(shld::opcode::MOVE_EXC);
    code.push_back(1);
    push_const32(code, 0, 99);
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(0);
    shield::container::TryEntry try_entry;
    try_entry.start_pc = 0;
    try_entry.end_pc = 6;
    try_entry.handler_pc = handler_pc;
    try_entry.catch_type_idx = soe;
    fx.add_method(2, 0, 0x0001, base, code, {try_entry});
    fx.finish();

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    CHECK(interp.execute(fx.prog, 0, nullptr, 0, res, &jni.env) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 99);
    CHECK(jni.state.last_thrown == nullptr);
    CHECK(jni.state.call_int_method_calls == 0);
    return 0;
}

int test_randomized_isa_verified_checked_and_invalid_opcode() {
    using namespace shld::opcode;
    std::vector<std::uint8_t> code;
    // return (a + b) * 3 where a=7, b=5 -> 36
    code.push_back(CONST_32);
    code.push_back(0);
    push_i32_le(code, 7);
    code.push_back(CONST_32);
    code.push_back(1);
    push_i32_le(code, 5);
    code.push_back(ADD_I32);
    code.push_back(0);
    code.push_back(0);
    code.push_back(1);
    code.push_back(CONST_32);
    code.push_back(2);
    push_i32_le(code, 3);
    code.push_back(MUL_I32);
    code.push_back(0);
    code.push_back(0);
    code.push_back(2);
    code.push_back(RETURN_32);
    code.push_back(0);
    const std::size_t op_pos[] = {0, 6, 12, 16, 22, 26};

    auto prog = make_single_method_program(3, 0, code, false);
    // Deterministic Fisher-Yates shuffle for decode_table.
    std::uint8_t encode_table[256];
    for (std::size_t i = 0; i < 256; ++i) {
        prog.isa.decode_table[i] = static_cast<std::uint8_t>(i);
    }
    std::uint64_t rng = 0x9e3779b97f4a7c15ULL;
    for (std::size_t i = 255; i > 0; --i) {
        rng ^= rng >> 12;
        rng ^= rng << 25;
        rng ^= rng >> 27;
        const std::size_t j = (rng * 0x2545F4914F6CDD1DULL) % (i + 1);
        const std::uint8_t tmp = prog.isa.decode_table[i];
        prog.isa.decode_table[i] = prog.isa.decode_table[j];
        prog.isa.decode_table[j] = tmp;
    }
    for (std::size_t wire = 0; wire < 256; ++wire) {
        encode_table[prog.isa.decode_table[wire]] = static_cast<std::uint8_t>(wire);
    }
    for (const std::size_t pos : op_pos) {
        prog.methods.code_blob[pos] = encode_table[prog.methods.code_blob[pos]];
    }

    CHECK(shield::container::verify_vmp_method(
              prog.isa, prog.pools, prog.methods, prog.methods.methods[0]) ==
          shield::Status::kOk);

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    // 1) Verified computed-goto path
    prog.methods.methods[0].verified = true;
    CHECK(interp.execute(prog, 0, nullptr, 0, res) == shield::Status::kOk);
    CHECK(res.i32_value == 36);

    // 2) Checked fallback path
    prog.methods.methods[0].verified = false;
    CHECK(interp.execute(prog, 0, nullptr, 0, res) == shield::Status::kOk);
    CHECK(res.i32_value == 36);

    // 3) Unmapped/illegal canonical opcode (0xFE) mapped through wire table
    std::vector<std::uint8_t> bad_code = {encode_table[0xFE], 0};
    auto bad_prog = make_single_method_program(1, 0, bad_code, false);
    bad_prog.isa = prog.isa;
    bad_prog.methods.methods[0].verified = true;
    CHECK(interp.execute(bad_prog, 0, nullptr, 0, res) ==
          shield::Status::kInvalidOpcode);
    bad_prog.methods.methods[0].verified = false;
    CHECK(interp.execute(bad_prog, 0, nullptr, 0, res) ==
          shield::Status::kInvalidOpcode);

    return 0;
}

#if SHIELD_PROFILE_HOT
int test_hot_profiler_top20_sorting() {
    shield::prof::reset_hot_profiler();
    for (std::uint32_t id = 1; id <= 25; ++id) {
        shield::prof::record_method_sample(id, static_cast<std::uint64_t>(id) * 1000ULL, id * 10ULL);
    }
    // Add a second sample to id=5 so it jumps to the top.
    shield::prof::record_method_sample(5, 900000ULL, 500ULL);
    const auto top = shield::prof::snapshot_top_methods(20);
    CHECK(top.size() == 20);
    CHECK(top[0].id == 5);
    CHECK(top[0].calls == 2);
    CHECK(top[0].total_ns == 905000ULL);
    CHECK(top[0].max_ns == 900000ULL);
    CHECK(top[0].total_steps == 550ULL);
    CHECK(top[1].id == 25);
    for (std::size_t i = 1; i < top.size(); ++i) {
        CHECK(top[i - 1].total_ns >= top[i].total_ns);
    }
    shield::prof::reset_hot_profiler();
    CHECK(shield::prof::dropped_sample_count() == 0);
    return 0;
}

int test_hot_profiler_table_overflow() {
    shield::prof::reset_hot_profiler();
    const std::uint32_t capacity =
        static_cast<std::uint32_t>(shield::prof::kHotProfilerCapacity);
    for (std::uint32_t id = 0; id < capacity; ++id) {
        shield::prof::record_method_sample(id, 1000ULL, 1ULL);
    }
    CHECK(shield::prof::dropped_sample_count() == 0);
    // A new method past capacity is dropped and counted, not silent.
    shield::prof::record_method_sample(capacity, 5000ULL, 1ULL);
    shield::prof::record_method_sample(capacity + 1, 5000ULL, 1ULL);
    CHECK(shield::prof::dropped_sample_count() == 2);
    // Burst of absent IDs exercises the lock-free g_table_full fast-exit.
    for (std::uint32_t i = 0; i < 16; ++i) {
        shield::prof::record_method_sample(capacity + 100 + i, 5000ULL, 1ULL);
    }
    CHECK(shield::prof::dropped_sample_count() == 18);
    // Already-tracked methods keep recording while the table is full.
    shield::prof::record_method_sample(7, 9000ULL, 1ULL);
    CHECK(shield::prof::dropped_sample_count() == 18);
    const auto top = shield::prof::snapshot_top_methods(1);
    CHECK(top.size() == 1);
    CHECK(top[0].id == 7);
    CHECK(top[0].calls == 2);
    shield::prof::reset_hot_profiler();
    CHECK(shield::prof::dropped_sample_count() == 0);
    return 0;
}
#endif

int test_tls_cache_collision_value_handle_safety() {
    auto slot_of = [](std::uint32_t type_idx) -> std::size_t {
        const std::uint64_t key =
            (static_cast<std::uint64_t>(type_idx) << 4) | 1u;
        std::uint64_t h = key + 0x9e3779b97f4a7c15ull;
        h = (h ^ (h >> 30)) * 0xbf58476d1ce4e5b9ull;
        h = (h ^ (h >> 27)) * 0x94d049bb133111ebull;
        return static_cast<std::size_t>((h ^ (h >> 31)) & 255u);
    };
    // Confirm the two type indices collide on the 256-slot thread_local cache.
    CHECK(slot_of(4) == slot_of(6));

    // Holding ResolutionHandle by value keeps its global ref valid even if a
    // colliding slot overwrites the cached entry before comparison.
    shield::testing::MockJniHarness jni;
    JNIEnv* env = &jni.env;
    const shield::runtime::ResolutionHandle handle_a =
        shield::runtime::resolve_class_cached(env, "p/CollidingA");
    CHECK(handle_a);
    const jclass a_before = handle_a.cls();
    const shield::runtime::ResolutionHandle handle_b =
        shield::runtime::resolve_class_cached(env, "p/CollidingB");
    CHECK(handle_b);
    CHECK(handle_a.cls() == a_before);
    CHECK(env->IsSameObject(handle_a.cls(), handle_b.cls()) == JNI_FALSE);
    shield::runtime::clear_resolution_cache(env);
    return 0;
}

int test_verified_object_opcodes_dispatch_correctly() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    shield::testing::MockJniHarness jni;

    static int init_calls = 0;
    static int new_obj_calls = 0;
    init_calls = 0;
    new_obj_calls = 0;
    jni.jni_table.CallNonvirtualVoidMethodA =
        [](JNIEnv*, jobject obj, jclass, jmethodID, const jvalue*) {
        if (obj != nullptr) {
            ++init_calls;
        }
    };
    jni.jni_table.NewObjectA =
        [](JNIEnv* env, jclass clazz, jmethodID, const jvalue*) -> jobject {
        ++new_obj_calls;
        return env->AllocObject(clazz);
    };

    for (std::uint8_t shift : {std::uint8_t{0}, std::uint8_t{53}}) {
        init_calls = 0;
        new_obj_calls = 0;
        std::vector<std::uint8_t> code;
        std::vector<std::size_t> opcode_positions;
        auto push_op = [&](std::uint8_t op) {
            opcode_positions.push_back(code.size());
            code.push_back(op);
        };

        // v0 = "hello" (CONST_STR)
        push_op(shld::opcode::CONST_STR);
        code.push_back(0);
        push_u32_le(code, 0);  // string 0

        // v1 = x/Widget.class (CONST_CLASS)
        push_op(shld::opcode::CONST_CLASS);
        code.push_back(1);
        push_u32_le(code, 0);  // type 0

        // v2 = new x/Widget (NEW_INSTANCE) + <init>()V (INVOKE_DIRECT)
        push_op(shld::opcode::NEW_INSTANCE);
        code.push_back(2);
        push_u32_le(code, 0);  // type 0
        push_op(shld::opcode::INVOKE_DIRECT);
        push_u32_le(code, 0);  // method 0 (<init>)
        code.push_back(1);
        code.push_back(2);

        // v3 = new-object x/Widget.<init>()V (NEW_OBJECT)
        push_op(shld::opcode::NEW_OBJECT);
        code.push_back(3);     // dst v3
        push_u32_le(code, 0);  // type 0
        push_u32_le(code, 0);  // method 0 (<init>)
        code.push_back(1);     // argc = 1
        code.push_back(3);     // argv[0] = v3

        // CHECK_CAST v3, x/Widget
        push_op(shld::opcode::CHECK_CAST);
        code.push_back(3);
        push_u32_le(code, 0);

        // v4 = INSTANCE_OF v3, x/Widget
        push_op(shld::opcode::INSTANCE_OF);
        code.push_back(4);
        code.push_back(3);
        push_u32_le(code, 0);

        // Verify v0 != null and v1 != null and v2 != null and v4 == 1
        const std::size_t fail_pc_placeholder_0 = code.size();
        push_op(shld::opcode::IF_OBJZ);
        code.push_back(0);
        code.push_back(shld::branch_condition::EQ);
        push_i32_le(code, 0);

        const std::size_t fail_pc_placeholder_1 = code.size();
        push_op(shld::opcode::IF_OBJZ);
        code.push_back(1);
        code.push_back(shld::branch_condition::EQ);
        push_i32_le(code, 0);

        const std::size_t fail_pc_placeholder_2 = code.size();
        push_op(shld::opcode::IF_OBJZ);
        code.push_back(2);
        code.push_back(shld::branch_condition::EQ);
        push_i32_le(code, 0);

        push_op(shld::opcode::RETURN_32);
        code.push_back(4);

        const std::size_t fail_pc = code.size();
        push_op(shld::opcode::CONST_32);
        code.push_back(4);
        push_i32_le(code, -1);
        push_op(shld::opcode::RETURN_32);
        code.push_back(4);

        for (std::size_t br_pc :
             {fail_pc_placeholder_0, fail_pc_placeholder_1,
              fail_pc_placeholder_2}) {
            const std::int32_t rel =
                static_cast<std::int32_t>(fail_pc) -
                static_cast<std::int32_t>(br_pc);
            for (int i = 0; i < 4; ++i) {
                code[br_pc + 3 + i] =
                    static_cast<std::uint8_t>((rel >> (8 * i)) & 0xff);
            }
        }

        auto prog = make_single_method_program(5, 0, code, false);
        PoolBuilder pool(prog);
        pool.string("hello");  // string 0
        const std::uint32_t widget_ty = pool.type("Lx/Widget;", "x/Widget");
        pool.method(widget_ty, "<init>", "()V", 0, shld::value_kind::VOID, {});
        pool.finish();

        if (shift != 0) {
            for (std::size_t i = 0; i < 256; ++i) {
                prog.isa.decode_table[(i + shift) & 0xffu] =
                    static_cast<std::uint8_t>(i);
            }
            for (const std::size_t pos : opcode_positions) {
                prog.methods.code_blob[pos] = static_cast<std::uint8_t>(
                    (prog.methods.code_blob[pos] + shift) & 0xffu);
            }
        }

        CHECK(shield::container::verify_vmp_method(
                  prog.isa, prog.pools, prog.methods,
                  prog.methods.methods[0]) == shield::Status::kOk);
        CHECK(prog.methods.methods[0].verified);
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 1);
        CHECK(init_calls == 1);
        CHECK(new_obj_calls == 1);
    }
    return 0;
}


int test_verified_promoted_and_adjacent_slow_opcodes() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    shield::testing::MockJniHarness jni;

    static int s_inst_field = 0;
    static int s_static_field = 0;
    static int s_init_calls = 0;
    static int s_new_obj_calls = 0;
    static int s_virt_calls = 0;
    static int s_static_calls = 0;
    static int s_super_calls = 0;
    static int s_mon_enter = 0;
    static int s_mon_exit = 0;

    jni.jni_table.NewObjectA =
        [](JNIEnv* env, jclass clazz, jmethodID, const jvalue*) -> jobject {
        ++s_new_obj_calls;
        return env->AllocObject(clazz);
    };
    jni.jni_table.CallNonvirtualVoidMethodA =
        [](JNIEnv*, jobject obj, jclass, jmethodID, const jvalue*) {
        if (obj != nullptr) ++s_init_calls;
    };
    jni.jni_table.SetIntField = [](JNIEnv*, jobject, jfieldID, jint v) {
        s_inst_field = v;
    };
    jni.jni_table.GetIntField = [](JNIEnv*, jobject, jfieldID) -> jint {
        return s_inst_field;
    };
    jni.jni_table.SetStaticIntField = [](JNIEnv*, jclass, jfieldID, jint v) {
        s_static_field = v;
    };
    jni.jni_table.GetStaticIntField = [](JNIEnv*, jclass, jfieldID) -> jint {
        return s_static_field;
    };
    jni.jni_table.CallIntMethodA =
        [](JNIEnv*, jobject, jmethodID, const jvalue*) -> jint {
        ++s_virt_calls;
        // Called once via INVOKE_VIRTUAL and once via INVOKE_INTERFACE
        return s_virt_calls == 1 ? 10 : 20;
    };
    jni.jni_table.CallStaticIntMethodA =
        [](JNIEnv*, jclass, jmethodID, const jvalue*) -> jint {
        ++s_static_calls;
        return 30;
    };
    jni.jni_table.CallNonvirtualIntMethodA =
        [](JNIEnv*, jobject, jclass, jmethodID, const jvalue*) -> jint {
        ++s_super_calls;
        return 40;
    };
    jni.jni_table.MonitorEnter = [](JNIEnv*, jobject) -> jint {
        ++s_mon_enter;
        return 0;
    };
    jni.jni_table.MonitorExit = [](JNIEnv*, jobject) -> jint {
        ++s_mon_exit;
        return 0;
    };

    for (std::uint8_t shift : {std::uint8_t{0}, std::uint8_t{53}}) {
        s_inst_field = 0;
        s_static_field = 0;
        s_init_calls = 0;
        s_new_obj_calls = 0;
        s_virt_calls = 0;
        s_static_calls = 0;
        s_super_calls = 0;
        s_mon_enter = 0;
        s_mon_exit = 0;

        std::vector<std::uint8_t> code;
        std::vector<std::size_t> opcode_positions;
        auto push_op = [&](std::uint8_t op) {
            opcode_positions.push_back(code.size());
            code.push_back(op);
        };

        // v0 = new x/Widget (NEW_INSTANCE) + <init>()V (INVOKE_DIRECT)
        push_op(shld::opcode::NEW_INSTANCE);
        code.push_back(0);
        push_u32_le(code, 0);  // type 0: x/Widget
        push_op(shld::opcode::INVOKE_DIRECT);
        push_u32_le(code, 0);  // method 0: <init>()V
        code.push_back(1);
        code.push_back(0);

        // v1 = new-object x/Widget.<init>()V (NEW_OBJECT, adjacent to CHECK_CAST)
        push_op(shld::opcode::NEW_OBJECT);
        code.push_back(1);
        push_u32_le(code, 0);  // type 0
        push_u32_le(code, 0);  // method 0
        code.push_back(1);
        code.push_back(1);

        // IPUT v0.f = 7, IGET v2 = v0.f
        push_op(shld::opcode::CONST_32);
        code.push_back(2);
        push_i32_le(code, 7);
        push_op(shld::opcode::IPUT);
        code.push_back(2);
        code.push_back(0);
        push_u32_le(code, 0);  // field 0: inst int
        code.push_back(shld::value_kind::INT);
        push_op(shld::opcode::IGET);
        code.push_back(3);
        code.push_back(0);
        push_u32_le(code, 0);
        code.push_back(shld::value_kind::INT);

        // SPUT x/Widget.s = 13, SGET v4 = x/Widget.s
        push_op(shld::opcode::CONST_32);
        code.push_back(4);
        push_i32_le(code, 13);
        push_op(shld::opcode::SPUT);
        code.push_back(4);
        push_u32_le(code, 1);  // field 1: static int
        code.push_back(shld::value_kind::INT);
        push_op(shld::opcode::SGET);
        code.push_back(5);
        push_u32_le(code, 1);
        code.push_back(shld::value_kind::INT);

        // v6 = v3 + v5 = 20
        push_op(shld::opcode::ADD_I32);
        code.push_back(6);
        code.push_back(3);
        code.push_back(5);

        // INVOKE_VIRTUAL -> +10
        push_op(shld::opcode::INVOKE_VIRTUAL);
        push_u32_le(code, 1);  // method 1: virt()I
        code.push_back(1);
        code.push_back(0);
        push_op(shld::opcode::MOVE_RESULT_32);
        code.push_back(7);
        push_op(shld::opcode::ADD_I32);
        code.push_back(6);
        code.push_back(6);
        code.push_back(7);

        // INVOKE_INTERFACE -> +20
        push_op(shld::opcode::INVOKE_INTERFACE);
        push_u32_le(code, 2);  // method 2: iface()I
        code.push_back(1);
        code.push_back(1);
        push_op(shld::opcode::MOVE_RESULT_32);
        code.push_back(7);
        push_op(shld::opcode::ADD_I32);
        code.push_back(6);
        code.push_back(6);
        code.push_back(7);

        // INVOKE_STATIC -> +30
        push_op(shld::opcode::INVOKE_STATIC);
        push_u32_le(code, 3);  // method 3: stat()I
        code.push_back(0);
        push_op(shld::opcode::MOVE_RESULT_32);
        code.push_back(7);
        push_op(shld::opcode::ADD_I32);
        code.push_back(6);
        code.push_back(6);
        code.push_back(7);

        // INVOKE_SUPER -> +40
        push_op(shld::opcode::INVOKE_SUPER);
        push_u32_le(code, 4);  // method 4: sup()I
        code.push_back(1);
        code.push_back(0);
        push_op(shld::opcode::MOVE_RESULT_32);
        code.push_back(7);
        push_op(shld::opcode::ADD_I32);
        code.push_back(6);
        code.push_back(6);
        code.push_back(7);

        // Adjacent L_slow: NEW_ARRAY (right after INVOKE_SUPER), ARRAY_LEN
        push_op(shld::opcode::CONST_32);
        code.push_back(7);
        push_i32_le(code, 5);
        push_op(shld::opcode::NEW_ARRAY);
        code.push_back(8);  // dst array
        code.push_back(7);  // len = 5
        push_u32_le(code, 2);  // type 2: [I
        push_op(shld::opcode::ARRAY_LEN);
        code.push_back(7);
        code.push_back(8);
        push_op(shld::opcode::ADD_I32);
        code.push_back(6);
        code.push_back(6);
        code.push_back(7);

        // Adjacent L_slow: MONITOR_ENTER / MONITOR_EXIT
        push_op(shld::opcode::MONITOR_ENTER);
        code.push_back(0);
        push_op(shld::opcode::MONITOR_EXIT);
        code.push_back(0);

        push_op(shld::opcode::RETURN_32);
        code.push_back(6);

        auto prog = make_single_method_program(9, 0, code, false);
        PoolBuilder pool(prog);
        const std::uint32_t widget_ty = pool.type("Lx/Widget;", "x/Widget");
        const std::uint32_t iface_ty = pool.type("Lx/Iface;", "x/Iface");
        pool.type("[I", "[I");  // type 2
        pool.field(widget_ty, "f", "I", 0x0000, shld::value_kind::INT);
        pool.field(widget_ty, "s", "I", 0x0008, shld::value_kind::INT);
        pool.method(widget_ty, "<init>", "()V", 0, shld::value_kind::VOID, {});
        pool.method(widget_ty, "virt", "()I", 0, shld::value_kind::INT, {});
        pool.method(iface_ty, "iface", "()I", 0, shld::value_kind::INT, {});
        pool.method(widget_ty, "stat", "()I", 0x0008, shld::value_kind::INT, {});
        pool.method(widget_ty, "sup", "()I", 0, shld::value_kind::INT, {});
        pool.finish();

        if (shift != 0) {
            for (std::size_t i = 0; i < 256; ++i) {
                prog.isa.decode_table[(i + shift) & 0xffu] =
                    static_cast<std::uint8_t>(i);
            }
            for (const std::size_t pos : opcode_positions) {
                prog.methods.code_blob[pos] = static_cast<std::uint8_t>(
                    (prog.methods.code_blob[pos] + shift) & 0xffu);
            }
        }

        CHECK(shield::container::verify_vmp_method(
                  prog.isa, prog.pools, prog.methods,
                  prog.methods.methods[0]) == shield::Status::kOk);
        CHECK(prog.methods.methods[0].verified);
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        // 7 (iget) + 13 (sget) + 10 (virt) + 20 (iface) + 30 (stat) + 40 (super) + 5 (array_len) = 125
        CHECK(res.i32_value == 125);
        CHECK(s_inst_field == 7);
        CHECK(s_static_field == 13);
        CHECK(s_init_calls == 1);
        CHECK(s_new_obj_calls == 1);
        CHECK(s_virt_calls == 2);
        CHECK(s_static_calls == 1);
        CHECK(s_super_calls == 1);
        CHECK(s_mon_enter == 1);
        CHECK(s_mon_exit == 1);
    }
    return 0;
}

int test_frame_ref_slot_lazy_bump_and_recycling() {
    shield::testing::MockJniHarness jni;
    static int alloc_count = 0;
    static int mon_enter = 0;
    static int mon_exit = 0;
    alloc_count = 0;
    mon_enter = 0;
    mon_exit = 0;

    jni.jni_table.CallStaticObjectMethodA =
        [](JNIEnv* env, jclass clazz, jmethodID, const jvalue*) -> jobject {
        ++alloc_count;
        return env->AllocObject(clazz);
    };
    jni.jni_table.MonitorEnter = [](JNIEnv*, jobject) -> jint {
        ++mon_enter;
        return 0;
    };
    jni.jni_table.MonitorExit = [](JNIEnv*, jobject) -> jint {
        ++mon_exit;
        return 0;
    };

    // Method 0: loop 64 iterations allocating non-borrowed local refs,
    // aliasing with MOVE_OBJ (pin/unpin), overwriting registers (free_head
    // recycling), and entering/exiting monitors; then call Method 1 which
    // throws an object exception (exercising detach_slot() recycling) and
    // catch it inside Method 0.
    DispatchFixture fx;
    const std::uint32_t box_ty = fx.add_type("Lx/Box;");
    const std::uint32_t exc_ty = fx.add_type("Ljava/lang/RuntimeException;");
    fx.add_slice(1, false, {});  // slice 0 -> method 1 (thrower)
    fx.add_pool_method(box_ty, "make", "()Ljava/lang/Object;", 0x0008, 0);
    fx.prog.pools.methods.back().ret_kind = shld::value_kind::OBJ;
    fx.add_pool_method(box_ty, "thrower", "()I", 0x0001, 1);

    std::vector<std::uint8_t> code;
    // v0 = 0 (counter), v1 = 64 (limit)
    push_const32(code, 0, 0);
    push_const32(code, 1, 64);
    const std::size_t loop_pc = code.size();
    // v2 = Box.make()
    code.push_back(shld::opcode::INVOKE_STATIC);
    push_u32_le(code, 0);
    code.push_back(0);
    code.push_back(shld::opcode::MOVE_RESULT_OBJ);
    code.push_back(2);
    // v3 = v2 (bump pin_count on shared slot)
    code.push_back(shld::opcode::MOVE_OBJ);
    code.push_back(3);
    code.push_back(2);
    // Monitor enter/exit on aliased slot
    code.push_back(shld::opcode::MONITOR_ENTER);
    code.push_back(3);
    code.push_back(shld::opcode::MONITOR_EXIT);
    code.push_back(3);
    // v2 = Box.make() (unpin old v2, acquire recycled/bumped slot)
    code.push_back(shld::opcode::INVOKE_STATIC);
    push_u32_le(code, 0);
    code.push_back(0);
    code.push_back(shld::opcode::MOVE_RESULT_OBJ);
    code.push_back(2);
    // v3 = null (unpin last alias -> returns first slot to free_head)
    code.push_back(shld::opcode::CONST_NULL);
    code.push_back(3);
    // v0 = v0 + 1; if (v0 < v1) goto loop_pc
    push_const32(code, 4, 1);
    code.push_back(shld::opcode::ADD_I32);
    code.push_back(0);
    code.push_back(0);
    code.push_back(4);
    const std::size_t br_pc = code.size();
    code.push_back(shld::opcode::IF_I32);
    code.push_back(0);
    code.push_back(1);
    code.push_back(shld::branch_condition::LT);
    push_i32_le(code, static_cast<std::int32_t>(loop_pc) -
                          static_cast<std::int32_t>(br_pc));

    // Try calling thrower() to exercise detach_slot() on cross-frame exception
    const std::uint32_t try_start = static_cast<std::uint32_t>(code.size());
    code.push_back(shld::opcode::INVOKE_STATIC);
    push_u32_le(code, 1);
    code.push_back(0);
    const std::uint32_t try_end = static_cast<std::uint32_t>(code.size());
    push_const32(code, 0, -1);
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(0);

    const std::uint32_t handler_pc = static_cast<std::uint32_t>(code.size());
    code.push_back(shld::opcode::MOVE_EXC);
    code.push_back(4);
    code.push_back(shld::opcode::CONST_NULL);
    code.push_back(4);
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(0);

    shield::container::TryEntry try_entry;
    try_entry.start_pc = try_start;
    try_entry.end_pc = try_end;
    try_entry.handler_pc = handler_pc;
    try_entry.catch_type_idx = exc_ty;
    fx.add_method(5, 0, 0x0001, box_ty, code, {try_entry});

    // Method 1: new RuntimeException; throw
    std::vector<std::uint8_t> throw_code;
    throw_code.push_back(shld::opcode::NEW_INSTANCE);
    throw_code.push_back(0);
    push_u32_le(throw_code, exc_ty);
    throw_code.push_back(shld::opcode::THROW);
    throw_code.push_back(0);
    fx.add_method(1, 0, 0x0001, box_ty, throw_code, {});
    fx.finish();

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    CHECK(interp.execute(fx.prog, 0, nullptr, 0, res, &jni.env) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 64);
    CHECK(alloc_count == 128);
    CHECK(mon_enter == 64);
    CHECK(mon_exit == 64);
    CHECK(jni.state.last_thrown == nullptr);
    return 0;
}

int test_local_resolve_invalidated_by_nested_clear() {
    shield::testing::MockJniHarness jni;
    JNIEnv* env = &jni.env;
    shield::runtime::clear_resolution_cache(env);

    static int find_calls = 0;
    static JNIEnv* active_env = nullptr;
    find_calls = 0;
    active_env = env;

    static auto orig_find_class = jni.jni_table.FindClass;
    jni.jni_table.FindClass = [](JNIEnv* e, const char* name) -> jclass {
        if (name != nullptr && std::strcmp(name, "x/NestedClear") == 0) {
            ++find_calls;
            // Simulate <clinit> or nested call clearing the resolution cache
            // mid-miss before local_resolve() writes the resolved entry.
            if (find_calls == 1 && active_env != nullptr) {
                shield::runtime::clear_resolution_cache(active_env);
            }
        }
        return orig_find_class(e, name);
    };

    std::vector<std::uint8_t> code;
    code.push_back(shld::opcode::CONST_CLASS);
    code.push_back(0);
    push_u32_le(code, 0);
    push_const32(code, 1, 77);
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(1);

    auto prog = make_single_method_program(2, 0, code, false);
    prog.program_id = 0xCAFE1001ull;
    PoolBuilder pool(prog);
    pool.type("Lx/NestedClear;", "x/NestedClear");
    pool.finish();

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    CHECK(interp.execute(prog, 0, nullptr, 0, res, env) == shield::Status::kOk);
    CHECK(res.i32_value == 77);
    const int calls_after_first = find_calls;
    CHECK(calls_after_first >= 1);

    // Next call with no intervening clear should hit the refreshed (epoch, loader_gen).
    CHECK(interp.execute(prog, 0, nullptr, 0, res, env) == shield::Status::kOk);
    CHECK(res.i32_value == 77);
    CHECK(find_calls == calls_after_first);

    // A subsequent explicit clear must invalidate the cached entry and re-resolve.
    shield::runtime::clear_resolution_cache(env);
    CHECK(interp.execute(prog, 0, nullptr, 0, res, env) == shield::Status::kOk);
    CHECK(res.i32_value == 77);
    CHECK(find_calls > calls_after_first);

    shield::runtime::clear_resolution_cache(env);
    return 0;
}

int test_stack_overflow_does_not_poison_tls_cache() {
    shield::testing::MockJniHarness jni;
    JNIEnv* env = &jni.env;
    shield::runtime::clear_resolution_cache(env);

    static int find_calls = 0;
    find_calls = 0;
    static auto orig_find_class = jni.jni_table.FindClass;
    jni.jni_table.FindClass = [](JNIEnv* e, const char* name) -> jclass {
        if (name != nullptr && std::strcmp(name, "x/AfterSoe") == 0) {
            ++find_calls;
        }
        return orig_find_class(e, name);
    };
    jni.jni_table.GetStaticIntField = [](JNIEnv*, jclass, jfieldID) -> jint {
        return 42;
    };

    DispatchFixture fx;
    fx.prog.program_id = 0xCAFE2002ull;
    const std::uint32_t base = fx.add_type("Lx/Base;");
    const std::uint32_t after_soe = fx.add_type("Lx/AfterSoe;");
    const std::uint32_t soe = fx.add_type("Ljava/lang/StackOverflowError;");
    fx.add_slice(0, false, {});
    fx.add_pool_method(base, "recurse", "()I", 0x0001, 1);

    shield::container::PoolFieldEntry sf;
    sf.owner_type_idx = after_soe;
    sf.name_str_idx = fx.add_string("val");
    sf.desc_str_idx = fx.add_string("I");
    sf.flags = 0x0008;
    sf.value_kind = shld::value_kind::INT;
    fx.prog.pools.fields.push_back(sf);

    std::vector<std::uint8_t> code;
    code.push_back(shld::opcode::INVOKE_STATIC);
    push_u32_le(code, 0);
    code.push_back(0);
    code.push_back(shld::opcode::MOVE_RESULT_32);
    code.push_back(0);
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(0);

    const std::uint32_t handler_pc = static_cast<std::uint32_t>(code.size());
    code.push_back(shld::opcode::MOVE_EXC);
    code.push_back(1);
    code.push_back(shld::opcode::CONST_CLASS);
    code.push_back(2);
    push_u32_le(code, after_soe);
    code.push_back(shld::opcode::SGET);
    code.push_back(0);
    push_u32_le(code, 0);
    code.push_back(shld::value_kind::INT);
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(0);

    shield::container::TryEntry try_entry;
    try_entry.start_pc = 0;
    try_entry.end_pc = 6;
    try_entry.handler_pc = handler_pc;
    try_entry.catch_type_idx = soe;
    fx.add_method(3, 0, 0x0001, base, code, {try_entry});
    fx.finish();

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    CHECK(interp.execute(fx.prog, 0, nullptr, 0, res, env) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 42);
    CHECK(jni.state.last_thrown == nullptr);
    const int calls_after_first = find_calls;
    CHECK(calls_after_first >= 1);

    // Follow-up execution must reuse the valid TLS cache entry rather than
    // being poisoned by (0, 0) tokens left over from StackOverflowError.
    CHECK(interp.execute(fx.prog, 0, nullptr, 0, res, env) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 42);
    CHECK(find_calls == calls_after_first);

    shield::runtime::clear_resolution_cache(env);
    return 0;
}

// Two methods in different declaring classes (x/Sub -> x/Mid, x/Other -> x/Base)
// executing INVOKE_SUPER on the exact same method_idx must dispatch to each
// class's own superclass rather than colliding in ThreadLocalCache.
int test_invoke_super_tls_isolation_across_declaring_classes() {
    auto run_case = [](bool permute_isa) -> int {
        shield::testing::MockJniHarness jni;
        shield::runtime::clear_resolution_cache(&jni.env);
        jni.state.superclass_by_name["x/Sub"] = "x/Mid";
        jni.state.superclass_by_name["x/Other"] = "x/Base";
        jni.jni_table.CallNonvirtualIntMethodA =
            [](JNIEnv*, jobject, jclass clazz, jmethodID, const jvalue*) -> jint {
            auto* mock_cls = static_cast<shield::testing::MockClassObject*>(clazz);
            if (mock_cls != nullptr) {
                shield::testing::mock_state_slot()->last_nonvirtual_owner =
                    mock_cls->name;
                if (mock_cls->name == "x/Mid") return 11;
                if (mock_cls->name == "x/Base") return 22;
            }
            return -1;
        };

        DispatchFixture fx;
        fx.prog.program_id = permute_isa ? 0xCAFE3002ull : 0xCAFE3001ull;
        const std::uint32_t sub_ty = fx.add_type("Lx/Sub;");
        const std::uint32_t other_ty = fx.add_type("Lx/Other;");
        const std::uint32_t abs_ty = fx.add_type("Lx/AbstractBase;");
        fx.add_pool_method(abs_ty, "value", "()I", 0x0000,
                           shld::value_kind::INT);

        auto make_super_code = [](std::uint32_t new_ty) {
            std::vector<std::uint8_t> code;
            code.push_back(shld::opcode::NEW_INSTANCE);
            code.push_back(1);
            push_u32_le(code, new_ty);
            code.push_back(shld::opcode::INVOKE_SUPER);
            push_u32_le(code, 0);  // exact same method_idx in both methods
            code.push_back(1);
            code.push_back(1);
            code.push_back(shld::opcode::MOVE_RESULT_32);
            code.push_back(0);
            code.push_back(shld::opcode::RETURN_32);
            code.push_back(0);
            return code;
        };

        fx.add_method(2, 0, 0x0000, sub_ty, make_super_code(sub_ty), {});
        fx.add_method(2, 0, 0x0000, other_ty, make_super_code(other_ty), {});
        fx.finish();

        if (permute_isa) {
            std::uint8_t encode_table[256];
            std::uint64_t rng = 0x517cc1b727220a95ULL;
            for (std::size_t i = 0; i < 256; ++i) {
                fx.prog.isa.decode_table[i] = static_cast<std::uint8_t>(i);
            }
            for (std::size_t i = 255; i > 0; --i) {
                rng ^= rng >> 12;
                rng ^= rng << 25;
                rng ^= rng >> 27;
                const std::size_t j = (rng * 0x2545F4914F6CDD1DULL) % (i + 1);
                const std::uint8_t tmp = fx.prog.isa.decode_table[i];
                fx.prog.isa.decode_table[i] = fx.prog.isa.decode_table[j];
                fx.prog.isa.decode_table[j] = tmp;
            }
            for (std::size_t wire = 0; wire < 256; ++wire) {
                encode_table[fx.prog.isa.decode_table[wire]] =
                    static_cast<std::uint8_t>(wire);
            }
            // Opcode offsets in make_super_code: NEW_INSTANCE(0), INVOKE_SUPER(6),
            // MOVE_RESULT_32(13), RETURN_32(15).
            const std::size_t op_pos[] = {0, 6, 13, 15};
            for (const auto& m : fx.prog.methods.methods) {
                for (const std::size_t pos : op_pos) {
                    fx.prog.methods.code_blob[m.code_off + pos] =
                        encode_table[fx.prog.methods.code_blob[m.code_off + pos]];
                }
            }
        }

        shield::VmpInterpreter interp;
        shield::ExecuteResult res;
        jni.state.last_nonvirtual_owner.clear();
        CHECK(interp.execute(fx.prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 11);
        CHECK(jni.state.last_nonvirtual_owner == "x/Mid");

        jni.state.last_nonvirtual_owner.clear();
        CHECK(interp.execute(fx.prog, 1, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 22);
        CHECK(jni.state.last_nonvirtual_owner == "x/Base");

        shield::runtime::clear_resolution_cache(&jni.env);
        return 0;
    };

    if (run_case(false) != 0) return 1;
    if (run_case(true) != 0) return 1;
    return 0;
}

int test_do_field_primitive_and_object_semantics() {
    shield::testing::MockJniHarness jni;
    JNIEnv* env = &jni.env;
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;

    static jint s_i = 0, s_si = 0;
    static jlong s_l = 0, s_sl = 0;
    static jfloat s_f = 0.0f, s_sf = 0.0f;
    static jdouble s_d = 0.0, s_sd = 0.0;
    static jboolean s_z = 0, s_sz = 0;
    static jobject s_obj = nullptr, s_sobj = nullptr;
    static int exc_checks = 0;
    static bool throw_on_obj_get = false;

    static auto orig_exc_check = jni.jni_table.ExceptionCheck;
    jni.jni_table.ExceptionCheck = [](JNIEnv* e) -> jboolean {
        ++exc_checks;
        return orig_exc_check(e);
    };
    jni.jni_table.SetIntField = [](JNIEnv*, jobject, jfieldID, jint v) { s_i = v; };
    jni.jni_table.GetIntField = [](JNIEnv*, jobject, jfieldID) -> jint { return s_i; };
    jni.jni_table.SetStaticIntField = [](JNIEnv*, jclass, jfieldID, jint v) { s_si = v; };
    jni.jni_table.GetStaticIntField = [](JNIEnv*, jclass, jfieldID) -> jint { return s_si; };
    jni.jni_table.SetLongField = [](JNIEnv*, jobject, jfieldID, jlong v) { s_l = v; };
    jni.jni_table.GetLongField = [](JNIEnv*, jobject, jfieldID) -> jlong { return s_l; };
    jni.jni_table.SetStaticLongField = [](JNIEnv*, jclass, jfieldID, jlong v) { s_sl = v; };
    jni.jni_table.GetStaticLongField = [](JNIEnv*, jclass, jfieldID) -> jlong { return s_sl; };
    jni.jni_table.SetFloatField = [](JNIEnv*, jobject, jfieldID, jfloat v) { s_f = v; };
    jni.jni_table.GetFloatField = [](JNIEnv*, jobject, jfieldID) -> jfloat { return s_f; };
    jni.jni_table.SetStaticFloatField = [](JNIEnv*, jclass, jfieldID, jfloat v) { s_sf = v; };
    jni.jni_table.GetStaticFloatField = [](JNIEnv*, jclass, jfieldID) -> jfloat { return s_sf; };
    jni.jni_table.SetDoubleField = [](JNIEnv*, jobject, jfieldID, jdouble v) { s_d = v; };
    jni.jni_table.GetDoubleField = [](JNIEnv*, jobject, jfieldID) -> jdouble { return s_d; };
    jni.jni_table.SetStaticDoubleField = [](JNIEnv*, jclass, jfieldID, jdouble v) { s_sd = v; };
    jni.jni_table.GetStaticDoubleField = [](JNIEnv*, jclass, jfieldID) -> jdouble { return s_sd; };
    jni.jni_table.SetBooleanField = [](JNIEnv*, jobject, jfieldID, jboolean v) { s_z = v; };
    jni.jni_table.GetBooleanField = [](JNIEnv*, jobject, jfieldID) -> jboolean { return s_z; };
    jni.jni_table.SetStaticBooleanField = [](JNIEnv*, jclass, jfieldID, jboolean v) { s_sz = v; };
    jni.jni_table.GetStaticBooleanField = [](JNIEnv*, jclass, jfieldID) -> jboolean { return s_sz; };
    jni.jni_table.SetObjectField = [](JNIEnv*, jobject, jfieldID, jobject v) { s_obj = v; };
    jni.jni_table.GetObjectField = [](JNIEnv* e, jobject, jfieldID) -> jobject {
        if (throw_on_obj_get) {
            e->ThrowNew(e->FindClass("java/lang/IllegalStateException"), "boom");
            return nullptr;
        }
        return s_obj;
    };
    jni.jni_table.SetStaticObjectField = [](JNIEnv*, jclass, jfieldID, jobject v) { s_sobj = v; };
    jni.jni_table.GetStaticObjectField = [](JNIEnv* e, jclass, jfieldID) -> jobject {
        if (throw_on_obj_get) {
            e->ThrowNew(e->FindClass("java/lang/IllegalStateException"), "sboom");
            return nullptr;
        }
        return s_sobj;
    };

    // Part A: Primitive IPUT/IGET/SPUT/SGET (int/long/float/double/boolean)
    {
        std::vector<std::uint8_t> code;
        // v0 = new x/Fields
        code.push_back(shld::opcode::NEW_INSTANCE);
        code.push_back(0);
        push_u32_le(code, 0);
        // int: v1 = -123
        push_const32(code, 1, -123);
        code.push_back(shld::opcode::IPUT); code.push_back(1); code.push_back(0);
        push_u32_le(code, 0); code.push_back(shld::value_kind::INT);
        code.push_back(shld::opcode::IGET); code.push_back(2); code.push_back(0);
        push_u32_le(code, 0); code.push_back(shld::value_kind::INT);
        code.push_back(shld::opcode::SPUT); code.push_back(2);
        push_u32_le(code, 1); code.push_back(shld::value_kind::INT);
        code.push_back(shld::opcode::SGET); code.push_back(2);
        push_u32_le(code, 1); code.push_back(shld::value_kind::INT);

        // long: 0x0102030405060708
        code.push_back(shld::opcode::CONST_64); code.push_back(3);
        push_u32_le(code, 0x05060708u);
        push_u32_le(code, 0x01020304u);
        code.push_back(shld::opcode::IPUT); code.push_back(3); code.push_back(0);
        push_u32_le(code, 2); code.push_back(shld::value_kind::LONG);
        code.push_back(shld::opcode::IGET); code.push_back(4); code.push_back(0);
        push_u32_le(code, 2); code.push_back(shld::value_kind::LONG);
        code.push_back(shld::opcode::SPUT); code.push_back(4);
        push_u32_le(code, 3); code.push_back(shld::value_kind::LONG);
        code.push_back(shld::opcode::SGET); code.push_back(4);
        push_u32_le(code, 3); code.push_back(shld::value_kind::LONG);

        // float: 3.5f (0x40600000)
        push_const32(code, 5, 0x40600000);
        code.push_back(shld::opcode::IPUT); code.push_back(5); code.push_back(0);
        push_u32_le(code, 4); code.push_back(shld::value_kind::FLOAT);
        code.push_back(shld::opcode::IGET); code.push_back(5); code.push_back(0);
        push_u32_le(code, 4); code.push_back(shld::value_kind::FLOAT);
        code.push_back(shld::opcode::SPUT); code.push_back(5);
        push_u32_le(code, 5); code.push_back(shld::value_kind::FLOAT);
        code.push_back(shld::opcode::SGET); code.push_back(5);
        push_u32_le(code, 5); code.push_back(shld::value_kind::FLOAT);

        // double: 2.5 (0x4004000000000000)
        code.push_back(shld::opcode::CONST_64); code.push_back(6);
        push_u32_le(code, 0x00000000u);
        push_u32_le(code, 0x40040000u);
        code.push_back(shld::opcode::IPUT); code.push_back(6); code.push_back(0);
        push_u32_le(code, 6); code.push_back(shld::value_kind::DOUBLE);
        code.push_back(shld::opcode::IGET); code.push_back(6); code.push_back(0);
        push_u32_le(code, 6); code.push_back(shld::value_kind::DOUBLE);
        code.push_back(shld::opcode::SPUT); code.push_back(6);
        push_u32_le(code, 7); code.push_back(shld::value_kind::DOUBLE);
        code.push_back(shld::opcode::SGET); code.push_back(6);
        push_u32_le(code, 7); code.push_back(shld::value_kind::DOUBLE);

        // boolean: 0x123 -> normalized to 1
        push_const32(code, 7, 0x123);
        code.push_back(shld::opcode::IPUT); code.push_back(7); code.push_back(0);
        push_u32_le(code, 8); code.push_back(shld::value_kind::BOOL);
        code.push_back(shld::opcode::IGET); code.push_back(7); code.push_back(0);
        push_u32_le(code, 8); code.push_back(shld::value_kind::BOOL);
        code.push_back(shld::opcode::SPUT); code.push_back(7);
        push_u32_le(code, 9); code.push_back(shld::value_kind::BOOL);
        code.push_back(shld::opcode::SGET); code.push_back(7);
        push_u32_le(code, 9); code.push_back(shld::value_kind::BOOL);

        code.push_back(shld::opcode::RETURN_32);
        code.push_back(2);

        auto prog = make_single_method_program(8, 0, code, false);
        PoolBuilder pool(prog);
        const std::uint32_t ty = pool.type("Lx/Fields;", "x/Fields");
        pool.field(ty, "i", "I", 0, shld::value_kind::INT);
        pool.field(ty, "si", "I", 0x0008, shld::value_kind::INT);
        pool.field(ty, "l", "J", 0, shld::value_kind::LONG);
        pool.field(ty, "sl", "J", 0x0008, shld::value_kind::LONG);
        pool.field(ty, "f", "F", 0, shld::value_kind::FLOAT);
        pool.field(ty, "sf", "F", 0x0008, shld::value_kind::FLOAT);
        pool.field(ty, "d", "D", 0, shld::value_kind::DOUBLE);
        pool.field(ty, "sd", "D", 0x0008, shld::value_kind::DOUBLE);
        pool.field(ty, "z", "Z", 0, shld::value_kind::BOOL);
        pool.field(ty, "sz", "Z", 0x0008, shld::value_kind::BOOL);
        pool.finish();

        // Warm resolution cache so only field ops run during measurement
        exc_checks = 0;
        CHECK(interp.execute(prog, 0, nullptr, 0, res, env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == -123);
        CHECK(s_i == -123 && s_si == -123);
        CHECK(s_l == 0x0102030405060708LL && s_sl == 0x0102030405060708LL);
        CHECK(s_f == 3.5f && s_sf == 3.5f);
        CHECK(s_d == 2.5 && s_sd == 2.5);
        CHECK(s_z == 1 && s_sz == 1);
    }

    // Part B: Object field IPUT/IGET/SPUT/SGET + null-receiver NPE + pending exception
    {
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::NEW_INSTANCE);
        code.push_back(0);
        push_u32_le(code, 0);
        code.push_back(shld::opcode::CONST_STR);
        code.push_back(1);
        push_u32_le(code, 0);
        code.push_back(shld::opcode::IPUT); code.push_back(1); code.push_back(0);
        push_u32_le(code, 0); code.push_back(shld::value_kind::OBJ);
        code.push_back(shld::opcode::IGET); code.push_back(2); code.push_back(0);
        push_u32_le(code, 0); code.push_back(shld::value_kind::OBJ);
        code.push_back(shld::opcode::SPUT); code.push_back(2);
        push_u32_le(code, 1); code.push_back(shld::value_kind::OBJ);
        code.push_back(shld::opcode::SGET); code.push_back(3);
        push_u32_le(code, 1); code.push_back(shld::value_kind::OBJ);
        push_const32(code, 4, 1);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(4);

        auto prog = make_single_method_program(5, 0, code, false);
        PoolBuilder pool(prog);
        pool.string("val");
        const std::uint32_t ty = pool.type("Lx/ObjFields;", "x/ObjFields");
        pool.field(ty, "o", "Ljava/lang/Object;", 0, shld::value_kind::OBJ);
        pool.field(ty, "so", "Ljava/lang/Object;", 0x0008, shld::value_kind::OBJ);
        pool.finish();

        throw_on_obj_get = false;
        exc_checks = 0;
        CHECK(interp.execute(prog, 0, nullptr, 0, res, env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 1);
        CHECK(s_obj != nullptr && s_sobj != nullptr);
        CHECK(exc_checks >= 4);

        // Pending exception on object IGET must propagate
        throw_on_obj_get = true;
        CHECK(interp.execute(prog, 0, nullptr, 0, res, env) ==
              shield::Status::kJniException);
        CHECK(jni.state.last_thrown != nullptr);
        env->ExceptionClear();
        throw_on_obj_get = false;
    }

    // Part C: Null-receiver NPE on object IGET
    {
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::CONST_NULL);
        code.push_back(0);
        code.push_back(shld::opcode::IGET); code.push_back(1); code.push_back(0);
        push_u32_le(code, 0); code.push_back(shld::value_kind::OBJ);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(1);

        auto prog = make_single_method_program(2, 0, code, false);
        PoolBuilder pool(prog);
        const std::uint32_t ty = pool.type("Lx/ObjFields;", "x/ObjFields");
        pool.field(ty, "o", "Ljava/lang/Object;", 0, shld::value_kind::OBJ);
        pool.finish();

        CHECK(interp.execute(prog, 0, nullptr, 0, res, env) ==
              shield::Status::kJniException);
        CHECK(jni.state.last_thrown != nullptr);
        env->ExceptionClear();
    }

    return 0;
}


int test_invoke_fast_path_collection_shapes_verified() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    shield::testing::MockJniHarness jni;

    static int s_size_calls = 0;
    static int s_has_next_calls = 0;
    static int s_next_calls = 0;
    static int s_clear_calls = 0;
    static int s_get_calls = 0;
    static int s_add_calls = 0;
    static int s_last_get_index = -1;
    static bool s_size_argv_null = false;
    static bool s_has_next_argv_null = false;
    static bool s_next_argv_null = false;
    static bool s_clear_argv_null = false;
    static bool s_get_argv_nonnull = false;
    static bool s_add_argv_nonnull = false;
    static jobject s_last_added_obj = nullptr;
    static jobject s_returned_elem = nullptr;

    jni.jni_table.CallIntMethodA =
        [](JNIEnv*, jobject, jmethodID, const jvalue* args) -> jint {
        ++s_size_calls;
        s_size_argv_null = (args == nullptr);
        return 17;
    };
    jni.jni_table.CallBooleanMethodA =
        [](JNIEnv*, jobject, jmethodID, const jvalue* args) -> jboolean {
        if (args == nullptr) {
            ++s_has_next_calls;
            s_has_next_argv_null = true;
            return static_cast<jboolean>(3);  // verify & 1u normalization
        }
        ++s_add_calls;
        s_add_argv_nonnull = (args->l != nullptr);
        s_last_added_obj = args->l;
        return JNI_TRUE;
    };
    jni.jni_table.CallObjectMethodA =
        [](JNIEnv* env, jobject, jmethodID, const jvalue* args) -> jobject {
        if (args == nullptr) {
            ++s_next_calls;
            s_next_argv_null = true;
            jclass cls = env->FindClass("java/lang/Object");
            jobject obj = env->AllocObject(cls);
            env->DeleteLocalRef(cls);
            return obj;
        }
        ++s_get_calls;
        s_get_argv_nonnull = true;
        s_last_get_index = args->i;
        jclass cls = env->FindClass("java/lang/Object");
        jobject obj = env->AllocObject(cls);
        env->DeleteLocalRef(cls);
        s_returned_elem = obj;
        return obj;
    };
    jni.jni_table.CallVoidMethodA =
        [](JNIEnv*, jobject, jmethodID, const jvalue* args) {
        ++s_clear_calls;
        s_clear_argv_null = (args == nullptr);
    };

    for (std::uint8_t shift : {std::uint8_t{0}, std::uint8_t{53}}) {
        s_size_calls = s_has_next_calls = s_next_calls = 0;
        s_clear_calls = s_get_calls = s_add_calls = 0;
        s_last_get_index = -1;
        s_size_argv_null = s_has_next_argv_null = false;
        s_next_argv_null = s_clear_argv_null = false;
        s_get_argv_nonnull = s_add_argv_nonnull = false;
        s_last_added_obj = s_returned_elem = nullptr;

        std::vector<std::uint8_t> code;
        std::vector<std::size_t> opcode_positions;
        auto push_op = [&](std::uint8_t op) {
            opcode_positions.push_back(code.size());
            code.push_back(op);
        };

        // v0 = new java/util/ArrayList
        push_op(shld::opcode::NEW_INSTANCE);
        code.push_back(0);
        push_u32_le(code, 0);

        // v1 = v0.size()I (0-arg, INVOKE_VIRTUAL) -> 17
        push_op(shld::opcode::INVOKE_VIRTUAL);
        push_u32_le(code, 0);
        code.push_back(1);
        code.push_back(0);
        push_op(shld::opcode::MOVE_RESULT_32);
        code.push_back(1);

        // v2 = v0.hasNext()Z (0-arg, INVOKE_INTERFACE) -> 1 (normalized from 3)
        push_op(shld::opcode::INVOKE_INTERFACE);
        push_u32_le(code, 1);
        code.push_back(1);
        code.push_back(0);
        push_op(shld::opcode::MOVE_RESULT_32);
        code.push_back(2);

        // v3 = v0.next()Ljava/lang/Object; (0-arg, INVOKE_INTERFACE)
        push_op(shld::opcode::INVOKE_INTERFACE);
        push_u32_le(code, 2);
        code.push_back(1);
        code.push_back(0);
        push_op(shld::opcode::MOVE_RESULT_OBJ);
        code.push_back(3);

        // v4 = 5; v5 = v0.get(v4)Ljava/lang/Object; (1-int-arg, INVOKE_VIRTUAL)
        push_op(shld::opcode::CONST_32);
        code.push_back(4);
        push_i32_le(code, 5);
        push_op(shld::opcode::INVOKE_VIRTUAL);
        push_u32_le(code, 3);
        code.push_back(2);
        code.push_back(0);
        code.push_back(4);
        push_op(shld::opcode::MOVE_RESULT_OBJ);
        code.push_back(5);

        // v6 = v0.add(v5)Z (1-obj-arg, INVOKE_INTERFACE) -> 1
        push_op(shld::opcode::INVOKE_INTERFACE);
        push_u32_le(code, 4);
        code.push_back(2);
        code.push_back(0);
        code.push_back(5);
        push_op(shld::opcode::MOVE_RESULT_32);
        code.push_back(6);

        // v0.clear()V (0-arg, INVOKE_INTERFACE)
        push_op(shld::opcode::INVOKE_INTERFACE);
        push_u32_le(code, 5);
        code.push_back(1);
        code.push_back(0);

        // v1 = v1 + v2 + v6 = 17 + 1 + 1 = 19
        push_op(shld::opcode::ADD_I32);
        code.push_back(1);
        code.push_back(1);
        code.push_back(2);
        push_op(shld::opcode::ADD_I32);
        code.push_back(1);
        code.push_back(1);
        code.push_back(6);
        push_op(shld::opcode::RETURN_32);
        code.push_back(1);

        auto prog = make_single_method_program(7, 0, code, false);
        PoolBuilder pool(prog);
        const std::uint32_t list_ty =
            pool.type("Ljava/util/ArrayList;", "java/util/ArrayList");
        const std::uint32_t iter_ty =
            pool.type("Ljava/util/Iterator;", "java/util/Iterator");
        pool.method(list_ty, "size", "()I", 0, shld::value_kind::INT, {});
        pool.method(iter_ty, "hasNext", "()Z", 0, shld::value_kind::BOOL, {});
        pool.method(iter_ty, "next", "()Ljava/lang/Object;", 0,
                    shld::value_kind::OBJ, {});
        pool.method(list_ty, "get", "(I)Ljava/lang/Object;", 0,
                    shld::value_kind::OBJ, {shld::value_kind::INT});
        pool.method(list_ty, "add", "(Ljava/lang/Object;)Z", 0,
                    shld::value_kind::BOOL, {shld::value_kind::OBJ});
        pool.method(list_ty, "clear", "()V", 0, shld::value_kind::VOID, {});
        pool.finish();

        if (shift != 0) {
            for (std::size_t i = 0; i < 256; ++i) {
                prog.isa.decode_table[(i + shift) & 0xffu] =
                    static_cast<std::uint8_t>(i);
            }
            for (const std::size_t pos : opcode_positions) {
                prog.methods.code_blob[pos] = static_cast<std::uint8_t>(
                    (prog.methods.code_blob[pos] + shift) & 0xffu);
            }
        }

        CHECK(shield::container::verify_vmp_method(
                  prog.isa, prog.pools, prog.methods,
                  prog.methods.methods[0]) == shield::Status::kOk);
        CHECK(prog.methods.methods[0].verified);
        CHECK(interp.execute(prog, 0, nullptr, 0, res, &jni.env) ==
              shield::Status::kOk);
        CHECK(res.i32_value == 19);
        CHECK(s_size_calls == 1 && s_size_argv_null);
        CHECK(s_has_next_calls == 1 && s_has_next_argv_null);
        CHECK(s_next_calls == 1 && s_next_argv_null);
        CHECK(s_clear_calls == 1 && s_clear_argv_null);
        CHECK(s_get_calls == 1 && s_get_argv_nonnull && s_last_get_index == 5);
        CHECK(s_add_calls == 1 && s_add_argv_nonnull &&
              s_last_added_obj == s_returned_elem);
    }
    return 0;
}

int test_invoke_fast_path_npe_and_exception_propagation() {
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    shield::testing::MockJniHarness jni;
    JNIEnv* env = &jni.env;

    jni.jni_table.CallIntMethodA =
        [](JNIEnv* e, jobject, jmethodID, const jvalue*) -> jint {
        e->ThrowNew(e->FindClass("java/lang/IllegalStateException"), "int-boom");
        return -1;
    };
    jni.jni_table.CallObjectMethodA =
        [](JNIEnv* e, jobject, jmethodID, const jvalue*) -> jobject {
        jclass cls = e->FindClass("java/lang/Object");
        jobject obj = e->AllocObject(cls);
        e->DeleteLocalRef(cls);
        e->ThrowNew(e->FindClass("java/lang/IllegalStateException"), "obj-boom");
        return obj;  // verify fast path deletes local ref on exception
    };

    // Null-receiver NPE on fast-path 0-arg call
    {
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::CONST_NULL);
        code.push_back(0);
        code.push_back(shld::opcode::INVOKE_VIRTUAL);
        push_u32_le(code, 0);
        code.push_back(1);
        code.push_back(0);
        code.push_back(shld::opcode::MOVE_RESULT_32);
        code.push_back(1);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(1);

        auto prog = make_single_method_program(2, 0, code, false);
        PoolBuilder pool(prog);
        const std::uint32_t ty = pool.type("Ljava/util/List;", "java/util/List");
        pool.method(ty, "size", "()I", 0, shld::value_kind::INT, {});
        pool.finish();

        CHECK(interp.execute(prog, 0, nullptr, 0, res, env) ==
              shield::Status::kJniException);
        CHECK(jni.state.last_thrown != nullptr);
        env->ExceptionClear();
    }

    // Pending exception on fast-path int return
    {
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::NEW_INSTANCE);
        code.push_back(0);
        push_u32_le(code, 0);
        code.push_back(shld::opcode::INVOKE_VIRTUAL);
        push_u32_le(code, 0);
        code.push_back(1);
        code.push_back(0);
        code.push_back(shld::opcode::MOVE_RESULT_32);
        code.push_back(1);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(1);

        auto prog = make_single_method_program(2, 0, code, false);
        PoolBuilder pool(prog);
        const std::uint32_t ty = pool.type("Ljava/util/List;", "java/util/List");
        pool.method(ty, "size", "()I", 0, shld::value_kind::INT, {});
        pool.finish();

        CHECK(interp.execute(prog, 0, nullptr, 0, res, env) ==
              shield::Status::kJniException);
        CHECK(jni.state.last_thrown != nullptr);
        env->ExceptionClear();
    }

    // Pending exception on fast-path Object return (must propagate & delete local ref)
    {
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::NEW_INSTANCE);
        code.push_back(0);
        push_u32_le(code, 0);
        code.push_back(shld::opcode::INVOKE_INTERFACE);
        push_u32_le(code, 0);
        code.push_back(1);
        code.push_back(0);
        code.push_back(shld::opcode::MOVE_RESULT_OBJ);
        code.push_back(1);
        push_const32(code, 2, 0);
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(2);

        auto prog = make_single_method_program(3, 0, code, false);
        PoolBuilder pool(prog);
        const std::uint32_t ty =
            pool.type("Ljava/util/Iterator;", "java/util/Iterator");
        pool.method(ty, "next", "()Ljava/lang/Object;", 0,
                    shld::value_kind::OBJ, {});
        pool.finish();

        CHECK(interp.execute(prog, 0, nullptr, 0, res, env) ==
              shield::Status::kJniException);
        CHECK(jni.state.last_thrown != nullptr);
        env->ExceptionClear();
    }

    return 0;
}

int test_invoke_fast_path_respects_vmp_direct_dispatch() {
    shield::testing::MockJniHarness jni;
    static int jni_calls = 0;
    jni_calls = 0;
    jni.jni_table.CallIntMethodA =
        [](JNIEnv*, jobject, jmethodID, const jvalue*) -> jint {
        ++jni_calls;
        return -999;
    };

    DispatchFixture fx;
    const std::uint32_t cls = fx.add_type("Lx/VirtList;");
    fx.add_slice(1, true, {});  // monomorphic final -> VMP method 1
    fx.add_pool_method(cls, "size", "()I", 0, 1);

    // Method 0: new x/VirtList; INVOKE_VIRTUAL size()I; RETURN_32
    std::vector<std::uint8_t> code;
    code.push_back(shld::opcode::NEW_INSTANCE);
    code.push_back(0);
    push_u32_le(code, cls);
    code.push_back(shld::opcode::INVOKE_VIRTUAL);
    push_u32_le(code, 0);
    code.push_back(1);
    code.push_back(0);
    code.push_back(shld::opcode::MOVE_RESULT_32);
    code.push_back(1);
    code.push_back(shld::opcode::RETURN_32);
    code.push_back(1);
    fx.add_method(2, 0, 0x0001, cls, code, {});

    // Method 1: virtualized size()I returns 73
    std::vector<std::uint8_t> target_code;
    push_const32(target_code, 0, 73);
    target_code.push_back(shld::opcode::RETURN_32);
    target_code.push_back(0);
    fx.add_method(1, 1, 0x0000, cls, target_code, {});
    fx.finish();

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    CHECK(interp.execute(fx.prog, 0, nullptr, 0, res, &jni.env) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 73);
    CHECK(jni_calls == 0);
    return 0;
}

int main() {
    if (test_frame_arena_stability_and_ref_slots() != 0) {
        return 1;
    }
    if (test_ref_slot_array_cache_and_depth_guard() != 0) {
        return 1;
    }
    if (test_verified_switch_binary_search_and_computed_goto() != 0) {
        return 1;
    }
    if (test_wrapping_arithmetic_and_conditions() != 0) {
        return 1;
    }
    if (test_bounds_and_step_limit() != 0) {
        return 1;
    }
    if (test_reference_equivalence_vectors() != 0) {
        return 1;
    }
    if (test_invoke_static_via_mock_jni() != 0) {
        return 1;
    }
    if (test_field_ops_encoding() != 0) {
        return 1;
    }
    if (test_register_fault_diagnostics_and_const_class() != 0) {
        return 1;
    }
    if (test_invoke_super_interface_default_owner() != 0) {
        return 1;
    }
    if (test_invoke_super_abstract_owner_anchors_at_superclass() != 0) {
        return 1;
    }
    if (test_invoke_super_tls_isolation_across_declaring_classes() != 0) {
        return 1;
    }
    if (test_float_double_field_put_bits() != 0) {
        return 1;
    }
    if (test_app_loader_fallback_and_array_classes() != 0) {
        return 1;
    }
    if (test_switch_fill_array_bounds_and_bool_normalization() != 0) {
        return 1;
    }
    if (test_array_access_dispatches_by_component_type() != 0) {
        return 1;
    }
    if (test_object_array_and_bounds_exceptions() != 0) {
        return 1;
    }
    if (test_filled_new_array_equivalence() != 0) {
        return 1;
    }
    if (test_invoke_virtual_direct_interface_dispatch() != 0) {
        return 1;
    }
    if (test_invoke_consecutive_wide_args_range_style() != 0) {
        return 1;
    }
    if (test_exception_typed_catch_rethrow_and_throw_null() != 0) {
        return 1;
    }
    if (test_monitor_enter_exit_semantics() != 0) {
        return 1;
    }
    if (test_const_string_identity() != 0) {
        return 1;
    }
    if (test_boolean_normalization_all_paths() != 0) {
        return 1;
    }
    if (test_float_double_bit_patterns() != 0) {
        return 1;
    }
    if (test_vmp_dispatch_static_clinit_once() != 0) {
        return 1;
    }
    if (test_vmp_dispatch_super_and_virtual_share_pool_entry() != 0) {
        return 1;
    }
    if (test_vmp_dispatch_plain_and_dynamic_receivers_fall_back() != 0) {
        return 1;
    }
    if (test_vmp_dispatch_interface_and_synchronized() != 0) {
        return 1;
    }
    if (test_vmp_dispatch_synchronized_throwing_balances_monitor() != 0) {
        return 1;
    }
    if (test_vmp_dispatch_cross_frame_exception() != 0) {
        return 1;
    }
    if (test_vmp_dispatch_recursion_depth_guard() != 0) {
        return 1;
    }
    if (test_vmp_dispatch_super_ancestor_override_routes_to_parent() != 0) {
        return 1;
    }
    if (test_pic_multi_site_no_thrash_and_worker_thread_retire() != 0) {
        return 1;
    }
    if (test_deep_nested_monitors_do_not_exhaust_ref_slots() != 0) {
        return 1;
    }
    if (test_randomized_isa_verified_checked_and_invalid_opcode() != 0) {
        return 1;
    }
    if (test_tls_cache_collision_value_handle_safety() != 0) {
        return 1;
    }
    if (test_verified_object_opcodes_dispatch_correctly() != 0) {
        return 1;
    }
    if (test_verified_promoted_and_adjacent_slow_opcodes() != 0) {
        return 1;
    }
    if (test_frame_ref_slot_lazy_bump_and_recycling() != 0) {
        return 1;
    }
    if (test_local_resolve_invalidated_by_nested_clear() != 0) {
        return 1;
    }
    if (test_stack_overflow_does_not_poison_tls_cache() != 0) {
        return 1;
    }
    if (test_do_field_primitive_and_object_semantics() != 0) {
        return 1;
    }
    if (test_invoke_fast_path_collection_shapes_verified() != 0) {
        return 1;
    }
    if (test_invoke_fast_path_npe_and_exception_propagation() != 0) {
        return 1;
    }
    if (test_invoke_fast_path_respects_vmp_direct_dispatch() != 0) {
        return 1;
    }
#if SHIELD_PROFILE_HOT
    if (test_hot_profiler_top20_sorting() != 0 ||
        test_hot_profiler_table_overflow() != 0) {
        return 1;
    }
#endif
    std::cout << "vmp_interpreter_test passed\n";
    return 0;
}
