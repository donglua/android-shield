#include <shield/runtime_state.hpp>
#include <shield/vmp_interpreter.hpp>

#include <cstring>
#include <mock_jni_env.hpp>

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

int main() {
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
    std::cout << "vmp_interpreter_test passed\n";
    return 0;
}
