#include <shield/vmp_interpreter.hpp>
#include "mock_jni/mock_jni_env.hpp"

#include <cstdint>
#include <iostream>
#include <vector>

namespace {

#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            std::cerr << "Check failed at line " << __LINE__ << ": " << #cond << '\n'; \
            return 1;                                                                  \
        }                                                                              \
    } while (0)

shield::container::VmpProgram make_jni_test_program() {
    shield::container::VmpProgram prog;
    for (std::size_t i = 0; i < 256; ++i) {
        prog.isa.decode_table[i] = static_cast<std::uint8_t>(i);
    }

    // Method 0: instance method (int a, int b) -> (a + b) * a - b
    // registers_size = 5: v0=scratch0, v1=scratch1, v2=this, v3=a, v4=b (ins_size=3)
    std::vector<std::uint8_t> m0{
        shld::opcode::ADD_I32, 0, 3, 4,  // v0 = a + b
        shld::opcode::MUL_I32, 1, 0, 3,  // v1 = (a + b) * a
        shld::opcode::SUB_I32, 0, 1, 4,  // v0 = (a + b) * a - b
        shld::opcode::RETURN_32, 0,
    };

    shield::container::MethodMeta meta0;
    meta0.code_off = 0;
    meta0.code_len = static_cast<std::uint32_t>(m0.size());
    meta0.param_kinds_rel_off = 0;
    meta0.registers_size = 5;
    meta0.ins_size = 3;  // this + 2 ints
    meta0.flags = 0;     // instance method
    meta0.ret_kind = shld::value_kind::INT;
    meta0.param_count = 2;

    // Method 1: static infinite loop to test JNI RuntimeException & zero LocalRef leaks
    std::vector<std::uint8_t> m1{
        shld::opcode::GOTO, 0, 0, 0, 0,
    };

    shield::container::MethodMeta meta1;
    meta1.code_off = static_cast<std::uint32_t>(m0.size());
    meta1.code_len = static_cast<std::uint32_t>(m1.size());
    meta1.param_kinds_rel_off = 2;
    meta1.registers_size = 1;
    meta1.ins_size = 0;
    meta1.flags = 0x0001;  // static
    meta1.ret_kind = shld::value_kind::INT;
    meta1.param_count = 0;

    prog.methods.method_count = 2;
    prog.methods.param_kinds = {shld::value_kind::INT, shld::value_kind::INT};
    prog.methods.param_kinds_len = 2;
    prog.methods.code_blob = std::move(m0);
    prog.methods.code_blob.insert(prog.methods.code_blob.end(), m1.begin(), m1.end());
    prog.methods.code_blob_len = static_cast<std::uint32_t>(prog.methods.code_blob.size());
    prog.methods.methods = {meta0, meta1};
    return prog;
}

}  // namespace

int main() {
    shield::testing::MockJniHarness jni;

    // Verify JNI_OnLoad returns JNI_VERSION_1_6 cleanly under Mock JavaVM.
    CHECK(JNI_OnLoad(&jni.vm, nullptr) == JNI_VERSION_1_6);
    void* raw_env = nullptr;
    CHECK(jni.vm.GetEnv(&raw_env, JNI_VERSION_1_6) == JNI_OK);
    CHECK(raw_env == &jni.env);

    const auto prog = make_jni_test_program();
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;

    jobject thiz = jni.make_object();
    jobjectArray args = jni.make_object_array({jni.make_int(7), jni.make_int(3)});
    CHECK(interp.execute_jni(&jni.env, prog, 0, thiz, args, res) == shield::Status::kOk);
    CHECK(res.ret_kind == shld::value_kind::INT);
    CHECK(res.i32_value == ((7 + 3) * 7 - 3));
    CHECK(jni.env.ExceptionCheck() == JNI_FALSE);
    CHECK(jni.state.live_local_refs == 0);
    CHECK(jni.state.total_local_refs_created > 0);
    CHECK(jni.state.total_local_refs_created == jni.state.total_local_refs_deleted);

    // Step limit exceeded must raise RuntimeException and still leave 0 live LocalRefs.
    CHECK(interp.execute_jni(&jni.env, prog, 1, nullptr, nullptr, res, 10) ==
          shield::Status::kStepLimitExceeded);
    CHECK(jni.env.ExceptionCheck() == JNI_TRUE);
    CHECK(jni.state.exception_class == "java/lang/RuntimeException");
    CHECK(jni.state.live_local_refs == 0);
    jni.env.ExceptionClear();

    std::cout << "mock_jni_test passed\n";
    return 0;
}
