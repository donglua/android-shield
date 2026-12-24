#include <shield/crypto/chacha20_poly1305.hpp>
#include <shield/root_key.hpp>
#include <shield/log.hpp>
#include <shield/runtime_state.hpp>
#include <shield/vmp_interpreter.hpp>
#include "mock_jni/mock_jni_env.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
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

std::vector<std::uint8_t> make_minimal_shld_payload(
    const std::array<std::uint8_t, 32>& root_key) {
    auto write_u16_le = [](std::vector<std::uint8_t>& buf, std::size_t off, std::uint16_t v) {
        buf[off] = static_cast<std::uint8_t>(v & 0xffu);
        buf[off + 1] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
    };
    auto write_u32_le = [](std::vector<std::uint8_t>& buf, std::size_t off, std::uint32_t v) {
        buf[off] = static_cast<std::uint8_t>(v & 0xffu);
        buf[off + 1] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
        buf[off + 2] = static_cast<std::uint8_t>((v >> 16) & 0xffu);
        buf[off + 3] = static_cast<std::uint8_t>((v >> 24) & 0xffu);
    };

    std::vector<std::uint8_t> isa_pt(256);
    for (std::size_t i = 0; i < 256; ++i) {
        isa_pt[i] = static_cast<std::uint8_t>(i);
    }
    std::vector<std::uint8_t> pools_pt(48, 0);
    for (std::size_t i = 4; i < 12; ++i) {
        if (i != 9 && i != 11) {
            write_u32_le(pools_pt, i * 4, 48);
        }
    }
    std::vector<std::uint8_t> methods_pt(32, 0);
    for (std::size_t i = 0; i < 8; ++i) {
        write_u32_le(methods_pt, i * 4, i == 0 || i == 3 || i == 5 || i == 7 ? 0 : 32);
    }

    struct Sec {
        std::uint16_t type;
        std::vector<std::uint8_t> pt;
    };
    std::vector<Sec> secs{
        {shld::section::VMP_ISA, std::move(isa_pt)},
        {shld::section::VMP_POOLS, std::move(pools_pt)},
        {shld::section::VMP_METHODS, std::move(methods_pt)},
    };

    const std::array<std::uint8_t, 12> base_nonce{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    const std::array<std::uint8_t, 4> salt{0x11, 0x22, 0x33, 0x44};
    const auto key = shield::derive_payload_key_with_root(root_key, salt);

    const std::size_t dir_off = shld::container::HEADER_SIZE;
    const std::size_t payload_off = dir_off + secs.size() * shld::container::SECTION_DIRECTORY_ENTRY_SIZE;
    std::vector<std::uint8_t> out(payload_off, 0);
    std::memcpy(out.data(), shld::container::MAGIC.data(), shld::container::MAGIC.size());
    write_u16_le(out, 4, shld::container::FORMAT_VERSION);
    write_u16_le(out, 6, 0);
    write_u16_le(out, 8, static_cast<std::uint16_t>(secs.size()));
    write_u16_le(out, 10, 0);
    std::memcpy(out.data() + 12, base_nonce.data(), base_nonce.size());
    std::memcpy(out.data() + 24, salt.data(), salt.size());
    write_u32_le(out, 28, 0);

    for (std::size_t i = 0; i < secs.size(); ++i) {
        const std::size_t entry_pos = dir_off + i * shld::container::SECTION_DIRECTORY_ENTRY_SIZE;
        const std::uint32_t offset = static_cast<std::uint32_t>(out.size());
        const std::uint32_t len = static_cast<std::uint32_t>(secs[i].pt.size());
        write_u16_le(out, entry_pos + 0, secs[i].type);
        out[entry_pos + 2] = shld::crypto::ALGORITHM_ID;
        out[entry_pos + 3] = 0;
        write_u32_le(out, entry_pos + 4, offset);
        write_u32_le(out, entry_pos + 8, len);
        write_u32_le(out, entry_pos + 12, len);

        std::array<std::uint8_t, 48> aad{};
        std::memcpy(aad.data(), out.data(), shld::container::HEADER_SIZE);
        std::memcpy(aad.data() + shld::container::HEADER_SIZE, out.data() + entry_pos, 16);
        const auto nonce = shield::crypto::derive_section_nonce(base_nonce, static_cast<std::uint32_t>(i));
        std::vector<std::uint8_t> ct;
        std::array<std::uint8_t, 16> tag{};
        shield::crypto::chacha20_poly1305_encrypt(
            key, nonce, aad.data(), aad.size(), secs[i].pt.data(), secs[i].pt.size(), ct, tag);
        std::memcpy(out.data() + entry_pos + 16, tag.data(), tag.size());
        out.insert(out.end(), ct.begin(), ct.end());
    }
    return out;
}


// Program for the unboxed entry points. Methods:
//   0: static (I, D, Object, J, Z, Object) -> J, returns the
//      double parameter's raw bits (Tier 1 boundary: 4 scalars,
//      2 references; params at v1, v2..v3, v4, v5..v6, v7, v8)
//   1: static (I, D, Object, J, Z, Object) -> Z, returns the
//      boolean parameter (v7)
//   2: static (Object) -> Object, returns the parameter (v1)
//   3: static (I x6, Object x3) -> J, returns the scalar sum
//      (Tier 2 shape: 6 scalars, 3 references; params v1..v9)
//   4: static (F) -> F, returns the parameter (v1)
//   5: static () -> J, returns 42 (Tier 0 shape)
shield::container::VmpProgram make_entry_test_program() {
    shield::container::VmpProgram prog;
    for (std::size_t i = 0; i < 256; ++i) {
        prog.isa.decode_table[i] = static_cast<std::uint8_t>(i);
    }
    using namespace shld::value_kind;
    const std::vector<std::vector<std::uint8_t>> bodies = {
        {shld::opcode::MOVE_64, 0, 2, shld::opcode::RETURN_64, 0},
        {shld::opcode::RETURN_32, 7},
        {shld::opcode::RETURN_OBJ, 1},
        {shld::opcode::ADD_I32, 0, 1, 2, shld::opcode::ADD_I32, 0, 0, 3,
         shld::opcode::ADD_I32, 0, 0, 4, shld::opcode::ADD_I32, 0, 0, 5,
         shld::opcode::ADD_I32, 0, 0, 6, shld::opcode::RETURN_32, 0},
        {shld::opcode::RETURN_32, 1},
        {shld::opcode::CONST_64, 0, 42, 0, 0, 0, 0, 0, 0, 0,
         shld::opcode::RETURN_64, 0},
    };
    const std::vector<std::vector<std::uint8_t>> kinds = {
        {INT, DOUBLE, OBJ, LONG, BOOL, OBJ},
        {INT, DOUBLE, OBJ, LONG, BOOL, OBJ},
        {OBJ},
        {INT, INT, INT, INT, INT, INT, OBJ, OBJ, OBJ},
        {FLOAT},
        {},
    };
    const std::uint16_t regs[] = {9, 9, 2, 10, 2, 1};
    const std::uint16_t ins[] = {8, 8, 1, 9, 1, 0};
    const std::uint8_t rets[] = {LONG, BOOL, OBJ, LONG, FLOAT, LONG};
    for (std::size_t i = 0; i < bodies.size(); ++i) {
        shield::container::MethodMeta meta;
        meta.code_off = static_cast<std::uint32_t>(prog.methods.code_blob.size());
        meta.code_len = static_cast<std::uint32_t>(bodies[i].size());
        meta.param_kinds_rel_off =
            static_cast<std::uint32_t>(prog.methods.param_kinds.size());
        meta.registers_size = regs[i];
        meta.ins_size = ins[i];
        meta.flags = 0x0001;  // static
        meta.ret_kind = rets[i];
        meta.param_count = static_cast<std::uint8_t>(kinds[i].size());
        prog.methods.code_blob.insert(prog.methods.code_blob.end(),
                                      bodies[i].begin(), bodies[i].end());
        prog.methods.param_kinds.insert(prog.methods.param_kinds.end(),
                                        kinds[i].begin(), kinds[i].end());
        prog.methods.methods.push_back(meta);
    }
    prog.methods.method_count = static_cast<std::uint32_t>(bodies.size());
    prog.methods.param_kinds_len =
        static_cast<std::uint32_t>(prog.methods.param_kinds.size());
    prog.methods.code_blob_len =
        static_cast<std::uint32_t>(prog.methods.code_blob.size());
    return prog;
}

int test_fast_and_array_jni_entries(shield::testing::MockJniHarness& jni) {
    // Registration table: exactly the nine exec* entries plus
    // nativeInit (and the provider entry), no legacy names.
    const auto& names = jni.state.registered_method_names;
    const char* expected[] = {"exec0V",    "exec0J",    "exec0L",
                              "execFastV", "execFastJ", "execFastL",
                              "execArrV",  "execArrJ",  "execArrL"};
    std::size_t exec_count = 0;
    for (const std::string& name : names) {
        if (name.rfind("exec", 0) == 0) ++exec_count;
        CHECK(name != "execBoolean" && name != "execInt" &&
              name != "execVoid" && name != "execObject");
    }
    CHECK(exec_count == 9);
    for (const char* want : expected) {
        bool found = false;
        for (const std::string& name : names) found = found || name == want;
        CHECK(found);
    }

    const auto prog = make_entry_test_program();
    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    jobject ref_a = jni.make_object();
    jobject ref_b = jni.make_object();

    // Tier 1 boundary (4 scalars + 2 refs): double NaN payload
    // bits pass through untouched, entry pays no unboxing JNI.
    const std::uint64_t nan_bits = 0x7ff8000000000042ull;
    const std::uint64_t scalars[4] = {
        static_cast<std::uint64_t>(static_cast<std::int64_t>(-5)), nan_bits,
        100, 3};  // I=-5, D=NaN payload, J=100, Z=3 (unnormalized)
    const std::size_t obj_elem_before =
        jni.state.get_object_array_element_calls;
    const std::size_t call_obj_before = jni.state.call_object_method_calls;
    const std::size_t find_class_before = jni.state.find_class_calls;
    const std::size_t get_method_before = jni.state.get_method_id_calls;
    const std::size_t refs_before = jni.state.total_local_refs_created;
    CHECK(interp.execute_jni_fast(&jni.env, prog, 0, nullptr, scalars,
                                  ref_a, ref_b, res) == shield::Status::kOk);
    CHECK(res.i64_value == nan_bits);
    CHECK(jni.state.get_object_array_element_calls == obj_elem_before);
    CHECK(jni.state.call_object_method_calls == call_obj_before);
    CHECK(jni.state.find_class_calls == find_class_before);
    CHECK(jni.state.get_method_id_calls == get_method_before);
    CHECK(jni.state.total_local_refs_created == refs_before);
    CHECK(jni.state.live_local_refs == 0);

    // -0.0 double bits and boolean normalization (3 -> 1).
    const std::uint64_t neg_zero[4] = {0, 0x8000000000000000ull, 0, 3};
    CHECK(interp.execute_jni_fast(&jni.env, prog, 0, nullptr, neg_zero,
                                  ref_a, ref_b, res) == shield::Status::kOk);
    CHECK(res.i64_value == 0x8000000000000000ull);
    CHECK(interp.execute_jni_fast(&jni.env, prog, 1, nullptr, scalars,
                                  ref_a, ref_b, res) == shield::Status::kOk);
    CHECK(res.i64_value == 1);
    CHECK(res.i32_value == 1);

    // Reference identity through the borrowed slot: the return
    // mints exactly one owned local reference.
    const std::size_t refs_before_obj = jni.state.total_local_refs_created;
    CHECK(interp.execute_jni_fast(&jni.env, prog, 2, nullptr, nullptr,
                                  ref_a, nullptr, res) ==
          shield::Status::kOk);
    CHECK(res.obj_value == ref_a);
    CHECK(jni.state.total_local_refs_created == refs_before_obj + 1);
    jni.env.DeleteLocalRef(res.obj_value);
    CHECK(jni.state.live_local_refs == 0);

    // Float bits arrive sign-extended through int-to-long in the
    // stub; entry and return normalization keep the low 32 bits.
    const std::uint64_t float_slot[4] = {0xffffffff80000000ull, 0, 0, 0};
    CHECK(interp.execute_jni_fast(&jni.env, prog, 4, nullptr, float_slot,
                                  nullptr, nullptr, res) ==
          shield::Status::kOk);
    CHECK(res.i64_value == 0x80000000ull);

    // Tier 0 shape through the register entry.
    CHECK(interp.execute_jni_fast(&jni.env, prog, 5, nullptr, nullptr,
                                  nullptr, nullptr, res) ==
          shield::Status::kOk);
    CHECK(res.i64_value == 42);

    // Register entry fails closed on a Tier 2 shape.
    CHECK(interp.execute_jni_fast(&jni.env, prog, 3, nullptr, scalars,
                                  ref_a, ref_b, res) ==
          shield::Status::kInvalidArgument);
    CHECK(jni.env.ExceptionCheck() == JNI_TRUE);
    jni.env.ExceptionClear();
    CHECK(jni.state.live_local_refs == 0);

    // Tier 2: 6 scalars + 3 refs, one bulk region copy, no
    // array-length reads, no unboxing calls.
    jlongArray scalar_array = jni.env.NewLongArray(6);
    const jlong values[6] = {1, 2, 3, 4, 5, 6};
    jni.env.SetLongArrayRegion(scalar_array, 0, 6, values);
    jobjectArray ref_array =
        jni.make_object_array({ref_a, ref_b, ref_a});
    const std::size_t region_before = jni.state.get_long_array_region_calls;
    const std::size_t length_before = jni.state.get_array_length_calls;
    const std::size_t call_obj_before_arr =
        jni.state.call_object_method_calls;
    CHECK(interp.execute_jni_arrays(&jni.env, prog, 3, nullptr,
                                    scalar_array, ref_array, res) ==
          shield::Status::kOk);
    CHECK(res.i64_value == 21);
    CHECK(jni.state.get_long_array_region_calls == region_before + 1);
    CHECK(jni.state.get_array_length_calls == length_before);
    CHECK(jni.state.call_object_method_calls == call_obj_before_arr);
    jni.env.DeleteLocalRef(scalar_array);
    CHECK(jni.state.live_local_refs == 0);

    // Reference-only method through the array entry: null scalar
    // array is accepted and never read.
    jobjectArray single_ref = jni.make_object_array({ref_b});
    const std::size_t region_before_ref = jni.state.get_long_array_region_calls;
    CHECK(interp.execute_jni_arrays(&jni.env, prog, 2, nullptr, nullptr,
                                    single_ref, res) == shield::Status::kOk);
    CHECK(res.obj_value == ref_b);
    CHECK(jni.state.get_long_array_region_calls == region_before_ref);
    jni.env.DeleteLocalRef(res.obj_value);
    CHECK(jni.state.live_local_refs == 0);

    // Missing arrays for a method that needs them fail closed.
    CHECK(interp.execute_jni_arrays(&jni.env, prog, 3, nullptr, nullptr,
                                    ref_array, res) ==
          shield::Status::kInvalidArgument);
    CHECK(jni.env.ExceptionCheck() == JNI_TRUE);
    jni.env.ExceptionClear();
    CHECK(jni.state.live_local_refs == 0);
    return 0;
}


// VMP -> VMP direct dispatch through the JNI entry: the child
// frame runs inside the interpreter, so no Call*MethodA traffic
// and no unhandled_exception escape to the entry result.
int test_vmp_dispatch_through_jni_entry(
    shield::testing::MockJniHarness& jni) {
    shield::container::VmpProgram prog;
    for (std::size_t i = 0; i < 256; ++i) {
        prog.isa.decode_table[i] = static_cast<std::uint8_t>(i);
    }
    const char* strings[] = {"Lx/Entry;", "x/Entry", "leaf", "()I"};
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
    prog.pools.header.param_kinds_off =
        static_cast<std::uint32_t>(prog.pools.plaintext.size());
    prog.pools.types.push_back({0, 1});
    shield::container::PoolMethodEntry pool_method;
    pool_method.owner_type_idx = 0;
    pool_method.name_str_idx = 2;
    pool_method.desc_str_idx = 3;
    pool_method.flags = 0x0001;
    pool_method.ret_kind = shld::value_kind::INT;
    pool_method.dispatch_idx_plus_1 = 1;
    prog.pools.methods.push_back(pool_method);
    shield::container::DispatchSlice slice;
    slice.exact_owner_vmp_id = 1;
    prog.dispatch.slices.push_back(slice);
    prog.clinit_done_size = 1;
    prog.clinit_done = std::make_unique<std::atomic<std::uint8_t>[]>(1);
    prog.clinit_done[0].store(0);

    std::vector<std::uint8_t> caller = {
        shld::opcode::INVOKE_STATIC, 0, 0, 0, 0, 0,
        shld::opcode::MOVE_RESULT_32, 0,
        shld::opcode::RETURN_32, 0};
    std::vector<std::uint8_t> leaf = {shld::opcode::CONST_32, 0, 17, 0, 0, 0,
                                      shld::opcode::RETURN_32, 0};
    shield::container::MethodMeta caller_meta;
    caller_meta.code_len = static_cast<std::uint32_t>(caller.size());
    caller_meta.registers_size = 1;
    caller_meta.flags = 0x0001;
    caller_meta.ret_kind = shld::value_kind::INT;
    shield::container::MethodMeta leaf_meta;
    leaf_meta.code_off = caller_meta.code_len;
    leaf_meta.code_len = static_cast<std::uint32_t>(leaf.size());
    leaf_meta.registers_size = 1;
    leaf_meta.flags = 0x0001;
    leaf_meta.ret_kind = shld::value_kind::INT;
    prog.methods.method_count = 2;
    prog.methods.code_blob = caller;
    prog.methods.code_blob.insert(prog.methods.code_blob.end(), leaf.begin(),
                                  leaf.end());
    prog.methods.methods = {caller_meta, leaf_meta};

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;
    const std::uint64_t no_scalars[4] = {0, 0, 0, 0};
    const std::size_t call_int_before = jni.state.call_int_method_calls;
    CHECK(interp.execute_jni_fast(&jni.env, prog, 0, nullptr, no_scalars,
                                  nullptr, nullptr, res) ==
          shield::Status::kOk);
    CHECK(res.i32_value == 17);
    CHECK(res.unhandled_exception == nullptr);
    CHECK(jni.state.call_int_method_calls == call_int_before);
    CHECK(jni.env.ExceptionCheck() == JNI_FALSE);
    return 0;
}

}  // namespace

int main() {
    shield::testing::MockJniHarness jni;

    // Verify JNI_OnLoad returns JNI_VERSION_1_6 cleanly under Mock JavaVM.
    CHECK(JNI_OnLoad(&jni.vm, nullptr) == JNI_VERSION_1_6);
    void* raw_env = nullptr;
    CHECK(jni.vm.GetEnv(&raw_env, JNI_VERSION_1_6) == JNI_OK);
    CHECK(raw_env == &jni.env);
    if (test_fast_and_array_jni_entries(jni) != 0) return 1;
    if (test_vmp_dispatch_through_jni_entry(jni) != 0) return 1;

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

    // Runtime state + interned_string cache generation cleanup across load_payload.
    {
        static std::size_t deleted_globals = 0;
        deleted_globals = 0;
        jni.jni_table.DeleteGlobalRef = [](JNIEnv*, jobject ref) {
            if (ref != nullptr) {
                ++deleted_globals;
            }
        };

        jobject s1 = shield::runtime::interned_string(&jni.env, 0, "hello");
        jobject s2 = shield::runtime::interned_string(&jni.env, 0, "hello");
        CHECK(s1 != nullptr);
        CHECK(s1 == s2);
        jni.env.DeleteLocalRef(s1);
        jni.env.DeleteLocalRef(s2);
        CHECK(jni.state.live_local_refs == 0);

        std::array<std::uint8_t, 32> test_root{};
        for (std::size_t i = 0; i < test_root.size(); ++i) {
            test_root[i] = static_cast<std::uint8_t>(0x30 + i);
        }
        const auto payload = make_minimal_shld_payload(test_root);
        // Unpatched production load_payload must still fail closed.
        CHECK(shield::runtime::load_payload(payload.data(), payload.size()) ==
              shield::Status::kAuthFailed);
        CHECK(shield::runtime::load_payload_with_root_for_test(
                  payload.data(), payload.size(), test_root) ==
              shield::Status::kOk);
        const auto* first_prog = shield::runtime::loaded_program();
        CHECK(first_prog != nullptr);

        // Next interned_string call observes new generation and deletes stale GlobalRef.
        jobject s3 = shield::runtime::interned_string(&jni.env, 0, "world");
        CHECK(s3 != nullptr);
        CHECK(deleted_globals == 1);
        jni.env.DeleteLocalRef(s3);
        CHECK(jni.state.live_local_refs == 0);

        // Second load keeps the previous pointer valid for concurrent readers.
        CHECK(shield::runtime::load_payload_with_root_for_test(
                  payload.data(), payload.size(), test_root) ==
              shield::Status::kOk);
        CHECK(shield::runtime::loaded_program() != nullptr);
        CHECK(shield::runtime::loaded_program() != first_prog);
        CHECK(first_prog->isa.decode(42) == 42);

        // Interned-string cache is bounded: past the capacity,
        // strings still canonicalize (identity holds) but no
        // further global references are pinned.
        shield::runtime::set_interned_string_cache_capacity(1);
        const std::size_t size_before =
            shield::runtime::interned_string_cache_size();
        jobject a1 = shield::runtime::interned_string(&jni.env, 100, "alpha");
        jobject a2 = shield::runtime::interned_string(&jni.env, 101, "beta");
        jobject a3 = shield::runtime::interned_string(&jni.env, 101, "beta");
        CHECK(a1 != nullptr && a2 != nullptr && a3 != nullptr);
        CHECK(a2 == a3);  // intern() identity without caching
        CHECK(shield::runtime::interned_string_cache_size() <=
              (size_before > 1 ? size_before : 1));
        jni.env.DeleteLocalRef(a1);
        jni.env.DeleteLocalRef(a2);
        jni.env.DeleteLocalRef(a3);
        shield::runtime::set_interned_string_cache_capacity(4096);
    }

    SHIELD_LOGD("mock_jni_test log check: %d", 1);
    SHIELD_LOGI("mock_jni_test info check");
    SHIELD_LOGW("mock_jni_test warn check");
    SHIELD_LOGE("mock_jni_test error check");

    std::cout << "mock_jni_test passed\n";
    return 0;
}
