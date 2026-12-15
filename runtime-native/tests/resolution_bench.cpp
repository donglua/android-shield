// Hot-loop benchmark for class/method/field resolution.
//
// Scenarios against the mock JNI harness:
//   A) in-method loop: invoke-virtual + iget + sget +
//      invoke-static per iteration, one execute() call;
//   B) entry path: repeated execute_jni_fast() (two int scalars
//      in registers) and execute_jni_arrays() (six scalars + three
//      references) with trivial bodies; zero-unboxing JNI counts
//      are asserted, not just printed;
//   1A) verified scalar + 16-case SWITCH hot loop on the
//      wire_op computed-goto path;
//   D1) monomorphic VMP -> VMP direct loop (static + final
//      virtual): zero JNI calls in steady state, asserted;
//   D2) polymorphic VMP -> VMP virtual calls through the
//      two-slot PIC: only GetObjectClass + IsSameObject +
//      DeleteLocalRef per call, asserted;
//   1B) int[] loop of MOVE_OBJ + ARRAY_LEN + AGET + APUT with
//      RefSlot array-metadata caching: steady-state JNI counts
//      for local refs / GetArrayLength / IsInstanceOf are
//      asserted, not just printed.
//
// Resolution call counters from the mock state are the primary
// metric: they count FindClass/GetMethodID/GetFieldID traffic
// exactly. Wall time is secondary and host/mock specific -- the
// mock resolution calls are far cheaper than ART's, so the time
// delta understates the on-device effect; do not quote it as a
// device number.
//
// Not registered with CTest. Build and run manually:
//   cmake -S runtime-native -B build -DCMAKE_BUILD_TYPE=Release
//   cmake --build build --target shield_resolution_bench
//   ./build/shield_resolution_bench [loop_iters] [entry_iters]

#include <shield/vmp_interpreter.hpp>
#include <shield/vmp_verifier.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <vector>

#include <mock_jni_env.hpp>

namespace {

void push_u32_le(std::vector<std::uint8_t>& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xffu));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xffu));
    out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xffu));
    out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xffu));
}
void push_i32_le(std::vector<std::uint8_t>& out, std::int32_t v) {
    push_u32_le(out, static_cast<std::uint32_t>(v));
}
void push_const32(std::vector<std::uint8_t>& code, std::uint8_t dst,
                  std::int32_t v) {
    code.push_back(shld::opcode::CONST_32);
    code.push_back(dst);
    push_i32_le(code, v);
}

shield::container::VmpProgram make_program(std::uint16_t regs,
                                           std::uint16_t ins,
                                           std::vector<std::uint8_t> code,
                                           std::uint16_t flags) {
    shield::container::VmpProgram prog;
    for (std::size_t i = 0; i < 256; ++i) {
        prog.isa.decode_table[i] = static_cast<std::uint8_t>(i);
    }
    shield::container::MethodMeta meta;
    meta.code_off = 0;
    meta.code_len = static_cast<std::uint32_t>(code.size());
    meta.registers_size = regs;
    meta.ins_size = ins;
    meta.flags = flags;
    meta.ret_kind = shld::value_kind::INT;
    prog.methods.method_count = 1;
    prog.methods.code_blob_len = meta.code_len;
    prog.methods.methods.push_back(meta);
    prog.methods.code_blob = std::move(code);
    return prog;
}

void add_pools(shield::container::VmpProgram& prog) {
    const char* strings[] = {"Lx/A;", "x/A", "id", "(I)I", "count", "I",
                             "value", "[I"};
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
    prog.pools.plaintext.push_back(shld::value_kind::INT);

    shield::container::PoolTypeEntry type;
    type.desc_str_idx = 0;
    type.findclass_str_idx = 1;
    prog.pools.types.push_back(type);
    type.desc_str_idx = 7;  // "[I"
    type.findclass_str_idx = 7;
    prog.pools.types.push_back(type);

    shield::container::PoolMethodEntry method;
    method.owner_type_idx = 0;
    method.name_str_idx = 2;
    method.desc_str_idx = 3;
    method.param_kinds_rel_off = 0;
    method.ret_kind = shld::value_kind::INT;
    method.param_count = 1;
    prog.pools.methods.push_back(method);  // 0: virtual id(I)I
    method.flags = 0x0001;
    prog.pools.methods.push_back(method);  // 1: static id(I)I

    shield::container::PoolFieldEntry field;
    field.owner_type_idx = 0;
    field.name_str_idx = 4;
    field.desc_str_idx = 5;
    field.flags = 0x0001;
    field.value_kind = shld::value_kind::INT;
    prog.pools.fields.push_back(field);  // 0: static count
    field.flags = 0x0000;
    field.name_str_idx = 6;
    prog.pools.fields.push_back(field);  // 1: instance value
}

struct Counters {
    std::size_t find_class;
    std::size_t get_method;
    std::size_t get_static_method;
    std::size_t get_field;
    std::size_t get_static_field;
};

Counters snapshot(const shield::testing::MockJniState& st) {
    return {st.find_class_calls, st.get_method_id_calls,
            st.get_static_method_id_calls, st.get_field_id_calls,
            st.get_static_field_id_calls};
}

void print_counters(const char* label, const Counters& before,
                    const Counters& after) {
    std::cout << label << " FindClass=" << after.find_class - before.find_class
              << " GetMethodID=" << after.get_method - before.get_method
              << " GetStaticMethodID="
              << after.get_static_method - before.get_static_method
              << " GetFieldID=" << after.get_field - before.get_field
              << " GetStaticFieldID="
              << after.get_static_field - before.get_static_field << '\n';
}

void push_bin_imm(std::vector<std::uint8_t>& code, std::uint8_t dst,
                  std::uint8_t src, std::int32_t imm, std::uint8_t sub) {
    code.push_back(shld::opcode::BIN_I32_IMM);
    code.push_back(dst);
    code.push_back(src);
    push_i32_le(code, imm);
    code.push_back(sub);
    code.push_back(0);
}

void patch_i32(std::vector<std::uint8_t>& code, std::size_t at,
               std::int32_t v) {
    for (int i = 0; i < 4; ++i) {
        code[at + i] = static_cast<std::uint8_t>((v >> (8 * i)) & 0xff);
    }
}

double median_ms(std::vector<double> samples) {
    std::sort(samples.begin(), samples.end());
    return samples[samples.size() / 2];
}

}  // namespace

int main(int argc, char** argv) {
    const std::int32_t loop_iters = argc > 1 ? std::atoi(argv[1]) : 500000;
    const int entry_iters = argc > 2 ? std::atoi(argv[2]) : 200000;

    shield::testing::MockJniHarness jni;
    jni.jni_table.CallIntMethodA =
        [](JNIEnv*, jobject obj, jmethodID mid, const jvalue* args) -> jint {
        if (mid == shield::testing::int_value_method_id()) {
            return static_cast<shield::testing::MockIntObject*>(obj)->value;
        }
        return args[0].i + 1;
    };
    jni.jni_table.CallStaticIntMethodA =
        [](JNIEnv*, jclass, jmethodID, const jvalue* args) -> jint {
        return args[0].i + 1;
    };
    jni.jni_table.GetIntField = [](JNIEnv*, jobject, jfieldID) -> jint {
        return 9;
    };
    jni.jni_table.GetStaticIntField = [](JNIEnv*, jclass, jfieldID) -> jint {
        return 7;
    };

    shield::VmpInterpreter interp;
    shield::ExecuteResult res;

    // Scenario A: v0 acc, v1 counter, v2 receiver, v3 tmp,
    // v4 const 1, v5 iget tmp, v6 sget tmp.
    {
        std::vector<std::uint8_t> code;
        push_const32(code, 0, 0);
        push_const32(code, 1, loop_iters);
        code.push_back(shld::opcode::NEW_INSTANCE);
        code.push_back(2);
        push_u32_le(code, 0);  // type 0
        push_const32(code, 4, 1);
        const std::size_t loop_pc = code.size();
        code.push_back(shld::opcode::INVOKE_VIRTUAL);
        push_u32_le(code, 0);  // method 0
        code.push_back(2);     // argc: receiver + 1 arg
        code.push_back(2);
        code.push_back(4);
        code.push_back(shld::opcode::MOVE_RESULT_32);
        code.push_back(3);
        code.push_back(shld::opcode::IGET);
        code.push_back(5);
        code.push_back(2);
        push_u32_le(code, 1);  // field 1
        code.push_back(shld::value_kind::INT);
        code.push_back(shld::opcode::SGET);
        code.push_back(6);
        push_u32_le(code, 0);  // field 0
        code.push_back(shld::value_kind::INT);
        code.push_back(shld::opcode::INVOKE_STATIC);
        push_u32_le(code, 1);  // method 1
        code.push_back(1);
        code.push_back(4);
        code.push_back(shld::opcode::MOVE_RESULT_32);
        code.push_back(3);  // overwrites virtual result; acc uses fields
        code.push_back(shld::opcode::ADD_I32);
        code.insert(code.end(), {0, 0, 3});
        code.push_back(shld::opcode::ADD_I32);
        code.insert(code.end(), {0, 0, 5});
        code.push_back(shld::opcode::ADD_I32);
        code.insert(code.end(), {0, 0, 6});
        code.push_back(shld::opcode::SUB_I32);
        code.insert(code.end(), {1, 1, 4});
        code.push_back(shld::opcode::IF_I32Z);
        code.push_back(1);
        code.push_back(shld::branch_condition::EQ);
        const std::size_t if_rel_pos = code.size();
        push_i32_le(code, 0);  // patched to RETURN below
        code.push_back(shld::opcode::GOTO);
        push_i32_le(code, static_cast<std::int32_t>(loop_pc) -
                              static_cast<std::int32_t>(code.size() - 1));
        const std::size_t ret_pc = code.size();
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        const std::int32_t rel = static_cast<std::int32_t>(ret_pc) -
                                 static_cast<std::int32_t>(loop_pc + 0);
        // IF_I32Z starts 7 bytes before if_rel_pos + 4; rel is
        // relative to the IF instruction start.
        const std::int32_t if_rel =
            static_cast<std::int32_t>(ret_pc) -
            static_cast<std::int32_t>(if_rel_pos - 3);
        (void)rel;
        for (int i = 0; i < 4; ++i) {
            code[if_rel_pos + i] =
                static_cast<std::uint8_t>((if_rel >> (8 * i)) & 0xff);
        }

        auto prog = make_program(7, 0, code, 0x0001);
        add_pools(prog);

        // Warm-up (also populates any resolution cache), then
        // measure steady state; counters cover the measured runs.
        if (interp.execute(prog, 0, nullptr, 0, res, &jni.env) !=
            shield::Status::kOk) {
            std::cerr << "scenario A warm-up failed\n";
            return 1;
        }
        const Counters before = snapshot(jni.state);
        std::vector<double> samples;
        for (int run = 0; run < 5; ++run) {
            const auto t0 = std::chrono::steady_clock::now();
            const shield::Status st =
                interp.execute(prog, 0, nullptr, 0, res, &jni.env);
            const auto t1 = std::chrono::steady_clock::now();
            if (st != shield::Status::kOk) {
                std::cerr << "scenario A failed\n";
                return 1;
            }
            samples.push_back(
                std::chrono::duration<double, std::milli>(t1 - t0).count());
        }
        const Counters after = snapshot(jni.state);
        std::cout << "A loop iters=" << loop_iters << " runs=5 median_ms="
                  << median_ms(samples)
                  << " ns_per_iter=" << median_ms(samples) * 1e6 / loop_iters
                  << " result=" << res.i32_value << '\n';
        print_counters("A resolution calls (5 runs):", before, after);
    }

    // Scenario B (fast): static method (int,int) -> int via the
    // unboxed register entry. Steady state must pay no unboxing
    // JNI at all: no array-element fetches, no method calls, no
    // resolution, no local references.
    {
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::ADD_I32);
        code.insert(code.end(), {0, 1, 2});  // v0 = v1 + v2 (params)
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto prog = make_program(3, 2, code, 0x0001);
        prog.methods.methods[0].param_count = 2;
        prog.methods.param_kinds = {shld::value_kind::INT,
                                    shld::value_kind::INT};
        add_pools(prog);

        const std::uint64_t scalars[4] = {40, 2, 0, 0};
        if (interp.execute_jni_fast(&jni.env, prog, 0, nullptr, scalars,
                                    nullptr, nullptr, res) !=
                shield::Status::kOk ||
            res.i64_value != 42) {
            std::cerr << "scenario B fast warm-up failed\n";
            return 1;
        }
        const Counters before = snapshot(jni.state);
        const std::size_t obj_elem_before =
            jni.state.get_object_array_element_calls;
        const std::size_t call_obj_before = jni.state.call_object_method_calls;
        const std::size_t refs_before = jni.state.total_local_refs_created;
        std::vector<double> samples;
        for (int run = 0; run < 5; ++run) {
            const auto t0 = std::chrono::steady_clock::now();
            for (int i = 0; i < entry_iters; ++i) {
                if (interp.execute_jni_fast(&jni.env, prog, 0, nullptr,
                                            scalars, nullptr, nullptr,
                                            res) != shield::Status::kOk) {
                    std::cerr << "scenario B fast failed\n";
                    return 1;
                }
            }
            const auto t1 = std::chrono::steady_clock::now();
            samples.push_back(
                std::chrono::duration<double, std::milli>(t1 - t0).count());
        }
        const Counters after = snapshot(jni.state);
        std::cout << "B-fast entry iters=" << entry_iters
                  << " runs=5 median_ms=" << median_ms(samples)
                  << " ns_per_call=" << median_ms(samples) * 1e6 / entry_iters
                  << " result=" << res.i64_value << '\n';
        print_counters("B-fast resolution calls (5 runs):", before, after);
        const std::size_t obj_elem =
            jni.state.get_object_array_element_calls - obj_elem_before;
        const std::size_t call_obj =
            jni.state.call_object_method_calls - call_obj_before;
        const std::size_t refs_created =
            jni.state.total_local_refs_created - refs_before;
        std::cout << "B-fast unboxing calls (5 runs): GetObjectArrayElement="
                  << obj_elem << " CallObjectMethod=" << call_obj
                  << " local_refs_created=" << refs_created << '\n';
        if (obj_elem != 0 || call_obj != 0 || refs_created != 0 ||
            after.find_class != before.find_class ||
            after.get_method != before.get_method) {
            std::cerr << "scenario B fast zero-unboxing gate failed\n";
            return 1;
        }
    }

    // Scenario B (arrays): static method (int x6, Object x3) ->
    // long via the array entry. Scalars arrive in one bulk region
    // copy per call; no unboxing calls, no array-length reads.
    {
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::ADD_I32);
        code.insert(code.end(), {0, 1, 2});
        for (std::uint8_t reg = 3; reg <= 6; ++reg) {
            code.push_back(shld::opcode::ADD_I32);
            code.insert(code.end(), {0, 0, reg});
        }
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        auto prog = make_program(10, 9, code, 0x0001);
        prog.methods.methods[0].param_count = 9;
        prog.methods.param_kinds = {
            shld::value_kind::INT, shld::value_kind::INT,
            shld::value_kind::INT, shld::value_kind::INT,
            shld::value_kind::INT, shld::value_kind::INT,
            shld::value_kind::OBJ, shld::value_kind::OBJ,
            shld::value_kind::OBJ};
        add_pools(prog);

        jlongArray scalar_array = jni.env.NewLongArray(6);
        const jlong values[6] = {1, 2, 3, 4, 5, 6};
        jni.env.SetLongArrayRegion(scalar_array, 0, 6, values);
        jobject ref = jni.make_object();
        jobjectArray ref_array = jni.make_object_array({ref, ref, ref});
        if (interp.execute_jni_arrays(&jni.env, prog, 0, nullptr,
                                      scalar_array, ref_array, res) !=
                shield::Status::kOk ||
            res.i64_value != 21) {
            std::cerr << "scenario B arrays warm-up failed\n";
            return 1;
        }
        const std::size_t region_before =
            jni.state.get_long_array_region_calls;
        const std::size_t length_before = jni.state.get_array_length_calls;
        const std::size_t call_obj_before = jni.state.call_object_method_calls;
        std::vector<double> samples;
        for (int run = 0; run < 5; ++run) {
            const auto t0 = std::chrono::steady_clock::now();
            for (int i = 0; i < entry_iters; ++i) {
                if (interp.execute_jni_arrays(&jni.env, prog, 0, nullptr,
                                              scalar_array, ref_array,
                                              res) != shield::Status::kOk) {
                    std::cerr << "scenario B arrays failed\n";
                    return 1;
                }
            }
            const auto t1 = std::chrono::steady_clock::now();
            samples.push_back(
                std::chrono::duration<double, std::milli>(t1 - t0).count());
        }
        std::cout << "B-arr entry iters=" << entry_iters
                  << " runs=5 median_ms=" << median_ms(samples)
                  << " ns_per_call=" << median_ms(samples) * 1e6 / entry_iters
                  << " result=" << res.i64_value << '\n';
        const std::size_t region_calls =
            jni.state.get_long_array_region_calls - region_before;
        const std::size_t length_calls =
            jni.state.get_array_length_calls - length_before;
        const std::size_t call_obj =
            jni.state.call_object_method_calls - call_obj_before;
        std::cout << "B-arr entry calls (5 runs): GetLongArrayRegion="
                  << region_calls << " GetArrayLength=" << length_calls
                  << " CallObjectMethod=" << call_obj << '\n';
        if (call_obj != 0 || length_calls != 0 ||
            region_calls != static_cast<std::size_t>(5) *
                                static_cast<std::size_t>(entry_iters)) {
            std::cerr << "scenario B arrays entry gate failed\n";
            return 1;
        }
        jni.env.DeleteLocalRef(scalar_array);
    }

    // Scenario 1A: verified scalar + 16-case SWITCH loop.
    // v0 acc, v1 counter, v2 tmp, v3 n (parameter).
    {
        std::vector<std::uint8_t> code;
        push_const32(code, 0, 0);
        code.push_back(shld::opcode::MOVE_32);
        code.insert(code.end(), {1, 3});
        const std::size_t loop_pc = code.size();
        code.push_back(shld::opcode::IF_I32Z);
        code.push_back(1);
        code.push_back(shld::branch_condition::EQ);
        const std::size_t if_rel_pos = code.size();
        push_i32_le(code, 0);  // patched to RETURN below
        push_bin_imm(code, 2, 1, 15, shld::bin_op::AND);
        const std::size_t switch_pc = code.size();
        code.push_back(shld::opcode::SWITCH);
        code.push_back(2);
        push_u32_le(code, 16);
        std::vector<std::size_t> case_rel_pos;
        for (int i = 0; i < 16; ++i) {
            push_i32_le(code, i);
            case_rel_pos.push_back(code.size());
            push_i32_le(code, 0);  // patched to case block below
        }
        const std::size_t default_rel_pos = code.size();
        push_i32_le(code, 0);  // patched to tail below
        std::vector<std::size_t> case_pcs;
        std::vector<std::size_t> goto_rel_pos;
        for (int i = 0; i < 16; ++i) {
            case_pcs.push_back(code.size());
            push_bin_imm(code, 0, 0, i + 1, shld::bin_op::ADD);
            const std::size_t goto_pc = code.size();
            code.push_back(shld::opcode::GOTO);
            goto_rel_pos.push_back(code.size());
            push_i32_le(code, 0);  // patched to tail below
            (void)goto_pc;
        }
        const std::size_t tail_pc = code.size();
        push_bin_imm(code, 1, 1, 1, shld::bin_op::SUB);
        const std::size_t goto_loop_pc = code.size();
        code.push_back(shld::opcode::GOTO);
        push_i32_le(code, static_cast<std::int32_t>(loop_pc) -
                              static_cast<std::int32_t>(goto_loop_pc));
        const std::size_t ret_pc = code.size();
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        patch_i32(code, if_rel_pos,
                  static_cast<std::int32_t>(ret_pc) -
                      static_cast<std::int32_t>(if_rel_pos - 3));
        for (int i = 0; i < 16; ++i) {
            patch_i32(code, case_rel_pos[i],
                      static_cast<std::int32_t>(case_pcs[i]) -
                          static_cast<std::int32_t>(switch_pc));
            patch_i32(code, goto_rel_pos[i],
                      static_cast<std::int32_t>(tail_pc) -
                          static_cast<std::int32_t>(goto_rel_pos[i] - 1));
        }
        patch_i32(code, default_rel_pos,
                  static_cast<std::int32_t>(tail_pc) -
                      static_cast<std::int32_t>(switch_pc));

        auto prog = make_program(4, 1, code, 0x0001);
        add_pools(prog);
        if (shield::container::verify_vmp_method(
                prog.isa, prog.pools, prog.methods,
                prog.methods.methods[0]) != shield::Status::kOk ||
            !prog.methods.methods[0].verified) {
            std::cerr << "scenario 1A verification failed\n";
            return 1;
        }
        std::int64_t expected = 0;
        for (std::int32_t i = 1; i <= loop_iters; ++i) {
            expected += (i & 15) + 1;
        }
        if (interp.execute(prog, 0, &loop_iters, 1, res, &jni.env) !=
                shield::Status::kOk ||
            res.i32_value != static_cast<std::int32_t>(expected)) {
            std::cerr << "scenario 1A warm-up failed\n";
            return 1;
        }
        std::vector<double> samples;
        for (int run = 0; run < 5; ++run) {
            const auto t0 = std::chrono::steady_clock::now();
            const shield::Status st =
                interp.execute(prog, 0, &loop_iters, 1, res, &jni.env);
            const auto t1 = std::chrono::steady_clock::now();
            if (st != shield::Status::kOk ||
                res.i32_value != static_cast<std::int32_t>(expected)) {
                std::cerr << "scenario 1A failed\n";
                return 1;
            }
            samples.push_back(
                std::chrono::duration<double, std::milli>(t1 - t0).count());
        }
        std::cout << "1A verified switch loop iters=" << loop_iters
                  << " runs=5 median_ms=" << median_ms(samples)
                  << " ns_per_iter=" << median_ms(samples) * 1e6 / loop_iters
                  << " result=" << res.i32_value << '\n';
    }

    // Scenario 1B: int[64] created once, then 10,000 iterations
    // of MOVE_OBJ + ARRAY_LEN + AGET + APUT. Steady state must
    // mint/delete no local references inside the loop (only the
    // NEW_ARRAY itself) and never re-probe array length or
    // component kind.
    {
        constexpr std::int32_t kIters = 10000;
        std::vector<std::uint8_t> code;
        // v0 array, v1 moved, v2 len, v3 index, v4 value,
        // v5 counter, v6 const 64
        push_const32(code, 6, 64);
        code.push_back(shld::opcode::NEW_ARRAY);
        code.push_back(0);
        code.push_back(6);
        push_u32_le(code, 1);  // type 1: [I
        push_const32(code, 3, 0);
        push_const32(code, 5, kIters);
        const std::size_t loop_pc = code.size();
        code.push_back(shld::opcode::MOVE_OBJ);
        code.insert(code.end(), {1, 0});
        code.push_back(shld::opcode::ARRAY_LEN);
        code.insert(code.end(), {2, 1});
        code.push_back(shld::opcode::AGET);
        code.insert(code.end(), {shld::value_kind::INT, 4, 1, 3});
        push_bin_imm(code, 4, 4, 1, shld::bin_op::ADD);
        code.push_back(shld::opcode::APUT);
        code.insert(code.end(), {shld::value_kind::INT, 4, 1, 3});
        push_bin_imm(code, 3, 3, 1, shld::bin_op::ADD);
        push_bin_imm(code, 3, 3, 63, shld::bin_op::AND);
        push_bin_imm(code, 5, 5, 1, shld::bin_op::SUB);
        code.push_back(shld::opcode::IF_I32Z);
        code.push_back(5);
        code.push_back(shld::branch_condition::EQ);
        const std::size_t if_rel_pos = code.size();
        push_i32_le(code, 0);  // patched to RETURN below
        const std::size_t goto_pc = code.size();
        code.push_back(shld::opcode::GOTO);
        push_i32_le(code, static_cast<std::int32_t>(loop_pc) -
                              static_cast<std::int32_t>(goto_pc));
        const std::size_t ret_pc = code.size();
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(2);
        patch_i32(code, if_rel_pos,
                  static_cast<std::int32_t>(ret_pc) -
                      static_cast<std::int32_t>(if_rel_pos - 3));

        auto prog = make_program(7, 0, code, 0x0001);
        add_pools(prog);
        if (shield::container::verify_vmp_method(
                prog.isa, prog.pools, prog.methods,
                prog.methods.methods[0]) != shield::Status::kOk) {
            std::cerr << "scenario 1B verification failed\n";
            return 1;
        }
        if (interp.execute(prog, 0, nullptr, 0, res, &jni.env) !=
                shield::Status::kOk ||
            res.i32_value != 64) {
            std::cerr << "scenario 1B warm-up failed\n";
            return 1;
        }
        const std::size_t created0 = jni.state.total_local_refs_created;
        const std::size_t deleted0 = jni.state.total_local_refs_deleted;
        const std::size_t len0 = jni.state.get_array_length_calls;
        const std::size_t inst0 = jni.state.is_instance_of_calls;
        std::vector<double> samples;
        for (int run = 0; run < 5; ++run) {
            const auto t0 = std::chrono::steady_clock::now();
            const shield::Status st =
                interp.execute(prog, 0, nullptr, 0, res, &jni.env);
            const auto t1 = std::chrono::steady_clock::now();
            if (st != shield::Status::kOk || res.i32_value != 64) {
                std::cerr << "scenario 1B failed\n";
                return 1;
            }
            samples.push_back(
                std::chrono::duration<double, std::milli>(t1 - t0).count());
        }
        const std::size_t created =
            jni.state.total_local_refs_created - created0;
        const std::size_t deleted =
            jni.state.total_local_refs_deleted - deleted0;
        const std::size_t len_calls =
            jni.state.get_array_length_calls - len0;
        const std::size_t inst_calls =
            jni.state.is_instance_of_calls - inst0;
        std::cout << "1B array+move_obj loop iters=" << kIters
                  << " runs=5 median_ms=" << median_ms(samples)
                  << " ns_per_iter=" << median_ms(samples) * 1e6 / kIters
                  << " local_refs_created=" << created
                  << " local_refs_deleted=" << deleted
                  << " get_array_length=" << len_calls
                  << " is_instance_of=" << inst_calls << '\n';
        // Per run: exactly the NEW_ARRAY reference is created
        // and deleted at frame exit; the loop itself is free.
        if (created != 5 || deleted != 5 || len_calls != 0 ||
            inst_calls != 0) {
            std::cerr << "scenario 1B JNI count gate failed\n";
            return 1;
        }
    }
// Scenario D1: monomorphic VMP -> VMP direct calls in a
    // loop (invoke-static plus final invoke-virtual per
    // iteration). After warm-up (clinit resolution), steady
    // state must pay zero JNI calls of any counted kind.
    {
        std::vector<std::uint8_t> code;
        // v0 acc, v1 counter, v2 tmp, v3 const 1, v4 spare,
        // v5 receiver (ins)
        push_const32(code, 0, 0);
        push_const32(code, 1, entry_iters);
        push_const32(code, 3, 1);
        const std::size_t loop_pc = code.size();
        code.push_back(shld::opcode::INVOKE_STATIC);
        push_u32_le(code, 1);  // pool 1: static id(I)I
        code.push_back(1);
        code.push_back(3);
        code.push_back(shld::opcode::MOVE_RESULT_32);
        code.push_back(2);
        code.push_back(shld::opcode::ADD_I32);
        code.insert(code.end(), {0, 0, 2});
        code.push_back(shld::opcode::INVOKE_VIRTUAL);
        push_u32_le(code, 0);  // pool 0: virtual id(I)I
        code.push_back(2);
        code.push_back(5);
        code.push_back(3);
        code.push_back(shld::opcode::MOVE_RESULT_32);
        code.push_back(2);
        code.push_back(shld::opcode::ADD_I32);
        code.insert(code.end(), {0, 0, 2});
        push_bin_imm(code, 1, 1, 1, shld::bin_op::SUB);
        code.push_back(shld::opcode::IF_I32Z);
        code.push_back(1);
        code.push_back(shld::branch_condition::EQ);
        const std::size_t if_rel_pos = code.size();
        push_i32_le(code, 0);
        const std::size_t goto_pc = code.size();
        code.push_back(shld::opcode::GOTO);
        push_i32_le(code, static_cast<std::int32_t>(loop_pc) -
                              static_cast<std::int32_t>(goto_pc));
        const std::size_t ret_pc = code.size();
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        patch_i32(code, if_rel_pos,
                  static_cast<std::int32_t>(ret_pc) -
                      static_cast<std::int32_t>(if_rel_pos - 3));

        auto prog = make_program(6, 1, code, 0);
        add_pools(prog);
        // Method 1: static leaf (I)I -> arg + 1 (param in v2).
        // Method 2: final virtual leaf (I)I -> arg + 2.
        for (int leaf = 0; leaf < 2; ++leaf) {
            std::vector<std::uint8_t> leaf_code;
            push_bin_imm(leaf_code, 0, 2, leaf + 1, shld::bin_op::ADD);
            leaf_code.push_back(shld::opcode::RETURN_32);
            leaf_code.push_back(0);
            shield::container::MethodMeta meta;
            meta.code_off =
                static_cast<std::uint32_t>(prog.methods.code_blob.size());
            meta.code_len = static_cast<std::uint32_t>(leaf_code.size());
            meta.param_kinds_rel_off =
                static_cast<std::uint32_t>(prog.methods.param_kinds.size());
            meta.registers_size = 3;
            meta.ins_size = leaf == 0 ? 1 : 2;
            meta.flags = leaf == 0 ? 0x0001 : 0;
            meta.ret_kind = shld::value_kind::INT;
            meta.param_count = 1;
            prog.methods.param_kinds.push_back(shld::value_kind::INT);
            prog.methods.code_blob.insert(prog.methods.code_blob.end(),
                                          leaf_code.begin(),
                                          leaf_code.end());
            prog.methods.methods.push_back(meta);
        }
        prog.methods.method_count = 3;
        shield::container::DispatchSlice static_slice;
        static_slice.exact_owner_vmp_id = 1;
        shield::container::DispatchSlice final_slice;
        final_slice.exact_owner_vmp_id = 2;
        final_slice.flags = shield::container::DispatchSlice::
            kDispatchMonomorphicFinal;
        prog.dispatch.slices = {final_slice, static_slice};
        prog.pools.methods[0].dispatch_idx_plus_1 = 1;
        prog.pools.methods[1].dispatch_idx_plus_1 = 2;
        prog.clinit_done_size = prog.pools.types.size();
        prog.clinit_done = std::make_unique<std::atomic<std::uint8_t>[]>(
            prog.clinit_done_size);
        for (std::size_t i = 0; i < prog.clinit_done_size; ++i) {
            prog.clinit_done[i].store(0);
        }

        jobject receiver = jni.make_typed_object("x/A", 0);
        const std::uint64_t no_scalars[4] = {0, 0, 0, 0};
        const std::int32_t expected = entry_iters * 5;
        if (interp.execute_jni_fast(&jni.env, prog, 0, receiver, no_scalars,
                                    nullptr, nullptr, res) !=
                shield::Status::kOk ||
            res.i32_value != expected) {
            std::cerr << "scenario D1 warm-up failed\n";
            return 1;
        }
        struct AllCounters {
            std::size_t find_class, get_method, get_static, get_class,
                is_same, call_int, call_object, refs_created, refs_deleted;
        };
        auto snapshot_all = [&jni]() {
            return AllCounters{jni.state.find_class_calls,
                               jni.state.get_method_id_calls,
                               jni.state.get_static_method_id_calls,
                               jni.state.get_object_class_calls,
                               jni.state.is_same_object_calls,
                               jni.state.call_int_method_calls,
                               jni.state.call_object_method_calls,
                               jni.state.total_local_refs_created,
                               jni.state.total_local_refs_deleted};
        };
        const AllCounters before = snapshot_all();
        std::vector<double> samples;
        for (int run = 0; run < 5; ++run) {
            const auto t0 = std::chrono::steady_clock::now();
            const shield::Status st = interp.execute_jni_fast(
                &jni.env, prog, 0, receiver, no_scalars, nullptr, nullptr,
                res);
            const auto t1 = std::chrono::steady_clock::now();
            if (st != shield::Status::kOk || res.i32_value != expected) {
                std::cerr << "scenario D1 failed\n";
                return 1;
            }
            samples.push_back(
                std::chrono::duration<double, std::milli>(t1 - t0).count());
        }
        const AllCounters after = snapshot_all();
        std::cout << "D1 monomorphic direct loop iters=" << entry_iters
                  << " runs=5 median_ms=" << median_ms(samples)
                  << " ns_per_iter="
                  << median_ms(samples) * 1e6 / entry_iters
                  << " result=" << res.i32_value << '\n';
        if (after.find_class != before.find_class ||
            after.get_method != before.get_method ||
            after.get_static != before.get_static ||
            after.get_class != before.get_class ||
            after.is_same != before.is_same ||
            after.call_int != before.call_int ||
            after.call_object != before.call_object ||
            after.refs_created != before.refs_created ||
            after.refs_deleted != before.refs_deleted) {
            std::cerr << "scenario D1 zero-JNI gate failed\n";
            return 1;
        }
    }

    // Scenario D2: polymorphic invoke-virtual through the
    // two-slot PIC, alternating receiver classes per entry call.
    // Steady state pays GetObjectClass + IsSameObject +
    // DeleteLocalRef per call and nothing else.
    {
        shield::container::VmpProgram prog;
        for (std::size_t i = 0; i < 256; ++i) {
            prog.isa.decode_table[i] = static_cast<std::uint8_t>(i);
        }
        const char* strings[] = {"Lx/Base;", "x/Base", "Lx/SubVirt;",
                                 "x/SubVirt", "m", "(I)I"};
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
        prog.pools.plaintext.push_back(shld::value_kind::INT);
        prog.pools.types.push_back({0, 1});
        prog.pools.types.push_back({2, 3});
        shield::container::PoolMethodEntry pool_method;
        pool_method.owner_type_idx = 0;
        pool_method.name_str_idx = 4;
        pool_method.desc_str_idx = 5;
        pool_method.ret_kind = shld::value_kind::INT;
        pool_method.param_count = 1;
        pool_method.dispatch_idx_plus_1 = 1;
        prog.pools.methods.push_back(pool_method);
        shield::container::DispatchSlice slice;
        slice.exact_owner_vmp_id = 1;
        slice.entries_start = 0;
        slice.entry_len = 2;
        prog.dispatch.slices.push_back(slice);
        prog.dispatch.entries.push_back({0, 1});
        prog.dispatch.entries.push_back({1, 2});
        prog.clinit_done_size = prog.pools.types.size();
        prog.clinit_done = std::make_unique<std::atomic<std::uint8_t>[]>(
            prog.clinit_done_size);
        for (std::size_t i = 0; i < prog.clinit_done_size; ++i) {
            prog.clinit_done[i].store(0);
        }

        // Method 0: caller (I)I, this in v2, arg in v3.
        std::vector<std::uint8_t> caller;
        caller.push_back(shld::opcode::INVOKE_VIRTUAL);
        push_u32_le(caller, 0);
        caller.push_back(2);
        caller.push_back(2);
        caller.push_back(3);
        caller.push_back(shld::opcode::MOVE_RESULT_32);
        caller.push_back(0);
        caller.push_back(shld::opcode::RETURN_32);
        caller.push_back(0);
        auto add_method = [&prog](const std::vector<std::uint8_t>& code,
                                  std::uint16_t regs, std::uint16_t ins) {
            shield::container::MethodMeta meta;
            meta.code_off =
                static_cast<std::uint32_t>(prog.methods.code_blob.size());
            meta.code_len = static_cast<std::uint32_t>(code.size());
            meta.param_kinds_rel_off =
                static_cast<std::uint32_t>(prog.methods.param_kinds.size());
            meta.registers_size = regs;
            meta.ins_size = ins;
            meta.ret_kind = shld::value_kind::INT;
            meta.param_count = 1;
            prog.methods.param_kinds.push_back(shld::value_kind::INT);
            prog.methods.code_blob.insert(prog.methods.code_blob.end(),
                                          code.begin(), code.end());
            prog.methods.methods.push_back(meta);
        };
        add_method(caller, 4, 2);
        for (int leaf = 0; leaf < 2; ++leaf) {
            std::vector<std::uint8_t> leaf_code;
            push_bin_imm(leaf_code, 0, 2, (leaf + 1) * 10,
                         shld::bin_op::ADD);
            leaf_code.push_back(shld::opcode::RETURN_32);
            leaf_code.push_back(0);
            add_method(leaf_code, 3, 2);
        }
        prog.methods.method_count = 3;

        jobject base_receiver = jni.make_typed_object("x/Base", 0);
        jobject sub_receiver = jni.make_typed_object("x/SubVirt", 0);
        const std::uint64_t scalars[4] = {1, 0, 0, 0};
        for (int warm = 0; warm < 2; ++warm) {
            jobject receiver = warm == 0 ? base_receiver : sub_receiver;
            if (interp.execute_jni_fast(&jni.env, prog, 0, receiver, scalars,
                                        nullptr, nullptr, res) !=
                    shield::Status::kOk ||
                res.i32_value != (warm == 0 ? 11 : 21)) {
                std::cerr << "scenario D2 warm-up failed\n";
                return 1;
            }
        }
        const std::size_t find0 = jni.state.find_class_calls;
        const std::size_t get0 = jni.state.get_method_id_calls;
        const std::size_t get_static0 =
            jni.state.get_static_method_id_calls;
        const std::size_t call_int0 = jni.state.call_int_method_calls;
        const std::size_t call_obj0 = jni.state.call_object_method_calls;
        const std::size_t get_class0 = jni.state.get_object_class_calls;
        const std::size_t is_same0 = jni.state.is_same_object_calls;
        const std::size_t created0 = jni.state.total_local_refs_created;
        const std::size_t deleted0 = jni.state.total_local_refs_deleted;
        std::vector<double> samples;
        for (int run = 0; run < 5; ++run) {
            const auto t0 = std::chrono::steady_clock::now();
            for (int i = 0; i < entry_iters; ++i) {
                jobject receiver =
                    (i & 1) == 0 ? base_receiver : sub_receiver;
                if (interp.execute_jni_fast(&jni.env, prog, 0, receiver,
                                            scalars, nullptr, nullptr,
                                            res) != shield::Status::kOk ||
                    res.i32_value != ((i & 1) == 0 ? 11 : 21)) {
                    std::cerr << "scenario D2 failed\n";
                    return 1;
                }
            }
            const auto t1 = std::chrono::steady_clock::now();
            samples.push_back(
                std::chrono::duration<double, std::milli>(t1 - t0).count());
        }
        const std::size_t total_calls =
            static_cast<std::size_t>(5) * static_cast<std::size_t>(entry_iters);
        const std::size_t get_class =
            jni.state.get_object_class_calls - get_class0;
        const std::size_t is_same =
            jni.state.is_same_object_calls - is_same0;
        const std::size_t created =
            jni.state.total_local_refs_created - created0;
        const std::size_t deleted =
            jni.state.total_local_refs_deleted - deleted0;
        std::cout << "D2 polymorphic PIC entry iters=" << entry_iters
                  << " runs=5 median_ms=" << median_ms(samples)
                  << " ns_per_call="
                  << median_ms(samples) * 1e6 / entry_iters
                  << " get_object_class=" << get_class
                  << " is_same_object=" << is_same
                  << " local_refs_created=" << created
                  << " local_refs_deleted=" << deleted << '\n';
        if (jni.state.find_class_calls != find0 ||
            jni.state.get_method_id_calls != get0 ||
            jni.state.get_static_method_id_calls != get_static0 ||
            jni.state.call_int_method_calls != call_int0 ||
            jni.state.call_object_method_calls != call_obj0 ||
            get_class != total_calls || created != total_calls ||
            deleted != total_calls || is_same < total_calls ||
            is_same > 2 * total_calls) {
            std::cerr << "scenario D2 PIC gate failed\n";
            return 1;
        }
    }
    return 0;
}
