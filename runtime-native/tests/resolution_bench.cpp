// Hot-loop benchmark for class/method/field resolution.
//
// Two scenarios against the mock JNI harness:
//   A) in-method loop: invoke-virtual + iget + sget +
//      invoke-static per iteration, one execute() call;
//   B) entry path: repeated execute_jni() with two boxed int
//      parameters (unboxing) and a trivial body.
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

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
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
                             "value"};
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

    // Scenario B: static method (int,int) -> int via execute_jni.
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

        jobjectArray args =
            jni.make_object_array({jni.make_int(40), jni.make_int(2)});
        if (interp.execute_jni(&jni.env, prog, 0, nullptr, args, res) !=
                shield::Status::kOk ||
            res.i32_value != 42) {
            std::cerr << "scenario B warm-up failed\n";
            return 1;
        }
        const Counters before = snapshot(jni.state);
        std::vector<double> samples;
        for (int run = 0; run < 5; ++run) {
            const auto t0 = std::chrono::steady_clock::now();
            for (int i = 0; i < entry_iters; ++i) {
                if (interp.execute_jni(&jni.env, prog, 0, nullptr, args,
                                       res) != shield::Status::kOk) {
                    std::cerr << "scenario B failed\n";
                    return 1;
                }
            }
            const auto t1 = std::chrono::steady_clock::now();
            samples.push_back(
                std::chrono::duration<double, std::milli>(t1 - t0).count());
        }
        const Counters after = snapshot(jni.state);
        std::cout << "B entry iters=" << entry_iters << " runs=5 median_ms="
                  << median_ms(samples)
                  << " ns_per_call=" << median_ms(samples) * 1e6 / entry_iters
                  << " result=" << res.i32_value << '\n';
        print_counters("B resolution calls (5 runs):", before, after);
    }
    return 0;
}
