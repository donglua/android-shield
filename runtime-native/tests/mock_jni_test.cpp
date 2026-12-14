#include <shield/crypto/chacha20_poly1305.hpp>
#include <shield/root_key.hpp>
#include <shield/runtime_state.hpp>
#include <shield/vmp_interpreter.hpp>
#include "mock_jni/mock_jni_env.hpp"

#include <array>
#include <cstdint>
#include <cstring>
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

std::vector<std::uint8_t> make_minimal_shld_payload() {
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
    const auto key = shield::derive_payload_key(salt);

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

        const auto payload = make_minimal_shld_payload();
        CHECK(shield::runtime::load_payload(payload.data(), payload.size()) ==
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
        CHECK(shield::runtime::load_payload(payload.data(), payload.size()) ==
              shield::Status::kOk);
        CHECK(shield::runtime::loaded_program() != nullptr);
        CHECK(shield::runtime::loaded_program() != first_prog);
        CHECK(first_prog->isa.decode(42) == 42);
    }

    std::cout << "mock_jni_test passed\n";
    return 0;
}
