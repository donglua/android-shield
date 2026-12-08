#include <shield/container/shld_container.hpp>
#include <shield/vmp_interpreter.hpp>

#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

bool parse_hex_key(const std::string& hex, std::array<std::uint8_t, 32>& key_out) {
    if (hex.size() != 64) {
        return false;
    }
    for (std::size_t i = 0; i < 32; ++i) {
        const std::string pair = hex.substr(i * 2, 2);
        char* end = nullptr;
        const unsigned long val = std::strtoul(pair.c_str(), &end, 16);
        if (end != pair.c_str() + 2 || val > 0xfful) {
            return false;
        }
        key_out[i] = static_cast<std::uint8_t>(val);
    }
    return true;
}

bool read_file_bytes(const std::string& path, std::vector<std::uint8_t>& out) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) {
        return false;
    }
    const std::ifstream::pos_type end_pos = file.tellg();
    if (end_pos < 0) {
        return false;
    }
    out.resize(static_cast<std::size_t>(end_pos));
    file.seekg(0, std::ios::beg);
    if (!out.empty() && !file.read(reinterpret_cast<char*>(out.data()),
                                   static_cast<std::streamsize>(out.size()))) {
        return false;
    }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 3) {
        std::cerr << "Usage: shield_cross_lang_golden_test <shld-file> <64-hex-test-key>\n";
        return 1;
    }

    std::array<std::uint8_t, 32> key{};
    if (!parse_hex_key(argv[2], key)) {
        std::cerr << "Invalid 64-hex test key\n";
        return 1;
    }

    std::vector<std::uint8_t> payload;
    if (!read_file_bytes(argv[1], payload)) {
        std::cerr << "Failed to read SHLD payload: " << argv[1] << '\n';
        return 1;
    }

    shield::container::VmpProgram program;
    const shield::Status load_status = shield::container::load_vmp_program_from_bytes(
        payload.data(), payload.size(), key, program);
    if (load_status != shield::Status::kOk) {
        std::cerr << "Failed to load SHLD payload: " << shield::status_to_string(load_status)
                  << '\n';
        return 1;
    }

    if (program.methods.methods.size() != 2) {
        std::cerr << "Expected 2 Golden methods, got " << program.methods.methods.size() << '\n';
        return 1;
    }

    shield::VmpInterpreter interpreter;
    shield::ExecuteResult m0_res;
    const shield::Status m0_status = interpreter.execute(program, 0, nullptr, 0, m0_res);
    if (m0_status != shield::Status::kOk || m0_res.ret_kind != shld::value_kind::INT ||
        m0_res.i32_value != 42) {
        std::cerr << "Method 0 check failed: status=" << shield::status_to_string(m0_status)
                  << " value=" << m0_res.i32_value << '\n';
        return 1;
    }

    shield::ExecuteResult m1_res;
    const shield::Status m1_status = interpreter.execute(program, 1, nullptr, 0, m1_res);
    if (m1_status != shield::Status::kOk || m1_res.ret_kind != shld::value_kind::INT ||
        m1_res.i32_value != 5) {
        std::cerr << "Method 1 check failed: status=" << shield::status_to_string(m1_status)
                  << " value=" << m1_res.i32_value << '\n';
        return 1;
    }

    // Verify wrong key / AAD tamper rejects decryption.
    auto wrong_key = key;
    wrong_key[0] ^= 0xff;
    shield::container::VmpProgram rejected;
    if (shield::container::load_vmp_program_from_bytes(
            payload.data(), payload.size(), wrong_key, rejected) !=
        shield::Status::kAuthFailed) {
        std::cerr << "Wrong key unexpectedly succeeded\n";
        return 1;
    }

    auto tampered = payload;
    tampered[6] ^= 0x01;
    if (shield::container::load_vmp_program_from_bytes(
            tampered.data(), tampered.size(), key, rejected) !=
        shield::Status::kAuthFailed) {
        std::cerr << "Tampered header AAD unexpectedly succeeded\n";
        return 1;
    }

    std::cout << "Verified SHLD Golden payload: method 0 -> " << m0_res.i32_value
              << ", method 1 -> " << m1_res.i32_value << '\n';
    return 0;
}
