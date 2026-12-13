#include <shield/crypto/sha256.hpp>
#include <shield/root_key.hpp>
#include <shield/runtime_state.hpp>

#include <cstdint>
#include <cstring>
#include <iostream>

namespace {

#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            std::cerr << "Check failed at line " << __LINE__ << ": " << #cond << '\n'; \
            return 1;                                                                  \
        }                                                                              \
    } while (0)

bool hex_equals(const std::array<std::uint8_t, 32>& digest, const char* expected) {
    static const char* kHex = "0123456789abcdef";
    char buf[65];
    for (int i = 0; i < 32; ++i) {
        buf[i * 2] = kHex[digest[i] >> 4];
        buf[i * 2 + 1] = kHex[digest[i] & 0xf];
    }
    buf[64] = '\0';
    return std::strcmp(buf, expected) == 0;
}

}  // namespace

int main() {
    // FIPS 180-4 example vectors.
    CHECK(hex_equals(shield::crypto::sha256(nullptr, 0),
                     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    const char* abc = "abc";
    CHECK(hex_equals(
        shield::crypto::sha256(reinterpret_cast<const std::uint8_t*>(abc), 3),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    // Cross-language derivation vector, shared with the host CLI
    // (payload_key_derivation_matches_device_vector).
    const std::array<std::uint8_t, 4> salt = {1, 2, 3, 4};
    CHECK(hex_equals(shield::derive_payload_key(salt),
                     "782308c97b659e47b176faeeaeb2d84a92fe657826fc68b7c094cac1fd505fa1"));

    // Truncated payloads are rejected and leave the program unloaded.
    CHECK(shield::runtime::load_payload(nullptr, 0) == shield::Status::kTruncatedInput);
    CHECK(shield::runtime::loaded_program() == nullptr);

    std::cout << "root_key_test passed\n";
    return 0;
}
