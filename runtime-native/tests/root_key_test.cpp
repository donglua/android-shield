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

    // Unpatched sentinel slot must fail closed (no static fallback root key).
    const std::array<std::uint8_t, 4> salt = {1, 2, 3, 4};
    std::array<std::uint8_t, 32> derived{};
    CHECK(!shield::derive_payload_key(salt, derived));
    const std::array<std::uint8_t, 32> zero_key{};
    CHECK(derived == zero_key);

    // Cross-language derivation vector using explicit root key.
    const std::array<std::uint8_t, 32> test_root = {
        0xe4, 0xbe, 0x6a, 0x80, 0xe8, 0x32, 0x97, 0xbd, 0xaf, 0x37, 0x6e,
        0x49, 0xae, 0xa4, 0x2e, 0x9e, 0x6a, 0x77, 0xc9, 0x09, 0x08, 0xda,
        0x1e, 0x88, 0xa3, 0x19, 0x19, 0x0f, 0xfb, 0x8e, 0xba, 0x7b,
    };
    CHECK(hex_equals(shield::derive_payload_key_with_root(test_root, salt),
                     "782308c97b659e47b176faeeaeb2d84a92fe657826fc68b7c094cac1fd505fa1"));

    // Truncated payloads are rejected and leave the program unloaded.
    CHECK(shield::runtime::load_payload(nullptr, 0) == shield::Status::kTruncatedInput);
    CHECK(shield::runtime::loaded_program() == nullptr);

    // Split-share key reconstruction with a non-zero pepper digest.
    // Encode: masked = key ^ share_a ^ pepper; rot = (nonce[i&15] ^ share_b) & 7;
    // share_c = rotl8(masked, rot) + (share_b ^ nonce[(i+5)&15]).
    {
        std::array<std::uint8_t, 32> expected_key{};
        std::array<std::uint8_t, 32> pepper{};
        std::uint8_t slot[shield::kKeySlotSize]{};
        for (int i = 0; i < 16; ++i) {
            slot[i] = static_cast<std::uint8_t>(0x31 + i * 7);
        }
        for (int i = 0; i < 32; ++i) {
            expected_key[i] = static_cast<std::uint8_t>(0xa5 ^ (i * 13));
            pepper[i] = static_cast<std::uint8_t>(0x5c + (i * 3));
            const std::uint8_t share_a = static_cast<std::uint8_t>(0x19 + i * 5);
            const std::uint8_t share_b = static_cast<std::uint8_t>(0x83 - i * 2);
            slot[16 + i] = share_a;
            slot[48 + i] = share_b;
            const std::uint8_t masked =
                static_cast<std::uint8_t>(expected_key[i] ^ share_a ^ pepper[i]);
            const unsigned rot =
                static_cast<unsigned>(slot[i & 15] ^ share_b) & 7u;
            const std::uint8_t rotated = rot == 0
                ? masked
                : static_cast<std::uint8_t>((masked << rot) | (masked >> (8u - rot)));
            const std::uint8_t add_mask =
                static_cast<std::uint8_t>(share_b ^ slot[(i + 5) & 15]);
            slot[80 + i] = static_cast<std::uint8_t>(rotated + add_mask);
        }
        const auto reconstructed = shield::reconstruct_key_from_slot(slot, pepper);
        CHECK(reconstructed == expected_key);
    }

    // Pepper fingerprint tag matches SHA-256("SHLD_PFP_TAG_V1" || pepper_digest)[0..8].
    {
        const std::array<std::uint8_t, 32> zero_pepper{};
        const std::array<std::uint8_t, 8> expected_zero_tag = {
            0x2b, 0xd6, 0x46, 0x0f, 0x07, 0x63, 0x4d, 0x3d
        };
        CHECK(shield::pepper_fingerprint(zero_pepper) == expected_zero_tag);

        const char* pstr = "SHLD_PEPPER_V1test-pepper";
        const auto test_pepper = shield::crypto::sha256(
            reinterpret_cast<const std::uint8_t*>(pstr), std::strlen(pstr));
        const std::array<std::uint8_t, 8> expected_test_tag = {
            0x03, 0x26, 0x7b, 0x27, 0x1c, 0xc5, 0xa3, 0x2b
        };
        CHECK(shield::pepper_fingerprint(test_pepper) == expected_test_tag);

#if !defined(SHIELD_PRIVATE_PEPPER_HEX)
        std::array<std::uint8_t, 8> active_tag{};
        CHECK(shield::active_pepper_fingerprint(active_tag));
        CHECK(active_tag == expected_zero_tag);
#endif
    }

    std::cout << "root_key_test passed\n";
    return 0;
}
