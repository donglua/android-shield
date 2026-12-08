#include <shield/container/shld_container.hpp>
#include <shield/crypto/chacha20_poly1305.hpp>

#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::vector<std::uint8_t> decode_hex(const std::string& hex) {
    std::vector<std::uint8_t> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    }
    return out;
}

template <std::size_t N>
std::array<std::uint8_t, N> to_array(const std::vector<std::uint8_t>& v) {
    std::array<std::uint8_t, N> arr{};
    std::memcpy(arr.data(), v.data(), N);
    return arr;
}

void write_u16_le(std::vector<std::uint8_t>& buf, std::size_t off, std::uint16_t v) {
    buf[off] = static_cast<std::uint8_t>(v & 0xffu);
    buf[off + 1] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
}

void write_u32_le(std::vector<std::uint8_t>& buf, std::size_t off, std::uint32_t v) {
    buf[off] = static_cast<std::uint8_t>(v & 0xffu);
    buf[off + 1] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
    buf[off + 2] = static_cast<std::uint8_t>((v >> 16) & 0xffu);
    buf[off + 3] = static_cast<std::uint8_t>((v >> 24) & 0xffu);
}

#define CHECK(cond)                                                                         \
    do {                                                                                    \
        if (!(cond)) {                                                                      \
            std::cerr << "Check failed at line " << __LINE__ << ": " << #cond << '\n';      \
            return 1;                                                                       \
        }                                                                                   \
    } while (0)

int test_rfc8439_aead() {
    const auto key = to_array<32>(
        decode_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"));
    const auto nonce = to_array<12>(decode_hex("070000004041424344454647"));
    const auto aad = decode_hex("50515253c0c1c2c3c4c5c6c7");
    const std::string msg =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const auto expected_ct = decode_hex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116");
    const auto expected_tag = to_array<16>(decode_hex("1ae10b594f09e26a7e902ecbd0600691"));

    std::vector<std::uint8_t> ct;
    std::array<std::uint8_t, 16> tag{};
    CHECK(shield::crypto::chacha20_poly1305_encrypt(
              key,
              nonce,
              aad.data(),
              aad.size(),
              reinterpret_cast<const std::uint8_t*>(msg.data()),
              msg.size(),
              ct,
              tag) == shield::Status::kOk);
    CHECK(ct == expected_ct);
    CHECK(tag == expected_tag);

    std::vector<std::uint8_t> pt;
    CHECK(shield::crypto::chacha20_poly1305_decrypt(
              key, nonce, aad.data(), aad.size(), ct.data(), ct.size(), tag, pt) ==
          shield::Status::kOk);
    CHECK(std::string(pt.begin(), pt.end()) == msg);

    auto bad_aad = aad;
    bad_aad[0] ^= 1;
    CHECK(shield::crypto::chacha20_poly1305_decrypt(
              key, nonce, bad_aad.data(), bad_aad.size(), ct.data(), ct.size(), tag, pt) ==
          shield::Status::kAuthFailed);

    auto bad_tag = tag;
    bad_tag[0] ^= 1;
    CHECK(shield::crypto::chacha20_poly1305_decrypt(
              key, nonce, aad.data(), aad.size(), ct.data(), ct.size(), bad_tag, pt) ==
          shield::Status::kAuthFailed);

    return 0;
}

int test_section_nonce_and_shld_container() {
    const std::array<std::uint8_t, 12> base_nonce{
        0x10, 0x20, 0x30, 0x40, 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4};
    const auto n0 = shield::crypto::derive_section_nonce(base_nonce, 0);
    const auto n1 = shield::crypto::derive_section_nonce(base_nonce, 1);
    const auto n2 = shield::crypto::derive_section_nonce(base_nonce, 0x01020304u);
    CHECK(n0 == base_nonce);
    CHECK((n1 == std::array<std::uint8_t, 12>{0x11, 0x20, 0x30, 0x40, 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4}));
    CHECK((n2 == std::array<std::uint8_t, 12>{0x14, 0x23, 0x32, 0x41, 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4}));

    // Construct a minimal 1-section SHLD container and check AAD + error handling.
    const std::array<std::uint8_t, 32> key{0x55};
    std::vector<std::uint8_t> plaintext(256);
    for (std::size_t i = 0; i < 256; ++i) {
        plaintext[i] = static_cast<std::uint8_t>(255 - i);
    }

    std::vector<std::uint8_t> container(64 + plaintext.size(), 0);
    std::memcpy(container.data(), "SHLD", 4);
    write_u16_le(container, 4, shld::container::FORMAT_VERSION);
    write_u16_le(container, 6, 0x0001);
    write_u16_le(container, 8, 1);
    write_u16_le(container, 10, 0);
    std::memcpy(container.data() + 12, base_nonce.data(), 12);
    std::memcpy(container.data() + 24, "TEST", 4);
    write_u32_le(container, 28, 7);

    write_u16_le(container, 32 + 0, shld::section::VMP_ISA);
    container[32 + 2] = shld::crypto::ALGORITHM_ID;
    container[32 + 3] = 0;
    write_u32_le(container, 32 + 4, 64);
    write_u32_le(container, 32 + 8, 256);
    write_u32_le(container, 32 + 12, 256);

    std::array<std::uint8_t, 48> aad{};
    std::memcpy(aad.data(), container.data(), 32);
    std::memcpy(aad.data() + 32, container.data() + 32, 16);

    std::vector<std::uint8_t> ct;
    std::array<std::uint8_t, 16> tag{};
    CHECK(shield::crypto::chacha20_poly1305_encrypt(
              key, n0, aad.data(), aad.size(), plaintext.data(), plaintext.size(), ct, tag) ==
          shield::Status::kOk);
    std::memcpy(container.data() + 32 + 16, tag.data(), 16);
    std::memcpy(container.data() + 64, ct.data(), ct.size());

    shield::container::ShldContainer parsed;
    CHECK(shield::container::parse_and_decrypt_shld(container.data(), container.size(), key, parsed) ==
          shield::Status::kOk);
    CHECK(parsed.sections.size() == 1);
    CHECK(parsed.sections[0].plaintext == plaintext);

    // Header AAD tamper
    auto bad_hdr = container;
    bad_hdr[6] ^= 1;
    CHECK(shield::container::parse_and_decrypt_shld(bad_hdr.data(), bad_hdr.size(), key, parsed) ==
          shield::Status::kAuthFailed);

    // Directory AAD tamper
    auto bad_dir = container;
    bad_dir[35] ^= 1;
    CHECK(shield::container::parse_and_decrypt_shld(bad_dir.data(), bad_dir.size(), key, parsed) ==
          shield::Status::kAuthFailed);

    // Bad magic
    auto bad_magic = container;
    bad_magic[0] = 'X';
    CHECK(shield::container::parse_and_decrypt_shld(bad_magic.data(), bad_magic.size(), key, parsed) ==
          shield::Status::kInvalidMagic);

    // Bad version
    auto bad_ver = container;
    write_u16_le(bad_ver, 4, 99);
    CHECK(shield::container::parse_and_decrypt_shld(bad_ver.data(), bad_ver.size(), key, parsed) ==
          shield::Status::kUnsupportedVersion);

    // raw_size != enc_size
    auto bad_size = container;
    write_u32_le(bad_size, 32 + 8, 255);
    CHECK(shield::container::parse_and_decrypt_shld(bad_size.data(), bad_size.size(), key, parsed) ==
          shield::Status::kMalformedContainer);

    return 0;
}

}  // namespace

int main() {
    if (test_rfc8439_aead() != 0) {
        return 1;
    }
    if (test_section_nonce_and_shld_container() != 0) {
        return 1;
    }
    std::cout << "crypto_container_test passed\n";
    return 0;
}
