#include <shield/container/shld_container.hpp>
#include <shield/crypto/chacha20_poly1305.hpp>
#include <shield/inflate.hpp>
#include <shield/lz4.hpp>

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

int test_inflate_deflate() {
    std::vector<std::uint8_t> out;
    // Small dynamic/fixed stream (zlib raw DEFLATE of the
    // repeated line below).
    std::string small;
    for (int i = 0; i < 4; ++i) {
        small += "dex\n035";
        small.push_back('\0');
        small += "hello shield dex extraction\n";
    }
    const auto small_comp = decode_hex(
        "4b49ade032303665c848cdc9c95728cec84ccd49514849ad5048ad28294a4c2ec9cccfe34aa1a31a00");
    CHECK(shield::inflate_deflate(small_comp.data(), small_comp.size(),
                                  small.size(), out) == shield::Status::kOk);
    CHECK(std::string(out.begin(), out.end()) == small);
    CHECK(shield::crc32(out.data(), out.size()) == 0x09221407u);

    // Highly repetitive input: long matches across distances.
    std::vector<std::uint8_t> repetitive(5000);
    for (std::size_t i = 0; i < repetitive.size(); ++i) {
        repetitive[i] = static_cast<std::uint8_t>(i % 7);
    }
    const auto repetitive_comp = decode_hex(
        "edc5b1010030040030b4fc7fb22b6cc992c87abf2724499224499224ddb5");
    CHECK(shield::inflate_deflate(repetitive_comp.data(),
                                  repetitive_comp.size(),
                                  repetitive.size(), out) ==
          shield::Status::kOk);
    CHECK(out == repetitive);
    CHECK(shield::crc32(out.data(), out.size()) == 0xfa5fc4cau);

    // Stored block, built by hand.
    std::vector<std::uint8_t> stored_plain(512);
    for (std::size_t i = 0; i < stored_plain.size(); ++i) {
        stored_plain[i] = static_cast<std::uint8_t>(i % 256);
    }
    std::vector<std::uint8_t> stored = {0x01, 0x00, 0x02, 0xff, 0xfd};
    stored.insert(stored.end(), stored_plain.begin(), stored_plain.end());
    CHECK(shield::inflate_deflate(stored.data(), stored.size(),
                                  stored_plain.size(), out) ==
          shield::Status::kOk);
    CHECK(out == stored_plain);
    CHECK(shield::crc32(out.data(), out.size()) == 0x1c613576u);

    // Size mismatch, truncation, and garbage are rejected whole.
    CHECK(shield::inflate_deflate(small_comp.data(), small_comp.size(),
                                  small.size() - 1, out) !=
          shield::Status::kOk);
    CHECK(out.empty());
    CHECK(shield::inflate_deflate(small_comp.data(), small_comp.size() - 3,
                                  small.size(), out) != shield::Status::kOk);
    const std::vector<std::uint8_t> garbage = {0xff, 0xff, 0xff, 0xff};
    CHECK(shield::inflate_deflate(garbage.data(), garbage.size(), 16, out) !=
          shield::Status::kOk);
    CHECK(shield::inflate_deflate(nullptr, 0, 0, out) ==
          shield::Status::kInvalidArgument);
    return 0;
}

// Build a container holding the given DEX_ENCRYPTED plaintexts
// (already header+deflate) plus optionally one VMP_ISA section,
// encrypting exactly like the host encoder.
std::vector<std::uint8_t> build_container(
    const std::array<std::uint8_t, 32>& key,
    const std::vector<std::pair<std::uint16_t, std::vector<std::uint8_t>>>&
        sections,
    std::uint8_t dex_flags = 1, std::uint8_t vmp_flags = 0) {
    const std::array<std::uint8_t, 12> base_nonce{
        0x10, 0x20, 0x30, 0x40, 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4};
    std::size_t payload_size = 0;
    for (const auto& section : sections) {
        payload_size += section.second.size();
    }
    const std::size_t dir_end = 32 + sections.size() * 32;
    std::vector<std::uint8_t> container(dir_end + payload_size, 0);
    std::memcpy(container.data(), "SHLD", 4);
    write_u16_le(container, 4, shld::container::FORMAT_VERSION);
    write_u16_le(container, 8, static_cast<std::uint16_t>(sections.size()));
    std::memcpy(container.data() + 12, base_nonce.data(), 12);
    std::memcpy(container.data() + 24, "TEST", 4);
    std::size_t offset = dir_end;
    for (std::size_t i = 0; i < sections.size(); ++i) {
        const std::size_t entry = 32 + i * 32;
        write_u16_le(container, entry, sections[i].first);
        container[entry + 2] = shld::crypto::ALGORITHM_ID;
        container[entry + 3] =
            sections[i].first == shld::section::DEX_ENCRYPTED ? dex_flags
                                                              : vmp_flags;
        write_u32_le(container, entry + 4, static_cast<std::uint32_t>(offset));
        write_u32_le(container, entry + 8,
                     static_cast<std::uint32_t>(sections[i].second.size()));
        write_u32_le(container, entry + 12,
                     static_cast<std::uint32_t>(sections[i].second.size()));
        std::array<std::uint8_t, 48> aad{};
        std::memcpy(aad.data(), container.data(), 32);
        std::memcpy(aad.data() + 32, container.data() + entry, 16);
        std::vector<std::uint8_t> ct;
        std::array<std::uint8_t, 16> tag{};
        shield::crypto::chacha20_poly1305_encrypt(
            key, shield::crypto::derive_section_nonce(
                     base_nonce, static_cast<std::uint32_t>(i)),
            aad.data(), aad.size(), sections[i].second.data(),
            sections[i].second.size(), ct, tag);
        std::memcpy(container.data() + entry + 16, tag.data(), 16);
        std::memcpy(container.data() + offset, ct.data(), ct.size());
        offset += ct.size();
    }
    return container;
}

std::vector<std::uint8_t> dex_section_plaintext(
    std::uint32_t dex_index, const std::vector<std::uint8_t>& dex,
    const std::vector<std::uint8_t>& compressed) {
    std::vector<std::uint8_t> plain(16, 0);
    auto put = [&plain](std::size_t at, std::uint32_t value) {
        plain[at] = static_cast<std::uint8_t>(value & 0xffu);
        plain[at + 1] = static_cast<std::uint8_t>((value >> 8) & 0xffu);
        plain[at + 2] = static_cast<std::uint8_t>((value >> 16) & 0xffu);
        plain[at + 3] = static_cast<std::uint8_t>((value >> 24) & 0xffu);
    };
    put(0, dex_index);
    put(4, static_cast<std::uint32_t>(dex.size()));
    put(8, static_cast<std::uint32_t>(compressed.size()));
    put(12, shield::crc32(dex.data(), dex.size()));
    plain.insert(plain.end(), compressed.begin(), compressed.end());
    return plain;
}

int test_encrypted_dex_sections() {
    const std::array<std::uint8_t, 32> key{0x55};
    std::string dex_text;
    for (int i = 0; i < 4; ++i) {
        dex_text += "dex\n035";
        dex_text.push_back('\0');
        dex_text += "hello shield dex extraction\n";
    }
    const std::vector<std::uint8_t> dex(dex_text.begin(), dex_text.end());
    const auto compressed = decode_hex(
        "4b49ade032303665c848cdc9c95728cec84ccd49514849ad5048ad28294a4c2ec9cccfe34aa1a31a00");

    // Two DEX sections in index order extract cleanly, and a
    // DEX-only container loads as an empty VMP program.
    const auto container = build_container(
        key,
        {{shld::section::DEX_ENCRYPTED,
          dex_section_plaintext(2, dex, compressed)},
         {shld::section::DEX_ENCRYPTED,
          dex_section_plaintext(3, dex, compressed)}});
    shield::container::ShldContainer parsed;
    CHECK(shield::container::parse_and_decrypt_shld(
              container.data(), container.size(), key, parsed) ==
          shield::Status::kOk);
    std::vector<shield::container::EncryptedDex> dexes;
    CHECK(shield::container::extract_encrypted_dexes(parsed, dexes) ==
          shield::Status::kOk);
    CHECK(dexes.size() == 2);
    CHECK(dexes[0].dex_index == 2 && dexes[0].dex_bytes == dex);
    CHECK(dexes[1].dex_index == 3 && dexes[1].dex_bytes == dex);
    shield::container::VmpProgram program;
    CHECK(shield::container::load_vmp_program(parsed, program) ==
          shield::Status::kOk);
    CHECK(program.methods.method_count == 0);

    // Out-of-order indices, bad flags, and a CRC mismatch reject
    // the whole payload.
    const auto unordered = build_container(
        key,
        {{shld::section::DEX_ENCRYPTED,
          dex_section_plaintext(3, dex, compressed)},
         {shld::section::DEX_ENCRYPTED,
          dex_section_plaintext(2, dex, compressed)}});
    CHECK(shield::container::parse_and_decrypt_shld(
              unordered.data(), unordered.size(), key, parsed) ==
          shield::Status::kOk);
    CHECK(shield::container::extract_encrypted_dexes(parsed, dexes) ==
          shield::Status::kInvalidSection);
    CHECK(dexes.empty());

    const auto bad_flags = build_container(
        key,
        {{shld::section::DEX_ENCRYPTED,
          dex_section_plaintext(2, dex, compressed)}},
        /*dex_flags=*/0);
    CHECK(shield::container::parse_and_decrypt_shld(
              bad_flags.data(), bad_flags.size(), key, parsed) ==
          shield::Status::kOk);
    CHECK(shield::container::extract_encrypted_dexes(parsed, dexes) ==
          shield::Status::kInvalidSection);

    auto bad_crc_plain = dex_section_plaintext(2, dex, compressed);
    bad_crc_plain[12] ^= 0xff;
    const auto bad_crc = build_container(
        key, {{shld::section::DEX_ENCRYPTED, bad_crc_plain}});
    CHECK(shield::container::parse_and_decrypt_shld(
              bad_crc.data(), bad_crc.size(), key, parsed) ==
          shield::Status::kOk);
    CHECK(shield::container::extract_encrypted_dexes(parsed, dexes) ==
          shield::Status::kInvalidSection);

    // A partial VMP section set is still invalid, and a
    // container with neither VMP nor DEX sections is invalid.
    const auto partial = build_container(
        key, {{shld::section::VMP_ISA, std::vector<std::uint8_t>(256, 0)}});
    CHECK(shield::container::parse_and_decrypt_shld(
              partial.data(), partial.size(), key, parsed) ==
          shield::Status::kOk);
    CHECK(shield::container::load_vmp_program(parsed, program) ==
          shield::Status::kInvalidSection);
    const auto empty = build_container(key, {});
    CHECK(shield::container::parse_and_decrypt_shld(
              empty.data(), empty.size(), key, parsed) ==
          shield::Status::kOk);
    CHECK(shield::container::load_vmp_program(parsed, program) ==
          shield::Status::kInvalidSection);
    return 0;
}


std::vector<std::uint8_t> stored_deflate(const std::vector<std::uint8_t>& raw) {
    std::vector<std::uint8_t> out = {0x01,
                                     static_cast<std::uint8_t>(raw.size() & 0xffu),
                                     static_cast<std::uint8_t>((raw.size() >> 8) & 0xffu),
                                     static_cast<std::uint8_t>(~(raw.size() & 0xffu)),
                                     static_cast<std::uint8_t>(~((raw.size() >> 8) & 0xffu))};
    out.insert(out.end(), raw.begin(), raw.end());
    return out;
}

int test_compressed_vmp_sections() {
    const std::array<std::uint8_t, 32> key{0x55};
    std::vector<std::uint8_t> isa(256);
    for (std::size_t i = 0; i < isa.size(); ++i) {
        isa[i] = static_cast<std::uint8_t>(i);
    }
    // Empty pools/methods tables: counts zero, every table offset
    // at the end of its header.
    std::vector<std::uint8_t> pools(48, 0);
    for (std::size_t at : {16u, 20u, 24u, 28u, 32u, 40u}) {
        pools[at] = 48;
    }
    std::vector<std::uint8_t> methods(32, 0);
    for (std::size_t at : {4u, 8u, 16u, 24u}) {
        methods[at] = 32;
    }
    auto envelope = [](const std::vector<std::uint8_t>& raw) {
        return dex_section_plaintext(0, raw, stored_deflate(raw));
    };
    const auto container = build_container(
        key,
        {{shld::section::VMP_ISA, envelope(isa)},
         {shld::section::VMP_POOLS, envelope(pools)},
         {shld::section::VMP_METHODS, envelope(methods)}},
        /*dex_flags=*/1, /*vmp_flags=*/1);
    shield::container::ShldContainer parsed;
    CHECK(shield::container::parse_and_decrypt_shld(
              container.data(), container.size(), key, parsed) ==
          shield::Status::kOk);
    shield::container::VmpProgram program;
    CHECK(shield::container::load_vmp_program(parsed, program) ==
          shield::Status::kOk);
    CHECK(program.methods.method_count == 0);
    CHECK(program.isa.decode_table[200] == 200);

    // A CRC mismatch inside a compressed VMP section rejects the
    // whole program, and unknown flags are not guessed at.
    auto bad = envelope(methods);
    bad[12] ^= 0xff;
    const auto bad_crc = build_container(
        key,
        {{shld::section::VMP_ISA, envelope(isa)},
         {shld::section::VMP_POOLS, envelope(pools)},
         {shld::section::VMP_METHODS, bad}},
        1, 1);
    CHECK(shield::container::parse_and_decrypt_shld(
              bad_crc.data(), bad_crc.size(), key, parsed) ==
          shield::Status::kOk);
    CHECK(shield::container::load_vmp_program(parsed, program) ==
          shield::Status::kInvalidSection);
    const auto bad_flags = build_container(
        key,
        {{shld::section::VMP_ISA, envelope(isa)},
         {shld::section::VMP_POOLS, envelope(pools)},
         {shld::section::VMP_METHODS, envelope(methods)}},
        1, 2);
    CHECK(shield::container::parse_and_decrypt_shld(
              bad_flags.data(), bad_flags.size(), key, parsed) ==
          shield::Status::kOk);
    CHECK(shield::container::load_vmp_program(parsed, program) ==
          shield::Status::kInvalidSection);
    return 0;
}


// Minimal VMP section set (identity ISA, empty pools, one
// method) for load-time verifier tests.
std::vector<std::pair<std::uint16_t, std::vector<std::uint8_t>>>
verifier_sections(const std::vector<std::uint8_t>& code,
                  const std::vector<shield::container::TryEntry>& tries = {}) {
    std::vector<std::uint8_t> isa(256);
    for (std::size_t i = 0; i < isa.size(); ++i) {
        isa[i] = static_cast<std::uint8_t>(i);
    }
    std::vector<std::uint8_t> pools(48, 0);
    for (std::size_t at : {16u, 20u, 24u, 28u, 32u, 40u}) {
        pools[at] = 48;
    }
    const std::size_t try_bytes = tries.size() * 16;
    std::vector<std::uint8_t> methods(64 + code.size() + try_bytes, 0);
    auto put32 = [&methods](std::size_t at, std::uint32_t v) {
        write_u32_le(methods, at, v);
    };
    put32(0, 1);                                   // method_count
    put32(4, 32);                                  // dir_off
    put32(8, 64);                                  // param_kinds_off
    put32(12, 0);                                  // param_kinds_len
    put32(16, 64);                                 // code_blob_off
    put32(20, static_cast<std::uint32_t>(code.size()));
    put32(24, 64 + static_cast<std::uint32_t>(code.size()));
    put32(28, static_cast<std::uint32_t>(tries.size()));  // try_entry_count
    // MethodMeta at 32: declaring 0, code_off 0, code_len,
    // try_start 0, param_kinds_rel 0, regs 2, ins 0, tries,
    // flags static, ret INT, params 0.
    put32(32 + 8, static_cast<std::uint32_t>(code.size()));
    write_u16_le(methods, 32 + 20, 2);
    write_u16_le(methods, 32 + 24, static_cast<std::uint16_t>(tries.size()));
    write_u16_le(methods, 32 + 26, 0x0001);
    methods[32 + 28] = shld::value_kind::INT;
    std::memcpy(methods.data() + 64, code.data(), code.size());
    for (std::size_t i = 0; i < tries.size(); ++i) {
        const std::size_t base = 64 + code.size() + i * 16;
        put32(base + 0, tries[i].start_pc);
        put32(base + 4, tries[i].end_pc);
        put32(base + 8, tries[i].handler_pc);
        put32(base + 12, tries[i].catch_type_idx);
    }
    return {{shld::section::VMP_ISA, isa},
            {shld::section::VMP_POOLS, pools},
            {shld::section::VMP_METHODS, methods}};
}

int test_load_vmp_program_static_verifier() {
    const std::array<std::uint8_t, 32> key{0x55};
    auto load_with_tries = [&](const std::vector<std::uint8_t>& code,
                               const std::vector<shield::container::TryEntry>& tries,
                               shield::container::VmpProgram& program) {
        const auto container =
            build_container(key, verifier_sections(code, tries));
        shield::container::ShldContainer parsed;
        if (shield::container::parse_and_decrypt_shld(
                container.data(), container.size(), key, parsed) !=
            shield::Status::kOk) {
            return shield::Status::kMalformedContainer;
        }
        return shield::container::load_vmp_program(parsed, program);
    };
    auto load = [&](const std::vector<std::uint8_t>& code,
                    shield::container::VmpProgram& program) {
        return load_with_tries(code, {}, program);
    };
    shield::container::VmpProgram program;

    // Valid: const 42; return.
    const std::vector<std::uint8_t> valid = {
        shld::opcode::CONST_32, 0, 42, 0, 0, 0,
        shld::opcode::RETURN_32, 0};
    CHECK(load(valid, program) == shield::Status::kOk);
    CHECK(program.methods.methods[0].verified);

    // Unaligned branch target (into the GOTO operand bytes).
    const std::vector<std::uint8_t> unaligned = {
        shld::opcode::GOTO, 1, 0, 0, 0,
        shld::opcode::RETURN_32, 0};
    CHECK(load(unaligned, program) == shield::Status::kInvalidSection);

    // Out-of-bounds register operand.
    const std::vector<std::uint8_t> bad_reg = {
        shld::opcode::RETURN_32, 9};
    CHECK(load(bad_reg, program) == shield::Status::kInvalidSection);

    // SWITCH with descending keys cannot binary-search: reject.
    // Layout: switch v0, 2 cases, default -> return at 26.
    auto switch_code = [](std::int32_t k0, std::int32_t k1) {
        std::vector<std::uint8_t> code;
        code.push_back(shld::opcode::SWITCH);
        code.push_back(0);
        auto push32 = [&code](std::int32_t v) {
            for (int i = 0; i < 4; ++i) {
                code.push_back(
                    static_cast<std::uint8_t>((v >> (8 * i)) & 0xff));
            }
        };
        push32(2);
        push32(k0); push32(26);
        push32(k1); push32(26);
        push32(26);  // default
        code.push_back(shld::opcode::RETURN_32);
        code.push_back(0);
        return code;
    };
    CHECK(load(switch_code(5, 3), program) ==
          shield::Status::kInvalidSection);
    CHECK(load(switch_code(3, 5), program) == shield::Status::kOk);
    CHECK(program.methods.methods[0].verified);

    // Non-terminating final instruction cannot fall through on the
    // unchecked loop: reject NOP and trailing IF_I32Z at end of code.
    const std::vector<std::uint8_t> trailing_nop = {shld::opcode::NOP};
    CHECK(load(trailing_nop, program) == shield::Status::kInvalidSection);
    const std::vector<std::uint8_t> trailing_if = {
        shld::opcode::CONST_32, 0, 1, 0, 0, 0,
        shld::opcode::IF_I32Z, 0, shld::branch_condition::EQ, 0, 0, 0, 0};
    CHECK(load(trailing_if, program) == shield::Status::kInvalidSection);

    // Unreachable trailing NOP(s) (alignment padding left after stripping
    // switch/fill-array payloads) are legal and must still verify.
    const std::vector<std::uint8_t> unreachable_nop = {
        shld::opcode::RETURN_VOID, shld::opcode::NOP};
    CHECK(load(unreachable_nop, program) == shield::Status::kOk);
    CHECK(program.methods.methods[0].verified);
    const std::vector<std::uint8_t> unreachable_nops = {
        shld::opcode::RETURN_VOID, shld::opcode::NOP,
        shld::opcode::NOP, shld::opcode::NOP};
    CHECK(load(unreachable_nops, program) == shield::Status::kOk);
    CHECK(program.methods.methods[0].verified);

    // Reachable trailing NOP via GOTO must still be rejected.
    const std::vector<std::uint8_t> reachable_nop_goto = {
        shld::opcode::GOTO, 6, 0, 0, 0,
        shld::opcode::RETURN_VOID,
        shld::opcode::NOP};
    CHECK(load(reachable_nop_goto, program) == shield::Status::kInvalidSection);

    // Reachable trailing non-terminator via a try-catch handler must be rejected.
    const std::vector<std::uint8_t> reachable_try_fallthrough = {
        shld::opcode::CONST_32, 0, 1, 0, 0, 0,  // pc 0..6
        shld::opcode::RETURN_VOID,              // pc 6..7
        shld::opcode::MOVE_EXC, 0};             // pc 7..9 (falls off end)
    const std::vector<shield::container::TryEntry> tries = {
        {0u, 6u, 7u, 0xffffffffu}};
    CHECK(load_with_tries(reachable_try_fallthrough, tries, program) ==
          shield::Status::kInvalidSection);
    return 0;
}

// SEC_VMP_DISPATCH (0x0004) parsing: slice/entry records,
// PoolMethodEntry.dispatch_idx_plus_1 at wire offset 20..24,
// and rejection of every out-of-range or unordered table.
std::vector<std::pair<std::uint16_t, std::vector<std::uint8_t>>>
dispatch_sections(std::uint32_t dispatch_idx_plus_1, bool with_dispatch,
                  std::uint32_t exact_owner, std::uint32_t entries_start,
                  std::uint16_t entry_len,
                  const std::vector<std::pair<std::uint32_t, std::uint32_t>>&
                      entries) {
    std::vector<std::uint8_t> isa(256);
    for (std::size_t i = 0; i < isa.size(); ++i) {
        isa[i] = static_cast<std::uint8_t>(i);
    }
    // Pools: 4 strings, 2 types, 0 fields, 1 method.
    const char* strings[] = {"Lx/A;", "x/A", "m", "()I"};
    std::vector<std::uint8_t> blob;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> string_entries;
    for (const char* text : strings) {
        string_entries.emplace_back(static_cast<std::uint32_t>(blob.size()),
                                    static_cast<std::uint32_t>(std::strlen(text)));
        blob.insert(blob.end(), text, text + std::strlen(text) + 1);
    }
    const std::uint32_t string_tbl = 48;
    const std::uint32_t type_tbl = string_tbl + 4 * 8;
    const std::uint32_t method_tbl = type_tbl + 2 * 8;
    const std::uint32_t param_off = method_tbl + 24;
    const std::uint32_t str_blob = param_off;
    std::vector<std::uint8_t> pools(str_blob + blob.size(), 0);
    auto p32 = [&pools](std::size_t at, std::uint32_t v) {
        write_u32_le(pools, at, v);
    };
    p32(0, 4); p32(4, 2); p32(8, 0); p32(12, 1);
    p32(16, string_tbl); p32(20, type_tbl); p32(24, method_tbl);
    p32(28, method_tbl); p32(32, param_off); p32(36, 0);
    p32(40, str_blob); p32(44, static_cast<std::uint32_t>(blob.size()));
    for (std::size_t i = 0; i < string_entries.size(); ++i) {
        p32(string_tbl + i * 8, string_entries[i].first);
        p32(string_tbl + i * 8 + 4, string_entries[i].second);
    }
    p32(type_tbl, 0); p32(type_tbl + 4, 1);
    p32(type_tbl + 8, 0); p32(type_tbl + 12, 1);
    p32(method_tbl, 0);      // owner type 0
    p32(method_tbl + 4, 2);  // name "m"
    p32(method_tbl + 8, 3);  // desc "()I"
    p32(method_tbl + 12, 0); // param_kinds_rel_off
    pools[method_tbl + 18] = shld::value_kind::INT;
    pools[method_tbl + 19] = 0;  // param_count
    p32(method_tbl + 20, dispatch_idx_plus_1);
    std::memcpy(pools.data() + str_blob, blob.data(), blob.size());

    // Methods: two trivial static methods.
    const std::vector<std::uint8_t> code = {
        shld::opcode::CONST_32, 0, 42, 0, 0, 0,
        shld::opcode::RETURN_32, 0};
    std::vector<std::uint8_t> methods(112, 0);
    auto m32 = [&methods](std::size_t at, std::uint32_t v) {
        write_u32_le(methods, at, v);
    };
    m32(0, 2); m32(4, 32); m32(8, 96); m32(12, 0);
    m32(16, 96); m32(20, 16); m32(24, 112); m32(28, 0);
    for (int i = 0; i < 2; ++i) {
        const std::size_t meta = 32 + i * 32;
        m32(meta + 4, static_cast<std::uint32_t>(i * 8));  // code_off
        m32(meta + 8, 8);                                  // code_len
        write_u16_le(methods, meta + 20, 2);               // registers
        write_u16_le(methods, meta + 26, 0x0001);          // static
        methods[meta + 28] = shld::value_kind::INT;
        std::memcpy(methods.data() + 96 + i * 8, code.data(), code.size());
    }

    std::vector<std::pair<std::uint16_t, std::vector<std::uint8_t>>> out = {
        {shld::section::VMP_ISA, isa},
        {shld::section::VMP_POOLS, pools},
        {shld::section::VMP_METHODS, methods}};
    if (with_dispatch) {
        std::vector<std::uint8_t> dispatch(32 + entries.size() * 8, 0);
        auto d32 = [&dispatch](std::size_t at, std::uint32_t v) {
            write_u32_le(dispatch, at, v);
        };
        d32(0, 1);   // slice_count
        d32(4, 16);  // slices_off
        d32(8, static_cast<std::uint32_t>(entries.size()));
        d32(12, 32);  // entries_off
        d32(16, exact_owner);
        d32(20, entries_start);
        write_u16_le(dispatch, 24, entry_len);
        write_u16_le(dispatch, 26, 0x0001);  // monomorphic-final
        for (std::size_t i = 0; i < entries.size(); ++i) {
            d32(32 + i * 8, entries[i].first);
            d32(32 + i * 8 + 4, entries[i].second);
        }
        out.emplace_back(shld::section::VMP_DISPATCH, dispatch);
    }
    return out;
}

int test_parse_vmp_dispatch_section() {
    const std::array<std::uint8_t, 32> key{0x55};
    auto load = [&](const std::vector<std::pair<std::uint16_t,
                                                std::vector<std::uint8_t>>>&
                        sections,
                    shield::container::VmpProgram& program) {
        const auto container = build_container(key, sections);
        shield::container::ShldContainer parsed;
        if (shield::container::parse_and_decrypt_shld(
                container.data(), container.size(), key, parsed) !=
            shield::Status::kOk) {
            return shield::Status::kMalformedContainer;
        }
        return shield::container::load_vmp_program(parsed, program);
    };
    shield::container::VmpProgram program;

    // Valid table: one slice, two ascending entries.
    CHECK(load(dispatch_sections(1, true, 0, 0, 2, {{0, 0}, {1, 1}}),
               program) == shield::Status::kOk);
    CHECK(program.pools.methods[0].dispatch_idx_plus_1 == 1);
    CHECK(program.dispatch.slices.size() == 1);
    CHECK(program.dispatch.slices[0].exact_owner_vmp_id == 0);
    CHECK(program.dispatch.slices[0].entry_len == 2);
    CHECK((program.dispatch.slices[0].flags &
           shield::container::DispatchSlice::kDispatchMonomorphicFinal) != 0);
    CHECK(program.dispatch.entries.size() == 2);
    CHECK(program.dispatch.entries[1].receiver_type_idx == 1);
    CHECK(program.dispatch.entries[1].target_vmp_id == 1);
    CHECK(program.clinit_done_size == program.pools.types.size());
    CHECK(program.clinit_done[0].load() == 0);

    // Backward compatible: no section, no pool reference.
    CHECK(load(dispatch_sections(0, false, 0, 0, 0, {}), program) ==
          shield::Status::kOk);
    CHECK(program.dispatch.slices.empty());

    // Pool reference without the section, or past its end.
    CHECK(load(dispatch_sections(1, false, 0, 0, 0, {}), program) ==
          shield::Status::kInvalidSection);
    CHECK(load(dispatch_sections(2, true, 0, 0, 0, {}), program) ==
          shield::Status::kInvalidSection);

    // Entries range past the entry table.
    CHECK(load(dispatch_sections(1, true, 0, 1, 2, {{0, 0}, {1, 1}}),
               program) == shield::Status::kInvalidSection);
    // Unordered receiver_type_idx inside the slice.
    CHECK(load(dispatch_sections(1, true, 0, 0, 2, {{1, 1}, {0, 0}}),
               program) == shield::Status::kInvalidSection);
    // Exact owner / receiver / target out of range.
    CHECK(load(dispatch_sections(1, true, 5, 0, 0, {}), program) ==
          shield::Status::kInvalidSection);
    CHECK(load(dispatch_sections(1, true, 0, 0, 1, {{9, 0}}), program) ==
          shield::Status::kInvalidSection);
    CHECK(load(dispatch_sections(1, true, 0, 0, 1, {{0, 9}}), program) ==
          shield::Status::kInvalidSection);
    // No exact owner is a legitimate slice (interface owner).
    CHECK(load(dispatch_sections(1, true, 0xffffffffu, 0, 1, {{1, 1}}),
               program) == shield::Status::kOk);
    return 0;
}

int test_decompress_lz4() {
    // 1. Overlapping RLE-style match: "A" followed by match offset=1, len=19 -> 20 'A's.
    const std::vector<std::uint8_t> rle_stream = {0x1f, 'A', 0x01, 0x00, 0x00};
    std::vector<std::uint8_t> out;
    CHECK(shield::decompress_lz4(rle_stream.data(), rle_stream.size(), 20, out) ==
          shield::Status::kOk);
    CHECK(out == std::vector<std::uint8_t>(20, 'A'));

    // 2. Empty stream with expected_size=0.
    CHECK(shield::decompress_lz4(nullptr, 0, 0, out) == shield::Status::kOk);
    CHECK(out.empty());

    // 3. Reject zero offset, OOB offset, truncated stream, and size mismatch.
    const std::vector<std::uint8_t> zero_off = {0x10, 'A', 0x00, 0x00};
    CHECK(shield::decompress_lz4(zero_off.data(), zero_off.size(), 5, out) ==
          shield::Status::kInvalidSection);
    const std::vector<std::uint8_t> oob_off = {0x10, 'A', 0x05, 0x00};
    CHECK(shield::decompress_lz4(oob_off.data(), oob_off.size(), 5, out) ==
          shield::Status::kInvalidSection);
    const std::vector<std::uint8_t> trunc_lit = {0xf0};
    CHECK(shield::decompress_lz4(trunc_lit.data(), trunc_lit.size(), 20, out) ==
          shield::Status::kInvalidSection);
    CHECK(shield::decompress_lz4(rle_stream.data(), rle_stream.size(), 19, out) ==
          shield::Status::kInvalidSection);
    return 0;
}

int test_parallel_multi_dex_decrypt() {
    std::array<std::uint8_t, shield::crypto::kKeySize> key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(0x30 + i);
    }

    // Build 8 LZ4-compressed DEX sections to exercise 4-thread parallel AEAD
    // decryption and 4-thread parallel LZ4 decompression.
    std::vector<std::vector<std::uint8_t>> expected_dexes(8);
    std::vector<std::pair<std::uint16_t, std::vector<std::uint8_t>>> sections;
    for (std::uint32_t i = 0; i < 8; ++i) {
        expected_dexes[i].assign(64, static_cast<std::uint8_t>('B' + i));
        std::memcpy(expected_dexes[i].data(), "dex\n039\0", 8);
        // 9 literals ("dex\n039\0" + fill byte) + match offset=1, len=55 (ml_code=51 = 15 + 36).
        const std::vector<std::uint8_t> lz4_payload = {
            0x9f, 'd', 'e', 'x', '\n', '0', '3', '9', '\0',
            static_cast<std::uint8_t>('B' + i),
            0x01, 0x00, 36,
        };
        sections.emplace_back(
            shld::section::DEX_ENCRYPTED,
            dex_section_plaintext(i + 1, expected_dexes[i], lz4_payload));
    }

    const auto container_bytes = build_container(key, sections, 2);
    shield::container::ShldContainer parsed;
    CHECK(shield::container::parse_and_decrypt_shld(
              container_bytes.data(), container_bytes.size(), key, parsed) ==
          shield::Status::kOk);

    std::vector<shield::container::EncryptedDex> dexes;
    CHECK(shield::container::extract_encrypted_dexes(parsed, dexes) ==
          shield::Status::kOk);
    CHECK(dexes.size() == 8);
    for (std::uint32_t i = 0; i < 8; ++i) {
        CHECK(dexes[i].dex_index == i + 1);
        CHECK(dexes[i].dex_bytes == expected_dexes[i]);
    }

    // Also verify uncompressed DEX sections (flags = 0).
    std::vector<std::pair<std::uint16_t, std::vector<std::uint8_t>>> raw_sections;
    for (std::uint32_t i = 0; i < 2; ++i) {
        raw_sections.emplace_back(
            shld::section::DEX_ENCRYPTED,
            dex_section_plaintext(i + 1, expected_dexes[i], expected_dexes[i]));
    }
    const auto raw_container = build_container(key, raw_sections, 0);
    shield::container::ShldContainer raw_parsed;
    CHECK(shield::container::parse_and_decrypt_shld(
              raw_container.data(), raw_container.size(), key, raw_parsed) ==
          shield::Status::kOk);
    std::vector<shield::container::EncryptedDex> raw_dexes;
    CHECK(shield::container::extract_encrypted_dexes(raw_parsed, raw_dexes) ==
          shield::Status::kOk);
    CHECK(raw_dexes.size() == 2);
    CHECK(raw_dexes[0].dex_bytes == expected_dexes[0]);
    CHECK(raw_dexes[1].dex_bytes == expected_dexes[1]);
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
    if (test_inflate_deflate() != 0) {
        return 1;
    }
    if (test_encrypted_dex_sections() != 0) {
        return 1;
    }
    if (test_compressed_vmp_sections() != 0) {
        return 1;
    }
    if (test_load_vmp_program_static_verifier() != 0) {
        return 1;
    }
    if (test_parse_vmp_dispatch_section() != 0) {
        return 1;
    }
    if (test_decompress_lz4() != 0) {
        return 1;
    }
    if (test_parallel_multi_dex_decrypt() != 0) {
        return 1;
    }
    std::cout << "crypto_container_test passed\n";
    return 0;
}
