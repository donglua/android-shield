#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include <shield/crypto/chacha20_poly1305.hpp>
#include <shield/status.hpp>
#include <shld_isa.h>

namespace shield::container {

inline constexpr std::size_t kPoolHeaderSize = 48;
inline constexpr std::size_t kMethodsHeaderSize = 32;
inline constexpr std::size_t kMethodMetaSize = 32;
inline constexpr std::size_t kTryEntrySize = 16;
inline constexpr std::uint16_t kMaxVmpRegisters = 240;

struct FileHeader {
    std::uint16_t version = 0;
    std::uint16_t flags = 0;
    std::uint16_t section_count = 0;
    std::uint16_t reserved = 0;
    std::array<std::uint8_t, crypto::kNonceSize> base_nonce{};
    std::array<std::uint8_t, 4> salt{};
    std::uint32_t header_flags = 0;
};

struct DecryptedSection {
    std::uint16_t section_type = 0;
    std::uint8_t flags = 0;
    std::vector<std::uint8_t> plaintext;
};

struct ShldContainer {
    FileHeader header;
    std::vector<DecryptedSection> sections;

    const DecryptedSection* find_section(std::uint16_t section_type) const noexcept;
};

struct VmpIsaTable {
    std::array<std::uint8_t, 256> decode_table{};

    std::uint8_t decode(std::uint8_t wire_op) const noexcept {
        return decode_table[wire_op];
    }
};

struct VmpPoolsHeader {
    std::uint32_t string_count = 0;
    std::uint32_t type_count = 0;
    std::uint32_t field_count = 0;
    std::uint32_t method_count = 0;
    std::uint32_t string_tbl_off = 0;
    std::uint32_t type_tbl_off = 0;
    std::uint32_t field_tbl_off = 0;
    std::uint32_t method_tbl_off = 0;
    std::uint32_t param_kinds_off = 0;
    std::uint32_t param_kinds_len = 0;
    std::uint32_t str_blob_off = 0;
    std::uint32_t str_blob_len = 0;
};

struct MethodMeta {
    std::uint32_t declaring_class_idx = 0;
    std::uint32_t code_off = 0;
    std::uint32_t code_len = 0;
    std::uint32_t try_start_idx = 0;
    std::uint32_t param_kinds_rel_off = 0;
    std::uint16_t registers_size = 0;
    std::uint16_t ins_size = 0;
    std::uint16_t try_count = 0;
    std::uint16_t flags = 0;
    std::uint8_t ret_kind = 0;
    std::uint8_t param_count = 0;
    std::uint16_t reserved = 0;

    bool is_static() const noexcept {
        return (flags & 0x0001u) != 0;
    }
};

struct TryEntry {
    std::uint32_t start_pc = 0;
    std::uint32_t end_pc = 0;
    std::uint32_t handler_pc = 0;
    std::uint32_t catch_type_idx = 0;
};

struct VmpMethodsTable {
    std::uint32_t method_count = 0;
    std::uint32_t dir_off = 0;
    std::uint32_t param_kinds_off = 0;
    std::uint32_t param_kinds_len = 0;
    std::uint32_t code_blob_off = 0;
    std::uint32_t code_blob_len = 0;
    std::uint32_t try_blob_off = 0;
    std::uint32_t try_entry_count = 0;

    std::vector<MethodMeta> methods;
    std::vector<std::uint8_t> param_kinds;
    std::vector<std::uint8_t> code_blob;
    std::vector<TryEntry> tries;

    const MethodMeta* find_method(std::uint32_t method_id) const noexcept;
};

struct VmpProgram {
    VmpIsaTable isa;
    VmpPoolsHeader pools;
    VmpMethodsTable methods;
};

Status parse_and_decrypt_shld(
    const std::uint8_t* data,
    std::size_t size,
    const std::array<std::uint8_t, crypto::kKeySize>& key,
    ShldContainer& out) noexcept;

Status load_vmp_program(const ShldContainer& container, VmpProgram& out) noexcept;

Status load_vmp_program_from_bytes(
    const std::uint8_t* data,
    std::size_t size,
    const std::array<std::uint8_t, crypto::kKeySize>& key,
    VmpProgram& out) noexcept;

}  // namespace shield::container
