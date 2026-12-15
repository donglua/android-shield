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

struct PoolStringEntry {
    std::uint32_t blob_off = 0;
    std::uint32_t byte_len = 0;
};

struct PoolTypeEntry {
    std::uint32_t desc_str_idx = 0;
    std::uint32_t findclass_str_idx = 0;
};

struct PoolFieldEntry {
    std::uint32_t owner_type_idx = 0;
    std::uint32_t name_str_idx = 0;
    std::uint32_t desc_str_idx = 0;
    std::uint16_t flags = 0;
    std::uint8_t value_kind = 0;

    bool is_static() const noexcept { return (flags & 0x0001u) != 0; }
};

struct PoolMethodEntry {
    std::uint32_t owner_type_idx = 0;
    std::uint32_t name_str_idx = 0;
    std::uint32_t desc_str_idx = 0;
    std::uint32_t param_kinds_rel_off = 0;
    std::uint16_t flags = 0;
    std::uint8_t ret_kind = 0;
    std::uint8_t param_count = 0;

    bool is_static() const noexcept { return (flags & 0x0001u) != 0; }
    bool is_ctor() const noexcept { return (flags & 0x0002u) != 0; }
    bool is_interface() const noexcept { return (flags & 0x0004u) != 0; }
};

// Parsed SEC_VMP_POOLS (§7.2). The plaintext is retained so pool
// strings stay NUL-terminated MUTF-8 usable directly as JNI
// `const char*` arguments.
struct VmpPools {
    VmpPoolsHeader header;
    std::vector<std::uint8_t> plaintext;
    std::vector<PoolStringEntry> strings;
    std::vector<PoolTypeEntry> types;
    std::vector<PoolFieldEntry> fields;
    std::vector<PoolMethodEntry> methods;

    // MUTF-8 string bytes, NUL-terminated in the retained plaintext.
    const char* string_at(std::uint32_t idx) const noexcept {
        if (idx >= strings.size()) return nullptr;
        const std::size_t off = static_cast<std::size_t>(header.str_blob_off) +
                                strings[idx].blob_off;
        if (off >= plaintext.size()) return nullptr;
        return reinterpret_cast<const char*>(plaintext.data() + off);
    }
    const PoolTypeEntry* type_at(std::uint32_t idx) const noexcept {
        return idx < types.size() ? &types[idx] : nullptr;
    }
    const PoolFieldEntry* field_at(std::uint32_t idx) const noexcept {
        return idx < fields.size() ? &fields[idx] : nullptr;
    }
    const PoolMethodEntry* method_at(std::uint32_t idx) const noexcept {
        return idx < methods.size() ? &methods[idx] : nullptr;
    }
    // param_count value_kind bytes for a pool method, or nullptr.
    const std::uint8_t* method_param_kinds(const PoolMethodEntry& m) const noexcept {
        const std::size_t off = static_cast<std::size_t>(header.param_kinds_off) +
                                m.param_kinds_rel_off;
        if (off + m.param_count > plaintext.size()) return nullptr;
        return plaintext.data() + off;
    }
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
    // Runtime-only: set by load-time bytecode verification
    // (verify_vmp_method). Not part of the 32-byte wire record;
    // licenses the interpreter's unchecked dispatch loop.
    bool verified = false;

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
    VmpPools pools;
    VmpMethodsTable methods;
};

// One decrypted secondary DEX from a DEX_ENCRYPTED section,
// ready to hand to the class loader.
struct EncryptedDex {
    std::uint32_t dex_index = 0;
    std::vector<std::uint8_t> dex_bytes;
};

Status parse_and_decrypt_shld(
    const std::uint8_t* data,
    std::size_t size,
    const std::array<std::uint8_t, crypto::kKeySize>& key,
    ShldContainer& out) noexcept;

Status load_vmp_program(const ShldContainer& container, VmpProgram& out) noexcept;

// Inflate and verify every DEX_ENCRYPTED section in directory
// order. Section plaintext is `dex_index | raw_size |
// compressed_size | crc32` (u32 each) followed by a raw DEFLATE
// stream of the whole DEX file; flags must be 1. Indices must be
// >= 2 and strictly increasing, sizes and CRC must match the
// inflated bytes, and the DEX magic must be present. Any
// violation rejects the whole payload: installing a partial set
// of extracted DEX files would fail later with missing classes.
Status extract_encrypted_dexes(const ShldContainer& container,
                               std::vector<EncryptedDex>& out) noexcept;

Status load_vmp_program_from_bytes(
    const std::uint8_t* data,
    std::size_t size,
    const std::array<std::uint8_t, crypto::kKeySize>& key,
    VmpProgram& out) noexcept;

}  // namespace shield::container
