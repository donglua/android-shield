#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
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
    // Wire offset 20..24 (formerly reserved): 0 when the call
    // target is not a protected method, otherwise the
    // VmpDispatchTable slice index plus one. Call-shape
    // decisions must use the invoke opcode, never `flags`:
    // one pool entry can serve invoke-super and invoke-virtual
    // call sites alike.
    std::uint32_t dispatch_idx_plus_1 = 0;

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
    // flags bit 2: the DEX method carries ACC_SYNCHRONIZED (or
    // ACC_DECLARED_SYNCHRONIZED). Direct VMP -> VMP calls bypass
    // the stub, so the child frame takes the monitor itself.
    bool is_synchronized() const noexcept {
        return (flags & 0x0004u) != 0;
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

// One receiver-class mapping inside a DispatchSlice: instances
// whose exact runtime class is pools.types[receiver_type_idx]
// dispatch to target_vmp_id. Concrete subclasses that override
// with a non-virtualized method are deliberately absent, so the
// runtime falls back to JNI for them.
struct DispatchEntry {
    std::uint32_t receiver_type_idx = 0;
    std::uint32_t target_vmp_id = 0;
};

// Dispatch facts for one pool method reference (SEC_VMP_DISPATCH,
// 16-byte wire record). exact_owner_vmp_id is the protected
// method the reference owner resolves to, or kNoVmpMethod when
// that resolution lands on a non-virtualized method; it serves
// invoke-static / invoke-direct / invoke-super exactly, and
// invoke-virtual / invoke-interface only when
// kDispatchMonomorphicFinal proves no override can intervene.
// Otherwise the entries range maps known concrete receiver
// classes to their protected overrides.
struct DispatchSlice {
    static constexpr std::uint32_t kNoVmpMethod = 0xffffffffu;
    static constexpr std::uint16_t kDispatchMonomorphicFinal = 0x0001u;

    std::uint32_t exact_owner_vmp_id = kNoVmpMethod;
    std::uint32_t entries_start = 0;
    std::uint16_t entry_len = 0;
    std::uint16_t flags = 0;
};

struct VmpDispatchTable {
    std::vector<DispatchSlice> slices;
    std::vector<DispatchEntry> entries;
};

// Process-unique program identity, assigned at construction.
// The interpreter's inline cache keys entries by it so a stale
// entry can never match a different program that happens to
// reuse a freed address.
inline std::uint64_t next_vmp_program_id() noexcept {
    static std::atomic<std::uint64_t> counter{1};
    return counter.fetch_add(1, std::memory_order_relaxed);
}

struct VmpProgram {
    std::uint64_t program_id = next_vmp_program_id();
    VmpIsaTable isa;
    VmpPools pools;
    VmpMethodsTable methods;
    // Empty when the payload carries no SEC_VMP_DISPATCH.
    VmpDispatchTable dispatch;
    // Per pool type index: 0 until a direct invoke-static has
    // triggered class initialization through JNI resolution,
    // then 1 for the life of the program. Sized to
    // pools.types.size() by load_vmp_program; hand-built
    // programs may leave it null (every static call then takes
    // the resolution path, which is always correct).
    std::unique_ptr<std::atomic<std::uint8_t>[]> clinit_done;
    std::size_t clinit_done_size = 0;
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

// Decompress and verify every DEX_ENCRYPTED section in directory
// order. Section plaintext is `dex_index | raw_size |
// compressed_size | crc32` (u32 each) followed by the DEX payload:
// flags=0 uncompressed, flags=1 raw DEFLATE, flags=2 raw LZ4 block.
// Indices must start at >= 1 and be strictly increasing, sizes and
// CRC must match the decompressed bytes, and the DEX magic must be
// present. Any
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
