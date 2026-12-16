#include <shield/container/shld_container.hpp>

#include <shield/inflate.hpp>
#include <shield/lz4.hpp>

#include <pthread.h>

#include <algorithm>
#include <atomic>
#include <shield/vmp_verifier.hpp>

#include <cstring>
#include <memory>

namespace shield::container {
namespace {

inline std::uint16_t read_u16_le(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>(p[0]) |
           (static_cast<std::uint16_t>(p[1]) << 8);
}

inline std::uint32_t read_u32_le(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

bool checked_range(std::size_t offset, std::size_t len, std::size_t total) noexcept {
    return offset <= total && len <= total - offset;
}

Status parse_isa_section(const DecryptedSection& section, VmpIsaTable& out) noexcept {
    if (section.plaintext.size() != 256) {
        return Status::kInvalidSection;
    }
    std::array<bool, 256> seen{};
    for (std::size_t i = 0; i < 256; ++i) {
        const std::uint8_t canonical = section.plaintext[i];
        if (seen[canonical]) {
            return Status::kInvalidSection;
        }
        seen[canonical] = true;
        out.decode_table[i] = canonical;
    }
    return Status::kOk;
}

Status parse_pools_section(const DecryptedSection& section, VmpPools& out) noexcept {
    const auto& bytes = section.plaintext;
    if (bytes.size() < kPoolHeaderSize) {
        return Status::kInvalidSection;
    }
    const std::uint8_t* p = bytes.data();
    VmpPoolsHeader& h = out.header;
    h.string_count = read_u32_le(p + 0);
    h.type_count = read_u32_le(p + 4);
    h.field_count = read_u32_le(p + 8);
    h.method_count = read_u32_le(p + 12);
    h.string_tbl_off = read_u32_le(p + 16);
    h.type_tbl_off = read_u32_le(p + 20);
    h.field_tbl_off = read_u32_le(p + 24);
    h.method_tbl_off = read_u32_le(p + 28);
    h.param_kinds_off = read_u32_le(p + 32);
    h.param_kinds_len = read_u32_le(p + 36);
    h.str_blob_off = read_u32_le(p + 40);
    h.str_blob_len = read_u32_le(p + 44);

    if (h.string_tbl_off < kPoolHeaderSize || h.type_tbl_off < kPoolHeaderSize ||
        h.field_tbl_off < kPoolHeaderSize || h.method_tbl_off < kPoolHeaderSize ||
        h.param_kinds_off < kPoolHeaderSize || h.str_blob_off < kPoolHeaderSize) {
        return Status::kInvalidSection;
    }
    if (!checked_range(h.string_tbl_off, static_cast<std::size_t>(h.string_count) * 8u,
                       bytes.size()) ||
        !checked_range(h.type_tbl_off, static_cast<std::size_t>(h.type_count) * 8u,
                       bytes.size()) ||
        !checked_range(h.field_tbl_off, static_cast<std::size_t>(h.field_count) * 16u,
                       bytes.size()) ||
        !checked_range(h.method_tbl_off, static_cast<std::size_t>(h.method_count) * 24u,
                       bytes.size()) ||
        !checked_range(h.param_kinds_off, h.param_kinds_len, bytes.size()) ||
        !checked_range(h.str_blob_off, h.str_blob_len, bytes.size())) {
        return Status::kInvalidSection;
    }

    out.plaintext = bytes;
    out.strings.clear();
    out.strings.reserve(h.string_count);
    for (std::uint32_t i = 0; i < h.string_count; ++i) {
        const std::uint8_t* e = p + h.string_tbl_off + static_cast<std::size_t>(i) * 8u;
        PoolStringEntry entry;
        entry.blob_off = read_u32_le(e + 0);
        entry.byte_len = read_u32_le(e + 4);
        // Each string is followed by a NUL terminator inside the blob.
        if (!checked_range(entry.blob_off, static_cast<std::size_t>(entry.byte_len) + 1u,
                           h.str_blob_len) ||
            bytes[h.str_blob_off + entry.blob_off + entry.byte_len] != 0) {
            return Status::kInvalidSection;
        }
        out.strings.push_back(entry);
    }
    out.types.clear();
    out.types.reserve(h.type_count);
    for (std::uint32_t i = 0; i < h.type_count; ++i) {
        const std::uint8_t* e = p + h.type_tbl_off + static_cast<std::size_t>(i) * 8u;
        PoolTypeEntry entry;
        entry.desc_str_idx = read_u32_le(e + 0);
        entry.findclass_str_idx = read_u32_le(e + 4);
        if (entry.desc_str_idx >= h.string_count ||
            entry.findclass_str_idx >= h.string_count) {
            return Status::kInvalidSection;
        }
        out.types.push_back(entry);
    }
    out.fields.clear();
    out.fields.reserve(h.field_count);
    for (std::uint32_t i = 0; i < h.field_count; ++i) {
        const std::uint8_t* e = p + h.field_tbl_off + static_cast<std::size_t>(i) * 16u;
        PoolFieldEntry entry;
        entry.owner_type_idx = read_u32_le(e + 0);
        entry.name_str_idx = read_u32_le(e + 4);
        entry.desc_str_idx = read_u32_le(e + 8);
        entry.flags = read_u16_le(e + 12);
        entry.value_kind = e[14];
        if (entry.owner_type_idx >= h.type_count || entry.name_str_idx >= h.string_count ||
            entry.desc_str_idx >= h.string_count) {
            return Status::kInvalidSection;
        }
        out.fields.push_back(entry);
    }
    out.methods.clear();
    out.methods.reserve(h.method_count);
    for (std::uint32_t i = 0; i < h.method_count; ++i) {
        const std::uint8_t* e = p + h.method_tbl_off + static_cast<std::size_t>(i) * 24u;
        PoolMethodEntry entry;
        entry.owner_type_idx = read_u32_le(e + 0);
        entry.name_str_idx = read_u32_le(e + 4);
        entry.desc_str_idx = read_u32_le(e + 8);
        entry.param_kinds_rel_off = read_u32_le(e + 12);
        entry.flags = read_u16_le(e + 16);
        entry.ret_kind = e[18];
        entry.param_count = e[19];
        entry.dispatch_idx_plus_1 = read_u32_le(e + 20);
        if (entry.owner_type_idx >= h.type_count || entry.name_str_idx >= h.string_count ||
            entry.desc_str_idx >= h.string_count ||
            !checked_range(entry.param_kinds_rel_off, entry.param_count, h.param_kinds_len)) {
            return Status::kInvalidSection;
        }
        out.methods.push_back(entry);
    }
    return Status::kOk;
}

Status parse_methods_section(const DecryptedSection& section, VmpMethodsTable& out) noexcept {
    const auto& bytes = section.plaintext;
    if (bytes.size() < kMethodsHeaderSize) {
        return Status::kInvalidSection;
    }
    const std::uint8_t* p = bytes.data();
    out.method_count = read_u32_le(p + 0);
    out.dir_off = read_u32_le(p + 4);
    out.param_kinds_off = read_u32_le(p + 8);
    out.param_kinds_len = read_u32_le(p + 12);
    out.code_blob_off = read_u32_le(p + 16);
    out.code_blob_len = read_u32_le(p + 20);
    out.try_blob_off = read_u32_le(p + 24);
    out.try_entry_count = read_u32_le(p + 28);

    const std::size_t dir_bytes = static_cast<std::size_t>(out.method_count) * kMethodMetaSize;
    const std::size_t try_bytes = static_cast<std::size_t>(out.try_entry_count) * kTryEntrySize;
    if (out.dir_off < kMethodsHeaderSize ||
        !checked_range(out.dir_off, dir_bytes, bytes.size()) ||
        !checked_range(out.param_kinds_off, out.param_kinds_len, bytes.size()) ||
        !checked_range(out.code_blob_off, out.code_blob_len, bytes.size()) ||
        !checked_range(out.try_blob_off, try_bytes, bytes.size())) {
        return Status::kInvalidSection;
    }

    out.methods.clear();
    out.methods.reserve(out.method_count);
    for (std::uint32_t i = 0; i < out.method_count; ++i) {
        const std::uint8_t* m =
            bytes.data() + out.dir_off + static_cast<std::size_t>(i) * kMethodMetaSize;
        MethodMeta meta;
        meta.declaring_class_idx = read_u32_le(m + 0);
        meta.code_off = read_u32_le(m + 4);
        meta.code_len = read_u32_le(m + 8);
        meta.try_start_idx = read_u32_le(m + 12);
        meta.param_kinds_rel_off = read_u32_le(m + 16);
        meta.registers_size = read_u16_le(m + 20);
        meta.ins_size = read_u16_le(m + 22);
        meta.try_count = read_u16_le(m + 24);
        meta.flags = read_u16_le(m + 26);
        meta.ret_kind = m[28];
        meta.param_count = m[29];
        meta.reserved = read_u16_le(m + 30);

        if (meta.registers_size > kMaxVmpRegisters || meta.ins_size > meta.registers_size) {
            return Status::kInvalidSection;
        }
        if (!checked_range(meta.code_off, meta.code_len, out.code_blob_len)) {
            return Status::kInvalidSection;
        }
        if (!checked_range(meta.try_start_idx, meta.try_count, out.try_entry_count)) {
            return Status::kInvalidSection;
        }
        if (!checked_range(meta.param_kinds_rel_off, meta.param_count, out.param_kinds_len)) {
            return Status::kInvalidSection;
        }
        out.methods.push_back(meta);
    }

    out.param_kinds.assign(bytes.begin() + out.param_kinds_off,
                           bytes.begin() + out.param_kinds_off + out.param_kinds_len);
    out.code_blob.assign(bytes.begin() + out.code_blob_off,
                         bytes.begin() + out.code_blob_off + out.code_blob_len);

    out.tries.clear();
    out.tries.reserve(out.try_entry_count);
    for (std::uint32_t i = 0; i < out.try_entry_count; ++i) {
        const std::uint8_t* t =
            bytes.data() + out.try_blob_off + static_cast<std::size_t>(i) * kTryEntrySize;
        TryEntry entry;
        entry.start_pc = read_u32_le(t + 0);
        entry.end_pc = read_u32_le(t + 4);
        entry.handler_pc = read_u32_le(t + 8);
        entry.catch_type_idx = read_u32_le(t + 12);
        out.tries.push_back(entry);
    }

    return Status::kOk;
}


// Section flags = 1 wraps the plaintext in the same DEFLATE
// envelope as DEX_ENCRYPTED sections: reserved u32 (0) |
// raw_size u32 | compressed_size u32 | crc32 u32 | raw DEFLATE
// stream. flags = 0 is the plain section bytes. Anything else
// is rejected rather than guessed at.
Status section_bytes(const DecryptedSection& section,
                     std::vector<std::uint8_t>& out) noexcept {
    if (section.flags == 0) {
        out = section.plaintext;
        return Status::kOk;
    }
    if (section.flags != 1 || section.plaintext.size() < 16) {
        return Status::kInvalidSection;
    }
    const std::uint8_t* plain = section.plaintext.data();
    const std::uint32_t reserved = read_u32_le(plain + 0);
    const std::uint32_t raw_size = read_u32_le(plain + 4);
    const std::uint32_t compressed_size = read_u32_le(plain + 8);
    const std::uint32_t expected_crc = read_u32_le(plain + 12);
    if (reserved != 0 || raw_size == 0 ||
        compressed_size != section.plaintext.size() - 16) {
        return Status::kInvalidSection;
    }
    const Status status = inflate_deflate(plain + 16, compressed_size,
                                          raw_size, out);
    if (status != Status::kOk) {
        return status;
    }
    if (out.size() != raw_size ||
        crc32(out.data(), out.size()) != expected_crc) {
        out.clear();
        return Status::kInvalidSection;
    }
    return Status::kOk;
}

// SEC_VMP_DISPATCH plaintext: slice_count | slices_off |
// entry_count | entries_off (u32 each), then 16-byte slices and
// 8-byte entries. Every index is validated against the pools
// and methods tables, and entries must be strictly ascending by
// receiver_type_idx inside each slice: the interpreter trusts
// both for its binary search and PIC fill, so a malformed table
// rejects the whole program instead of misdispatching.
Status parse_dispatch_section(const std::vector<std::uint8_t>& bytes,
                              const VmpPools& pools,
                              const VmpMethodsTable& methods,
                              VmpDispatchTable& out) noexcept {
    if (bytes.size() < 16) {
        return Status::kInvalidSection;
    }
    const std::uint8_t* p = bytes.data();
    const std::uint32_t slice_count = read_u32_le(p + 0);
    const std::uint32_t slices_off = read_u32_le(p + 4);
    const std::uint32_t entry_count = read_u32_le(p + 8);
    const std::uint32_t entries_off = read_u32_le(p + 12);
    if (slices_off < 16 || entries_off < 16 ||
        !checked_range(slices_off, static_cast<std::size_t>(slice_count) * 16u,
                       bytes.size()) ||
        !checked_range(entries_off, static_cast<std::size_t>(entry_count) * 8u,
                       bytes.size())) {
        return Status::kInvalidSection;
    }
    out.entries.clear();
    out.entries.reserve(entry_count);
    for (std::uint32_t i = 0; i < entry_count; ++i) {
        const std::uint8_t* e = p + entries_off + static_cast<std::size_t>(i) * 8u;
        DispatchEntry entry;
        entry.receiver_type_idx = read_u32_le(e + 0);
        entry.target_vmp_id = read_u32_le(e + 4);
        if (entry.receiver_type_idx >= pools.types.size() ||
            entry.target_vmp_id >= methods.methods.size()) {
            return Status::kInvalidSection;
        }
        out.entries.push_back(entry);
    }
    out.slices.clear();
    out.slices.reserve(slice_count);
    for (std::uint32_t i = 0; i < slice_count; ++i) {
        const std::uint8_t* e = p + slices_off + static_cast<std::size_t>(i) * 16u;
        DispatchSlice slice;
        slice.exact_owner_vmp_id = read_u32_le(e + 0);
        slice.entries_start = read_u32_le(e + 4);
        slice.entry_len = read_u16_le(e + 8);
        slice.flags = read_u16_le(e + 10);
        const std::uint32_t reserved = read_u32_le(e + 12);
        if (reserved != 0 ||
            (slice.flags & ~DispatchSlice::kDispatchMonomorphicFinal) != 0 ||
            (slice.exact_owner_vmp_id != DispatchSlice::kNoVmpMethod &&
             slice.exact_owner_vmp_id >= methods.methods.size()) ||
            !checked_range(slice.entries_start, slice.entry_len, entry_count)) {
            return Status::kInvalidSection;
        }
        for (std::uint32_t j = 1; j < slice.entry_len; ++j) {
            if (out.entries[slice.entries_start + j - 1].receiver_type_idx >=
                out.entries[slice.entries_start + j].receiver_type_idx) {
                return Status::kInvalidSection;
            }
        }
        out.slices.push_back(slice);
    }
    return Status::kOk;
}

}  // namespace

const DecryptedSection* ShldContainer::find_section(std::uint16_t section_type) const noexcept {
    for (const auto& section : sections) {
        if (section.section_type == section_type) {
            return &section;
        }
    }
    return nullptr;
}

const MethodMeta* VmpMethodsTable::find_method(std::uint32_t method_id) const noexcept {
    if (method_id >= methods.size()) {
        return nullptr;
    }
    return &methods[method_id];
}

Status parse_and_decrypt_shld(
    const std::uint8_t* data,
    std::size_t size,
    const std::array<std::uint8_t, crypto::kKeySize>& key,
    ShldContainer& out) noexcept {
    out.sections.clear();
    if (data == nullptr) {
        return Status::kInvalidArgument;
    }
    if (size < shld::container::HEADER_SIZE) {
        return Status::kTruncatedInput;
    }
    if (std::memcmp(data, shld::container::MAGIC.data(), shld::container::MAGIC.size()) != 0) {
        return Status::kInvalidMagic;
    }

    FileHeader header;
    header.version = read_u16_le(data + 4);
    if (header.version != shld::container::FORMAT_VERSION) {
        return Status::kUnsupportedVersion;
    }
    header.flags = read_u16_le(data + 6);
    header.section_count = read_u16_le(data + 8);
    header.reserved = read_u16_le(data + 10);
    if (header.reserved != 0) {
        return Status::kMalformedContainer;
    }
    std::memcpy(header.base_nonce.data(), data + 12, crypto::kNonceSize);
    std::memcpy(header.salt.data(), data + 24, 4);
    header.header_flags = read_u32_le(data + 28);

    const std::size_t dir_bytes =
        static_cast<std::size_t>(header.section_count) * shld::container::SECTION_DIRECTORY_ENTRY_SIZE;
    const std::size_t dir_end = shld::container::HEADER_SIZE + dir_bytes;
    if (size < dir_end) {
        return Status::kTruncatedInput;
    }

    out.header = header;
    const std::size_t section_count = header.section_count;
    out.sections.resize(section_count);
    for (std::size_t idx = 0; idx < section_count; ++idx) {
        const std::size_t entry_pos =
            shld::container::HEADER_SIZE +
            idx * shld::container::SECTION_DIRECTORY_ENTRY_SIZE;
        const std::uint8_t* entry = data + entry_pos;
        const std::uint8_t crypto_id = entry[2];
        const std::uint32_t offset = read_u32_le(entry + 4);
        const std::uint32_t raw_size = read_u32_le(entry + 8);
        const std::uint32_t enc_size = read_u32_le(entry + 12);
        if (crypto_id != shld::crypto::ALGORITHM_ID) {
            out.sections.clear();
            return Status::kUnsupportedCrypto;
        }
        if (raw_size != enc_size || offset < dir_end ||
            !checked_range(offset, enc_size, size)) {
            out.sections.clear();
            return Status::kMalformedContainer;
        }
    }

    std::vector<Status> statuses(section_count, Status::kOk);
    auto decrypt_one = [&](std::size_t idx) noexcept {
        const std::size_t entry_pos =
            shld::container::HEADER_SIZE +
            idx * shld::container::SECTION_DIRECTORY_ENTRY_SIZE;
        const std::uint8_t* entry = data + entry_pos;
        const std::uint16_t section_type = read_u16_le(entry + 0);
        const std::uint8_t flags = entry[3];
        const std::uint32_t offset = read_u32_le(entry + 4);
        const std::uint32_t raw_size = read_u32_le(entry + 8);
        const std::uint32_t enc_size = read_u32_le(entry + 12);

        std::array<std::uint8_t, crypto::kTagSize> tag{};
        std::memcpy(tag.data(), entry + 16, crypto::kTagSize);

        std::array<std::uint8_t, 48> aad{};
        std::memcpy(aad.data(), data, shld::container::HEADER_SIZE);
        std::memcpy(aad.data() + shld::container::HEADER_SIZE, entry, 16);

        const auto section_nonce =
            crypto::derive_section_nonce(header.base_nonce, static_cast<std::uint32_t>(idx));

        DecryptedSection decrypted;
        decrypted.section_type = section_type;
        decrypted.flags = flags;
        const Status dec_status = crypto::chacha20_poly1305_decrypt(
            key,
            section_nonce,
            aad.data(),
            aad.size(),
            data + offset,
            enc_size,
            tag,
            decrypted.plaintext);
        if (dec_status != Status::kOk) {
            statuses[idx] = dec_status;
            return;
        }
        if (decrypted.plaintext.size() != raw_size) {
            statuses[idx] = Status::kMalformedContainer;
            return;
        }
        out.sections[idx] = std::move(decrypted);
    };

    if (section_count <= 1) {
        for (std::size_t idx = 0; idx < section_count; ++idx) {
            decrypt_one(idx);
        }
    } else {
        struct DecryptCtx {
            std::atomic<std::size_t> next{0};
            std::size_t total{0};
            decltype(decrypt_one)* fn{nullptr};
        } ctx{0, section_count, &decrypt_one};
        auto worker = [](void* arg) -> void* {
            auto* c = static_cast<DecryptCtx*>(arg);
            for (;;) {
                const std::size_t idx = c->next.fetch_add(1, std::memory_order_relaxed);
                if (idx >= c->total) {
                    break;
                }
                (*c->fn)(idx);
            }
            return nullptr;
        };
        const std::size_t threads = std::min<std::size_t>(section_count, 4);
        pthread_t tids[3]{};
        std::size_t spawned = 0;
        for (std::size_t t = 1; t < threads; ++t) {
            if (pthread_create(&tids[spawned], nullptr, worker, &ctx) == 0) {
                ++spawned;
            }
        }
        worker(&ctx);
        for (std::size_t t = 0; t < spawned; ++t) {
            pthread_join(tids[t], nullptr);
        }
    }

    for (std::size_t idx = 0; idx < section_count; ++idx) {
        if (statuses[idx] != Status::kOk) {
            const Status err = statuses[idx];
            out.sections.clear();
            return err;
        }
    }
    return Status::kOk;
}

Status extract_encrypted_dexes(const ShldContainer& container,
                               std::vector<EncryptedDex>& out) noexcept {
    out.clear();
    std::vector<const DecryptedSection*> dex_sections;
    std::uint32_t previous_index = 0;
    for (const DecryptedSection& section : container.sections) {
        if (section.section_type != shld::section::DEX_ENCRYPTED) {
            continue;
        }
        const std::vector<std::uint8_t>& plain = section.plaintext;
        if (section.flags > 2 || plain.size() < 16) {
            return Status::kInvalidSection;
        }
        const std::uint32_t dex_index = read_u32_le(plain.data() + 0);
        const std::uint32_t raw_size = read_u32_le(plain.data() + 4);
        const std::uint32_t compressed_size = read_u32_le(plain.data() + 8);
        if (dex_index <= previous_index || raw_size == 0 ||
            compressed_size != plain.size() - 16) {
            return Status::kInvalidSection;
        }
        previous_index = dex_index;
        dex_sections.push_back(&section);
    }

    const std::size_t dex_count = dex_sections.size();
    if (dex_count == 0) {
        return Status::kOk;
    }

    out.resize(dex_count);
    std::vector<Status> statuses(dex_count, Status::kOk);
    auto decompress_one = [&](std::size_t idx) noexcept {
        const DecryptedSection& section = *dex_sections[idx];
        const std::vector<std::uint8_t>& plain = section.plaintext;
        const std::uint32_t dex_index = read_u32_le(plain.data() + 0);
        const std::uint32_t raw_size = read_u32_le(plain.data() + 4);
        const std::uint32_t compressed_size = read_u32_le(plain.data() + 8);
        const std::uint32_t expected_crc = read_u32_le(plain.data() + 12);

        EncryptedDex dex;
        dex.dex_index = dex_index;
        Status status = Status::kInvalidSection;
        if (section.flags == 0) {
            if (compressed_size == raw_size) {
                dex.dex_bytes.assign(plain.data() + 16, plain.data() + 16 + raw_size);
                status = Status::kOk;
            }
        } else if (section.flags == 1) {
            status = inflate_deflate(
                plain.data() + 16, compressed_size, raw_size, dex.dex_bytes);
        } else if (section.flags == 2) {
            status = decompress_lz4(
                plain.data() + 16, compressed_size, raw_size, dex.dex_bytes);
        }
        if (status != Status::kOk) {
            statuses[idx] = status;
            return;
        }
        if (dex.dex_bytes.size() < 8 ||
            std::memcmp(dex.dex_bytes.data(), "dex\n", 4) != 0 ||
            crc32(dex.dex_bytes.data(), dex.dex_bytes.size()) != expected_crc) {
            statuses[idx] = Status::kInvalidSection;
            return;
        }
        out[idx] = std::move(dex);
    };

    if (dex_count <= 1) {
        decompress_one(0);
    } else {
        struct DecompressCtx {
            std::atomic<std::size_t> next{0};
            std::size_t total{0};
            decltype(decompress_one)* fn{nullptr};
        } ctx{0, dex_count, &decompress_one};
        auto worker = [](void* arg) -> void* {
            auto* c = static_cast<DecompressCtx*>(arg);
            for (;;) {
                const std::size_t idx = c->next.fetch_add(1, std::memory_order_relaxed);
                if (idx >= c->total) {
                    break;
                }
                (*c->fn)(idx);
            }
            return nullptr;
        };
        const std::size_t threads = std::min<std::size_t>(dex_count, 4);
        pthread_t tids[3]{};
        std::size_t spawned = 0;
        for (std::size_t t = 1; t < threads; ++t) {
            if (pthread_create(&tids[spawned], nullptr, worker, &ctx) == 0) {
                ++spawned;
            }
        }
        worker(&ctx);
        for (std::size_t t = 0; t < spawned; ++t) {
            pthread_join(tids[t], nullptr);
        }
    }

    for (std::size_t idx = 0; idx < dex_count; ++idx) {
        if (statuses[idx] != Status::kOk) {
            const Status err = statuses[idx];
            out.clear();
            return err;
        }
    }
    return Status::kOk;
}

Status load_vmp_program(const ShldContainer& container, VmpProgram& out) noexcept {
    const DecryptedSection* isa_sec = container.find_section(shld::section::VMP_ISA);
    const DecryptedSection* pools_sec = container.find_section(shld::section::VMP_POOLS);
    const DecryptedSection* methods_sec = container.find_section(shld::section::VMP_METHODS);
    const DecryptedSection* dispatch_sec =
        container.find_section(shld::section::VMP_DISPATCH);
    if (isa_sec == nullptr && pools_sec == nullptr && methods_sec == nullptr) {
        // DEX-extraction-only payload (dexEncrypt without any
        // virtualized method): the program stays empty and the
        // extracted DEX files carry the code.
        return dispatch_sec == nullptr &&
                       container.find_section(shld::section::DEX_ENCRYPTED) !=
                           nullptr
                   ? Status::kOk
                   : Status::kInvalidSection;
    }
    if (isa_sec == nullptr || pools_sec == nullptr || methods_sec == nullptr) {
        // A dispatch table without the program it indexes into
        // is malformed, not a DEX-extraction-only payload.
        return Status::kInvalidSection;
    }

    DecryptedSection isa_plain = *isa_sec;
    DecryptedSection pools_plain = *pools_sec;
    DecryptedSection methods_plain = *methods_sec;
    Status status = section_bytes(*isa_sec, isa_plain.plaintext);
    if (status != Status::kOk) {
        return status;
    }
    status = section_bytes(*pools_sec, pools_plain.plaintext);
    if (status != Status::kOk) {
        return status;
    }
    status = section_bytes(*methods_sec, methods_plain.plaintext);
    if (status != Status::kOk) {
        return status;
    }
    status = parse_isa_section(isa_plain, out.isa);
    if (status != Status::kOk) {
        return status;
    }
    status = parse_pools_section(pools_plain, out.pools);
    if (status != Status::kOk) {
        return status;
    }
    status = parse_methods_section(methods_plain, out.methods);
    if (status != Status::kOk) {
        return status;
    }
    out.dispatch = VmpDispatchTable{};
    if (dispatch_sec != nullptr) {
        std::vector<std::uint8_t> dispatch_plain;
        status = section_bytes(*dispatch_sec, dispatch_plain);
        if (status != Status::kOk) {
            return status;
        }
        status = parse_dispatch_section(dispatch_plain, out.pools,
                                        out.methods, out.dispatch);
        if (status != Status::kOk) {
            return status;
        }
    }
    // Pool references into the dispatch table must resolve:
    // dispatch_idx_plus_1 without the section (or past its end)
    // would misdispatch at runtime, so reject at load.
    for (const PoolMethodEntry& method : out.pools.methods) {
        if (method.dispatch_idx_plus_1 > out.dispatch.slices.size()) {
            return Status::kInvalidSection;
        }
    }
    out.clinit_done_size = out.pools.types.size();
    out.clinit_done =
        out.clinit_done_size == 0
            ? nullptr
            : std::make_unique<std::atomic<std::uint8_t>[]>(
                  out.clinit_done_size);
    for (std::size_t i = 0; i < out.clinit_done_size; ++i) {
        out.clinit_done[i].store(0, std::memory_order_relaxed);
    }
    // Static bytecode verification: every method must prove its
    // operands and control-flow targets in bounds before the
    // interpreter may run it on the unchecked dispatch path.
    for (MethodMeta& meta : out.methods.methods) {
        status = verify_vmp_method(out.isa, out.pools, out.methods, meta);
        if (status != Status::kOk) {
            return status;
        }
    }
    return Status::kOk;
}

Status load_vmp_program_from_bytes(
    const std::uint8_t* data,
    std::size_t size,
    const std::array<std::uint8_t, crypto::kKeySize>& key,
    VmpProgram& out) noexcept {
    ShldContainer container;
    Status status = parse_and_decrypt_shld(data, size, key, container);
    if (status != Status::kOk) {
        return status;
    }
    return load_vmp_program(container, out);
}

}  // namespace shield::container
