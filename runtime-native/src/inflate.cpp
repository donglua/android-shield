#include <shield/inflate.hpp>

#include <array>
#include <cstring>

namespace shield {
namespace {

// Upper bound for one extracted DEX. DEX files are capped well
// below this by the 64K index tables; the bound exists so a
// corrupt (but authenticated) header cannot force a huge
// allocation before the CRC check runs.
constexpr std::size_t kMaxInflatedSize = 512u * 1024u * 1024u;

struct BitReader {
    const std::uint8_t* data;
    std::size_t size;
    std::size_t bit_pos = 0;

    bool bits(std::uint32_t count, std::uint32_t& value) noexcept {
        value = 0;
        for (std::uint32_t i = 0; i < count; ++i) {
            const std::size_t byte_pos = bit_pos / 8;
            if (byte_pos >= size) {
                return false;
            }
            const std::uint32_t bit =
                (data[byte_pos] >> (bit_pos % 8)) & 1u;
            value |= bit << i;
            ++bit_pos;
        }
        return true;
    }

    void align_to_byte() noexcept {
        bit_pos = ((bit_pos + 7) / 8) * 8;
    }
};

// Canonical Huffman decoder (puff-style counting decode).
struct Huffman {
    // counts[len] = number of codes of that length (len 1..15).
    std::array<std::uint16_t, 16> counts{};
    // Symbols ordered by (length, symbol).
    std::array<std::uint16_t, 288> symbols{};
    std::size_t symbol_count = 0;
    bool empty = true;

    // Build from per-symbol code lengths. Over-subscribed codes
    // are rejected; incomplete codes are accepted only in the
    // single-symbol form RFC 1951 permits for distance codes
    // (and the host encoder emits), everything else must be a
    // complete prefix code.
    bool build(const std::uint8_t* lengths, std::size_t count) noexcept {
        counts.fill(0);
        symbol_count = 0;
        empty = true;
        for (std::size_t i = 0; i < count; ++i) {
            if (lengths[i] > 15) {
                return false;
            }
            counts[lengths[i]]++;
            if (lengths[i] != 0) {
                empty = false;
                ++symbol_count;
            }
        }
        if (empty) {
            return true;
        }
        // Kraft inequality walk: `left` tracks free slots.
        std::int32_t left = 1;
        for (int len = 1; len <= 15; ++len) {
            left <<= 1;
            left -= counts[len];
            if (left < 0) {
                return false;
            }
        }
        if (left > 0 && symbol_count != 1) {
            return false;
        }
        std::array<std::uint16_t, 16> offsets{};
        offsets[1] = 0;
        for (int len = 1; len < 15; ++len) {
            offsets[len + 1] = static_cast<std::uint16_t>(
                offsets[len] + counts[len]);
        }
        for (std::size_t symbol = 0; symbol < count; ++symbol) {
            if (lengths[symbol] != 0) {
                symbols[offsets[lengths[symbol]]++] =
                    static_cast<std::uint16_t>(symbol);
            }
        }
        return true;
    }

    bool decode(BitReader& reader, std::uint32_t& symbol) const noexcept {
        if (empty) {
            return false;
        }
        std::int32_t code = 0;
        std::int32_t first = 0;
        std::int32_t index = 0;
        for (int len = 1; len <= 15; ++len) {
            std::uint32_t bit = 0;
            if (!reader.bits(1, bit)) {
                return false;
            }
            code |= static_cast<std::int32_t>(bit);
            const std::int32_t count = counts[len];
            if (code - first < count) {
                symbol = symbols[static_cast<std::size_t>(index + (code - first))];
                return true;
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        return false;
    }
};

constexpr std::uint16_t kLengthBase[] = {
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
constexpr std::uint8_t kLengthExtra[] = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
constexpr std::uint16_t kDistanceBase[] = {
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
    257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
    8193, 12289, 16385, 24577};
constexpr std::uint8_t kDistanceExtra[] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
constexpr std::uint8_t kCodeLengthOrder[] = {
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};

bool inflate_block(BitReader& reader, const Huffman& lit,
                   const Huffman& dist, std::size_t expected_size,
                   std::vector<std::uint8_t>& out) noexcept {
    for (;;) {
        std::uint32_t symbol = 0;
        if (!lit.decode(reader, symbol)) {
            return false;
        }
        if (symbol < 256) {
            if (out.size() >= expected_size) {
                return false;
            }
            out.push_back(static_cast<std::uint8_t>(symbol));
            continue;
        }
        if (symbol == 256) {
            return true;
        }
        const std::uint32_t length_index = symbol - 257;
        if (length_index >= 29) {
            return false;
        }
        std::uint32_t length = kLengthBase[length_index];
        if (kLengthExtra[length_index] != 0) {
            std::uint32_t extra = 0;
            if (!reader.bits(kLengthExtra[length_index], extra)) {
                return false;
            }
            length += extra;
        }
        std::uint32_t dist_symbol = 0;
        if (!dist.decode(reader, dist_symbol) || dist_symbol >= 30) {
            return false;
        }
        std::uint32_t distance = kDistanceBase[dist_symbol];
        if (kDistanceExtra[dist_symbol] != 0) {
            std::uint32_t extra = 0;
            if (!reader.bits(kDistanceExtra[dist_symbol], extra)) {
                return false;
            }
            distance += extra;
        }
        if (distance == 0 || distance > out.size() ||
            length > expected_size - out.size()) {
            return false;
        }
        const std::size_t from = out.size() - distance;
        for (std::uint32_t i = 0; i < length; ++i) {
            out.push_back(out[from + i]);
        }
    }
}

}  // namespace

Status inflate_deflate(const std::uint8_t* data, std::size_t size,
                       std::size_t expected_size,
                       std::vector<std::uint8_t>& out) noexcept {
    out.clear();
    if (data == nullptr || expected_size > kMaxInflatedSize) {
        return Status::kInvalidArgument;
    }
    out.reserve(expected_size);
    BitReader reader{data, size, 0};
    for (;;) {
        std::uint32_t final_block = 0;
        std::uint32_t block_type = 0;
        if (!reader.bits(1, final_block) || !reader.bits(2, block_type)) {
            out.clear();
            return Status::kMalformedContainer;
        }
        bool ok = false;
        if (block_type == 0) {
            reader.align_to_byte();
            const std::size_t byte_pos = reader.bit_pos / 8;
            if (byte_pos + 4 > size) {
                out.clear();
                return Status::kMalformedContainer;
            }
            const std::uint32_t len = data[byte_pos] |
                (static_cast<std::uint32_t>(data[byte_pos + 1]) << 8);
            const std::uint32_t nlen = data[byte_pos + 2] |
                (static_cast<std::uint32_t>(data[byte_pos + 3]) << 8);
            if (len != (~nlen & 0xffffu) || byte_pos + 4 + len > size ||
                len > expected_size - out.size()) {
                out.clear();
                return Status::kMalformedContainer;
            }
            out.insert(out.end(), data + byte_pos + 4,
                       data + byte_pos + 4 + len);
            reader.bit_pos = (byte_pos + 4 + len) * 8;
            ok = true;
        } else if (block_type == 1 || block_type == 2) {
            std::array<std::uint8_t, 288> lit_lengths{};
            std::array<std::uint8_t, 32> dist_lengths{};
            if (block_type == 1) {
                for (std::size_t i = 0; i < 144; ++i) lit_lengths[i] = 8;
                for (std::size_t i = 144; i < 256; ++i) lit_lengths[i] = 9;
                for (std::size_t i = 256; i < 280; ++i) lit_lengths[i] = 7;
                for (std::size_t i = 280; i < 288; ++i) lit_lengths[i] = 8;
                dist_lengths.fill(5);
            } else {
                std::uint32_t hlit = 0;
                std::uint32_t hdist = 0;
                std::uint32_t hclen = 0;
                if (!reader.bits(5, hlit) || !reader.bits(5, hdist) ||
                    !reader.bits(4, hclen)) {
                    out.clear();
                    return Status::kMalformedContainer;
                }
                hlit += 257;
                hdist += 1;
                hclen += 4;
                if (hlit > 288 || hdist > 32) {
                    out.clear();
                    return Status::kMalformedContainer;
                }
                std::array<std::uint8_t, 19> clen_lengths{};
                clen_lengths.fill(0);
                for (std::uint32_t i = 0; i < hclen; ++i) {
                    std::uint32_t len = 0;
                    if (!reader.bits(3, len)) {
                        out.clear();
                        return Status::kMalformedContainer;
                    }
                    clen_lengths[kCodeLengthOrder[i]] =
                        static_cast<std::uint8_t>(len);
                }
                Huffman clen;
                if (!clen.build(clen_lengths.data(), clen_lengths.size()) ||
                    clen.empty) {
                    out.clear();
                    return Status::kMalformedContainer;
                }
                std::array<std::uint8_t, 320> lengths{};
                lengths.fill(0);
                const std::uint32_t total = hlit + hdist;
                std::uint32_t index = 0;
                while (index < total) {
                    std::uint32_t symbol = 0;
                    if (!clen.decode(reader, symbol)) {
                        out.clear();
                        return Status::kMalformedContainer;
                    }
                    if (symbol < 16) {
                        lengths[index++] = static_cast<std::uint8_t>(symbol);
                    } else if (symbol == 16) {
                        if (index == 0) {
                            out.clear();
                            return Status::kMalformedContainer;
                        }
                        std::uint32_t repeat = 0;
                        if (!reader.bits(2, repeat)) {
                            out.clear();
                            return Status::kMalformedContainer;
                        }
                        repeat += 3;
                        if (repeat > total - index) {
                            out.clear();
                            return Status::kMalformedContainer;
                        }
                        const std::uint8_t previous = lengths[index - 1];
                        while (repeat-- > 0) {
                            lengths[index++] = previous;
                        }
                    } else {
                        std::uint32_t repeat = 0;
                        if (!reader.bits(symbol == 17 ? 3 : 7, repeat)) {
                            out.clear();
                            return Status::kMalformedContainer;
                        }
                        repeat += symbol == 17 ? 3 : 11;
                        if (repeat > total - index) {
                            out.clear();
                            return Status::kMalformedContainer;
                        }
                        index += repeat;
                    }
                }
                if (lengths[256] == 0) {
                    out.clear();
                    return Status::kMalformedContainer;
                }
                std::memcpy(lit_lengths.data(), lengths.data(), hlit);
                std::memcpy(dist_lengths.data(), lengths.data() + hlit, hdist);
            }
            Huffman lit;
            Huffman dist;
            if (!lit.build(lit_lengths.data(), lit_lengths.size()) ||
                !dist.build(dist_lengths.data(), dist_lengths.size())) {
                out.clear();
                return Status::kMalformedContainer;
            }
            ok = inflate_block(reader, lit, dist, expected_size, out);
        } else {
            out.clear();
            return Status::kMalformedContainer;
        }
        if (!ok) {
            out.clear();
            return Status::kMalformedContainer;
        }
        if (final_block != 0) {
            break;
        }
    }
    if (out.size() != expected_size) {
        out.clear();
        return Status::kMalformedContainer;
    }
    return Status::kOk;
}

std::uint32_t crc32(const std::uint8_t* data, std::size_t size) noexcept {
    std::uint32_t crc = 0xffff'ffffu;
    for (std::size_t i = 0; i < size; ++i) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1) ^ (0xedb8'8320u & (0u - (crc & 1u)));
        }
    }
    return crc ^ 0xffff'ffffu;
}

}  // namespace shield
