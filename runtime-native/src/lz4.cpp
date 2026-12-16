#include <shield/lz4.hpp>

#include <cstring>
#include <limits>

namespace shield {
namespace {

inline bool checked_add(std::size_t a, std::size_t b, std::size_t& out) noexcept {
    if (a > (std::numeric_limits<std::size_t>::max)() - b) {
        return false;
    }
    out = a + b;
    return true;
}

}  // namespace

Status decompress_lz4(const std::uint8_t* data,
                      std::size_t size,
                      std::size_t expected_size,
                      std::vector<std::uint8_t>& out) noexcept {
    out.clear();
    if (expected_size == 0) {
        return size == 0 ? Status::kOk : Status::kInvalidSection;
    }
    if (data == nullptr || size == 0) {
        return Status::kInvalidSection;
    }

    out.resize(expected_size);
    std::uint8_t* dst = out.data();
    std::size_t in_pos = 0;
    std::size_t out_pos = 0;

    while (in_pos < size) {
        const std::uint8_t token = data[in_pos++];

        std::size_t lit_len = static_cast<std::size_t>(token >> 4);
        if (lit_len == 15) {
            for (;;) {
                if (in_pos >= size) {
                    out.clear();
                    return Status::kInvalidSection;
                }
                const std::uint8_t extra = data[in_pos++];
                if (!checked_add(lit_len, extra, lit_len)) {
                    out.clear();
                    return Status::kInvalidSection;
                }
                if (extra != 255) {
                    break;
                }
            }
        }

        if (lit_len > size - in_pos || lit_len > expected_size - out_pos) {
            out.clear();
            return Status::kInvalidSection;
        }
        if (lit_len > 0) {
            std::memcpy(dst + out_pos, data + in_pos, lit_len);
            in_pos += lit_len;
            out_pos += lit_len;
        }

        if (in_pos == size) {
            break;
        }
        if (size - in_pos < 2) {
            out.clear();
            return Status::kInvalidSection;
        }
        const std::size_t offset = static_cast<std::size_t>(data[in_pos]) |
                                   (static_cast<std::size_t>(data[in_pos + 1]) << 8);
        in_pos += 2;
        if (offset == 0 || offset > out_pos) {
            out.clear();
            return Status::kInvalidSection;
        }

        std::size_t match_len = static_cast<std::size_t>(token & 0x0fu) + 4;
        if ((token & 0x0fu) == 15) {
            for (;;) {
                if (in_pos >= size) {
                    out.clear();
                    return Status::kInvalidSection;
                }
                const std::uint8_t extra = data[in_pos++];
                if (!checked_add(match_len, extra, match_len)) {
                    out.clear();
                    return Status::kInvalidSection;
                }
                if (extra != 255) {
                    break;
                }
            }
        }

        if (match_len > expected_size - out_pos) {
            out.clear();
            return Status::kInvalidSection;
        }
        if (offset >= match_len) {
            std::memcpy(dst + out_pos, dst + out_pos - offset, match_len);
            out_pos += match_len;
        } else {
            for (std::size_t i = 0; i < match_len; ++i) {
                dst[out_pos + i] = dst[out_pos - offset + i];
            }
            out_pos += match_len;
        }
    }

    if (out_pos != expected_size || in_pos != size) {
        out.clear();
        return Status::kInvalidSection;
    }
    return Status::kOk;
}

}  // namespace shield
