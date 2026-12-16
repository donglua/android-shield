#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include <shield/status.hpp>

namespace shield {

// Raw LZ4 block decompression for encrypted DEX sections (flags = 2).
// `expected_size` is the authenticated uncompressed size from the section
// header; every token, literal copy, and match offset/length is strictly
// bounds-checked and any malformed stream is rejected whole.
Status decompress_lz4(const std::uint8_t* data,
                      std::size_t size,
                      std::size_t expected_size,
                      std::vector<std::uint8_t>& out) noexcept;

}  // namespace shield
