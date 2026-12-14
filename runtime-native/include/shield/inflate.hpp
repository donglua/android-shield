#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include <shield/status.hpp>

namespace shield {

// Raw DEFLATE (RFC 1951) decompression for encrypted DEX
// sections: the host compresses each extracted DEX with the same
// codec it uses for ZIP entries, and the runtime must inflate it
// without linking zlib (the bridge keeps its dependency surface
// at the NDK libc only). `expected_size` is the authenticated
// uncompressed size from the section header; output must match
// it exactly, and any malformed stream is rejected whole rather
// than partially returned.
Status inflate_deflate(const std::uint8_t* data, std::size_t size,
                       std::size_t expected_size,
                       std::vector<std::uint8_t>& out) noexcept;

// ZIP/PNG CRC-32 (reflected polynomial 0xEDB88320), matching the
// host-side checksum stored in each encrypted DEX section.
std::uint32_t crc32(const std::uint8_t* data, std::size_t size) noexcept;

}  // namespace shield
