#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace shield::crypto {

// SHA-256 (FIPS 180-4), used for fast-mode payload key derivation.
std::array<std::uint8_t, 32> sha256(const std::uint8_t* data, std::size_t len) noexcept;

}  // namespace shield::crypto
