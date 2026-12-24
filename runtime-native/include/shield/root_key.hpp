#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace shield {

// Production runtime refuses unpatched sentinel slots (no static fallback key).

inline constexpr std::size_t kKeySlotSize = 112;
inline constexpr std::array<std::uint8_t, 16> kKeySlotSentinel = {
    'S', 'H', 'L', 'D', '_', 'K', 'S', 'L',
    'O', 'T', '_', 'V', '1', 0,   0,   0,
};

inline constexpr std::size_t kPepperFpSize = 24;
inline constexpr std::array<std::uint8_t, 16> kPepperFpSentinel = {
    'S', 'H', 'L', 'D', '_', 'P', 'F', 'P',
    '_', 'V', '1', 0,   0,   0,   0,   0,
};

// First 8 bytes of SHA-256("SHLD_PFP_TAG_V1" || pepper_digest).
std::array<std::uint8_t, 8> pepper_fingerprint(
    const std::array<std::uint8_t, 32>& pepper_digest) noexcept;

// Read the embedded 8-byte pepper fingerprint marker, if present.
// Returns true and fills `out` when the .rodata marker is embedded.
bool active_pepper_fingerprint(std::array<std::uint8_t, 8>& out) noexcept;

// Reconstruct a 32-byte master key from a 112-byte split-share slot
// (`nonce[16] || share_a[32] || share_b[32] || share_c[32]`) using the
// 32-byte private pepper digest.
std::array<std::uint8_t, 32> reconstruct_key_from_slot(
    const std::uint8_t* slot,
    const std::array<std::uint8_t, 32>& pepper_digest) noexcept;

// Resolve the active 32-byte master key from the embedded ELF key slot.
// Returns false and zeroes `out` when the slot is still the unpatched sentinel.
bool active_master_key(std::array<std::uint8_t, 32>& out) noexcept;

// Derive payload session key: SHA-256(root_key || container_salt).
std::array<std::uint8_t, 32> derive_payload_key_with_root(
    const std::array<std::uint8_t, 32>& root_key,
    const std::array<std::uint8_t, 4>& salt) noexcept;

// Payload session key from the patched ELF key slot.
// Returns false and zeroes `out` when the slot is unpatched.
bool derive_payload_key(
    const std::array<std::uint8_t, 4>& salt,
    std::array<std::uint8_t, 32>& out) noexcept;

}  // namespace shield
