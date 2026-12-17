#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace shield {

// Fallback root key used only when the ELF key slot has not been patched
// (e.g. host unit tests running an unpatched binary). Real protected APKs
// overwrite kKeySlot in libshield.so with per-APK obfuscated shares.
inline constexpr std::array<std::uint8_t, 32> kFastModeRootKey = {
    0xe4, 0xbe, 0x6a, 0x80, 0xe8, 0x32, 0x97, 0xbd, 0xaf, 0x37, 0x6e,
    0x49, 0xae, 0xa4, 0x2e, 0x9e, 0x6a, 0x77, 0xc9, 0x09, 0x08, 0xda,
    0x1e, 0x88, 0xa3, 0x19, 0x19, 0x0f, 0xfb, 0x8e, 0xba, 0x7b,
};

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

// Resolve the active 32-byte master key from the embedded ELF key slot
// (or kFastModeRootKey when unpatched).
std::array<std::uint8_t, 32> active_master_key() noexcept;

// Payload session key: SHA-256(active_master_key || container_salt).
std::array<std::uint8_t, 32> derive_payload_key(
    const std::array<std::uint8_t, 4>& salt) noexcept;

}  // namespace shield
