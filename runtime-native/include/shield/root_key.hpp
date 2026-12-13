#pragma once

#include <array>
#include <cstdint>

namespace shield {

// Fast-mode root key, embedded identically in the host CLI
// (`FAST_MODE_ROOT_KEY` in crates/shield-cli/src/pipeline.rs).
// Generic per-product constant, not a per-package secret: fast
// mode resists static decompilation and payload tampering, and
// explicitly does not resist offline extraction against the
// generic runtime library (docs/architecture.md §3.2). Hardened
// mode replaces it with a per-package key.
inline constexpr std::array<std::uint8_t, 32> kFastModeRootKey = {
    0xe4, 0xbe, 0x6a, 0x80, 0xe8, 0x32, 0x97, 0xbd, 0xaf, 0x37, 0x6e,
    0x49, 0xae, 0xa4, 0x2e, 0x9e, 0x6a, 0x77, 0xc9, 0x09, 0x08, 0xda,
    0x1e, 0x88, 0xa3, 0x19, 0x19, 0x0f, 0xfb, 0x8e, 0xba, 0x7b,
};

// Payload session key: SHA-256(root_key || container_salt), where
// the salt comes from the SHLD file header. Matches the host CLI
// derivation; no key material is stored in the APK.
std::array<std::uint8_t, 32> derive_payload_key(
    const std::array<std::uint8_t, 4>& salt) noexcept;

}  // namespace shield
