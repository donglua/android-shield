#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include <shield/status.hpp>
#include <shld_isa.h>

namespace shield::crypto {

inline constexpr std::size_t kKeySize = 32;
inline constexpr std::size_t kNonceSize = shld::crypto::NONCE_SIZE;
inline constexpr std::size_t kTagSize = shld::crypto::AUTH_TAG_SIZE;

std::array<std::uint8_t, kNonceSize> derive_section_nonce(
    const std::array<std::uint8_t, kNonceSize>& base_nonce,
    std::uint32_t section_index) noexcept;

Status chacha20_poly1305_encrypt(
    const std::array<std::uint8_t, kKeySize>& key,
    const std::array<std::uint8_t, kNonceSize>& nonce,
    const std::uint8_t* aad,
    std::size_t aad_len,
    const std::uint8_t* plaintext,
    std::size_t plaintext_len,
    std::vector<std::uint8_t>& ciphertext_out,
    std::array<std::uint8_t, kTagSize>& tag_out) noexcept;

Status chacha20_poly1305_decrypt(
    const std::array<std::uint8_t, kKeySize>& key,
    const std::array<std::uint8_t, kNonceSize>& nonce,
    const std::uint8_t* aad,
    std::size_t aad_len,
    const std::uint8_t* ciphertext,
    std::size_t ciphertext_len,
    const std::array<std::uint8_t, kTagSize>& tag,
    std::vector<std::uint8_t>& plaintext_out) noexcept;

}  // namespace shield::crypto
