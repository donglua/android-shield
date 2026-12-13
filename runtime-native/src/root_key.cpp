#include <shield/root_key.hpp>

#include <cstring>

#include <shield/crypto/sha256.hpp>

namespace shield {

std::array<std::uint8_t, 32> derive_payload_key(
    const std::array<std::uint8_t, 4>& salt) noexcept {
    std::uint8_t material[36];
    std::memcpy(material, kFastModeRootKey.data(), kFastModeRootKey.size());
    std::memcpy(material + kFastModeRootKey.size(), salt.data(), salt.size());
    return crypto::sha256(material, sizeof(material));
}

}  // namespace shield
