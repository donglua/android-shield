#include <shield/root_key.hpp>

#include <cstring>

#include <shield/crypto/sha256.hpp>

namespace shield {
namespace {

struct KeySlot {
    std::uint8_t nonce_or_magic[16];
    std::uint8_t share_a[32];
    std::uint8_t share_b[32];
    std::uint8_t share_c[32];
};

static_assert(sizeof(KeySlot) == kKeySlotSize, "KeySlot size mismatch");

// Placed in .rodata; volatile forces runtime reads so the compiler cannot
// constant-fold the unpatched sentinel before shield-cli patches the ELF.
alignas(8) const volatile KeySlot kKeySlot = {
    {'S', 'H', 'L', 'D', '_', 'K', 'S', 'L', 'O', 'T', '_', 'V', '1', 0, 0, 0},
    {0},
    {0},
    {0},
};

std::uint8_t rotr8(std::uint8_t value, unsigned shift) noexcept {
    const unsigned s = shift & 7u;
    if (s == 0) return value;
    return static_cast<std::uint8_t>((value >> s) | (value << (8u - s)));
}

#ifdef SHIELD_PRIVATE_PEPPER_HEX
int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
#endif

std::array<std::uint8_t, 32> compile_time_pepper_digest() noexcept {
    std::array<std::uint8_t, 32> out{};
#ifdef SHIELD_PRIVATE_PEPPER_HEX
    const char* hex = SHIELD_PRIVATE_PEPPER_HEX;
    if (std::strlen(hex) == 64) {
        for (std::size_t i = 0; i < 32; ++i) {
            const int hi = hex_nibble(hex[i * 2]);
            const int lo = hex_nibble(hex[i * 2 + 1]);
            if (hi < 0 || lo < 0) {
                out.fill(0);
                return out;
            }
            out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
        }
    }
#endif
    return out;
}

}  // namespace

std::array<std::uint8_t, 32> reconstruct_key_from_slot(
    const std::uint8_t* slot,
    const std::array<std::uint8_t, 32>& pepper_digest) noexcept {
    const std::uint8_t* nonce = slot;
    const std::uint8_t* share_a = slot + 16;
    const std::uint8_t* share_b = slot + 48;
    const std::uint8_t* share_c = slot + 80;

    std::array<std::uint8_t, 32> key{};
    for (std::size_t i = 0; i < 32; ++i) {
        const std::uint8_t add_mask =
            static_cast<std::uint8_t>(share_b[i] ^ nonce[(i + 5) & 15]);
        const std::uint8_t rotated =
            static_cast<std::uint8_t>(share_c[i] - add_mask);
        const unsigned rot = static_cast<unsigned>(nonce[i & 15] ^ share_b[i]) & 7u;
        const std::uint8_t masked = rotr8(rotated, rot);
        key[i] = static_cast<std::uint8_t>(masked ^ share_a[i] ^ pepper_digest[i]);
    }
    return key;
}

std::array<std::uint8_t, 32> active_master_key() noexcept {
    std::uint8_t buf[kKeySlotSize];
    const volatile std::uint8_t* raw =
        reinterpret_cast<const volatile std::uint8_t*>(&kKeySlot);
    for (std::size_t i = 0; i < kKeySlotSize; ++i) {
        buf[i] = raw[i];
    }

    if (std::memcmp(buf, kKeySlotSentinel.data(), kKeySlotSentinel.size()) == 0) {
        return kFastModeRootKey;
    }
    return reconstruct_key_from_slot(buf, compile_time_pepper_digest());
}

std::array<std::uint8_t, 32> derive_payload_key(
    const std::array<std::uint8_t, 4>& salt) noexcept {
    const auto master = active_master_key();
    std::uint8_t material[36];
    std::memcpy(material, master.data(), master.size());
    std::memcpy(material + master.size(), salt.data(), salt.size());
    return crypto::sha256(material, sizeof(material));
}

}  // namespace shield
