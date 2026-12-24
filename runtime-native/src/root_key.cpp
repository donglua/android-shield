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

// Threat model: SHIELD_PRIVATE_PEPPER_HEX binds a release .so to its build/CI
// environment and raises offline extraction effort; it is not an unextractable
// secret against full disassembly of the binary.
// Placed in .rodata; volatile forces runtime reads so the compiler cannot
// constant-fold the unpatched sentinel before shield-cli patches the ELF.
alignas(8) const volatile KeySlot kKeySlot = {
    {'S', 'H', 'L', 'D', '_', 'K', 'S', 'L', 'O', 'T', '_', 'V', '1', 0, 0, 0},
    {0},
    {0},
    {0},
};

// Embed sentinel || first 8 bytes of SHA-256("SHLD_PFP_TAG_V1" || pepper_digest)
// so shield-cli can fail fast on SHIELD_PRIVATE_PEPPER mismatches before
// packaging. When SHIELD_PRIVATE_PEPPER_HEX is set directly without
// SHIELD_PRIVATE_PEPPER_FP_BYTES, omit the marker to avoid emitting a false
// zero-pepper tag.
#if defined(SHIELD_PRIVATE_PEPPER_FP_BYTES)
#define SHIELD_HAS_PEPPER_FP_MARKER 1
alignas(8) const volatile std::uint8_t kPepperFpMarker[kPepperFpSize] = {
    'S', 'H', 'L', 'D', '_', 'P', 'F', 'P', '_', 'V', '1', 0, 0, 0, 0, 0,
    SHIELD_PRIVATE_PEPPER_FP_BYTES
};
#elif !defined(SHIELD_PRIVATE_PEPPER_HEX)
#define SHIELD_HAS_PEPPER_FP_MARKER 1
alignas(8) const volatile std::uint8_t kPepperFpMarker[kPepperFpSize] = {
    'S', 'H', 'L', 'D', '_', 'P', 'F', 'P', '_', 'V', '1', 0, 0, 0, 0, 0,
    0x2b, 0xd6, 0x46, 0x0f, 0x07, 0x63, 0x4d, 0x3d
};
#else
#define SHIELD_HAS_PEPPER_FP_MARKER 0
#endif

// Volatile writes so the compiler cannot elide wiping key material
// that is dead after this point (stack dumps / core files).
void secure_wipe(void* ptr, std::size_t len) noexcept {
    auto* p = static_cast<volatile std::uint8_t*>(ptr);
    for (std::size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
}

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

bool active_master_key(std::array<std::uint8_t, 32>& out) noexcept {
#if SHIELD_HAS_PEPPER_FP_MARKER
    // Reference the marker from a live symbol reachable from JNI_OnLoad so
    // -ffunction-sections -fdata-sections -Wl,--gc-sections keeps SHLD_PFP in
    // libshield.so on both GCC and Clang/LLD.
    const volatile std::uint8_t* pfp = kPepperFpMarker;
    (void)pfp[0];
#endif
    out.fill(0);
    std::uint8_t buf[kKeySlotSize];
    const volatile std::uint8_t* raw =
        reinterpret_cast<const volatile std::uint8_t*>(&kKeySlot);
    for (std::size_t i = 0; i < kKeySlotSize; ++i) {
        buf[i] = raw[i];
    }

    if (std::memcmp(buf, kKeySlotSentinel.data(), kKeySlotSentinel.size()) == 0) {
        secure_wipe(buf, sizeof(buf));
        return false;
    }
    auto pepper_digest = compile_time_pepper_digest();
    out = reconstruct_key_from_slot(buf, pepper_digest);
    secure_wipe(buf, sizeof(buf));
    secure_wipe(pepper_digest.data(), pepper_digest.size());
    return true;
}

std::array<std::uint8_t, 8> pepper_fingerprint(
    const std::array<std::uint8_t, 32>& pepper_digest) noexcept {
    static constexpr std::uint8_t kTagPrefix[15] = {
        'S', 'H', 'L', 'D', '_', 'P', 'F', 'P', '_', 'T', 'A', 'G', '_', 'V', '1'
    };
    std::uint8_t material[sizeof(kTagPrefix) + 32];
    std::memcpy(material, kTagPrefix, sizeof(kTagPrefix));
    std::memcpy(material + sizeof(kTagPrefix), pepper_digest.data(), 32);
    const auto digest = crypto::sha256(material, sizeof(material));
    secure_wipe(material, sizeof(material));
    std::array<std::uint8_t, 8> out{};
    std::memcpy(out.data(), digest.data(), out.size());
    return out;
}

bool active_pepper_fingerprint(std::array<std::uint8_t, 8>& out) noexcept {
#if SHIELD_HAS_PEPPER_FP_MARKER
    const volatile std::uint8_t* raw = kPepperFpMarker;
    std::uint8_t sentinel[16];
    for (std::size_t i = 0; i < 16; ++i) {
        sentinel[i] = raw[i];
    }
    if (std::memcmp(sentinel, kPepperFpSentinel.data(), 16) != 0) {
        return false;
    }
    for (std::size_t i = 0; i < 8; ++i) {
        out[i] = raw[16 + i];
    }
    return true;
#else
    (void)out;
    return false;
#endif
}

std::array<std::uint8_t, 32> derive_payload_key_with_root(
    const std::array<std::uint8_t, 32>& root_key,
    const std::array<std::uint8_t, 4>& salt) noexcept {
    std::uint8_t material[36];
    std::memcpy(material, root_key.data(), root_key.size());
    std::memcpy(material + root_key.size(), salt.data(), salt.size());
    const auto key = crypto::sha256(material, sizeof(material));
    secure_wipe(material, sizeof(material));
    return key;
}

bool derive_payload_key(
    const std::array<std::uint8_t, 4>& salt,
    std::array<std::uint8_t, 32>& out) noexcept {
    out.fill(0);
    std::array<std::uint8_t, 32> master{};
    if (!active_master_key(master)) {
        return false;
    }
    out = derive_payload_key_with_root(master, salt);
    secure_wipe(master.data(), master.size());
    return true;
}

}  // namespace shield
